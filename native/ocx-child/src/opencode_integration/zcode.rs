//! The personal store addresses each rule by provider ID and, for model rules, model ID.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Rule {
    Provider,
    Model(String),
}

impl Rule {
    fn container(&self) -> [&'static str; 3] {
        match self {
            Self::Provider => ["config", "providerConfigRules", "providerRules"],
            Self::Model(_) => ["config", "modelConfigRules", "providerModelRules"],
        }
    }
    fn path(&self) -> Vec<String> {
        let mut path = self.container().map(String::from).to_vec();
        path.push(match self {
            Self::Provider => "[providerId=opencodex]".into(),
            Self::Model(id) => format!("[v2:providerId=opencodex,modelId={id}]"),
        });
        path
    }
    fn from_path(v: &Value) -> Option<Self> {
        let last = v.as_array()?.last()?.as_str()?;
        let rule = if last == "[providerId=opencodex]" {
            Self::Provider
        } else {
            let id = last
                .strip_prefix("[v2:providerId=opencodex,modelId=")?
                .strip_suffix(']')?;
            if id.is_empty() || id.contains([',', ']']) {
                return None;
            }
            Self::Model(id.into())
        };
        (*v == json!(rule.path())).then_some(rule)
    }
    fn identify(&self, row: &Value) -> Option<Self> {
        if row["providerId"] != "opencodex" {
            return None;
        }
        match self {
            Self::Provider => Some(Self::Provider),
            Self::Model(_) => Some(Self::Model(row["modelId"].as_str()?.into())),
        }
    }
}

type Rules = BTreeMap<Rule, Value>;
fn desired_rules(desired: &Value) -> Rules {
    let p = &desired["provider"]["opencodex"];
    let mut rules = Rules::new();
    let Some(models) = p["models"].as_object() else {
        return rules;
    };
    let mut ids: Vec<_> = models.keys().collect();
    ids.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    rules.insert(Rule::Provider,json!({"providerId":"opencodex","enabled":true,"providerName":"OpenCodex",
        "config":{"group":"standard-personal","access":{"type":"api-key","apiKey":"opencodex-loopback"},
        "api":{"type":"openai-responses","baseUrl":p["options"]["baseURL"]},"personalModelIds":ids,"modelOrder":ids}}));
    for id in ids {
        let m = &models[id];
        let mut properties = json!({});
        if let Some(n) = m["limit"]["context"].as_u64() {
            properties["contextWindow"] = n.into();
        }
        if m["modalities"]["input"]
            .as_array()
            .is_some_and(|a| a.iter().any(|s| s == "image"))
        {
            properties["inputFormat"] = json!({"supportsImage":true});
        }
        let mut cfg = json!({"properties":properties});
        if let Some(v) = m["reasoning"]["variants"].as_array() {
            cfg["optionSpecs"] = json!({"reasoningLevel":{"values":v}});
        }
        if (properties != json!({}) || cfg.get("optionSpecs").is_some())
            && !id.is_empty()
            && !id.contains([',', ']'])
        {
            rules.insert(
                Rule::Model(id.clone()),
                json!({"providerId":"opencodex","modelId":id,"config":cfg}),
            );
        }
    }
    rules
}

fn recorded(owner: Option<&Value>) -> Result<BTreeSet<Rule>, String> {
    let mut keys = BTreeSet::new();
    if let Some(owner) = owner {
        for path in owner["fragmentPaths"]
            .as_array()
            .ok_or("invalid ZCode fragment list")?
        {
            if !keys.insert(Rule::from_path(path).ok_or("invalid ZCode fragment path")?) {
                return Err("duplicate ZCode fragment".into());
            }
        }
        if !keys.contains(&Rule::Provider) {
            return Err("missing ZCode provider ownership".into());
        }
    }
    Ok(keys)
}

fn observed(doc: &Document) -> Result<BTreeMap<Rule, &Document>, &'static str> {
    let mut found = BTreeMap::new();
    for kind in [Rule::Provider, Rule::Model(String::new())] {
        let mut cursor = Some(doc);
        for part in kind.container() {
            cursor = match cursor {
                Some(d @ Document::Object(_)) => d.get(part),
                None => None,
                _ => return Err("blocked-container"),
            };
        }
        let Some(cursor) = cursor else { continue };
        let Document::Array(rows) = cursor else {
            return Err("blocked-container");
        };
        for row in rows {
            if !matches!(row.get("providerId"),Some(Document::Scalar(s)) if s=="opencodex") {
                continue;
            }
            let key = match &kind {
                Rule::Provider => Rule::Provider,
                Rule::Model(_) => {
                    let Some(Document::Scalar(v)) = row.get("modelId") else {
                        continue;
                    };
                    let Some(s) = v.as_str() else { continue };
                    Rule::Model(s.to_owned())
                }
            };
            if found.insert(key, row).is_some() {
                return Err("ambiguous-selector");
            }
        }
    }
    Ok(found)
}

fn hash(keys: &BTreeSet<Rule>, rows: &BTreeMap<Rule, &Document>, semantic: bool) -> Option<String> {
    let mut entries = Vec::new();
    for key in keys {
        let path = key.path();
        entries.push((
            path.join("\0"),
            format!("[{},{}]", json!(path), rows.get(key)?.stringify(semantic)),
        ));
    }
    entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    Some(fingerprint(
        format!(
            "[{}]",
            entries
                .into_iter()
                .map(|r| r.1)
                .collect::<Vec<_>>()
                .join(",")
        )
        .as_bytes(),
    ))
}

pub(super) fn classify(
    doc: &Document,
    bytes: &[u8],
    owner: Option<&Value>,
    desired: &Value,
) -> (&'static str, Option<&'static str>) {
    if doc.get("schemaVersion").map(Document::value) != Some(json!(1)) {
        return ("unsafe", Some("unestablished-schema"));
    }
    let rows = match observed(doc) {
        Ok(r) => r,
        Err(e) => return ("unsafe", Some(e)),
    };
    let keys = match recorded(owner) {
        Ok(k) => k,
        Err(_) => return ("conflict", Some("unowned-key")),
    };
    let wanted = desired_rules(desired);
    if keys
        .iter()
        .chain(wanted.keys())
        .all(|key| !rows.contains_key(key))
    {
        return ("absent", None);
    }
    let Some(owner) = owner else {
        return ("conflict", Some("unowned-key"));
    };
    if wanted
        .keys()
        .any(|k| !keys.contains(k) && rows.contains_key(k))
    {
        return ("conflict", Some("unowned-key"));
    }
    if ![
        ("blockFingerprint", false),
        ("semanticBlockFingerprint", true),
    ]
    .iter()
    .any(|(field, semantic)| hash(&keys, &rows, *semantic).is_some_and(|h| owner[*field] == h))
    {
        return ("conflict", Some("foreign-edit"));
    }
    if owner["fileFingerprint"] != fingerprint(bytes)
        || keys.len() != wanted.len()
        || wanted
            .iter()
            .any(|(key, value)| rows.get(key).is_none_or(|r| r.value() != *value))
    {
        return ("stale", None);
    }
    ("current", None)
}

pub(super) fn merge(
    doc: &Document,
    owner: Option<&Value>,
    desired: Option<&Value>,
) -> Result<ProviderChange, String> {
    let mut value = doc.value();
    let old = recorded(owner)?;
    let wanted = desired.map(desired_rules).unwrap_or_default();
    let mut created: BTreeSet<String> = serde_json::from_value(
        owner
            .and_then(|o| o.get("createdContainers"))
            .cloned()
            .unwrap_or(json!([])),
    )
    .map_err(|_| "invalid ZCode containers")?;
    for kind in [Rule::Provider, Rule::Model(String::new())] {
        let container = kind.container();
        let relevant = |key: &Rule| key.container() == container;
        if !old.iter().any(relevant) && !wanted.keys().any(relevant) {
            continue;
        }
        let mut cursor = &mut value;
        let mut missing = false;
        for (i, part) in container.iter().enumerate() {
            let object = cursor
                .as_object_mut()
                .ok_or("ZCode has a blocked container")?;
            if !object.contains_key(*part) && !wanted.keys().any(relevant) {
                missing = true;
                break;
            }
            cursor = object.entry(*part).or_insert_with(|| {
                created.insert(container[..=i].join("\0"));
                if i == 2 { json!([]) } else { json!({}) }
            });
        }
        if missing {
            continue;
        }
        // Reborrow after the traversal so a missing branch never creates a container on removal.
        let rows = value[container[0]][container[1]][container[2]]
            .as_array_mut()
            .ok_or("ZCode has a blocked rule list")?;
        let mut replacements: BTreeMap<_, _> = wanted.iter().filter(|(k, _)| relevant(k)).collect();
        rows.retain_mut(|row| {
            let Some(key) = kind.identify(row) else {
                return true;
            };
            if let Some(new) = replacements.remove(&key) {
                *row = new.clone();
                true
            } else {
                !old.contains(&key)
            }
        });
        let mut additions: Vec<_> = replacements.into_values().collect();
        if matches!(kind, Rule::Model(_)) {
            additions.sort_by(|a, b| {
                a["modelId"]
                    .as_str()
                    .unwrap()
                    .encode_utf16()
                    .cmp(b["modelId"].as_str().unwrap().encode_utf16())
            });
        }
        rows.extend(additions.into_iter().cloned());
        for n in (1..=3).rev() {
            let mut parent = &mut value;
            for part in &container[..n - 1] {
                parent = &mut parent[*part];
            }
            let k = container[n - 1];
            let joined = container[..n].join("\0");
            let empty = parent[k].as_array().is_some_and(Vec::is_empty)
                || parent[k].as_object().is_some_and(|m| m.is_empty());
            if !empty || !created.remove(&joined) {
                break;
            }
            parent
                .as_object_mut()
                .ok_or("invalid ZCode container")?
                .remove(k);
        }
    }
    let mut bytes = serde_json::to_vec_pretty(&crate::integration_json::Merged(&value, Some(doc)))
        .map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    let parsed = Document::parse(&bytes)?;
    let rows = observed(&parsed)?;
    let keys = wanted.keys().cloned().collect();
    let record = if desired.is_none() {
        Value::Null
    } else {
        json!({"fragmentPaths":wanted.keys().map(Rule::path).collect::<Vec<_>>(),
        "createdContainers":created,"blockFingerprint":hash(&keys,&rows,false).ok_or("missing written rule")?,
        "semanticBlockFingerprint":hash(&keys,&rows,true).ok_or("missing written rule")?})
    };
    Ok(ProviderChange { bytes, record })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_refresh_removes_only_recorded_selectors() {
        let personal = json!({"schemaVersion":1,"config":{"modelConfigRules":{"providerModelRules":[
            {"providerId":"personal","modelId":"a","config":{"keep":true}},
            {"providerId":"opencodex","modelId":"unmanaged","config":{"keep":true}}
        ]}}});
        let source = Document::parse(&serde_json::to_vec(&personal).unwrap()).unwrap();
        let desired = |rows: Value| json!({"provider":{"opencodex":{"options":{"baseURL":"http://127.0.0.1:10101/v1"},"models":rows}}});
        let first =
            desired(json!({"a":{"limit":{"context":123}},"odd,id":{"limit":{"context":1}}}));
        let mut added = merge(&source, None, Some(&first)).unwrap();
        added.record["fileFingerprint"] = fingerprint(&added.bytes).into();
        let with_first = Document::parse(&added.bytes).unwrap();
        assert_eq!(
            classify(&with_first, &added.bytes, Some(&added.record), &first).0,
            "current"
        );
        let second = desired(
            json!({"b":{"modalities":{"input":["image"]},"reasoning":{"variants":["low","high"]}}}),
        );
        let refreshed = merge(&with_first, Some(&added.record), Some(&second)).unwrap();
        let with_second = Document::parse(&refreshed.bytes).unwrap();
        let rows = observed(&with_second).unwrap();
        assert!(rows.contains_key(&Rule::Model("unmanaged".into())));
        assert!(!rows.contains_key(&Rule::Model("a".into())));
        assert_eq!(
            rows[&Rule::Model("b".into())].value()["config"],
            json!({
                "properties":{"inputFormat":{"supportsImage":true}},
                "optionSpecs":{"reasoningLevel":{"values":["low","high"]}}
            })
        );
        let disabled = merge(&with_second, Some(&refreshed.record), None).unwrap();
        assert_eq!(Document::parse(&disabled.bytes).unwrap().value(), personal);
    }
}
