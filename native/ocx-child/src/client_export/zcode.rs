use super::*;

pub(super) fn document(port: u16, models: &[Value]) -> Value {
    let mut entries = serde_json::Map::new();
    for model in models {
        let Some((name, input)) = label_and_inputs(model) else {
            continue;
        };
        let mut entry = json!({"name":name,"modalities":{"input":input,"output":["text"]}});
        if let Some(context) = model["contextWindow"].as_u64().filter(|n| *n > 0) {
            entry["limit"] = json!({"context":context});
        }
        if let Some(efforts) = model["reasoningEfforts"].as_array() {
            let variants: Vec<_> = efforts
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| *s != "none")
                .collect();
            if !variants.is_empty() {
                let mut reasoning = json!({"enabled":true,"variants":variants});
                if let Some(default) = model["defaultReasoningEffort"]
                    .as_str()
                    .filter(|s| variants.contains(s))
                {
                    reasoning["defaultVariant"] = default.into();
                }
                entry["reasoning"] = reasoning;
            }
        }
        entries.insert(model["namespaced"].as_str().unwrap().into(), entry);
    }
    json!({"provider":{"opencodex":{"name":"OpenCodex","kind":"openai","enabled":true,
        "source":"custom","options":{"apiKey":"opencodex-loopback","baseURL":format!("http://127.0.0.1:{port}/v1"),"apiKeyRequired":true},"models":entries}}})
}

fn path_override(name: &str, home: &Path) -> Result<Option<PathBuf>, String> {
    let raw = env::var(name).unwrap_or_default();
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }
    crate::route_installation::absolute(value, home)
        .map(|p| Some(normalize_directory(&p)))
        .ok_or_else(|| format!("{name} must be an absolute path or start with ~; \"{value}\" depends on the working directory, so opencodex and the client would disagree about which file it names."))
}

fn root(home: &Path) -> Result<PathBuf, String> {
    let root = if let Some(dir) = path_override("ZCODE_DATA_DIR", home)? {
        dir
    } else {
        let default = home.join(".zcode");
        let bootstrap = default.join("v2/setting.json");
        let unknown = || {
            format!(
                "ZCode's active data root is unknown: {} must be readable JSON with an absolute dataBaseDir (or no dataBaseDir). Repair the bootstrap setting before enabling or refreshing; no legacy provider will be applied.",
                bootstrap.display()
            )
        };
        match crate::catalog_sync::read(&bootstrap, 4 * 1024 * 1024).map_err(|_| unknown())? {
            None => default,
            Some(bytes) => {
                let settings: serde_json::Map<String, Value> =
                    serde_json::from_slice(&bytes).map_err(|_| unknown())?;
                match settings.get("dataBaseDir") {
                    None => default,
                    Some(v) => Path::new(
                        v.as_str()
                            .filter(|s| Path::new(s).is_absolute() && !s.contains('\0'))
                            .ok_or_else(unknown)?,
                    )
                    .join(".zcode"),
                }
            }
        }
    };
    Ok(normalize_directory(&root))
}

pub(super) fn destination(home: &Path) -> Result<PathBuf, String> {
    Ok(root(home)?.join("v2/config.json"))
}

pub(crate) fn journal_target(path: &Path) -> Result<PathBuf, String> {
    let home = platform::resolve_user_home();
    let historical = path_override("ZCODE_DATA_DIR", &home)?.unwrap_or_else(|| home.join(".zcode"));
    let override_file = path_override("ZCODE_PERSONAL_PROVIDER_CONFIG_FILE", &home)?;
    let matches = |dir: &Path| {
        let legacy = dir.join("v2/config.json");
        let store = override_file
            .clone()
            .unwrap_or_else(|| dir.join("v2/provider_config.json"));
        path == legacy || path == store
    };
    if matches(&historical) || matches(&root(&home)?) {
        Ok(path.to_owned())
    } else {
        Err("ZCode integration target moved since this operation".into())
    }
}

pub(crate) struct Target {
    pub(crate) directory: PathBuf,
    pub(crate) legacy: PathBuf,
    pub(crate) store: PathBuf,
    pub(crate) store_present: bool,
    pub(crate) established: bool,
}

impl Target {
    pub(crate) fn resolve(home: &Path) -> Result<Self, String> {
        let override_file = path_override("ZCODE_PERSONAL_PROVIDER_CONFIG_FILE", home)?;
        let dir = match root(home) {
            Ok(dir) => dir,
            Err(_) if override_file.as_ref().is_some_and(|p| p.is_file()) => home.join(".zcode"),
            Err(e) => return Err(e),
        };
        let legacy = dir.join("v2/config.json");
        let store = override_file.unwrap_or_else(|| dir.join("v2/provider_config.json"));
        let observed = crate::catalog_sync::read(&store, 4 * 1024 * 1024);
        let present = !matches!(observed, Ok(None));
        let established = observed
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .is_some_and(|doc| doc["schemaVersion"] == 1);
        Ok(Self {
            directory: dir,
            legacy,
            store,
            store_present: present,
            established,
        })
    }

    pub(crate) fn active(&self) -> &Path {
        if self.established {
            &self.store
        } else {
            &self.legacy
        }
    }

    pub(crate) fn verify_legacy(&self, path: &Path, enable: bool) -> Result<(), String> {
        journal_target(path)?;
        if enable && (self.legacy != path || self.store_present) {
            return Err(
                "ZCode's active provider store must be reconciled before applying the legacy file"
                    .into(),
            );
        }
        if path == self.store {
            return Err("ZCode personal provider rules require a store transaction".into());
        }
        Ok(())
    }
}
