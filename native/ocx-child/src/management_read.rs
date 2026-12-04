//! Passive management reads on an enrolled Remote Link.
mod health;
use crate::{
    integration_json::Document, managed_cli::terminal_text, managed_link::HomeRead, platform,
};
use serde_json::Value;

fn positive_limit(raw: &str) -> Option<u64> {
    let s = raw.trim().strip_prefix('+').unwrap_or(raw.trim());
    let mut result = 0u64;
    for group in s.split(['_', ',']) {
        if group.is_empty() {
            return None;
        }
        for digit in group.bytes() {
            if !digit.is_ascii_digit() {
                return None;
            }
            result = result.checked_mul(10)?.checked_add((digit - b'0') as u64)?;
        }
    }
    (1..=9_007_199_254_740_991)
        .contains(&result)
        .then_some(result)
}

fn scalar(value: &Document) -> String {
    match value {
        Document::Scalar(Value::String(s)) => s.clone(),
        Document::Scalar(_) => value.stringify(false),
        _ => "[object Object]".into(),
    }
}

fn summary(node: &Document, prefix: &str, lines: &mut Vec<String>) {
    let mut member = |key: &str, child: &Document| {
        let label = if prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{prefix}.{key}")
        };
        let text = match child {
            Document::Array(items)
                if items.iter().all(|item| matches!(item, Document::Scalar(_))) =>
            {
                let text = items
                    .iter()
                    .map(|item| {
                        if matches!(item, Document::Scalar(Value::Null)) {
                            String::new()
                        } else {
                            scalar(item)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                if text.is_empty() { "none".into() } else { text }
            }
            Document::Array(items) => format!("{} item(s)", items.len()),
            Document::Object(_) if prefix.is_empty() => {
                summary(child, &label, lines);
                return;
            }
            Document::Scalar(Value::Null) => "-".into(),
            Document::Scalar(Value::String(s)) if s.is_empty() => "-".into(),
            _ => scalar(child),
        };
        lines.push(format!("{label}: {text}"));
    };
    match node {
        Document::Object(entries) => {
            for (key, child) in entries {
                member(key, child);
            }
        }
        Document::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                member(&i.to_string(), item);
            }
        }
        _ => lines.push(format!("value: {}", scalar(node))),
    }
}

type Failure = (u8, String);
fn read(home: &HomeRead<'_>, path: &str) -> Result<Document, Failure> {
    let (status, bytes) = home
        .read_response(path, 32 * 1024 * 1024)
        .map_err(|e| (1, e))?;
    if !(200..300).contains(&status) {
        let code = match status {
            404 => 4,
            409 => 5,
            _ => 1,
        };
        let body = serde_json::from_slice::<Value>(&bytes).unwrap_or_default();
        if status == 404 && (body["error"] == "not_found" || body["error"]["code"] == "not_found") {
            return Err((
                1,
                "Home does not serve Remote Link management reads; upgrade the Home.".into(),
            ));
        }
        return Err((code, format!("Home returned HTTP {status} for {path}")));
    }
    if bytes.is_empty() {
        return Ok(Document::Scalar(Value::Null));
    }
    Document::parse(&bytes).map_err(|e| (1, e))
}
fn run(op: &str, args: &[&str]) -> Result<(), Failure> {
    let mut json = false;
    let mut limit = None;
    let mut iter = args.iter().copied();
    while let Some(arg) = iter.next() {
        match arg {
            "--json" if !json => json = true,
            "--limit" if op == "memory" && limit.is_none() => {
                limit = Some(
                    iter.next()
                        .and_then(positive_limit)
                        .ok_or((2, "--limit must be an integer >= 1".into()))?,
                )
            }
            _ => return Err((2, "unexpected management read argument".into())),
        }
    }
    let root = platform::resolve_opencodex_home();
    let home = HomeRead::open(&root).map_err(|e| (1, e))?;
    if op == "health" {
        return health::show(&home, json);
    }
    let settings = "/v1/link-management/api/settings";
    let startup = "/v1/link-management/api/startup-health";
    let memory = "/v1/link-management/api/system/memory";
    let doc = match op {
        "effort" => read(&home, "/v1/link-management/api/effort-caps")?,
        "injection" | "guidance" => read(&home, "/v1/link-management/api/injection-model")?,
        "sidecar" => read(&home, "/v1/link-management/api/sidecar-settings")?,
        "settings" => read(&home, settings)?,
        "startup" => read(&home, startup)?,
        "memory" => match limit {
            None => read(&home, memory)?,
            Some(n) => read(&home, &format!("{memory}?limit={n}"))?,
        },
        "status" => std::thread::scope(|scope| {
            let pending = [
                ("settings", settings),
                ("startup", startup),
                ("memory", memory),
            ]
            .map(|(name, path)| (name, scope.spawn(|| read(&home, path))));
            let mut rows = Vec::with_capacity(pending.len());
            for (name, task) in pending {
                rows.push((
                    name.to_owned(),
                    task.join()
                        .map_err(|_| (1, "Home read interrupted".to_owned()))??,
                ));
            }
            Ok(Document::Object(rows))
        })?,
        _ => unreachable!(),
    };
    home.verify().map_err(|e| (1, e))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    } else {
        let mut lines = Vec::new();
        summary(&doc, "", &mut lines);
        for line in lines {
            println!("{}", terminal_text(&line));
        }
    }
    Ok(())
}
pub(crate) fn command(op: &str, args: &[&str]) -> u8 {
    match run(op, args) {
        Ok(()) => 0,
        Err((code, reason)) => {
            eprintln!("Error: {}", terminal_text(&reason));
            code
        }
    }
}
