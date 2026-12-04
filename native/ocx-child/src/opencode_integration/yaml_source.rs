//! Edit the provider leaf in place, retaining the rest of a block YAML document.
use super::{Document, yaml};

const PATH: [&str; 2] = ["providers", "opencodex"];
const REFUSAL: &str = "unsafe: cannot preserve YAML comments or formatting";
struct Line<'a> {
    body: &'a str,
    offset: usize,
    indent: usize,
}

struct Location {
    start: usize,
    end: usize,
    indent: usize,
    depth: usize,
    existing: bool,
}

#[derive(Default)]
struct ScalarScan {
    quote: Option<char>,
    started: bool,
}

impl ScalarScan {
    fn comment(&mut self, line: &str) -> bool {
        let mut chars = line.chars().peekable();
        let mut prev_space = false;
        let mut flow = 0i32;
        while let Some(c) = chars.next() {
            let next = chars.peek().copied();
            let boundary = next.is_none_or(char::is_whitespace);
            if let Some(q) = self.quote {
                if q == '"' && c == '\\' || q == '\'' && c == q && next == Some(q) {
                    chars.next();
                } else if c == q {
                    self.quote = None;
                }
            } else if c == '#' && prev_space {
                return true;
            } else if self.started {
                if c == ':' && boundary {
                    self.started = false;
                } else if flow > 0 && matches!(c, ',' | ']' | '}') {
                    self.started = false;
                    if c != ',' {
                        flow -= 1;
                    }
                }
            } else {
                match c {
                    '\'' | '"' => self.quote = Some(c),
                    '[' | '{' => flow += 1,
                    ']' | '}' => flow -= 1,
                    ',' => {}
                    ':' | '-' | '?' if boundary => {}
                    '&' | '*' | '!' => while chars.next_if(|c| !c.is_whitespace()).is_some() {},
                    _ if !c.is_whitespace() => self.started = true,
                    _ => {}
                }
            }
            prev_space = c.is_whitespace();
        }
        false
    }
}
fn leaf_end(lines: &[Line], start: usize, end: usize, indent: usize) -> Result<usize, String> {
    let mut scan = ScalarScan::default();
    for (i, line) in lines.iter().enumerate().take(end).skip(start + 1) {
        let t = line.body.trim();
        if t.is_empty() {
            if scan.quote.is_none()
                && (!scan.started
                    || !lines[i + 1..end]
                        .iter()
                        .find(|l| !l.body.trim().is_empty())
                        .is_some_and(|l| l.indent > indent))
            {
                return Ok(i);
            }
            continue;
        }
        if line.indent <= indent {
            return Ok(i);
        }
        if scan.quote.is_none() {
            if t.starts_with('#') {
                return Err(REFUSAL.into());
            }
            if t == "-" || t.starts_with("- ") {
                scan.started = false;
            }
        }
        if scan.comment(line.body) {
            return Err(REFUSAL.into());
        }
    }
    Ok(end)
}

fn locate(text: &str, path: &[&str]) -> Result<Location, String> {
    let parsed = yaml::parse(text.as_bytes())?.value();
    let mut seen = Some(&parsed);
    let mut lines = Vec::new();
    let mut offset = 0;
    for raw in text.split_inclusive('\n') {
        let body = raw.trim_end_matches(['\r', '\n']);
        let trimmed = body.trim_start_matches(' ');
        if trimmed.starts_with('\t') {
            return Err(REFUSAL.into());
        }
        lines.push(Line {
            body,
            offset,
            indent: body.len() - trimmed.len(),
        });
        offset += raw.len();
    }
    let pos = |i: usize| lines.get(i).map_or(text.len(), |l| l.offset);
    let mut start = 0;
    let mut end = lines.len();
    let mut indent = 0;
    for (depth, key) in path.iter().enumerate() {
        seen = seen.and_then(|d| d.get(*key));
        let head = format!("{key}:");
        let mut found = None;
        let mut empty = None;
        for (i, l) in lines.iter().enumerate().take(end).skip(start) {
            if l.indent != indent {
                continue;
            }
            let Some(rest) = l.body[indent..].strip_prefix(&head) else {
                continue;
            };
            let rest = rest.trim();
            if rest.is_empty() || rest.starts_with('#') {
                if found.replace(i).is_some() {
                    return Err(REFUSAL.into());
                }
            } else if rest
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .is_some_and(|s| s.trim().is_empty())
                && empty.replace(i).is_some()
            {
                return Err(REFUSAL.into());
            }
        }
        let Some(i) = found else {
            if let Some(i) = empty
                && seen
                    .and_then(|v| v.as_object())
                    .is_some_and(|m| m.is_empty())
            {
                return Ok(Location {
                    start: pos(i),
                    end: pos(i + 1),
                    depth,
                    indent,
                    existing: false,
                });
            }
            if seen.is_some() {
                return Err(REFUSAL.into());
            }
            return Ok(Location {
                start: pos(end),
                end: pos(end),
                depth,
                indent,
                existing: false,
            });
        };
        end = (i + 1..end)
            .find(|&j| !lines[j].body.trim().is_empty() && lines[j].indent <= indent)
            .unwrap_or(end);
        if depth + 1 == path.len() {
            if ScalarScan::default().comment(lines[i].body) {
                return Err(REFUSAL.into());
            }
            return Ok(Location {
                start: pos(i),
                end: pos(leaf_end(&lines, i, end, indent)?),
                indent,
                depth,
                existing: true,
            });
        }
        start = i + 1;
        let children = lines[start..end]
            .iter()
            .filter(|l| !l.body.trim().is_empty() && !l.body.trim_start().starts_with('#'));
        if children
            .clone()
            .next()
            .is_some_and(|l| l.body.trim_start().starts_with(['{', '[']))
        {
            return Err(REFUSAL.into());
        }
        indent = children.map(|l| l.indent).min().unwrap_or(indent + 2);
    }
    Err(REFUSAL.into())
}

pub(super) fn contains_comments(text: &str) -> bool {
    let mut scan = ScalarScan::default();
    text.lines().any(|line| {
        if scan.quote.is_none() {
            if line.trim_start().starts_with('#') {
                return true;
            }
            if line.trim_start().starts_with("- ") {
                scan.started = false;
            }
        }
        scan.comment(line)
    })
}

pub(super) fn line_ending(text: &str) -> &'static str {
    if text.contains("\r\n") { "\r\n" } else { "\n" }
}

pub(super) fn preserve_eof(original: &str, result: &mut String) {
    let eol = line_ending(original);
    if !original.is_empty() && !original.ends_with('\n') && result.ends_with(eol) {
        result.truncate(result.len() - eol.len());
    }
}

pub(super) fn upsert(original: &str, path: &[&str], leaf: &Document) -> Result<String, String> {
    let loc = locate(original, path)?;
    let eol = line_ending(original);
    let mut insertion = String::new();
    if loc.start == loc.end && loc.start > 0 && !original[..loc.start].ends_with('\n') {
        insertion.push_str(eol);
    }
    let mut indent = loc.indent;
    for ancestor in &path[loc.depth..path.len() - 1] {
        insertion.push_str(&" ".repeat(indent));
        insertion.push_str(ancestor);
        insertion.push(':');
        insertion.push_str(eol);
        indent += 2;
    }
    insertion.push_str(&yaml::render_member(path[path.len() - 1], leaf, indent).replace('\n', eol));
    let mut result = original.to_owned();
    result.replace_range(loc.start..loc.end, &insertion);
    preserve_eof(original, &mut result);
    Ok(result)
}

pub(super) fn remove(original: &str, path: &[&str], require_empty: bool) -> Result<String, String> {
    let loc = locate(original, path)?;
    if !loc.existing
        || (require_empty
            && original[loc.start..loc.end]
                .split_once('\n')
                .is_some_and(|(_, body)| !body.trim().is_empty()))
    {
        return Err(REFUSAL.into());
    }
    let mut result = original.to_owned();
    result.replace_range(loc.start..loc.end, "");
    Ok(result)
}

pub(super) fn patch(
    bytes: &[u8],
    expected: &Document,
    enabled: bool,
    created: bool,
) -> Result<Vec<u8>, String> {
    let original = std::str::from_utf8(bytes).map_err(|_| REFUSAL)?;
    let mut result = if enabled {
        let leaf = expected
            .get("providers")
            .and_then(|p| p.get("opencodex"))
            .ok_or(REFUSAL)?;
        upsert(original, &PATH, leaf)?
    } else {
        let content = remove(original, &PATH, false)?;
        if created {
            remove(&content, &PATH[..1], true).unwrap_or(content)
        } else {
            content
        }
    };
    preserve_eof(original, &mut result);
    if yaml::parse(result.as_bytes())?.stringify(true) != expected.stringify(true) {
        return Err(REFUSAL.into());
    }
    Ok(result.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_replacements_keep_comments_outside_but_refuse_comments_inside() {
        let expected = yaml::parse(b"providers: {opencodex: {name: changed}, mine: {}}").unwrap();
        let head = "providers:\n  opencodex:\n";
        let tail = "\n  # personal separator\n  mine: {}\n";
        for body in [
            "    name: user's model # keep",
            "    name: \"a\n      b\" # keep",
            "    name: model\n      ' # note",
            "    models:\n      - plain\n      - \"hash # ok\" # keep",
        ] {
            let original = format!("{head}{body}{tail}");
            assert!(
                patch(original.as_bytes(), &expected, true, false).is_err(),
                "{body}"
            );
        }
        for body in [
            "    name: 'user # label'",
            "    name: \"a\n      b # c\"",
            "    models:\n      - plain\n      - \"hash # ok\"",
        ] {
            let original = format!("{head}{body}{tail}");
            let patched = patch(original.as_bytes(), &expected, true, false).unwrap();
            assert_eq!(patched, format!("{head}    name: changed{tail}").as_bytes());
        }
    }

    #[test]
    fn missing_subtrees_keep_the_original_line_endings_and_final_newline_choice() {
        let expected = yaml::parse(b"x: 1\nproviders: {opencodex: {name: changed}}").unwrap();
        for (original, after) in [
            ("x: 1", "x: 1\nproviders:\n  opencodex:\n    name: changed"),
            (
                "providers: { }\r\nx: 1\r\n",
                "providers:\r\n  opencodex:\r\n    name: changed\r\nx: 1\r\n",
            ),
        ] {
            assert_eq!(
                patch(original.as_bytes(), &expected, true, false).unwrap(),
                after.as_bytes()
            );
        }
        let empty = yaml::parse(b"{}").unwrap();
        let original = b"providers:\n  opencodex:\n    name: changed\n";
        assert_eq!(patch(original, &empty, false, true).unwrap(), b"");
    }
}
