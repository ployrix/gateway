//! A small, bounded reader of the tags Doctor cares about (`script`,
//! `link`, `img`, `iframe`, media sources) in a page. It does not build a
//! document and runs no script: what it concludes is a heuristic.

/// One tag with its attributes (names lower case, values as written).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    /// Before `</head>` (or before `<body>` when there is no `</head>`).
    pub in_head: bool,
}

impl Tag {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
    pub fn has(&self, name: &str) -> bool {
        self.attrs.iter().any(|(n, _)| n == name)
    }
}

/// Tags read at most.
pub const MAX_TAGS: usize = 10_000;

const WANTED: &[&str] = &[
    "script", "link", "img", "iframe", "source", "video", "audio", "embed", "object",
];

/// The wanted tags of `html`, in order.
pub fn tags(html: &str) -> Vec<Tag> {
    let lower = html.to_ascii_lowercase();
    let head_end = lower
        .find("</head")
        .or_else(|| lower.find("<body"))
        .unwrap_or(usize::MAX);
    let bytes = html.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(off) = lower[i..].find('<') {
        let start = i + off;
        i = start + 1;
        if lower[start..].starts_with("<!--") {
            match lower[start..].find("-->") {
                Some(e) => {
                    i = start + e + 3;
                    continue;
                }
                None => break,
            }
        }
        let name_end = lower[i..]
            .find(|c: char| !c.is_ascii_alphanumeric())
            .map_or(lower.len(), |e| i + e);
        let name = &lower[i..name_end];
        if !WANTED.contains(&name) {
            continue;
        }
        let Some(close) = find_tag_end(bytes, name_end) else {
            break;
        };
        out.push(Tag {
            name: name.to_owned(),
            attrs: attributes(&html[name_end..close]),
            in_head: start < head_end,
        });
        i = close + 1;
        if out.len() >= MAX_TAGS {
            break;
        }
        // Skip a script's or style's body: it may hold '<' that is not a tag.
        if name == "script"
            && let Some(e) = lower[i..].find("</script")
        {
            i += e;
        }
    }
    out
}

/// The `>` that ends a tag, outside quoted values.
fn find_tag_end(b: &[u8], from: usize) -> Option<usize> {
    let mut quote = None;
    for (k, &c) in b.iter().enumerate().skip(from) {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, b'"' | b'\'') => quote = Some(c),
            (None, b'>') => return Some(k),
            _ => {}
        }
    }
    None
}

fn attributes(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let ns = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'/' {
            i += 1;
        }
        if ns == i {
            break;
        }
        let name = s[ns..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                let vs = i;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                value = s[vs..i.min(b.len())].to_owned();
                i += 1;
            } else {
                let vs = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = s[vs..i].to_owned();
            }
        }
        out.push((name, value));
        if out.len() > 64 {
            break;
        }
    }
    out
}

/// Scripts that block rendering: in the head, with `src`, without
/// `async` or `defer`, not a module.
pub fn blocking_scripts(tags: &[Tag]) -> Vec<&Tag> {
    tags.iter()
        .filter(|t| {
            t.name == "script"
                && t.in_head
                && t.has("src")
                && !t.has("async")
                && !t.has("defer")
                && t.attr("type") != Some("module")
        })
        .collect()
}

pub fn is_stylesheet(t: &Tag) -> bool {
    t.name == "link"
        && t.attr("rel").is_some_and(|r| {
            r.split_whitespace()
                .any(|w| w.eq_ignore_ascii_case("stylesheet"))
        })
}

/// References that load over plain HTTP from an HTTPS page (active and
/// passive mixed content). Links (`<a>`) are not loads and are not read.
pub fn mixed_content(tags: &[Tag]) -> Vec<String> {
    tags.iter()
        .filter_map(|t| {
            let v = match t.name.as_str() {
                "link" if is_stylesheet(t) || t.attr("rel").is_some_and(|r| r.contains("icon")) => {
                    t.attr("href")
                }
                "link" => None,
                "object" => t.attr("data"),
                _ => t.attr("src"),
            }?;
            v.trim()
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
                .then(|| v.trim().to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = r#"<!doctype html><html><head>
        <!-- <script src="/commented.js"></script> -->
        <link rel="stylesheet" href="/a.css">
        <link rel=preload href="/font.woff2">
        <script src="/blocking.js"></script>
        <script src="/deferred.js" defer></script>
        <script type="module" src="/m.js"></script>
        <script>if (a < b) { document.write("<img src='http://x'>") }</script>
        </head><body>
        <img src="http://insecure.example.com/i.png" alt='a > b'>
        <iframe src="https://ok.example.com/"></iframe>
        <a href="http://link.example.com/">not a load</a>
        </body></html>"#;

    #[test]
    fn tags_attributes_and_head_position() {
        let t = tags(PAGE);
        let names: Vec<&str> = t.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "link", "link", "script", "script", "script", "script", "img", "iframe"
            ]
        );
        assert!(t[0].in_head && !t[6].in_head);
        assert_eq!(t[6].attr("alt"), Some("a > b"));
        assert_eq!(t[1].attr("rel"), Some("preload"));
    }

    #[test]
    fn blocking_scripts_and_mixed_content() {
        let t = tags(PAGE);
        let b: Vec<&str> = blocking_scripts(&t)
            .iter()
            .filter_map(|t| t.attr("src"))
            .collect();
        assert_eq!(b, ["/blocking.js"]);
        assert_eq!(mixed_content(&t), ["http://insecure.example.com/i.png"]);
        assert!(tags("<script src=").is_empty(), "unterminated tag");
    }
}
