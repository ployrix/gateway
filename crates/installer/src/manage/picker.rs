//! The folder picker: an overlay over a form field that takes a folder on
//! the panel's server. It shows only what `GET /browse/roots` and
//! `GET /browse` answer (folder and file names below the panel's
//! `--browse-root` folders; the API never lists hidden or secret-looking
//! names) and never reads a file. Links are shown by name, as the panel
//! shows them, and can be neither opened nor chosen.

use crossterm::event::{KeyCode, KeyEvent};
use ployrix_gateway_admin::client::sanitize;
use serde_json::Value;

/// What the picker shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum View {
    Loading,
    /// The allow-listed roots: (number, absolute path).
    Roots(Vec<(usize, String)>),
    Folder(Folder),
    Failed(String),
}

/// One folder's listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    pub root: usize,
    /// Relative to the root, `/`-separated; empty for the root itself.
    pub path: String,
    /// The folder as the server sees it: what a field receives.
    pub absolute: String,
    pub dirs: Vec<String>,
    /// Files, shown for orientation only (name, size).
    pub files: Vec<(String, Option<u64>)>,
    /// Symbolic links, by name: never followed.
    pub links: Vec<String>,
    pub omitted: u64,
    pub truncated: bool,
}

/// What a key asks the app to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    None,
    Close,
    LoadRoots,
    Load {
        root: usize,
        path: String,
    },
    /// Put this folder into the field.
    Choose(String),
}

/// The open picker, for form field `field`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picker {
    pub field: usize,
    pub view: View,
    pub at: usize,
    /// Several roots: Backspace at a root goes back to the list.
    pub many_roots: bool,
}

impl Picker {
    pub fn new(field: usize) -> Self {
        Self {
            field,
            view: View::Loading,
            at: 0,
            many_roots: false,
        }
    }

    /// Rows that can be selected: roots, or the folders of a listing.
    fn len(&self) -> usize {
        match &self.view {
            View::Roots(r) => r.len(),
            View::Folder(f) => f.dirs.len(),
            _ => 0,
        }
    }

    /// The answer of `GET /browse/roots`; a single root is opened at once.
    pub fn roots(&mut self, answer: Result<Value, String>) -> Action {
        self.at = 0;
        match answer.and_then(|v| parse_roots(&v)) {
            Ok(r) if r.is_empty() => {
                self.view = View::Failed(
                    "no folder is allow-listed for browsing (the panel runs without --browse-root)"
                        .into(),
                );
                Action::None
            }
            Ok(r) if r.len() == 1 => {
                self.many_roots = false;
                Action::Load {
                    root: r[0].0,
                    path: String::new(),
                }
            }
            Ok(r) => {
                self.many_roots = true;
                self.view = View::Roots(r);
                Action::None
            }
            Err(e) => {
                self.view = View::Failed(e);
                Action::None
            }
        }
    }

    /// The answer of `GET /browse`.
    pub fn listing(&mut self, answer: Result<Value, String>) {
        self.at = 0;
        self.view = match answer.and_then(|v| parse_listing(&v)) {
            Ok(f) => View::Folder(f),
            Err(e) => View::Failed(e),
        };
    }

    /// `↑↓` select, `Enter` opens, `Backspace` goes up, `c` chooses the
    /// folder shown, `Esc` closes.
    pub fn key(&mut self, k: KeyEvent) -> Action {
        let n = self.len();
        match k.code {
            KeyCode::Esc => Action::Close,
            KeyCode::Up | KeyCode::Char('k') => {
                self.at = self.at.saturating_sub(1);
                Action::None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.at = (self.at + 1).min(n.saturating_sub(1));
                Action::None
            }
            KeyCode::Enter | KeyCode::Right => match &self.view {
                View::Roots(r) => r
                    .get(self.at)
                    .map_or(Action::None, |(root, _)| Action::Load {
                        root: *root,
                        path: String::new(),
                    }),
                View::Folder(f) => f.dirs.get(self.at).map_or(Action::None, |d| Action::Load {
                    root: f.root,
                    path: child(&f.path, d),
                }),
                _ => Action::None,
            },
            KeyCode::Backspace | KeyCode::Left => match &self.view {
                View::Folder(f) => match parent(&f.path) {
                    Some(p) => Action::Load {
                        root: f.root,
                        path: p,
                    },
                    None if self.many_roots => Action::LoadRoots,
                    None => Action::None,
                },
                View::Failed(_) => Action::LoadRoots,
                _ => Action::None,
            },
            KeyCode::Char('c') => match &self.view {
                View::Folder(f) => Action::Choose(f.absolute.clone()),
                View::Roots(r) => r
                    .get(self.at)
                    .map_or(Action::None, |(_, p)| Action::Choose(p.clone())),
                _ => Action::None,
            },
            _ => Action::None,
        }
    }

    /// Why there is nothing to choose from, when the panel said so.
    pub fn problem(&self) -> Option<String> {
        match &self.view {
            View::Failed(e) => Some(sanitize(e)),
            _ => None,
        }
    }

    /// Lines to draw: (text, selectable-and-selected, is a file).
    pub fn lines(&self) -> (String, Vec<(String, bool, bool)>) {
        match &self.view {
            View::Loading => ("loading…".into(), Vec::new()),
            View::Failed(_) => ("not listed".into(), Vec::new()),
            View::Roots(r) => (
                "Allowed folders".into(),
                r.iter()
                    .enumerate()
                    .map(|(i, (_, p))| (format!("▸ {}", sanitize(p)), i == self.at, false))
                    .collect(),
            ),
            View::Folder(f) => {
                let mut out: Vec<(String, bool, bool)> = f
                    .dirs
                    .iter()
                    .enumerate()
                    .map(|(i, d)| (format!("▸ {}/", sanitize(d)), i == self.at, false))
                    .collect();
                out.extend(f.files.iter().map(|(name, size)| {
                    (
                        format!(
                            "  {}{}",
                            sanitize(name),
                            size.map_or(String::new(), |s| format!(
                                "  {}",
                                super::build::size_text(s)
                            ))
                        ),
                        false,
                        true,
                    )
                }));
                out.extend(f.links.iter().map(|name| {
                    (
                        format!("  {} →  (link, not followed)", sanitize(name)),
                        false,
                        true,
                    )
                }));
                if f.omitted > 0 {
                    out.push((
                        format!(
                            "  ({} hidden or secret-looking {} not shown)",
                            f.omitted,
                            if f.omitted == 1 { "entry" } else { "entries" }
                        ),
                        false,
                        true,
                    ));
                }
                if f.truncated {
                    out.push((
                        "  (only the first 1000 entries are shown)".into(),
                        false,
                        true,
                    ));
                }
                (sanitize(&f.absolute), out)
            }
        }
    }
}

/// `{"roots": [{"root": 0, "path": "/var/www"}]}`.
pub fn parse_roots(v: &Value) -> Result<Vec<(usize, String)>, String> {
    v["roots"]
        .as_array()
        .ok_or("the panel's answer has no roots")?
        .iter()
        .map(|r| {
            Ok((
                r["root"].as_u64().ok_or("a root without its number")? as usize,
                r["path"]
                    .as_str()
                    .ok_or("a root without its path")?
                    .to_owned(),
            ))
        })
        .collect()
}

/// A `GET /browse` listing: folders, files and links (shown, never
/// offered).
pub fn parse_listing(v: &Value) -> Result<Folder, String> {
    let entries = v["entries"]
        .as_array()
        .ok_or("the panel's answer has no entries")?;
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let mut links = Vec::new();
    for e in entries {
        let Some(name) = e["name"].as_str() else {
            continue;
        };
        match e["kind"].as_str() {
            Some("dir") => dirs.push(name.to_owned()),
            Some("file") => files.push((name.to_owned(), e["size"].as_u64())),
            Some("link") => links.push(name.to_owned()),
            _ => {}
        }
    }
    Ok(Folder {
        root: v["root"].as_u64().ok_or("the listing has no root")? as usize,
        path: v["path"].as_str().unwrap_or_default().to_owned(),
        absolute: v["absolute"]
            .as_str()
            .ok_or("the listing has no folder")?
            .to_owned(),
        dirs,
        files,
        links,
        omitted: v["omitted"].as_u64().unwrap_or(0),
        truncated: v["truncated"] == true,
    })
}

/// `path/name` below the root.
pub fn child(path: &str, name: &str) -> String {
    if path.is_empty() {
        name.to_owned()
    } else {
        format!("{}/{name}", path.trim_end_matches('/'))
    }
}

/// The folder above `path`; `None` at the root.
pub fn parent(path: &str) -> Option<String> {
    let p = path.trim_matches('/');
    if p.is_empty() {
        return None;
    }
    Some(
        p.rsplit_once('/')
            .map_or(String::new(), |(a, _)| a.to_owned()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;
    use serde_json::json;

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    fn listing() -> Value {
        json!({"root": 0, "path": "www", "absolute": "/srv/www",
               "entries": [{"name": "blog", "kind": "dir"}, {"name": "shop", "kind": "dir"},
                           {"name": "index.html", "kind": "file", "size": 120},
                           {"name": "current", "kind": "link"}],
               "omitted": 2, "truncated": false})
    }

    #[test]
    fn paths_go_down_and_up() {
        assert_eq!(child("", "www"), "www");
        assert_eq!(child("www", "blog"), "www/blog");
        assert_eq!(parent("www/blog").as_deref(), Some("www"));
        assert_eq!(parent("www").as_deref(), Some(""));
        assert_eq!(parent(""), None);
    }

    #[test]
    fn one_root_opens_at_once_and_several_are_listed() {
        let mut p = Picker::new(3);
        let a = p.roots(Ok(json!({"roots": [{"root": 0, "path": "/srv"}]})));
        assert_eq!(
            a,
            Action::Load {
                root: 0,
                path: String::new()
            }
        );
        let mut p = Picker::new(3);
        let a = p.roots(Ok(
            json!({"roots": [{"root": 0, "path": "/srv"}, {"root": 1, "path": "/var/www"}]}),
        ));
        assert_eq!(a, Action::None);
        p.key(key(KeyCode::Down));
        assert_eq!(
            p.key(key(KeyCode::Enter)),
            Action::Load {
                root: 1,
                path: String::new()
            }
        );
        assert_eq!(
            p.key(key(KeyCode::Char('c'))),
            Action::Choose("/var/www".into())
        );
        let mut p = Picker::new(0);
        p.roots(Ok(json!({"roots": []})));
        assert!(matches!(p.view, View::Failed(ref e) if e.contains("--browse-root")));
        let mut p = Picker::new(0);
        p.roots(Err("not allowed with this token".into()));
        assert!(matches!(p.view, View::Failed(_)));
    }

    #[test]
    fn a_listing_navigates_and_chooses_only_what_the_api_returned() {
        let mut p = Picker::new(7);
        p.many_roots = true;
        p.listing(Ok(listing()));
        let View::Folder(f) = &p.view else {
            panic!("a folder")
        };
        assert_eq!(f.dirs, vec!["blog", "shop"]);
        assert_eq!(f.files, vec![("index.html".to_owned(), Some(120))]);
        p.key(key(KeyCode::Down));
        p.key(key(KeyCode::Down));
        assert_eq!(p.at, 1, "files and links are not selectable");
        assert_eq!(
            p.key(key(KeyCode::Enter)),
            Action::Load {
                root: 0,
                path: "www/shop".into()
            }
        );
        assert_eq!(
            p.key(key(KeyCode::Backspace)),
            Action::Load {
                root: 0,
                path: String::new()
            }
        );
        assert_eq!(
            p.key(key(KeyCode::Char('c'))),
            Action::Choose("/srv/www".into())
        );
        assert_eq!(p.key(key(KeyCode::Esc)), Action::Close);
        let (title, lines) = p.lines();
        assert_eq!(title, "/srv/www");
        assert!(
            lines
                .iter()
                .any(|(l, _, file)| *file && l.contains("index.html"))
        );
        assert!(
            lines.iter().any(
                |(l, sel, file)| l.contains("current →  (link, not followed)") && !sel && *file
            ),
            "a link is shown by name and cannot be selected"
        );
        assert!(
            lines
                .iter()
                .any(|(l, _, _)| l.contains("2 hidden or secret-looking entries"))
        );
        // At a root, Backspace goes back to the roots list.
        p.listing(Ok(
            json!({"root": 0, "path": "", "absolute": "/srv", "entries": []}),
        ));
        assert_eq!(p.key(key(KeyCode::Backspace)), Action::LoadRoots);
        assert!(parse_listing(&json!({"entries": []})).is_err());
        assert!(parse_roots(&json!({})).is_err());
    }
}
