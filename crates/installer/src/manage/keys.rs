//! The keys of the terminal, in one table: the footer shows the current
//! screen's first few and the help overlay (`?`) all of them, so the two
//! never disagree with each other or with what the screen does.

use super::Screen;

/// A key (or keys) and what it does: a word for the footer, a phrase for
/// the help overlay.
pub type Key = (&'static str, &'static str, &'static str);

/// Keys that work on every screen.
pub const EVERYWHERE: [Key; 18] = [
    (
        "←→ 1-9 0",
        "screens",
        "previous or next screen; the first ten by digit",
    ),
    (
        "Tab",
        "sidebar",
        "keys to the sidebar (↑↓ pick a screen) and back",
    ),
    ("↑↓ j k", "select", "select a row"),
    ("PgUp PgDn", "page", "a page up or down"),
    ("Home End g G", "ends", "first or last row"),
    (
        "Enter",
        "open",
        "the row's main action, else the whole row to read",
    ),
    (
        ".",
        "actions",
        "the screen's actions (also a right click on a row)",
    ),
    ("/", "filter", "filter the rows (Esc clears)"),
    (
        "< > S",
        "sort",
        "sort by the previous or next column, S flips",
    ),
    (
        "Ctrl-K : Ctrl-P",
        "commands",
        "every command, by name (fuzzy)",
    ),
    ("r", "refresh", "refresh this screen"),
    ("Space", "pause", "pause or resume refreshing this screen"),
    ("Z", "undo", "undo the last change (after a preview)"),
    ("E", "$EDITOR", "edit in $EDITOR"),
    ("M", "mouse", "mouse on or off (off: select text)"),
    ("?", "keys", "these keys"),
    ("Esc", "back", "close a dialog, clear the filter"),
    ("q Ctrl-C", "quit", "quit (q types a q in a field)"),
];

/// What the keys of `screen` do, the most used first. `Enter` is listed
/// where it acts on the selected row.
pub fn on(screen: Screen) -> &'static [Key] {
    match screen {
        Screen::Routes => &[
            ("Enter e", "edit", "edit the route"),
            ("n", "new", "new route"),
            ("a", "domain", "add a domain"),
            ("m", "middleware", "add or change a middleware"),
            ("o", "order", "order its middlewares"),
            ("p", "app preset", "set it up for an application"),
            ("d", "delete", "delete the route"),
        ],
        Screen::Upstreams => &[
            ("Enter e", "edit", "edit the upstream"),
            ("n", "new", "new upstream"),
            ("c", "canary", "canary rollout"),
            ("d", "delete", "delete the upstream"),
        ],
        Screen::Certificates => &[
            ("i", "import", "import a PEM certificate and key"),
            ("n", "renew", "renew the ACME certificate now"),
        ],
        Screen::Middleware => &[
            ("m", "middleware", "add or change a middleware"),
            ("a", "apply set", "apply a middleware set to routes"),
            ("x", "delete set", "delete a middleware set"),
        ],
        Screen::Cache => &[("p", "purge", "purge cached responses")],
        Screen::History => &[("R", "roll back", "roll back to the selected version")],
        Screen::Diagnostics => &[("Enter f", "fix", "fix the finding (preview first)")],
        Screen::Containers => &[
            ("Enter a", "route", "route a domain to it (no labels)"),
            ("l", "labels", "Docker labels and Compose snippet"),
        ],
        Screen::Nodes => &[
            ("s", "sync", "sync nodes that drifted"),
            ("i", "invite", "invite a remote node"),
            ("x", "remove", "remove the node or withdraw the invite"),
        ],
        Screen::Sites => &[
            ("Enter s", "serve", "serve the release on a route"),
            ("c", "new site", "new site"),
            ("u", "upload", "upload a release"),
            ("x", "delete", "delete the release"),
        ],
        Screen::Inspector => &[("Enter i", "ask", "ask which route a request gets")],
        Screen::Overview
        | Screen::Security
        | Screen::Settings
        | Screen::Traffic
        | Screen::Topology => &[],
    }
}

/// The footer for `screen` in `width` cells: the screen's keys that fit,
/// always ending with how to see every key and how to quit.
pub fn footer(screen: Screen, width: usize) -> String {
    const TAIL: &str = "? keys · q quit";
    let mut out = String::new();
    for (key, short, _) in on(screen) {
        // The footer names the first key of each entry with its word.
        let k = key.split_whitespace().next().unwrap_or(key);
        let item = format!("{k} {short} · ");
        if out.chars().count() + item.chars().count() + TAIL.chars().count() > width {
            break;
        }
        out.push_str(&item);
    }
    out.push_str(TAIL);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_footer_fits_and_always_offers_help_and_quit() {
        for s in Screen::ALL {
            for w in [30, 60, 120] {
                let f = footer(s, w);
                assert!(f.ends_with("? keys · q quit"), "{f}");
                assert!(f.chars().count() <= w.max(15), "{s:?} {w}: {f}");
            }
        }
        assert_eq!(
            footer(Screen::Routes, 60),
            "Enter edit · n new · a domain · ? keys · q quit"
        );
    }

    #[test]
    fn every_screen_has_an_entry() {
        // Screens without actions of their own still get the global keys.
        for s in Screen::ALL {
            let _ = on(s);
        }
        assert!(
            on(Screen::Routes)
                .iter()
                .any(|(k, _, _)| k.starts_with("Enter"))
        );
    }
}
