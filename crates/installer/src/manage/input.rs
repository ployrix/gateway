//! One line of editable text: a cursor that moves by grapheme cluster and
//! by word, deletion either side, a cut to the start (`Ctrl-U`) or of the
//! word before (`Ctrl-W`), paste at the cursor, and a view that scrolls
//! sideways to keep the cursor in sight. Positions are byte offsets that
//! always sit on a grapheme boundary; what the screen shows is measured in
//! display cells (`unicode-width`), so wide characters (CJK, emoji) and
//! combining marks place the cursor where it is drawn.

use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

/// The grapheme boundary before `at` (0 at the start).
fn prev(text: &str, at: usize) -> usize {
    text[..at]
        .grapheme_indices(true)
        .next_back()
        .map_or(0, |(i, _)| i)
}

/// The grapheme boundary after `at` (the end at the end).
fn next(text: &str, at: usize) -> usize {
    text[at..]
        .graphemes(true)
        .next()
        .map_or(text.len(), |g| at + g.len())
}

/// `at` moved onto a grapheme boundary at or before it.
pub fn clamp(text: &str, at: usize) -> usize {
    let at = at.min(text.len());
    let mut last = 0;
    for (i, _) in text.grapheme_indices(true) {
        if i > at {
            break;
        }
        last = i;
    }
    if at == text.len() { at } else { last }
}

fn is_word(g: &str) -> bool {
    g.chars().any(|c| c.is_alphanumeric() || c == '_')
}

/// The start of the word before the cursor (skipping separators first).
fn word_start(text: &str, at: usize) -> usize {
    let mut i = at;
    while i > 0 && !is_word(&text[prev(text, i)..i]) {
        i = prev(text, i);
    }
    while i > 0 && is_word(&text[prev(text, i)..i]) {
        i = prev(text, i);
    }
    i
}

/// The end of the word after the cursor (skipping separators first).
fn word_end(text: &str, at: usize) -> usize {
    let mut i = at;
    while i < text.len() && !is_word(&text[i..next(text, i)]) {
        i = next(text, i);
    }
    while i < text.len() && is_word(&text[i..next(text, i)]) {
        i = next(text, i);
    }
    i
}

/// An editing step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edit {
    Left,
    Right,
    WordLeft,
    WordRight,
    Home,
    End,
    Backspace,
    Delete,
    /// `Ctrl-U`: everything before the cursor.
    CutToStart,
    /// `Ctrl-K` in a field: everything after the cursor.
    CutToEnd,
    /// `Ctrl-W` / `Alt-Backspace`: the word before the cursor.
    CutWord,
}

/// Applies `e` to `text` with the cursor `at`; true if anything changed.
pub fn apply(text: &mut String, at: &mut usize, e: Edit) -> bool {
    *at = clamp(text, *at);
    let before = (text.len(), *at);
    match e {
        Edit::Left => *at = prev(text, *at),
        Edit::Right => *at = next(text, *at),
        Edit::WordLeft => *at = word_start(text, *at),
        Edit::WordRight => *at = word_end(text, *at),
        Edit::Home => *at = 0,
        Edit::End => *at = text.len(),
        Edit::Backspace => {
            let p = prev(text, *at);
            text.replace_range(p..*at, "");
            *at = p;
        }
        Edit::Delete => {
            let n = next(text, *at);
            text.replace_range(*at..n, "");
        }
        Edit::CutToStart => {
            text.replace_range(..*at, "");
            *at = 0;
        }
        Edit::CutToEnd => text.truncate(*at),
        Edit::CutWord => {
            let w = word_start(text, *at);
            text.replace_range(w..*at, "");
            *at = w;
        }
    }
    before != (text.len(), *at)
}

/// Inserts `s` at the cursor, without control characters. It is for the
/// caller to say what is too long: cut here, a list or a password would be
/// another one.
pub fn insert(text: &mut String, at: &mut usize, s: &str) {
    *at = clamp(text, *at);
    // Wiped after use and never moved while it grows: it may be a secret.
    let mut clean = zeroize::Zeroizing::new(String::with_capacity(s.len()));
    clean.extend(s.chars().filter(|c| !c.is_control()));
    text.insert_str(*at, &clean);
    *at += clean.len();
    // A combining mark joins the grapheme before it: keep the cursor on
    // a boundary.
    *at = clamp(text, *at);
    if *at < text.len() && !text.is_char_boundary(*at) {
        *at = next(text, *at);
    }
}

/// The display width of `text`.
pub fn width(text: &str) -> usize {
    UnicodeWidthStr::width(text)
}

/// What a field `cols` cells wide shows of `text` with the cursor `at`,
/// scrolled so the cursor is in view: the visible text, the cursor's
/// column inside it, and whether text is hidden on the left or right.
/// `mask` draws every grapheme as one `•` (a password).
pub fn view(text: &str, at: usize, cols: usize, mask: bool) -> View {
    let at = clamp(text, at);
    let cells: Vec<(usize, String)> = text
        .grapheme_indices(true)
        .map(|(i, g)| {
            let shown = if mask { "•".to_owned() } else { g.to_owned() };
            (i, shown)
        })
        .collect();
    let cols = cols.max(2);
    // Column of each grapheme's start.
    let mut x = 0;
    let mut starts = Vec::with_capacity(cells.len());
    for (_, g) in &cells {
        starts.push(x);
        x += width(g).max(usize::from(!g.is_empty()));
    }
    let total = x;
    let cursor_x = cells
        .iter()
        .position(|(i, _)| *i >= at)
        .map_or(total, |k| starts[k]);
    // Keep one cell for the cursor at the end.
    let want = if total < cols {
        0
    } else {
        cursor_x
            .saturating_sub(cols.saturating_sub(1))
            .min(total + 1 - cols)
    };
    // The view starts on a grapheme: a wide one cut by `want` is left out.
    let mut out = String::new();
    let mut first = None;
    let mut end = 0;
    for (k, (_, g)) in cells.iter().enumerate() {
        let w = width(g).max(1);
        if starts[k] < want {
            continue;
        }
        let f = *first.get_or_insert(starts[k]);
        if starts[k] + w - f > cols {
            break;
        }
        out.push_str(g);
        end = starts[k] + w;
    }
    let first = first.unwrap_or(want.min(total));
    View {
        text: out,
        cursor: cursor_x.saturating_sub(first),
        left: first > 0,
        right: end < total,
    }
}

/// See [`view`].
#[derive(Debug, PartialEq, Eq)]
pub struct View {
    pub text: String,
    pub cursor: usize,
    pub left: bool,
    pub right: bool,
}

/// The byte offset of the grapheme drawn at column `col` of a view that
/// starts at the text's column `first` (a click in a field).
pub fn at_column(text: &str, at: usize, cols: usize, col: usize) -> usize {
    let v = view(text, at, cols, false);
    // The view's first column, from where it puts the cursor.
    let at = clamp(text, at);
    let first = width(&text[..at]).saturating_sub(v.cursor);
    let want = first + col;
    let mut x = 0;
    for (i, g) in text.grapheme_indices(true) {
        let w = width(g).max(1);
        if want < x + w {
            // The nearer edge of the grapheme.
            return if w > 1 && want - x >= w.div_ceil(2) {
                i + g.len()
            } else {
                i
            };
        }
        x += w;
    }
    text.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(s: &str, at: usize, e: &[Edit]) -> (String, usize) {
        let mut t = s.to_owned();
        let mut a = at;
        for x in e {
            apply(&mut t, &mut a, *x);
        }
        (t, a)
    }

    #[test]
    fn typing_in_the_middle_goes_where_the_cursor_is() {
        let mut t = "exmple.com".to_owned();
        let mut at = t.len();
        for _ in 0..8 {
            apply(&mut t, &mut at, Edit::Left);
        }
        insert(&mut t, &mut at, "a");
        assert_eq!(t, "example.com");
        apply(&mut t, &mut at, Edit::Home);
        insert(&mut t, &mut at, "www.");
        assert_eq!((t.as_str(), at), ("www.example.com", 4));
    }

    #[test]
    fn graphemes_move_and_delete_as_one() {
        // e + combining acute, a family emoji (ZWJ sequence), CJK.
        let s = "e\u{301}👨‍👩‍👧日";
        let (t, at) = run(s, s.len(), &[Edit::Left, Edit::Left, Edit::Backspace]);
        assert_eq!(t, "👨‍👩‍👧日");
        assert_eq!(at, 0);
        let (t, _) = run(s, 0, &[Edit::Right, Edit::Delete]);
        assert_eq!(t, "e\u{301}日");
    }

    #[test]
    fn words_and_cuts() {
        let s = "api.shop.example.com";
        assert_eq!(run(s, s.len(), &[Edit::WordLeft]).1, 17);
        assert_eq!(run(s, 0, &[Edit::WordRight, Edit::WordRight]).1, 8);
        assert_eq!(run(s, s.len(), &[Edit::CutWord]).0, "api.shop.example.");
        assert_eq!(
            run(s, 4, &[Edit::CutToStart]),
            ("shop.example.com".into(), 0)
        );
        assert_eq!(run(s, 3, &[Edit::CutToEnd]).0, "api");
    }

    #[test]
    fn insert_drops_control_characters_and_nothing_else() {
        let mut t = String::new();
        let mut at = 0;
        insert(&mut t, &mut at, "a\nb\x1b[31mc");
        assert_eq!((t.as_str(), at), ("ab[31mc", 7));
        let mut t = "abc".to_owned();
        let mut at = 1;
        insert(&mut t, &mut at, "xyz");
        assert_eq!((t.as_str(), at), ("axyzbc", 4));
    }

    #[test]
    fn the_view_scrolls_to_the_cursor_by_display_width() {
        let s = "日本語のドメイン名.example";
        let v = view(s, s.len(), 10, false);
        assert!(v.left && !v.right);
        assert!(width(&v.text) <= 10);
        assert_eq!(v.cursor, width(&v.text));
        assert!(v.cursor < 10);
        let v = view(s, 0, 10, false);
        assert_eq!(v.cursor, 0);
        assert!(!v.left && v.right);
        assert!(v.text.starts_with("日本語"));
        // Masked: one dot per grapheme, never the text.
        let v = view("pässwörd", 3, 20, true);
        assert_eq!(v.text, "••••••••");
        assert_eq!(v.cursor, 2);
    }

    #[test]
    fn a_click_lands_on_the_grapheme_under_it() {
        assert_eq!(at_column("example.com", 0, 40, 3), 3);
        assert_eq!(at_column("example.com", 0, 40, 30), 11);
        // A wide character: its left half before it, its right half after.
        assert_eq!(at_column("a日b", 0, 40, 1), 1);
        assert_eq!(at_column("a日b", 0, 40, 2), 4);
    }

    #[test]
    fn clamp_lands_on_a_boundary() {
        let s = "e\u{301}x";
        assert_eq!(clamp(s, 1), 0);
        assert_eq!(clamp(s, 2), 0);
        assert_eq!(clamp(s, 3), 3);
        assert_eq!(clamp(s, 99), s.len());
    }
}
