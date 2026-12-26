//! Text broken into rows before it is drawn. How many rows there are says
//! how tall a window has to be, how far it scrolls and what a click meets,
//! so it is not left to the drawing: what the window has no room for would
//! be missing there without a sign.

use super::input;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use unicode_segmentation::UnicodeSegmentation;

/// `line` as rows of at most `width` cells. A row ends at a space where it
/// can, so an address or a code stays in one piece as long as it fits; the
/// rows after the first start at column `hang`.
pub fn rows(line: &Line<'static>, width: usize, hang: usize) -> Vec<Line<'static>> {
    let cells: Vec<(&str, usize, Style)> = line
        .spans
        .iter()
        .flat_map(|sp| {
            let st = line.style.patch(sp.style);
            sp.content
                .graphemes(true)
                .map(move |g| (g, input::width(g), st))
        })
        .collect();
    let cols = |cells: &[(&str, usize, Style)]| cells.iter().map(|c| c.1).sum::<usize>();
    if width == 0 || cols(&cells) <= width {
        return vec![line.clone()];
    }
    let hang = hang.min(width / 2);
    let lead = cells.iter().take_while(|c| c.0 == " ").count();
    let mut out = Vec::new();
    let mut start = 0;
    while start < cells.len() {
        let indent = if start == 0 { 0 } else { hang };
        let mut used = 0;
        let mut end = start;
        while end < cells.len() && used + cells[end].1 <= width - indent {
            used += cells[end].1;
            end += 1;
        }
        // (A window narrower than one wide character.)
        end = end.max(start + 1);
        if end < cells.len() && cells[end].0 != " " {
            // What stands before `hang` is a name or an indent: a row of
            // that alone would say nothing.
            let words = |k: &usize| start > 0 || *k > lead && cols(&cells[..*k]) > hang;
            let mut spaces = (start..end).rev().filter(|k| cells[*k].0 == " ");
            end = spaces.find(words).unwrap_or(end);
        }
        let mut spans: Vec<Span<'static>> = Vec::new();
        if indent > 0 {
            spans.push(Span::raw(" ".repeat(indent)));
        }
        for (g, _, st) in &cells[start..end] {
            match spans.last_mut() {
                Some(last) if last.style == *st => last.content.to_mut().push_str(g),
                _ => spans.push(Span::styled((*g).to_owned(), *st)),
            }
        }
        out.push(Line::from(spans));
        start = end;
        while start < cells.len() && cells[start].0 == " " {
            start += 1;
        }
    }
    out
}

/// Where the rest of `text` goes on: under its second column where it has
/// two (a value beside its name), else under its own indent.
pub fn hang(text: &str) -> usize {
    let own = text.len() - text.trim_start_matches(' ').len();
    let name = text[own..].find("  ").map(|gap| own + gap);
    let value = name.and_then(|end| {
        let gap = text[end..].find(|c| c != ' ')?;
        Some(input::width(&text[..end + gap]))
    });
    value.unwrap_or(own)
}

/// `line` within `width` cells, its end marked with an ellipsis: more
/// follows that is not shown.
pub fn cut(mut line: Line<'static>, width: usize) -> Line<'static> {
    // One cell is the sign's.
    let mut free = width.saturating_sub(1);
    let mut spans = Vec::new();
    for mut span in std::mem::take(&mut line.spans) {
        let fits = span.content.graphemes(true).take_while(|g| {
            let cells = input::width(g);
            let fits = cells <= free;
            free = free.saturating_sub(cells);
            fits
        });
        let keep = fits.map(str::len).sum();
        let all = keep == span.content.len();
        span.content.to_mut().truncate(keep);
        spans.push(span);
        if !all {
            break;
        }
    }
    let st = spans.last().map(|s| s.style).unwrap_or_default();
    spans.push(Span::styled("…", st));
    line.spans = spans;
    line
}

/// The end of `text` in `width` cells, with a sign where that is not all: of
/// a path the last folders say where one is.
pub fn end(text: &str, width: usize) -> String {
    if input::width(text) <= width {
        return text.to_owned();
    }
    let mut free = width.saturating_sub(1);
    let fits = text.grapheme_indices(true).rev().take_while(|(_, g)| {
        let cells = input::width(g);
        let fits = cells <= free;
        free = free.saturating_sub(cells);
        fits
    });
    let from = fits.last().map_or(text.len(), |(at, _)| at);
    format!("…{}", &text[from..])
}

/// The first `most` of `rows`, with a sign where that is not all.
pub fn upto(mut rows: Vec<Line<'static>>, most: usize, width: usize) -> Vec<Line<'static>> {
    if rows.len() > most {
        rows.truncate(most);
        if let Some(last) = rows.pop() {
            rows.push(cut(last, width));
        }
    }
    rows
}

/// Several texts, each broken into rows, in `room` rows altogether: the
/// first row of each, and in their order as many of the others as there is
/// room for. One that is not whole says so.
pub fn share(texts: Vec<Vec<Line<'static>>>, room: usize, width: usize) -> Vec<Line<'static>> {
    let mut spare = room.saturating_sub(texts.len());
    let mut out = Vec::new();
    for rows in texts {
        let more = rows.len().saturating_sub(1).min(spare);
        spare -= more;
        out.extend(upto(rows, 1 + more, width));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::style::{Color, Stylize};

    fn text(line: &Line) -> String {
        line.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    fn broken(t: &str, width: usize, hang: usize) -> Vec<String> {
        let line = Line::raw(t.to_owned());
        rows(&line, width, hang).iter().map(text).collect()
    }

    #[test]
    fn the_end_of_a_path_is_what_stays_of_it() {
        assert_eq!(end("/srv/www", 8), "/srv/www");
        assert_eq!(end("/srv/www", 5), "…/www");
        assert_eq!(end("/srv/漢字", 4), "…字");
        assert_eq!(end("/srv/www", 1), "…");
    }

    #[test]
    fn a_row_ends_at_a_space_and_the_next_one_hangs() {
        assert_eq!(broken("short", 20, 4), ["short"]);
        assert_eq!(broken("", 20, 4), [""]);
        assert_eq!(
            broken("one two three four", 9, 2),
            ["one two", "  three", "  four"]
        );
        // A word that ends with the row stays in it.
        assert_eq!(broken("one two three", 7, 0), ["one two", "three"]);
        // A word longer than a row is broken inside, and an indent does not
        // stand alone.
        assert_eq!(broken("abcdefghij", 5, 1), ["abcde", " fghi", " j"]);
        assert_eq!(broken("   abcdefghij", 6, 0), ["   abc", "defghi", "j"]);
    }

    #[test]
    fn a_name_does_not_stand_alone_in_front_of_a_long_value() {
        let line = " NAME   abcdefghijklmnopqrstuvwxyz";
        assert_eq!(hang(line), 8);
        assert_eq!(
            broken(line, 20, hang(line)),
            [" NAME   abcdefghijkl", "        mnopqrstuvwx", "        yz"]
        );
        assert_eq!(hang("    --label 'a=b'"), 4);
        assert_eq!(hang("plain words"), 0);
        assert_eq!(hang("name  "), 0, "nothing beside it");
        assert_eq!(hang(""), 0);
    }

    #[test]
    fn no_row_is_wider_than_its_window_and_nothing_is_lost() {
        let t = "  ключ  値は日本語 と 🙂🙂🙂 e\u{301}e\u{301} https://shop.example/a/very/long/path?with=query  end";
        let all: String = t.split_whitespace().collect();
        for width in 1..90 {
            for hang in [0, 2, 8, 200] {
                let rows = broken(t, width, hang);
                for r in &rows {
                    // (One wide character may be wider than the window.)
                    let widest = width.max(hang.min(width / 2) + 2);
                    assert!(input::width(r) <= widest, "{width} {hang}: {r:?}");
                }
                let kept: String = rows.concat().split_whitespace().collect();
                assert_eq!(kept, all, "{width} {hang}");
            }
        }
    }

    #[test]
    fn each_row_keeps_its_colours() {
        let red = Style::new().fg(Color::Red);
        let line = Line::from(vec![Span::raw("a: "), Span::styled("one two", red)]);
        let rows = rows(&line, 7, 3);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].spans[1], Span::styled("one", red));
        assert_eq!(rows[1].spans[1], Span::styled("two", red));
    }

    #[test]
    fn what_is_cut_says_so() {
        let cut = |t: &str, w: usize| text(&cut(Line::raw(t.to_owned()), w));
        assert_eq!(cut("abc", 5), "abc…");
        assert_eq!(cut("abcde", 5), "abcd…");
        assert_eq!(cut("abc日", 5), "abc…");
        assert_eq!(cut("", 0), "…");
        // However much is too much, the sign is still inside the window.
        assert_eq!(cut("abcdefghij", 5), "abcd…");
        assert_eq!(cut("日本語日本語", 5), "日本…");
        assert_eq!(cut("日本語日本語", 4), "日…");
        let coloured = Line::from(vec!["ab".into(), "cd".red(), "efgh".blue()]);
        assert_eq!(super::cut(coloured, 4).to_string(), "abc…");
        let lines = |n: usize| -> Vec<Line<'static>> {
            (0..n).map(|i| Line::raw(format!("row {i}"))).collect()
        };
        assert_eq!(upto(lines(3), 3, 9).len(), 3);
        assert_eq!(text(&upto(lines(3), 2, 9)[1]), "row 1…");
        // Each text is there with its first row; the first ones are whole.
        let shown = share(vec![lines(2), lines(3), lines(2)], 5, 9);
        let shown: Vec<String> = shown.iter().map(text).collect();
        assert_eq!(shown, ["row 0", "row 1", "row 0", "row 1…", "row 0…"]);
        assert_eq!(share(vec![lines(1), lines(1)], 0, 9).len(), 2);
    }
}
