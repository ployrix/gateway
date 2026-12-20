//! How the terminal's tables are laid out and coloured: columns sized to
//! what they hold, cut with an ellipsis rather than silently, status words
//! coloured by meaning, and Unix times shown as UTC dates.

/// How a cell reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    /// Present but not worth the eye (a passed check).
    Quiet,
    Good,
    Warn,
    Bad,
}

/// The tone of `text` in the column headed `head`. Only status columns
/// are coloured; names, addresses and counts stay plain unless they report
/// a failure (a non-zero 5xx count or rate).
pub fn tone(head: &str, text: &str) -> Tone {
    let t = text.trim();
    match head {
        "HEALTH" => match t {
            "healthy" => Tone::Good,
            "DOWN" | "FAILING" => Tone::Bad,
            _ => Tone::Plain,
        },
        "SEVERITY" => match t {
            "critical" => Tone::Bad,
            "warning" => Tone::Warn,
            "unknown" => Tone::Warn,
            "passed" => Tone::Quiet,
            _ => Tone::Plain,
        },
        "STATE" => match t {
            "ok" => Tone::Good,
            "expiring" | "pending" | "reorder pending" | "unknown" => Tone::Warn,
            "expired" | "problem" => Tone::Bad,
            _ => Tone::Plain,
        },
        "REACHABLE" | "IN SYNC" => match t {
            "yes" => Tone::Good,
            "no" => Tone::Bad,
            _ => Tone::Plain,
        },
        "5XX" | "5XX/S" => match t.parse::<f64>() {
            Ok(n) if n > 0.0 => Tone::Bad,
            _ => Tone::Plain,
        },
        // A pending invite is no failure; an expired one wants a look.
        "PROBLEM" if t.starts_with("invite expires") => Tone::Quiet,
        "PROBLEM" if t == "invite expired" => Tone::Warn,
        "PROBLEM" if !t.is_empty() && t != "-" => Tone::Bad,
        _ => Tone::Plain,
    }
}

/// The order Doctor findings are listed in: what needs attention first.
pub fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 0,
        "warning" => 1,
        "recommendation" => 2,
        "unknown" => 3,
        "passed" => 4,
        _ => 5,
    }
}

/// Column widths for `head` and `rows` in `avail` cells (one cell of
/// spacing between columns included). Each column gets what its widest
/// value needs; when they do not all fit, the widest columns give way
/// first (none below its header or 6 cells, whichever is less).
/// Sorts rows by column `col`: as numbers where both values are numbers,
/// otherwise as text ignoring case; a missing value goes last. Stable, so
/// equal rows keep the screen's order.
pub fn sort(rows: &mut [&Vec<String>], col: usize, desc: bool) {
    rows.sort_by(|a, b| {
        let (x, y) = (a.get(col), b.get(col));
        let o = match (x, y) {
            (Some(x), Some(y)) => match (x.trim().parse::<f64>(), y.trim().parse::<f64>()) {
                (Ok(p), Ok(q)) => p.total_cmp(&q),
                _ => x.to_lowercase().cmp(&y.to_lowercase()),
            },
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        };
        if desc { o.reverse() } else { o }
    });
}

/// Columns whose every value is a number (or empty, or `-`), with at least
/// one number: those are aligned on the right.
pub fn numeric_columns(head: &[&str], rows: &[&Vec<String>]) -> Vec<bool> {
    (0..head.len())
        .map(|i| {
            let mut any = false;
            for v in rows.iter().filter_map(|r| r.get(i)) {
                let v = v.trim();
                if v.is_empty() || v == "-" {
                    continue;
                }
                if v.parse::<f64>().is_err() {
                    return false;
                }
                any = true;
            }
            any
        })
        .collect()
}

pub fn widths(head: &[&str], rows: &[&Vec<String>], avail: u16) -> Vec<u16> {
    let n = head.len().max(1);
    let need: Vec<usize> = (0..n)
        .map(|i| {
            let h = head.get(i).map_or(0, |h| h.chars().count());
            rows.iter()
                .filter_map(|r| r.get(i))
                .map(|c| c.chars().count())
                .max()
                .unwrap_or(0)
                .max(h)
                .max(1)
        })
        .collect();
    let room = usize::from(avail).saturating_sub(n - 1);
    if need.iter().sum::<usize>() <= room {
        return need.iter().map(|w| clamp(*w)).collect();
    }
    // A column of fixed-format values (dates, all the same length) is kept
    // whole: cut, it no longer says anything.
    let fixed = |i: usize| {
        let mut lens = rows
            .iter()
            .filter_map(|r| r.get(i))
            .filter(|c| !c.is_empty() && c.as_str() != "-")
            .map(|c| c.chars().count());
        lens.next()
            .is_some_and(|first| first >= 8 && need[i] <= 20 && lens.all(|l| l == first))
    };
    let floor: Vec<usize> = (0..n)
        .map(|i| {
            if fixed(i) {
                need[i]
            } else {
                need[i].min(head.get(i).map_or(1, |h| h.chars().count()).clamp(1, 6))
            }
        })
        .collect();
    // The largest cap with every column at min(need, max(cap, floor)) fitting.
    let fits = |cap: usize| -> bool {
        (0..n)
            .map(|i| need[i].min(cap.max(floor[i])))
            .sum::<usize>()
            <= room
    };
    let (mut lo, mut hi) = (1usize, need.iter().copied().max().unwrap_or(1));
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if fits(mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let mut w: Vec<usize> = (0..n).map(|i| need[i].min(lo.max(floor[i]))).collect();
    // Hand what the cap left over to the columns still cut, left to right.
    let mut spare = room.saturating_sub(w.iter().sum());
    for i in 0..n {
        if spare == 0 {
            break;
        }
        let more = (need[i] - w[i]).min(spare);
        w[i] += more;
        spare -= more;
    }
    w.into_iter().map(clamp).collect()
}

fn clamp(w: usize) -> u16 {
    u16::try_from(w).unwrap_or(u16::MAX)
}

/// `text` cut to `width` cells, ending in `…` when it was longer.
pub fn fit(text: &str, width: u16) -> String {
    let width = usize::from(width);
    if text.chars().count() <= width {
        return text.to_owned();
    }
    if width == 0 {
        return String::new();
    }
    let mut out: String = text.chars().take(width - 1).collect();
    out.push('…');
    out
}

/// A Unix time as `YYYY-MM-DD HH:MM` (UTC); the raw value when it is not
/// a plausible time.
pub fn utc(t: i64) -> String {
    if !(0..=253_402_300_799).contains(&t) {
        return t.to_string();
    }
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        secs / 3_600,
        (secs % 3_600) / 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_sort_as_numbers_and_text_ignores_case() {
        let rows = [
            vec!["b".to_string(), "10".into()],
            vec!["A".to_string(), "9".into()],
            vec!["c".to_string(), "100".into()],
        ];
        let mut v: Vec<&Vec<String>> = rows.iter().collect();
        sort(&mut v, 1, false);
        assert_eq!(
            v.iter().map(|r| r[1].as_str()).collect::<Vec<_>>(),
            ["9", "10", "100"]
        );
        sort(&mut v, 1, true);
        assert_eq!(v[0][1], "100");
        sort(&mut v, 0, false);
        assert_eq!(
            v.iter().map(|r| r[0].as_str()).collect::<Vec<_>>(),
            ["A", "b", "c"]
        );
    }

    #[test]
    fn only_all_number_columns_are_numeric() {
        let rows = [
            vec![
                "api".to_string(),
                "40".into(),
                "-".into(),
                "10.0.0.1:80".into(),
            ],
            vec![
                "web".to_string(),
                "3".into(),
                "".into(),
                "10.0.0.2:80".into(),
            ],
        ];
        let refs: Vec<&Vec<String>> = rows.iter().collect();
        assert_eq!(
            numeric_columns(&["UPSTREAM", "2XX", "EMPTY", "TARGET"], &refs),
            [false, true, false, false]
        );
    }

    fn rows(v: &[Vec<String>]) -> Vec<&Vec<String>> {
        v.iter().collect()
    }

    #[test]
    fn columns_take_what_they_hold_when_it_fits() {
        let data = vec![vec![
            "api".to_owned(),
            "127.0.0.1:28081".to_owned(),
            "healthy".to_owned(),
        ]];
        assert_eq!(
            widths(&["UPSTREAM", "TARGET", "HEALTH"], &rows(&data), 80),
            vec![8, 15, 7]
        );
    }

    #[test]
    fn the_widest_column_gives_way_first() {
        let data = vec![vec![
            "critical".to_owned(),
            "UPS-001".to_owned(),
            "upstream legacy".to_owned(),
            "no healthy target in the upstream, every target refused".to_owned(),
        ]];
        let w = widths(
            &["SEVERITY", "CHECK", "SUBJECT", "FINDING"],
            &rows(&data),
            60,
        );
        // Short columns keep their width; the finding is cut to the rest.
        assert_eq!(&w[..3], &[8, 7, 15]);
        assert_eq!(w.iter().map(|x| usize::from(*x)).sum::<usize>() + 3, 60);
    }

    #[test]
    fn a_narrow_table_still_shows_every_column() {
        let data = vec![vec!["a".repeat(50), "b".repeat(50), "c".repeat(50)]];
        let w = widths(&["ONE", "TWO", "THREE"], &rows(&data), 20);
        assert!(w.iter().all(|x| *x >= 3), "{w:?}");
        assert!(
            w.iter().map(|x| usize::from(*x)).sum::<usize>() + 2 <= 20,
            "{w:?}"
        );
    }

    #[test]
    fn dates_are_not_cut() {
        let data = vec![
            vec![
                "2026-12-17 20:33".to_owned(),
                "owner@example.test".to_owned(),
                "config.apply".to_owned(),
            ],
            vec![
                "2026-12-17 20:34".to_owned(),
                "system".to_owned(),
                "backup.created".to_owned(),
            ],
        ];
        let w = widths(&["WHEN (UTC)", "ACTOR", "ACTION"], &rows(&data), 36);
        assert_eq!(w[0], 16, "{w:?}");
    }

    #[test]
    fn cut_text_ends_in_an_ellipsis() {
        assert_eq!(fit("www.shop.lan", 8), "www.sho…");
        assert_eq!(fit("short", 8), "short");
        assert_eq!(fit("x", 0), "");
    }

    #[test]
    fn status_words_are_coloured_by_meaning() {
        assert_eq!(tone("HEALTH", "DOWN"), Tone::Bad);
        assert_eq!(tone("HEALTH", "healthy"), Tone::Good);
        assert_eq!(tone("SEVERITY", "critical"), Tone::Bad);
        assert_eq!(tone("SEVERITY", "passed"), Tone::Quiet);
        assert_eq!(tone("5XX", "494"), Tone::Bad);
        assert_eq!(tone("5XX/S", "0.00"), Tone::Plain);
        assert_eq!(tone("5XX", "-"), Tone::Plain);
        assert_eq!(tone("STATE", "expiring"), Tone::Warn);
        assert_eq!(tone("IN SYNC", "no"), Tone::Bad);
        assert_eq!(tone("ID", "DOWN"), Tone::Plain);
    }

    #[test]
    fn findings_that_need_attention_come_first() {
        let mut s = ["passed", "unknown", "critical", "recommendation", "warning"];
        s.sort_by_key(|x| severity_rank(x));
        assert_eq!(
            s,
            ["critical", "warning", "recommendation", "unknown", "passed"]
        );
    }

    #[test]
    fn unix_times_read_as_utc_dates() {
        assert_eq!(utc(0), "1970-01-01 00:00");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00");
        assert_eq!(utc(1_797_539_601), "2026-12-17 20:33");
        assert_eq!(utc(-5), "-5");
    }
}
