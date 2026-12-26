//! Pictures of the installer for the README: real wizard screens drawn
//! into a test terminal and written as SVG terminal windows
//! (`docs/images/tui-*.svg`), in the dark theme and the light one.
//!
//! Run by `scripts/render-readme-images.sh`. The answers are fixed sample
//! values (example.com names) and the host is an empty test root, so every
//! run writes the same bytes.

use super::*;
use crate::sys::{Output, Runner};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::style::Color;
use std::fmt::Write as _;
use std::path::Path;

const COLS: u16 = 120;
const ROWS: u16 = 30;
/// Cell size: the advance and line height of a 14 px monospace font.
const CW: f64 = 8.4;
const CH: f64 = 18.0;
const FONT: f64 = 14.0;
/// The text's baseline inside a cell.
const BASE: f64 = 13.5;
const PAD: f64 = 12.0;
const TITLE_H: f64 = 30.0;
const FONTS: &str = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'DejaVu Sans Mono', 'Liberation Mono', monospace";

/// The test root runs nothing: every command "fails", as on a server
/// without ufw, firewalld or nftables.
#[derive(Debug)]
struct NoCommands;

impl Runner for NoCommands {
    fn run(&self, _: &str, _: &[&str]) -> Output {
        Output::default()
    }
}

/// The window around the cells, per theme.
struct Window {
    ground: Color,
    bar: &'static str,
    border: &'static str,
    title: &'static str,
}

const DARK: Window = Window {
    ground: brand::BG,
    bar: "#202126",
    border: "#3a3b42",
    title: "#b4b4bd",
};

const LIGHT: Window = Window {
    ground: Color::Rgb(0xff, 0xff, 0xff),
    bar: "#ececef",
    border: "#d4d4d8",
    title: "#3f3f46",
};

fn hex(c: Color) -> String {
    match c {
        Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
        Color::White => "#ffffff".into(),
        Color::Black => "#000000".into(),
        other => panic!("{other:?} has no fixed colour: every cell must be painted"),
    }
}

/// A coordinate without float noise (`16.8`, not `16.800000000000001`).
fn n(v: f64) -> String {
    let s = format!("{v:.2}");
    s.trim_end_matches('0').trim_end_matches('.').to_owned()
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A cell's colours with `REVERSED` applied.
fn colours(c: &ratatui::buffer::Cell) -> (Color, Color) {
    if c.modifier.contains(Modifier::REVERSED) {
        (c.bg, c.fg)
    } else {
        (c.fg, c.bg)
    }
}

/// Block and line characters are drawn as rectangles, so they join up
/// whatever font the viewer has: `(x, y, width, height)` in cell units.
fn block(sym: &str) -> Option<(f64, f64, f64, f64)> {
    Some(match sym {
        "█" => (0.0, 0.0, 1.0, 1.0),
        "▀" => (0.0, 0.0, 1.0, 0.5),
        "▄" => (0.0, 0.5, 1.0, 0.5),
        "━" => (0.0, 0.43, 1.0, 0.14),
        "▏" => (0.0, 0.0, 0.18, 1.0),
        _ => return None,
    })
}

/// The buffer as a terminal window.
fn svg(buf: &Buffer, w: &Window, title: &str) -> String {
    let width = PAD * 2.0 + f64::from(COLS) * CW;
    let height = TITLE_H + PAD * 2.0 + f64::from(ROWS) * CH;
    let mut s = String::new();
    let _ = writeln!(
        s,
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{0}" height="{1}" viewBox="0 0 {0} {1}" role="img">"#,
        n(width),
        n(height)
    );
    let _ = writeln!(s, "<title>{}</title>", esc(title));
    let _ = writeln!(
        s,
        "<style>text{{font-family:{FONTS};font-size:{}px;white-space:pre}}</style>",
        n(FONT)
    );
    // The window: frame, title bar, the three buttons, the program's name.
    let _ = writeln!(
        s,
        r#"<rect x="0.5" y="0.5" width="{}" height="{}" rx="9" fill="{}" stroke="{}"/>"#,
        n(width - 1.0),
        n(height - 1.0),
        hex(w.ground),
        w.border
    );
    let _ = writeln!(
        s,
        r#"<path d="M0.5 {t}V9.5a9 9 0 0 1 9-9H{r}a9 9 0 0 1 9 9V{t}Z" fill="{}" stroke="{}"/>"#,
        w.bar,
        w.border,
        t = n(TITLE_H),
        r = n(width - 9.5),
    );
    for (i, c) in ["#ff5f57", "#febc2e", "#28c840"].iter().enumerate() {
        let _ = writeln!(
            s,
            r#"<circle cx="{}" cy="{}" r="6" fill="{c}"/>"#,
            n(PAD + 8.0 + 20.0 * i as f64),
            n(TITLE_H / 2.0)
        );
    }
    let _ = writeln!(
        s,
        r#"<text x="{}" y="{}" text-anchor="middle" fill="{}" style="font-size:12px">ployrix-gateway-installer — {COLS}×{ROWS}</text>"#,
        n(width / 2.0),
        n(TITLE_H / 2.0 + 4.0),
        w.title
    );
    let _ = writeln!(
        s,
        r#"<g transform="translate({},{})" xml:space="preserve">"#,
        n(PAD),
        n(TITLE_H + PAD)
    );
    // Grounds: runs of one colour per row, the window's own left out.
    let _ = writeln!(s, r#"<g shape-rendering="crispEdges">"#);
    for y in 0..ROWS {
        let mut x = 0;
        while x < COLS {
            let bg = colours(&buf[(x, y)]).1;
            let start = x;
            while x < COLS && colours(&buf[(x, y)]).1 == bg {
                x += 1;
            }
            if bg != w.ground {
                let _ = writeln!(
                    s,
                    r#"<rect x="{}" y="{}" width="{}" height="{}" fill="{}"/>"#,
                    n(f64::from(start) * CW),
                    n(f64::from(y) * CH),
                    n(f64::from(x - start) * CW),
                    n(CH),
                    hex(bg)
                );
            }
        }
    }
    // Block and line characters.
    for y in 0..ROWS {
        for x in 0..COLS {
            let c = &buf[(x, y)];
            if let Some((bx, by, bw, bh)) = block(c.symbol()) {
                let _ = writeln!(
                    s,
                    r#"<rect x="{}" y="{}" width="{}" height="{}" fill="{}"/>"#,
                    n((f64::from(x) + bx) * CW),
                    n((f64::from(y) + by) * CH),
                    n(bw * CW),
                    n(bh * CH),
                    hex(colours(c).0)
                );
            }
        }
    }
    let _ = writeln!(s, "</g>");
    // Text: runs of one style, each stretched to exactly its cells.
    for y in 0..ROWS {
        let mut x = 0;
        while x < COLS {
            let c = &buf[(x, y)];
            if block(c.symbol()).is_some() {
                x += 1;
                continue;
            }
            let key = |c: &ratatui::buffer::Cell| (colours(c).0, c.modifier - Modifier::REVERSED);
            let k = key(c);
            let start = x;
            let mut text = String::new();
            while x < COLS && block(buf[(x, y)].symbol()).is_none() && key(&buf[(x, y)]) == k {
                let sym = buf[(x, y)].symbol();
                assert_eq!(
                    sym.chars().count(),
                    1,
                    "cell ({x},{y}) holds {sym:?}: one character per cell keeps the grid"
                );
                text.push_str(sym);
                x += 1;
            }
            let lead = text.len() - text.trim_start_matches(' ').len();
            let body = text.trim_matches(' ');
            let lines = k.1.intersects(Modifier::CROSSED_OUT | Modifier::UNDERLINED);
            if body.is_empty() && !lines {
                continue;
            }
            let cells = body.chars().count();
            let from = start as usize + lead;
            let mut attrs = format!(r#" fill="{}""#, hex(k.0));
            if k.1.contains(Modifier::BOLD) {
                attrs.push_str(r#" font-weight="700""#);
            }
            if k.1.contains(Modifier::DIM) {
                attrs.push_str(r#" fill-opacity="0.6""#);
            }
            if k.1.contains(Modifier::CROSSED_OUT) {
                attrs.push_str(r#" text-decoration="line-through""#);
            } else if k.1.contains(Modifier::UNDERLINED) {
                attrs.push_str(r#" text-decoration="underline""#);
            }
            let _ = writeln!(
                s,
                r#"<text x="{}" y="{}" textLength="{}" lengthAdjust="spacingAndGlyphs"{attrs}>{}</text>"#,
                n(from as f64 * CW),
                n(f64::from(y) * CH + BASE),
                n(cells as f64 * CW),
                esc(body)
            );
        }
    }
    let _ = writeln!(s, "</g>\n</svg>");
    s
}

fn draw(a: &App) -> Buffer {
    let mut t = ratatui::Terminal::new(TestBackend::new(COLS, ROWS)).expect("terminal");
    t.draw(|f| a.draw(f)).expect("draw");
    t.backend().buffer().clone()
}

/// A wizard on an empty test root with the sample answers so far.
fn wizard(root: &Path) -> App {
    let mut a = App::new(
        Host {
            root: root.to_path_buf(),
            runner: Box::new(NoCommands),
            live: false,
        },
        PathBuf::from("/nonexistent-bundle"),
    );
    a.answers.hostname = "edge-1".into();
    a
}

fn answered(a: &mut App) {
    a.answers.mode = Mode::Panel;
    a.answers.panel_host = Some("admin.example.com".into());
    a.answers.tls = Some(Tls::Acme {
        email: "ops@example.com".into(),
        staging: false,
        agreed_to_terms: true,
    });
    a.answers.admin_email = "ops@example.com".into();
}

#[test]
#[ignore = "writes docs/images; run by scripts/render-readme-images.sh"]
fn render_readme_images() {
    assert!(
        brand::theme() == brand::Theme::Dark && !brand::no_color(),
        "unset PLOYRIX_GATEWAY_THEME and NO_COLOR: the screens are drawn dark, the light ones derived"
    );
    let root = std::env::temp_dir().join(format!("pgw-readme-images-{}", std::process::id()));
    // What the firewall step finds on a plain server: a CA bundle.
    let bundle = root.join(checks::CA_BUNDLES[0].trim_start_matches('/'));
    std::fs::create_dir_all(bundle.parent().expect("parent")).expect("root");
    std::fs::write(&bundle, b"-----BEGIN CERTIFICATE-----\n").expect("bundle");

    let mut screens: Vec<(&str, &str, Buffer)> = Vec::new();

    let mut a = wizard(&root);
    a.step = Step::Mode;
    a.enter();
    screens.push(("mode", "Installer: choose the installation mode", draw(&a)));

    let mut a = wizard(&root);
    a.answers.panel_host = Some("admin.example.com".into());
    a.step = Step::Panel;
    a.enter();
    screens.push(("panel", "Installer: the admin panel's address", draw(&a)));

    let mut a = wizard(&root);
    answered(&mut a);
    a.step = Step::Install;
    a.enter();
    screens.push(("review", "Installer: review before installing", draw(&a)));

    let mut a = wizard(&root);
    answered(&mut a);
    // The summary repeats the firewall step's checks.
    a.step = Step::Firewall;
    a.enter();
    a.done = true;
    a.step = Step::Summary;
    a.enter();
    screens.push(("summary", "Installer: installed", draw(&a)));

    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/images");
    std::fs::create_dir_all(&out).expect("docs/images");
    for (name, title, dark) in screens {
        let mut light = dark.clone();
        brand::lighten(&mut light);
        for (theme, buf, w) in [("dark", &dark, &DARK), ("light", &light, &LIGHT)] {
            let path = out.join(format!("tui-{name}-{theme}.svg"));
            std::fs::write(&path, svg(buf, w, title)).expect("write");
        }
    }
    std::fs::remove_dir_all(&root).expect("clean");
}
