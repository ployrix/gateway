//! The Ployrix brand in the terminal: the logo, compiled into the binary as
//! half-block art, and the colours of the product's design system (the
//! dark tokens of the admin panel's `apps/gateway-admin/src/app.css`). Orange is the brand mark and the focus ring only; the
//! primary selection is neutral; green, amber, red and blue mean live state.
//!
//! The screens paint their own ground (`BG`, the panel's dark background)
//! instead of using the terminal's, so every colour here has a known
//! contrast on whatever theme the terminal has, light ones included. Text
//! meets WCAG AA (4.5:1) on that ground and on the selected row; the tests
//! below check it.

mod art;

use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear};

/// `bg` (dark): the ground every screen paints.
pub const BG: Color = Color::Rgb(0x10, 0x11, 0x14);
/// The sidebar's ground and a table's header row: one step above `BG`.
pub const SIDEBAR: Color = Color::Rgb(0x1a, 0x1b, 0x1f);
/// Every other table row, so a wide row can be followed across.
pub const STRIPE: Color = Color::Rgb(0x15, 0x16, 0x1a);
/// The selected sidebar entry: brand orange dark enough for white text
/// (orange-700, 5.2:1; the brand's `#ea580c` gives white only 3.6:1).
pub const NAV_ON: Color = Color::Rgb(0xc2, 0x41, 0x0c);
/// `brand`: the logo and the focus ring, nothing else.
pub const BRAND: Color = Color::Rgb(0xea, 0x58, 0x0c);
/// `brand-ink` (dark): orange as text.
pub const BRAND_INK: Color = Color::Rgb(0xfb, 0x92, 0x3c);
/// `fg`: text on the neutral surfaces this module paints.
pub const FG: Color = Color::Rgb(0xf4, 0xf4, 0xf5);
/// `muted`: secondary text. A step brighter than the panel's `#a1a1aa`:
/// terminal fonts are thinner than the panel's, and grey read as dim.
pub const MUTED: Color = Color::Rgb(0xb4, 0xb4, 0xbd);
/// `faint`: hints, disabled steps. Lighter than the panel's `#71717a`,
/// which is 3.9:1 on `BG`, so it still reads as text (5.8:1).
pub const FAINT: Color = Color::Rgb(0x8e, 0x8e, 0x97);
/// `line`: the selected row's ground (the panel's neutral grey row).
pub const SELECTED: Color = Color::Rgb(0x2a, 0x2b, 0x30);
/// `line-strong`: bars (the footer's address).
pub const BAR: Color = Color::Rgb(0x3a, 0x3b, 0x42);
/// `accent` (dark) and the text on it: the primary choice in a list.
pub const ACCENT: Color = Color::Rgb(0xf4, 0xf4, 0xf5);
pub const ON_ACCENT: Color = Color::Rgb(0x18, 0x18, 0x1b);
/// Live state.
pub const OK: Color = Color::Rgb(0x3f, 0xb9, 0x50);
pub const WARN: Color = Color::Rgb(0xd2, 0x99, 0x22);
/// Lighter than the panel's `#f85149` (4.2:1 on the selected row) so a
/// failing value stays readable where it is selected (5.2:1).
pub const BAD: Color = Color::Rgb(0xff, 0x70, 0x66);
pub const BUSY: Color = Color::Rgb(0x58, 0xa6, 0xff);

/// The light theme, chosen with `PLOYRIX_GATEWAY_THEME=light`: each dark
/// colour above and the colour that takes its place (the panel's light
/// tokens, darkened where they fell short of 4.5:1 on the selected row).
/// The screens are drawn in the dark colours and swapped at the end of a
/// frame, so the two themes cannot drift apart.
const LIGHT: [(Color, Color); 14] = [
    (BG, Color::Rgb(0xff, 0xff, 0xff)),
    (SIDEBAR, Color::Rgb(0xf4, 0xf4, 0xf5)),
    (STRIPE, Color::Rgb(0xfa, 0xfa, 0xfa)),
    (SELECTED, Color::Rgb(0xe8, 0xe8, 0xeb)),
    (BAR, Color::Rgb(0xd4, 0xd4, 0xd8)),
    // `FG` and `ACCENT` are one colour: text, and the chosen item's ground.
    (FG, Color::Rgb(0x18, 0x18, 0x1b)),
    (ON_ACCENT, Color::Rgb(0xfa, 0xfa, 0xfa)),
    (MUTED, Color::Rgb(0x3f, 0x3f, 0x46)),
    (FAINT, Color::Rgb(0x5f, 0x5f, 0x67)),
    (BRAND_INK, Color::Rgb(0x9a, 0x34, 0x12)),
    (OK, Color::Rgb(0x16, 0x65, 0x34)),
    (WARN, Color::Rgb(0x92, 0x40, 0x0e)),
    (BAD, Color::Rgb(0xb9, 0x1c, 0x1c)),
    (BUSY, Color::Rgb(0x1d, 0x4e, 0xd8)),
];

/// Dark (the default) or light.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Theme {
    Dark,
    Light,
}

impl Theme {
    /// `light` or `dark` (case ignored); anything else is dark.
    pub fn parse(v: Option<&str>) -> Self {
        match v.map(str::trim) {
            Some(v) if v.eq_ignore_ascii_case("light") => Self::Light,
            _ => Self::Dark,
        }
    }
}

/// The theme `PLOYRIX_GATEWAY_THEME` asks for, read once.
pub fn theme() -> Theme {
    static THEME: std::sync::OnceLock<Theme> = std::sync::OnceLock::new();
    *THEME.get_or_init(|| Theme::parse(std::env::var("PLOYRIX_GATEWAY_THEME").ok().as_deref()))
}

/// Swaps every dark colour in `buf` for its light one.
pub fn lighten(buf: &mut Buffer) {
    let swap = |c: Color| LIGHT.iter().find(|(d, _)| *d == c).map_or(c, |(_, l)| *l);
    for cell in &mut buf.content {
        cell.fg = swap(cell.fg);
        cell.bg = swap(cell.bg);
    }
}

/// The light parts of a QR code on its dark ones. Of the 256 colours: a
/// theme gives its own white and black, some too much alike for a camera.
pub const QR: Style = Style::new().fg(Color::Indexed(231)).bg(Color::Indexed(16));

/// Whether `NO_COLOR` asks for no colour (set and not empty, as
/// no-color.org defines it), read once.
pub fn no_color() -> bool {
    static NO: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *NO.get_or_init(|| std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()))
}

/// Takes every colour out of `buf`, keeping what the colours meant: a
/// selected or chosen row is reversed, failures bold, warnings underlined,
/// secondary text dim. The terminal's own colours show through, but not in
/// a QR code: a camera needs its black and white.
pub fn uncolour(buf: &mut Buffer) {
    for cell in &mut buf.content {
        if (Some(cell.fg), Some(cell.bg)) == (QR.fg, QR.bg) {
            continue;
        }
        let mut m = cell.modifier;
        if matches!(cell.bg, c if c == SELECTED || c == NAV_ON || c == ACCENT) {
            m |= Modifier::REVERSED;
        }
        match cell.fg {
            c if c == BAD => m |= Modifier::BOLD,
            c if c == WARN => m |= Modifier::UNDERLINED,
            c if c == MUTED || c == FAINT => m |= Modifier::DIM,
            _ => {}
        }
        cell.modifier = m;
        cell.fg = Color::Reset;
        cell.bg = Color::Reset;
    }
}

/// How many colours the terminal shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Depth {
    /// 24-bit colour (`COLORTERM=truecolor` or `24bit`).
    True,
    /// The xterm 256-colour palette (`TERM=*-256color` without
    /// `COLORTERM`: macOS Terminal, many SSH sessions and tmux setups).
    Ansi256,
    /// The 16 basic colours (the Linux console, `TERM=xterm`, `screen`).
    Ansi16,
}

impl Depth {
    /// From `PLOYRIX_GATEWAY_COLORS` (`truecolor`, `256`, `16`) if set,
    /// else from `COLORTERM` and `TERM`.
    pub fn detect(forced: Option<&str>, colorterm: Option<&str>, term: Option<&str>) -> Self {
        match forced.map(str::trim) {
            Some("truecolor" | "24bit") => return Self::True,
            Some("256") => return Self::Ansi256,
            Some("16" | "8") => return Self::Ansi16,
            _ => {}
        }
        if colorterm
            .is_some_and(|c| c.eq_ignore_ascii_case("truecolor") || c.eq_ignore_ascii_case("24bit"))
        {
            return Self::True;
        }
        match term {
            Some(t) if t.contains("256") || t.contains("direct") => Self::Ansi256,
            // Terminals known to show 24-bit colour, which some leave
            // COLORTERM unset for (it is not passed through SSH).
            Some(t)
                if t.starts_with("xterm-kitty")
                    || t.starts_with("wezterm")
                    || t.starts_with("alacritty") =>
            {
                Self::True
            }
            _ => Self::Ansi16,
        }
    }
}

/// The terminal's colour depth, read once.
static DEPTH: std::sync::OnceLock<Depth> = std::sync::OnceLock::new();

/// Reads what the terminal shows from the environment, once; called by
/// the programs that draw on a real terminal before their first frame.
/// Until then (tests, `TestBackend`) frames stay in full colour.
pub fn detect_depth() {
    // With `NO_COLOR` the terminal library would drop every colour, those of
    // a QR code too. `uncolour` leaves no others.
    crossterm::style::force_color_output(true);
    DEPTH.get_or_init(|| {
        let v = |k| std::env::var(k).ok();
        Depth::detect(
            v("PLOYRIX_GATEWAY_COLORS").as_deref(),
            v("COLORTERM").as_deref(),
            v("TERM").as_deref(),
        )
    });
}

/// The colour depth frames are reduced to.
pub fn depth() -> Depth {
    DEPTH.get().copied().unwrap_or(Depth::True)
}

fn rgb_of_index(i: u8) -> (u8, u8, u8) {
    const BASIC: [(u8, u8, u8); 16] = [
        (0, 0, 0),
        (205, 49, 49),
        (13, 188, 121),
        (229, 229, 16),
        (36, 114, 200),
        (188, 63, 188),
        (17, 168, 205),
        (229, 229, 229),
        (102, 102, 102),
        (241, 76, 76),
        (35, 209, 139),
        (245, 245, 67),
        (59, 142, 234),
        (214, 112, 214),
        (41, 184, 219),
        (255, 255, 255),
    ];
    match i {
        0..=15 => BASIC[usize::from(i)],
        16..=231 => {
            let n = i - 16;
            let step = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
            (step(n / 36), step((n / 6) % 6), step(n % 6))
        }
        _ => {
            let g = 8 + (i - 232) * 10;
            (g, g, g)
        }
    }
}

fn distance(a: (u8, u8, u8), b: (u8, u8, u8)) -> u32 {
    // Weighted for how the eye sees red, green and blue.
    let d = |x: u8, y: u8| u32::from(x.abs_diff(y)).pow(2);
    2 * d(a.0, b.0) + 4 * d(a.1, b.1) + 3 * d(a.2, b.2)
}

/// The nearest colour of `depth`'s palette to `c`.
pub fn reduce(c: Color, depth: Depth) -> Color {
    let Color::Rgb(r, g, b) = c else { return c };
    let range = match depth {
        Depth::True => return c,
        Depth::Ansi256 => 16..=255u8,
        Depth::Ansi16 => 0..=15u8,
    };
    let best = range
        .min_by_key(|i| distance((r, g, b), rgb_of_index(*i)))
        .unwrap_or(0);
    if depth == Depth::Ansi16 {
        const NAMED: [Color; 16] = [
            Color::Black,
            Color::Red,
            Color::Green,
            Color::Yellow,
            Color::Blue,
            Color::Magenta,
            Color::Cyan,
            Color::Gray,
            Color::DarkGray,
            Color::LightRed,
            Color::LightGreen,
            Color::LightYellow,
            Color::LightBlue,
            Color::LightMagenta,
            Color::LightCyan,
            Color::White,
        ];
        NAMED[usize::from(best)]
    } else {
        Color::Indexed(best)
    }
}

/// Rewrites every colour of `buf` into `depth`'s palette. The 16-colour
/// palette cannot tell the greys of the grounds apart: those go to the
/// terminal's own ground, and the selected row is reversed instead.
pub fn reduce_buffer(buf: &mut Buffer, depth: Depth) {
    if depth == Depth::True {
        return;
    }
    let mut cache: Vec<(Color, Color)> = Vec::with_capacity(32);
    let mut map = |c: Color| {
        if let Some((_, m)) = cache.iter().find(|(k, _)| *k == c) {
            return *m;
        }
        let m = reduce(c, depth);
        cache.push((c, m));
        m
    };
    for cell in &mut buf.content {
        if depth == Depth::Ansi16
            && matches!(cell.bg, c if c == BG || c == SIDEBAR || c == STRIPE || c == BAR)
        {
            cell.bg = Color::Reset;
        } else if depth == Depth::Ansi16 && matches!(cell.bg, c if c == SELECTED || c == ACCENT) {
            cell.bg = Color::Reset;
            cell.modifier |= Modifier::REVERSED;
        } else {
            cell.bg = map(cell.bg);
        }
        if depth == Depth::Ansi16 && matches!(cell.fg, c if c == FG || c == ACCENT) {
            cell.fg = Color::Reset;
        } else {
            cell.fg = map(cell.fg);
        }
    }
}

/// Ends a frame: without colour if `NO_COLOR` is set, else in the theme,
/// in as many colours as the terminal shows.
pub fn finish(f: &mut Frame) {
    if no_color() {
        uncolour(f.buffer_mut());
        return;
    }
    if theme() == Theme::Light {
        lighten(f.buffer_mut());
    }
    reduce_buffer(f.buffer_mut(), depth());
}

/// Normal text on the painted ground.
pub fn base() -> Style {
    Style::new().fg(FG).bg(BG)
}

/// Paints `area` with the ground, wiping what was drawn there: the whole
/// screen before a frame, and each dialog before its text.
pub fn paint(f: &mut Frame, area: Rect) {
    f.render_widget(Clear, area);
    f.render_widget(Block::new().style(base()), area);
}

/// The highlighted choice in a palette, picker or form: neutral accent.
pub fn chosen() -> Style {
    Style::new()
        .fg(ON_ACCENT)
        .bg(ACCENT)
        .add_modifier(Modifier::BOLD)
}

/// The selected row of a table or list: the panel's grey row.
pub fn selected() -> Style {
    Style::new()
        .fg(FG)
        .bg(SELECTED)
        .add_modifier(Modifier::BOLD)
}

/// The selected sidebar entry and the wizard's current step.
pub fn nav_selected() -> Style {
    Style::new()
        .fg(Color::Rgb(0xff, 0xff, 0xff))
        .bg(NAV_ON)
        .add_modifier(Modifier::BOLD)
}

/// The border of what has the focus (dialogs, forms): the brand ring.
pub fn focus() -> Style {
    Style::new().fg(BRAND)
}

/// Columns and rows of the mark.
pub const MARK_SIZE: (u16, u16) = (10, 4);

/// The logo mark as terminal lines.
pub fn mark() -> Vec<Line<'static>> {
    let colour = |c: u8| {
        art::MARK_PALETTE
            .iter()
            .find(|(k, _)| *k == c)
            .map(|(_, (r, g, b))| Color::Rgb(*r, *g, *b))
    };
    // Two pixel rows per terminal row: `▀` paints the upper pixel in the
    // foreground and the lower one in the background.
    art::MARK
        .chunks(2)
        .map(|pair| {
            let (top, bottom) = (pair[0].as_bytes(), pair[1].as_bytes());
            let spans: Vec<Span<'static>> = (0..top.len())
                .map(|x| match (colour(top[x]), colour(bottom[x])) {
                    (None, None) => Span::raw(" "),
                    (Some(t), None) => Span::styled("▀", Style::new().fg(t)),
                    (None, Some(b)) => Span::styled("▄", Style::new().fg(b)),
                    (Some(t), Some(b)) if t == b => Span::styled("█", Style::new().fg(t)),
                    (Some(t), Some(b)) => Span::styled("▀", Style::new().fg(t).bg(b)),
                })
                .collect();
            Line::from(spans)
        })
        .collect()
}

/// The mark with the product's name beside it: `Ployrix` on the second
/// row, `product` on the third and `note` (if any) on the fourth.
pub fn logo(product: &str, note: Option<&str>) -> Vec<Line<'static>> {
    let mut lines = mark();
    let beside = [
        None,
        Some(Span::styled(
            " Ployrix",
            Style::new().add_modifier(Modifier::BOLD),
        )),
        Some(Span::styled(format!(" {product}"), Style::new().fg(MUTED))),
        note.map(|n| Span::styled(format!(" {n}"), Style::new().fg(FAINT))),
    ];
    for (line, extra) in lines.iter_mut().zip(beside) {
        if let Some(span) = extra {
            line.spans.push(span);
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colour_depth_follows_the_terminal() {
        assert_eq!(
            Depth::detect(None, Some("truecolor"), Some("xterm-256color")),
            Depth::True
        );
        assert_eq!(
            Depth::detect(None, None, Some("xterm-256color")),
            Depth::Ansi256
        );
        assert_eq!(Depth::detect(None, None, Some("screen")), Depth::Ansi16);
        assert_eq!(Depth::detect(None, None, Some("linux")), Depth::Ansi16);
        assert_eq!(Depth::detect(None, None, None), Depth::Ansi16);
        assert_eq!(
            Depth::detect(Some("256"), Some("truecolor"), None),
            Depth::Ansi256
        );
        assert_eq!(Depth::detect(None, None, Some("xterm-kitty")), Depth::True);
    }

    #[test]
    fn reduced_colours_stay_close_and_distinct() {
        // The brand orange stays orange, the states stay apart.
        assert!(matches!(
            reduce(BRAND, Depth::Ansi256),
            Color::Indexed(166 | 202 | 208)
        ));
        let states: Vec<Color> = [OK, WARN, BAD]
            .iter()
            .map(|c| reduce(*c, Depth::Ansi256))
            .collect();
        assert!(states[0] != states[1] && states[1] != states[2] && states[0] != states[2]);
        let basic: Vec<Color> = [OK, WARN, BAD]
            .iter()
            .map(|c| reduce(*c, Depth::Ansi16))
            .collect();
        assert_eq!(basic, vec![Color::Green, Color::Yellow, Color::LightRed]);
        assert_eq!(reduce(Color::Reset, Depth::Ansi16), Color::Reset);
    }

    #[test]
    fn sixteen_colours_use_the_terminal_ground_and_reverse_the_selection() {
        let mut b = Buffer::empty(Rect::new(0, 0, 2, 1));
        b.content[0].set_bg(BG).set_fg(FG);
        b.content[1].set_bg(SELECTED).set_fg(FG);
        reduce_buffer(&mut b, Depth::Ansi16);
        assert_eq!(
            (b.content[0].bg, b.content[0].fg),
            (Color::Reset, Color::Reset)
        );
        assert!(b.content[1].modifier.contains(Modifier::REVERSED));
    }

    fn luminance(c: Color) -> f64 {
        let Color::Rgb(r, g, b) = c else {
            panic!("{c:?} is not an RGB colour")
        };
        let lin = |v: u8| {
            let x = f64::from(v) / 255.0;
            if x <= 0.040_45 {
                x / 12.92
            } else {
                ((x + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
    }

    /// The WCAG 2 contrast ratio of two colours.
    fn contrast(a: Color, b: Color) -> f64 {
        let (x, y) = (luminance(a), luminance(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    #[test]
    fn text_meets_wcag_aa_on_the_ground_and_the_selected_row() {
        for (name, c) in [
            ("FG", FG),
            ("MUTED", MUTED),
            ("FAINT", FAINT),
            ("BRAND_INK", BRAND_INK),
            ("OK", OK),
            ("WARN", WARN),
            ("BAD", BAD),
            ("BUSY", BUSY),
        ] {
            let r = contrast(c, BG);
            assert!(r >= 4.5, "{name} on BG is {r:.2}:1");
        }
        // Table cells keep their tone on the selected row.
        for (name, c) in [
            ("FG", FG),
            ("MUTED", MUTED),
            ("OK", OK),
            ("WARN", WARN),
            ("BAD", BAD),
            ("BUSY", BUSY),
        ] {
            let r = contrast(c, SELECTED);
            assert!(r >= 4.5, "{name} on SELECTED is {r:.2}:1");
        }
        // The sidebar, the header row and the striped rows.
        for ground in [SIDEBAR, STRIPE] {
            for (name, c) in [
                ("FG", FG),
                ("MUTED", MUTED),
                ("FAINT", FAINT),
                ("OK", OK),
                ("WARN", WARN),
                ("BAD", BAD),
                ("BUSY", BUSY),
            ] {
                let r = contrast(c, ground);
                assert!(r >= 4.5, "{name} on {ground:?} is {r:.2}:1");
            }
        }
        assert!(contrast(Color::Rgb(0xff, 0xff, 0xff), NAV_ON) >= 4.5);
        assert!(contrast(FG, BAR) >= 4.5);
        assert!(contrast(ON_ACCENT, ACCENT) >= 4.5);
        // Borders and the logo are not text: 3:1 (WCAG non-text contrast).
        assert!(contrast(BRAND, BG) >= 3.0);
        assert!(contrast(FAINT, BG) > 1.0 && contrast(MUTED, BG) > contrast(FAINT, BG));
    }

    #[test]
    fn the_light_theme_meets_wcag_aa_too() {
        let l = |c: Color| {
            LIGHT
                .iter()
                .find(|(d, _)| *d == c)
                .map(|(_, x)| *x)
                .unwrap()
        };
        for ground in [BG, SIDEBAR, STRIPE, SELECTED] {
            for (name, c) in [
                ("FG", FG),
                ("MUTED", MUTED),
                ("FAINT", FAINT),
                ("BRAND_INK", BRAND_INK),
                ("OK", OK),
                ("WARN", WARN),
                ("BAD", BAD),
                ("BUSY", BUSY),
            ] {
                let r = contrast(l(c), l(ground));
                assert!(r >= 4.5, "light {name} on {ground:?} is {r:.2}:1");
            }
        }
        assert!(contrast(l(FG), l(BAR)) >= 4.5);
        // The chosen item: FG as ground, ON_ACCENT as text.
        assert!(contrast(l(ON_ACCENT), l(ACCENT)) >= 4.5);
        assert!(contrast(BRAND, l(BG)) >= 3.0);
        // Each dark colour has one light one.
        for (i, (d, _)) in LIGHT.iter().enumerate() {
            assert!(!LIGHT[i + 1..].iter().any(|(x, _)| x == d), "{d:?} twice");
        }
    }

    #[test]
    fn without_colour_the_meaning_stays_in_reverse_bold_underline_and_dim() {
        let mut b = Buffer::empty(Rect::new(0, 0, 4, 1));
        b[(0, 0)].set_fg(FG).set_bg(SELECTED);
        b[(1, 0)].set_fg(BAD).set_bg(BG);
        b[(2, 0)].set_fg(WARN).set_bg(BG);
        b[(3, 0)].set_fg(MUTED).set_bg(SIDEBAR);
        uncolour(&mut b);
        for c in &b.content {
            assert_eq!((c.fg, c.bg), (Color::Reset, Color::Reset));
        }
        assert!(b[(0, 0)].modifier.contains(Modifier::REVERSED));
        assert!(b[(1, 0)].modifier.contains(Modifier::BOLD));
        assert!(b[(2, 0)].modifier.contains(Modifier::UNDERLINED));
        assert!(b[(3, 0)].modifier.contains(Modifier::DIM));
    }

    /// What a terminal is sent with `NO_COLOR`. The variable is read once, so
    /// this runs again in a process that has it.
    #[test]
    fn a_qr_code_stays_black_and_white_without_colour() {
        use ratatui::backend::CrosstermBackend;
        use ratatui::{Terminal, TerminalOptions, Viewport};
        const NAME: &str = "brand::tests::a_qr_code_stays_black_and_white_without_colour";
        if !no_color() {
            let mut again = std::process::Command::new(std::env::current_exe().unwrap());
            again.args(["--exact", NAME]).env("NO_COLOR", "1");
            let said = again.output().unwrap();
            let text =
                String::from_utf8_lossy(&said.stdout) + String::from_utf8_lossy(&said.stderr);
            assert!(said.status.success() && text.contains("1 passed"), "{text}");
            return;
        }
        detect_depth();
        let mut sent = Vec::new();
        let area = Rect::new(0, 0, 3, 1);
        let viewport = Viewport::Fixed(area);
        let backend = CrosstermBackend::new(&mut sent);
        let mut t = Terminal::with_options(backend, TerminalOptions { viewport }).unwrap();
        t.draw(|f| {
            paint(f, area);
            let line = vec![Span::styled("a", Style::new().fg(BAD)), Span::raw(" ")];
            f.render_widget(Line::from(line), area);
            f.render_widget(Line::styled("█", QR), Rect { x: 2, ..area });
            finish(f);
        })
        .unwrap();
        drop(t);
        let sent = String::from_utf8(sent).unwrap();
        assert!(sent.contains("38;5;231;48;5;16m█"), "{sent:?}");
        assert!(
            !sent.contains("38;2;") && !sent.contains("48;2;"),
            "{sent:?}"
        );
    }

    #[test]
    fn lighten_swaps_grounds_and_text_and_keeps_other_colours() {
        let mut b = Buffer::empty(Rect::new(0, 0, 3, 1));
        b[(0, 0)].set_fg(FG).set_bg(BG);
        b[(1, 0)].set_fg(OK).set_bg(SELECTED);
        b[(2, 0)]
            .set_fg(Color::Rgb(0xff, 0xff, 0xff))
            .set_bg(NAV_ON);
        lighten(&mut b);
        assert_eq!(b[(0, 0)].fg, Color::Rgb(0x18, 0x18, 0x1b));
        assert_eq!(b[(0, 0)].bg, Color::Rgb(0xff, 0xff, 0xff));
        assert_eq!(b[(1, 0)].bg, Color::Rgb(0xe8, 0xe8, 0xeb));
        // The orange entry is the same in both themes.
        assert_eq!(b[(2, 0)].bg, NAV_ON);
        assert_eq!(Theme::parse(Some("Light")), Theme::Light);
        assert_eq!(Theme::parse(Some("dark")), Theme::Dark);
        assert_eq!(Theme::parse(None), Theme::Dark);
    }

    #[test]
    fn the_mark_is_rectangular_and_uses_its_palette() {
        assert_eq!(art::MARK.len(), usize::from(MARK_SIZE.1) * 2);
        for r in art::MARK {
            assert_eq!(r.len(), usize::from(MARK_SIZE.0), "{r}");
            assert!(
                r.bytes()
                    .all(|c| c == b'.' || art::MARK_PALETTE.iter().any(|(k, _)| *k == c)),
                "{r}"
            );
        }
    }

    #[test]
    fn the_mark_renders_at_its_stated_size_in_brand_colours() {
        let lines = mark();
        assert_eq!(lines.len(), usize::from(MARK_SIZE.1));
        for l in &lines {
            let w: usize = l.spans.iter().map(|s| s.content.chars().count()).sum();
            assert_eq!(w, usize::from(MARK_SIZE.0));
        }
        // The band is the brand orange.
        assert!(
            lines
                .iter()
                .flat_map(|l| l.spans.iter())
                .any(|s| s.style.fg == Some(BRAND) || s.style.bg == Some(BRAND))
        );
    }
}
