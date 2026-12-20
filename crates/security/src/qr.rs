//! QR codes as SVG path data, for scanning setup links into an authenticator app.

use qrcodegen::{QrCode, QrCodeEcc};

/// Quiet zone around the code, in modules (the standard asks for 4).
const BORDER: i32 = 4;

/// `(side, path)`: the code's side length including the quiet zone, and an
/// SVG path drawing one unit square per dark module, for
/// `<svg viewBox="0 0 side side"><path d=path/></svg>`.
pub fn svg_path(text: &str) -> Option<(i32, String)> {
    let qr = QrCode::encode_text(text, QrCodeEcc::Medium).ok()?;
    let n = qr.size();
    let mut d = String::new();
    for y in 0..n {
        for x in 0..n {
            if qr.get_module(x, y) {
                d.push_str(&format!("M{} {}h1v1h-1z", x + BORDER, y + BORDER));
            }
        }
    }
    Some((n + 2 * BORDER, d))
}

#[cfg(test)]
mod tests {
    #[test]
    fn encodes_setup_links() {
        let (side, d) =
            super::svg_path("otpauth://totp/Ployrix:a%40example.com?secret=GEZDGNBV").unwrap();
        assert!(side >= 21 + 8);
        assert!(d.starts_with("M4 4h1v1h-1z"), "finder pattern corner");
    }
}
