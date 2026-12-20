//! Embeds the built panel (`apps/gateway-admin/dist`) when it exists; the
//! binary then serves it. Without it the API works and `/` says so.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk(&p, out);
        } else {
            out.push(p);
        }
    }
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let dist = manifest.join("../../apps/gateway-admin/dist");
    println!("cargo:rerun-if-changed={}", dist.display());
    let mut files = Vec::new();
    if dist.join("index.html").is_file() {
        walk(&dist, &mut files);
    }
    files.sort();
    let mut code = String::new();
    if files.is_empty() {
        code.push_str(
            "pub fn embedded() -> Option<&'static [(&'static str, &'static [u8])]> { None }\n",
        );
    } else {
        code.push_str("static ASSETS: &[(&str, &[u8])] = &[\n");
        for f in &files {
            println!("cargo:rerun-if-changed={}", f.display());
            let rel = f
                .strip_prefix(&dist)
                .expect("inside dist")
                .to_string_lossy()
                .replace('\\', "/");
            let _ = writeln!(
                code,
                "    ({rel:?}, include_bytes!({:?})),",
                f.display().to_string()
            );
        }
        code.push_str("];\npub fn embedded() -> Option<&'static [(&'static str, &'static [u8])]> { Some(ASSETS) }\n");
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets it")).join("panel.rs");
    std::fs::write(out, code).expect("write panel.rs");
}
