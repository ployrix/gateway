//! What the panel may ask the host for and take from an upload: a catalog
//! token goes only to the catalog root installed it for, and an uploaded
//! archive is bounded by what it unpacks to, whatever its entries are named.

use ployrix_gateway_admin::host::{Catalog, Sources};
use ployrix_gateway_admin::sites::{self, MAX_UNPACKED, Sites};
use std::path::PathBuf;

fn tmp(tag: &str) -> PathBuf {
    let mut r = [0u8; 6];
    getrandom::fill(&mut r).expect("random");
    let p = std::env::temp_dir().join(format!("pgw-host-{tag}-{}", hex::encode(r)));
    std::fs::create_dir_all(&p).expect("tmp");
    std::fs::canonicalize(&p).expect("canonical")
}

// ------------------------------------------------- catalog tokens

/// (An `https://` address without its CA is refused whoever asks.)
const CA: &str = "/etc/ployrix-gateway/sources/ca.pem";

fn consul(url: &str, token: Option<&str>) -> Sources {
    Sources::Consul(Catalog {
        url: url.into(),
        token_file: token.map(str::to_owned),
        tls_ca: Some(CA.into()),
    })
}

/// Root installed a Consul catalog with an ACL token file the panel
/// account cannot read (in `/etc/ployrix-gateway/sources/`). A panel
/// request that keeps that same token file but points the URL at a host
/// the requester chooses is refused: otherwise the gateway would read the
/// token and send it as `X-Consul-Token` to that host.
#[test]
fn the_panel_cannot_redirect_a_catalog_token_to_another_host() {
    let token = "/etc/ployrix-gateway/sources/consul.token";
    let installed = consul("https://consul.internal:8501", Some(token));
    let redirected = consul("https://attacker.example:8501", Some(token));
    let r = redirected.check_from_panel(&installed);
    assert!(
        r.is_err(),
        "the panel changed the Consul URL from consul.internal to attacker.example while keeping \
         the root-placed token file {token}: the gateway would send that ACL token to the \
         other host (check_from_panel returned {r:?})"
    );
}

/// The same token file is not carried from Consul to Nomad (the gateway
/// would send it under another header to a chosen host).
#[test]
fn the_panel_cannot_move_a_catalog_token_between_catalog_kinds() {
    let token = "/etc/ployrix-gateway/sources/consul.token";
    let installed = consul("https://consul.internal:8501", Some(token));
    let switched = Sources::Nomad(Catalog {
        url: "https://attacker.example:4646".into(),
        token_file: Some(token.into()),
        tls_ca: Some(CA.into()),
    });
    let r = switched.check_from_panel(&installed);
    assert!(
        r.is_err(),
        "the panel switched Consul to Nomad, kept the root-placed token file and chose the URL: \
         the token leaves to attacker.example (check_from_panel returned {r:?})"
    );
}

/// Keeping the URL and the token file root installed is allowed, so the
/// panel can still send the installed catalog back unchanged.
#[test]
fn the_panel_may_keep_the_installed_catalog_and_its_token() {
    let token = "/etc/ployrix-gateway/sources/consul.token";
    let installed = consul("https://consul.internal:8501", Some(token));
    let same = consul("https://consul.internal:8501", Some(token));
    assert!(same.check_from_panel(&installed).is_ok());
}

// ------------------------------------------------ uploaded archives

/// A stored-entry zip whose central directory lists `count` copies of one
/// name, each pointing at the same local header at `offset` with a payload
/// of `size` bytes. Small on disk; expands to `count * size` if unbounded.
fn overlapping_zip(name: &str, payload: &[u8], count: u16) -> Vec<u8> {
    let mut crc = flate2::Crc::new();
    crc.update(payload);
    let crc = crc.sum();
    let mut out = Vec::new();
    // One local file header followed by the payload, at offset 0.
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(payload);
    let mut cd = Vec::new();
    for _ in 0..count {
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // offset 0, shared
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

async fn upload(bytes: &[u8]) -> Result<(), sites::SiteError> {
    let dir = tmp("upload");
    let sites = Sites::open(&dir).expect("sites");
    let f = dir.join("upload.bin");
    std::fs::write(&f, bytes).expect("write");
    let r = sites.upload("app", &f, "alice").await.map(drop);
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// Hidden entries (dot names) are read and left out, and count against
/// `MAX_UNPACKED` like any other. A tiny zip of many hidden entries that
/// share one data stream declares far more than the budget; it is refused
/// with the size error, not inflated. Bounded: payload 64 KiB, 19999
/// entries, so the zip is well under 2 MiB.
#[tokio::test]
async fn hidden_archive_entries_count_against_the_unpacked_budget() {
    // 19999 hidden copies of a 64 KiB payload => ~1.3 GiB inflated, past
    // the 1 GiB MAX_UNPACKED, from a zip of a few MiB on disk.
    let payload = vec![b'x'; 64 * 1024];
    let zip = overlapping_zip(".x", &payload, 19_999);
    assert!(
        zip.len() < 2 << 20,
        "the test zip must stay small on disk: {} bytes",
        zip.len()
    );
    let declared = 19_999u64 * payload.len() as u64;
    assert!(
        declared > MAX_UNPACKED,
        "the archive must declare over the budget"
    );

    let r = upload(&zip).await;
    assert!(
        matches!(&r, Err(sites::SiteError::Bad(m)) if m.contains("larger")),
        "an archive of hidden entries declaring {declared} bytes ({} MiB, over the {} MiB \
         budget) was not refused with the size error: {r:?}",
        declared >> 20,
        MAX_UNPACKED >> 20
    );
}

/// Two served (non-hidden) entries with one name that share one local
/// header: a malformed archive, refused rather than unpacked.
#[tokio::test]
async fn served_entries_sharing_one_name_and_payload_are_refused() {
    // Two served copies named a/f; the second reuses the first's data.
    let payload = vec![b'y'; 1024];
    let zip = overlapping_zip("a/f", &payload, 2);
    let r = upload(&zip).await;
    assert!(
        r.is_err(),
        "an archive with two entries sharing one data range was accepted: {r:?}"
    );
}

/// One honest stored-entry zip (distinct offsets), as a browser would make.
fn plain_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for (name, data) in entries {
        let mut crc = flate2::Crc::new();
        crc.update(data);
        let crc = crc.sum();
        let offset = out.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&offset.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// An honest archive within the budget is accepted, so the refusals above
/// are not just "everything fails".
#[tokio::test]
async fn an_honest_small_archive_is_accepted() {
    let zip = plain_zip(&[("index.html", b"<h1>hi</h1>")]);
    assert!(upload(&zip).await.is_ok());
}
