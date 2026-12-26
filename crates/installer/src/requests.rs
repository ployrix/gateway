//! `apply-request`: root carries out the one request the admin panel left
//! in its host directory ([`ployrix_gateway_admin::host`]).
//!
//! The request file and staged release live in a directory the panel's
//! account controls, so everything read from there is untrusted: files are
//! opened without following links, must be regular and small enough, the
//! request is a closed set of typed actions, and a staged release is copied
//! into root's own directory while it is checked (signature with the
//! installation's release key, version newer than installed, every hash)
//! and installed from that copy only.

use std::io::Read;
use std::path::{Path, PathBuf};

use ployrix_gateway_admin::host::{self, Envelope, Request, Sources, Status};
use ployrix_gateway_admin::release;

use crate::apply::{self, Health, Tx};
use crate::plan;
use crate::sys::{Host, write_file};

// Open flags from libc: their values differ by architecture (on Linux
// arm64 O_NOFOLLOW is x86's O_LARGEFILE bit), so never written by hand.
#[cfg(unix)]
use libc::{O_DIRECTORY, O_NOFOLLOW, O_NONBLOCK};

/// The name under which an open descriptor can be used as a path
/// (`<fd_dir>/<fd>`; on Linux `fd_dir` is `/proc/self/fd`). An error when
/// there is no such name: the caller must not go on by the path the
/// descriptor was opened from, which may name something else by now.
#[cfg_attr(
    not(any(target_os = "linux", test)),
    expect(dead_code, reason = "used on Linux, where the installer installs")
)]
fn descriptor_path(fd_dir: &Path, fd: i32) -> Result<PathBuf, String> {
    let via = fd_dir.join(fd.to_string());
    match std::fs::symlink_metadata(&via) {
        Ok(_) => Ok(via),
        Err(e) => Err(format!(
            "{}: {e}; without it a directory of the panel's account cannot be held while it is used (is /proc mounted?), so the request is refused",
            via.display()
        )),
    }
}

/// A directory the panel user can change, opened once without following
/// a link: later names are resolved inside the directory that was
/// checked, even if the panel swaps the path for a link meanwhile (through
/// `/proc/self/fd`). Keep the `File` alive while the path is used.
///
/// On Linux, the only system the installer installs on, there is no other
/// way: without `/proc/self/fd` this fails and nothing under the directory
/// is read or removed.
fn pinned(p: &Path) -> Result<(std::fs::File, PathBuf), String> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(O_NOFOLLOW | O_DIRECTORY);
    }
    let f = o
        .open(p)
        .map_err(|e| format!("{}: {e} (it must be a directory, not a link)", p.display()))?;
    if !f
        .metadata()
        .map_err(|e| format!("{}: {e}", p.display()))?
        .is_dir()
    {
        return Err(format!("{} is not a directory", p.display()));
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let via = descriptor_path(Path::new("/proc/self/fd"), f.as_raw_fd())?;
        Ok((f, via))
    }
    // Development hosts (the test suite on macOS): no descriptor paths for
    // directories there, and no installation either.
    #[cfg(not(target_os = "linux"))]
    {
        let at = p.to_path_buf();
        Ok((f, at))
    }
}

/// Reads a regular file of at most `max` bytes without following a link
/// at its last component; `Ok(None)` if it is not there.
fn read_untrusted(p: &Path, max: u64) -> Result<Option<Vec<u8>>, String> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    let f = match o.open(p) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    let meta = f.metadata().map_err(|e| format!("{}: {e}", p.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", p.display()));
    }
    if meta.len() > max {
        return Err(format!("{} is larger than {max} bytes", p.display()));
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    f.take(max + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    if data.len() as u64 > max {
        return Err(format!("{} grew while it was read", p.display()));
    }
    Ok(Some(data))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn write_status(host: &Host, status: &Status) {
    let path = host.path(plan::HOST_STATUS);
    let Ok(text) = serde_json::to_vec_pretty(status) else {
        return;
    };
    if let Err(e) = write_file(&path, &text, 0o640) {
        eprintln!("{}: {e}", path.display());
        return;
    }
    if host.live {
        let _ = host.run(
            "chown",
            &[
                "--",
                &format!("root:{}", plan::USER_ADMIN),
                &path.to_string_lossy(),
            ],
        );
    }
}

/// Takes the pending request, if any: read, removed, checked.
fn take(host: &Host) -> Result<Option<Envelope>, String> {
    let dir = host.path(plan::HOST_DIR);
    if !dir.exists() {
        return Ok(None);
    }
    let (_held, dir) = pinned(&dir)?;
    let file = dir.join(host::REQUEST_FILE);
    let read = read_untrusted(&file, host::MAX_REQUEST);
    // Consumed whatever it is (a link, too large, not JSON): a bad request
    // is not retried, and the path unit does not fire again for it.
    let gone = match std::fs::symlink_metadata(&file) {
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(&file),
        Ok(_) => std::fs::remove_file(&file),
        Err(e) => Err(e),
    };
    match gone {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", file.display())),
    }
    let Some(bytes) = read? else {
        return Ok(None);
    };
    let env: Envelope =
        serde_json::from_slice(&bytes).map_err(|e| format!("the request is not valid: {e}"))?;
    env.check()?;
    Ok(Some(env))
}

/// Carries out the pending request and records the outcome for the panel.
/// `Ok(None)`: nothing was pending.
pub async fn apply_request<H: Health>(host: &Host, health: &H) -> Result<Option<String>, String> {
    let env = match take(host) {
        Ok(Some(e)) => e,
        Ok(None) => return Ok(None),
        Err(e) => {
            write_status(
                host,
                &Status::Done {
                    id: String::new(),
                    action: "unknown".into(),
                    ok: false,
                    message: e.clone(),
                    finished_at: now(),
                },
            );
            return Err(e);
        }
    };
    let action = env.request.name().to_owned();
    let mut step = |s: &str| {
        write_status(
            host,
            &Status::Running {
                id: env.id.clone(),
                action: action.clone(),
                step: s.into(),
                started_at: now(),
            },
        );
    };
    step("starting");
    let r = match apply::lock_installed(host, &format!("{action}, asked for in the admin panel")) {
        // It is not kept for later: the panel shows this, and asks again.
        Err(busy) => Err(busy),
        Ok(_one) => match &env.request {
            Request::Upgrade { version } => upgrade(host, version, health, &mut step).await,
            Request::Sources { sources } => {
                set_sources(host, sources, true, health, &mut step).await
            }
            Request::RestartGateway => restart_gateway(host, health)
                .await
                .map(|()| "the gateway was restarted and is healthy".to_owned()),
        },
    };
    write_status(
        host,
        &Status::Done {
            id: env.id.clone(),
            action: action.clone(),
            ok: r.is_ok(),
            message: match &r {
                Ok(m) | Err(m) => m.clone(),
            },
            finished_at: now(),
        },
    );
    r.map(|m| Some(format!("{action} for {}: {m}", env.requested_by)))
}

const GATEWAY_UNIT: &str = "ployrix-gateway.service";

async fn restart_gateway<H: Health>(host: &Host, health: &H) -> Result<(), String> {
    if !host.live {
        return Ok(());
    }
    apply::restart(host, GATEWAY_UNIT)?;
    health.gateway(&apply::gateway_api(host)?).await
}

/// A fresh, root-only work directory in the place of `work`.
pub(crate) fn fresh_dir(work: PathBuf) -> Result<PathBuf, String> {
    if std::fs::symlink_metadata(&work).is_ok() {
        std::fs::remove_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;
    }
    std::fs::create_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", work.display()))?;
    }
    Ok(work)
}

async fn upgrade<H: Health>(
    host: &Host,
    version: &str,
    health: &H,
    step: &mut (dyn FnMut(&str) + Send),
) -> Result<String, String> {
    let m = apply::read_manifest(host)?.ok_or("Ployrix Gateway is not installed")?;
    if !m.answers.mode.has_api() {
        return Err(
            "updates through the management API need a panel or terminal installation".into(),
        );
    }
    let source =
        m.answers.update.clone().ok_or(
            "this installation has no update source (release URL and key); upgrade by hand",
        )?;
    let public = release::parse_public(&source.public_key)?;
    if m.release_version_unknown {
        return Err("the installed release's version is unknown (the programs were replaced by hand from a folder that names none), so no release can be shown to be newer; install a release by hand once (`ployrix-gateway-installer upgrade`), then update from the panel again".into());
    }
    let installed = m
        .release_version
        .clone()
        .unwrap_or_else(|| m.installer_version.clone());
    step("checking the staged release");
    let (_host_dir, host_dir) = pinned(&host.path(plan::HOST_DIR))?;
    let (_staged, staging) = pinned(&host_dir.join(host::STAGING_DIR))?;
    let work = fresh_dir(host.path(plan::HOST_WORK))?;
    // Every file is read once from the staging area, written to root's
    // copy, and checked from those same bytes.
    let copy = |name: &str, max: usize| -> Result<Vec<u8>, String> {
        let data = read_untrusted(&staging.join(name), max as u64)?
            .ok_or_else(|| format!("{name} is not in the staged release"))?;
        write_file(&work.join(name), &data, 0o600).map_err(|e| format!("{name}: {e}"))?;
        Ok(data)
    };
    let manifest = release::verify_dir(&copy, &public, version, &installed)?;
    step(&format!("installing {}", manifest.version));
    let mut log = |s: &str| step(s);
    // Root's copy is checked again where it is installed from: signed by
    // the installation's key, every program as the manifest says, not older.
    let trust = apply::Trust {
        key: Some(public),
        ..apply::Trust::default()
    };
    let r = apply::upgrade_locked(host, &work, &trust, health, &mut log).await;
    let _ = std::fs::remove_dir_all(&work);
    let _ = std::fs::remove_dir_all(host_dir.join(host::STAGING_DIR));
    r.map(|notes| {
        let mut done = format!("{installed} → {} installed and healthy", manifest.version);
        for n in notes {
            done.push_str(&format!("; note: {n}"));
        }
        done
    })
}

/// Changes the gateway's route sources. `from_panel`: the panel asked
/// (through a request file), so [`Sources::check_from_panel`] applies and
/// [`apply_request`] has the lock; otherwise root ran the installer's
/// `sources` command.
pub async fn set_sources<H: Health>(
    host: &Host,
    sources: &Sources,
    from_panel: bool,
    health: &H,
    step: &mut (dyn FnMut(&str) + Send),
) -> Result<String, String> {
    sources.check()?;
    let _one = if from_panel {
        None
    } else {
        apply::lock_installed(host, "sources")?
    };
    let mut m = apply::read_manifest(host)?.ok_or("Ployrix Gateway is not installed")?;
    if from_panel {
        sources.check_from_panel(&m.answers.sources)?;
    }
    if sources.needs_docker_group() && host.live && !host.run("getent", &["group", "docker"]).ok {
        return Err("there is no docker group on this server (is Docker installed?)".into());
    }
    m.answers.sources = sources.clone();
    let problems = m.answers.problems();
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    if host.live {
        apply::goes_to_its_end(&mut *step);
    }
    step("rewriting the gateway's unit");
    let mut tx = Tx::new(host);
    let r = async {
        tx.write(
            plan::UNIT_GATEWAY,
            plan::gateway_unit(&m.answers).as_bytes(),
            0o644,
        )?;
        tx.daemon_reload()?;
        step("restarting the gateway");
        restart_gateway(host, health).await
    }
    .await;
    match r {
        Ok(()) => {
            for o in tx.owned() {
                m.files.retain(|f| f.path != o.path);
                m.files.push(o.clone());
            }
            let text = serde_json::to_vec_pretty(&m).map_err(|e| e.to_string())?;
            write_file(&host.path(plan::MANIFEST), &text, 0o644).map_err(|e| e.to_string())?;
            Ok("route sources changed; the gateway is healthy".into())
        }
        Err(e) => {
            let left = tx.rollback();
            let back = restart_gateway(host, health).await;
            Err(format!(
                "{e}\nThe previous unit was restored{}{}.",
                if left.is_empty() {
                    String::new()
                } else {
                    format!(" except: {}", left.join("; "))
                },
                match back {
                    Ok(()) => " and the gateway is healthy again".to_owned(),
                    Err(b) => format!("; the gateway is still not healthy: {b}"),
                }
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pgw-requests-{tag}-{}-{}",
            std::process::id(),
            &ployrix_security::random_token().expect("rng")[..8]
        ));
        std::fs::create_dir_all(&d).expect("tmp");
        d
    }

    #[test]
    fn a_descriptor_without_a_name_is_an_error_not_a_plain_path() {
        let d = tmp("fd");
        std::fs::write(d.join("7"), b"").expect("entry");
        assert_eq!(descriptor_path(&d, 7).expect("named"), d.join("7"));
        let e = descriptor_path(&d, 8).expect_err("no such entry");
        assert!(e.contains("refused") && e.contains("/8"), "{e}");
        // No descriptor directory at all (no /proc).
        let e = descriptor_path(&d.join("missing"), 7).expect_err("no directory");
        assert!(e.contains("/proc"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// On Linux the held directory is used through its descriptor: a path
    /// swapped for a link afterwards does not change what is read.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_held_directory_is_reached_through_its_descriptor() {
        let d = tmp("pin");
        let real = d.join("host");
        std::fs::create_dir(&real).expect("dir");
        std::fs::write(real.join("request.json"), b"genuine").expect("file");
        let (_held, via) = pinned(&real).expect("pinned");
        assert!(via.starts_with("/proc/self/fd"), "{}", via.display());
        let elsewhere = d.join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("dir");
        std::fs::write(elsewhere.join("request.json"), b"planted").expect("file");
        std::fs::rename(&real, d.join("moved")).expect("move");
        std::os::unix::fs::symlink(&elsewhere, &real).expect("link");
        assert_eq!(
            std::fs::read(via.join("request.json")).expect("read"),
            b"genuine"
        );
        // And a link in the directory's place is never opened.
        assert!(pinned(&real).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
