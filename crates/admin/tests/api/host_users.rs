//! `ployrix-gateway-admin user disable|enable|remove`, run as the real
//! binary on a data directory: the panel's last-owner guards, the terminal
//! account left alone, sessions and tokens ended, audit as `local-cli`.

use super::*;
use ployrix_gateway_admin::accounts::TERMINAL_ACCOUNT;
use ployrix_gateway_admin::rbac::{Permission, Role};

/// Runs `user <args..> --data-dir <dir>` with standard input closed (not a
/// terminal): exit code, stdout and stderr together.
async fn user(dir: &Path, args: &[&str]) -> (Option<i32>, String) {
    let dir = dir.to_path_buf();
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let o = tokio::task::spawn_blocking(move || {
        crate::cli_output(
            std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
                .arg("user")
                .args(&args)
                .arg("--data-dir")
                .arg(&dir),
        )
    })
    .await
    .expect("join");
    (
        o.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

async fn audited(dir: &Path, action: &str, target: &str) -> i64 {
    let store = Store::open(dir).await.expect("store");
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit WHERE actor = 'local-cli' AND action = ? AND target = ?",
    )
    .bind(action)
    .bind(target)
    .fetch_one(&store.pool)
    .await
    .expect("audit")
}

#[actix_web::test]
async fn host_commands_disable_enable_and_remove_accounts_behind_the_owner_guards() {
    let dir = tmpdir("host-users");
    let (a, token) = {
        let store = Store::open(&dir).await.expect("store");
        let a = store
            .create_user("a@example.com", "a long enough password 1", Role::Owner)
            .await
            .expect("a");
        store
            .create_user("b@example.com", "a long enough password 2", Role::Owner)
            .await
            .expect("b");
        store
            .create_user("v@example.com", "a long enough password 3", Role::Viewer)
            .await
            .expect("v");
        store.ensure_terminal_account().await.expect("terminal");
        store
            .session_create(a.id, true, "127.0.0.1", "test")
            .await
            .expect("session");
        let (token, _) = store
            .api_token_create(&a, "ci", &[Permission::Read], None)
            .await
            .expect("token");
        (a, token)
    };

    // Disable: the account's sessions end and its tokens stop working.
    let (code, out) = user(&dir, &["disable", "a@example.com"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("1 sessions ended, 1 API tokens revoked"),
        "{out}"
    );
    {
        let store = Store::open(&dir).await.expect("store");
        assert!(store.user(a.id).await.expect("q").expect("kept").disabled);
        assert!(store.sessions_of(a.id).await.expect("q").is_empty());
        assert!(store.api_token(&token).await.expect("q").is_none());
    }
    assert_eq!(audited(&dir, "user.disabled", "a@example.com").await, 1);

    // b is now the only enabled person's owner: the terminal account does
    // not count, so b is neither disabled nor removed.
    let (code, out) = user(&dir, &["disable", "b@example.com"]).await;
    assert_ne!(code, Some(0), "{out}");
    assert!(out.contains("last owner"), "{out}");
    let (code, out) = user(&dir, &["remove", "b@example.com", "--yes"]).await;
    assert_ne!(code, Some(0), "{out}");
    assert!(out.contains("last owner"), "{out}");
    {
        let store = Store::open(&dir).await.expect("store");
        let b = store
            .user_by_email("b@example.com")
            .await
            .expect("q")
            .expect("kept");
        assert!(!b.disabled);
    }
    assert_eq!(audited(&dir, "user.disabled", "b@example.com").await, 0);

    // The terminal account is never a target.
    for cmd in ["disable", "enable", "remove"] {
        let (code, out) = user(&dir, &[cmd, TERMINAL_ACCOUNT, "--yes"]).await;
        assert_ne!(code, Some(0), "{cmd}: {out}");
        assert!(out.contains("root's socket"), "{cmd}: {out}");
    }

    // Enable brings a back; with two owners again, one may be removed.
    let (code, out) = user(&dir, &["enable", "a@example.com"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(audited(&dir, "user.enabled", "a@example.com").await, 1);

    // Remove asks first: without a terminal and without --yes, nothing goes.
    let (code, out) = user(&dir, &["remove", "v@example.com"]).await;
    assert_ne!(code, Some(0), "{out}");
    assert!(out.contains("--yes"), "{out}");
    let (code, out) = user(&dir, &["remove", "v@example.com", "--yes"]).await;
    assert_eq!(code, Some(0), "{out}");
    let (code, out) = user(&dir, &["remove", "a@example.com", "--yes"]).await;
    assert_eq!(code, Some(0), "{out}");
    {
        let store = Store::open(&dir).await.expect("store");
        assert!(store.user(a.id).await.expect("q").is_none());
        assert!(
            store
                .user_by_email("v@example.com")
                .await
                .expect("q")
                .is_none()
        );
    }
    assert_eq!(audited(&dir, "user.deleted", "v@example.com").await, 1);
    assert_eq!(audited(&dir, "user.deleted", "a@example.com").await, 1);
    let (code, out) = user(&dir, &["remove", "nobody@example.com", "--yes"]).await;
    assert_ne!(code, Some(0), "{out}");
    assert!(out.contains("no account"), "{out}");
}
