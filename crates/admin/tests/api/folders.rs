//! A site's folder is looked at when the site is planned: from one that is
//! not there, or cannot be read, or has PHP in it, visitors only get pages
//! that are not there.

use super::cli_e2e::token;
use super::traffic_e2e::cli;
use super::*;
use std::os::unix::fs::PermissionsExt as _;

fn folder(dir: &Path, name: &str, files: &[&str]) -> PathBuf {
    let p = dir.join(name);
    std::fs::create_dir_all(&p).expect("folder");
    for f in files {
        std::fs::write(p.join(f), "x").expect("file");
    }
    p
}

/// What `plan` says of `root`, wherever it says it. (Not that it is a folder of
/// the container that these tests may run in.)
fn said_of(root: &Path, plan: &Value) -> Vec<String> {
    let root = root.display().to_string();
    (plan["warnings"].as_array().into_iter().flatten())
        .chain(plan["notes"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .filter(|said| said.contains(&root) && !said.contains("the files in"))
        .filter(|said| !said.contains("in the gateway's own container"))
        .map(str::to_owned)
        .collect()
}

#[actix_web::test]
async fn a_plan_says_what_is_wrong_with_the_folder_of_its_site() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("site-folders");
    let site = folder(&dir, "site", &["index.html"]);
    let php = folder(&dir, "php", &["index.php"]);
    let empty = folder(&dir, "empty", &[]);
    let gone = dir.join("sitee");
    let mut cases = vec![
        (site.clone(), None),
        (gone.clone(), Some("there is no folder")),
        (empty.clone(), Some("no index.html")),
        (site.join("index.html"), Some("not a folder")),
        (php.clone(), Some("PHP is not run")),
    ];
    let closed = folder(&dir, "closed", &["index.html"]);
    let shut = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("mode");
    };
    shut(&closed, 0o000);
    // (Root can read it all the same.)
    if std::fs::read_dir(&closed).is_err() {
        cases.push((closed.clone(), Some("Permission denied")));
    }
    for (root, says) in &cases {
        let ask = json!({"domain": "shop.test", "https": false, "canonical": "none",
                         "target": root});
        let (s, plan) = b.post("/api/v1/domains/plan", ask).await;
        assert_eq!(s, StatusCode::OK, "{plan}");
        assert_eq!(plan["valid"], true, "{plan}");
        let said = said_of(root, &plan);
        match says {
            None => assert!(said.is_empty(), "{said:?}"),
            Some(says) => {
                assert_eq!(said.len(), 1, "{says}: {said:?} in {plan}");
                assert!(said[0].contains(says), "{says}: {}", said[0]);
                assert!(plan["warnings"].to_string().contains(says), "{plan}");
            }
        }
        if *root == php {
            let command = format!(
                "`ployrix-gateway app setup domain-shop-test wordpress --root {} --fpm unix:",
                root.display()
            );
            assert!(said[0].contains(&command), "{command}: {}", said[0]);
        }
    }

    // The same for an application's folder.
    for (root, app, says) in [
        (&site, "static", None),
        (&php, "wordpress", None),
        (&site, "wordpress", None),
        (&gone, "wordpress", Some("there is no folder")),
        (&empty, "laravel", Some("neither index.php nor index.html")),
        (&php, "spa", Some("PHP is not run")),
    ] {
        let mut ask = json!({"route": "r", "app": app, "root": root});
        if !["spa", "static"].contains(&app) {
            ask["fpm"] = json!("127.0.0.1:9000");
        }
        let (s, plan) = b.post("/api/v1/presets/plan", ask).await;
        assert_eq!(s, StatusCode::OK, "{plan}");
        let said = said_of(root, &plan);
        match says {
            None => assert!(said.is_empty(), "{app}: {said:?}"),
            Some(says) => assert!(
                said.len() == 1 && said[0].contains(says),
                "{app}: {says}: {said:?} in {plan}"
            ),
        }
    }

    // Who may not serve files from a place does not hear what is there.
    let (s, plan) = b
        .post(
            "/api/v1/presets/plan",
            json!({"route": "r", "app": "static", "root": "/etc/no-such-folder"}),
        )
        .await;
    assert!(
        s != StatusCode::OK || said_of(Path::new("/etc/no-such-folder"), &plan).is_empty(),
        "{plan}"
    );
    shut(&closed, 0o755);
}

#[actix_web::test]
async fn a_site_from_a_folder_that_is_not_there_is_no_site_to_visit() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("site-gone");
    let gone = dir.join("sitee");
    let root = gone.to_str().expect("path");
    let t = token(&mut b, &dir, "all", &["read", "config_write", "settings"]).await;
    let add = ["domain", "add", "shop.test", "--no-https", "--target", root];
    let (code, out) = cli(&env, &t, &add).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains(&format!("there is no folder {root}")) && out.contains("applied"),
        "{out}"
    );
    assert!(!out.contains("can be visited"), "{out}");
    assert!(out.contains("what may keep visitors away:"), "{out}");

    let problem = |out: &str| {
        let line = out
            .lines()
            .find(|l| l.starts_with("PROBLEM") && l.contains(root));
        line.map(str::to_owned)
    };
    let (code, out) = cli(&env, &t, &["status"]).await;
    assert_eq!(code, Some(0), "{out}");
    let line = problem(&out).unwrap_or_else(|| panic!("no word of the folder: {out}"));
    assert!(
        line.contains("domain-shop-test") && line.contains("No such file"),
        "{line}"
    );
    // Once it is there, so is the site. (That it is not is known for a
    // moment.)
    folder(&dir, "sitee", &["index.html"]);
    let mut left = 50;
    while let Some(line) = problem(&cli(&env, &t, &["status"]).await.1) {
        left -= 1;
        assert!(left > 0, "{line}");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}
