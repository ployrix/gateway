//! The commands that the pages show in their tables. (Those in code blocks
//! are lines of a guide, with files that the reader made before.)

use super::*;

/// The commands of a page's table cells, as words.
fn in_tables(page: &str) -> Vec<Vec<&str>> {
    (page.lines().filter(|l| l.starts_with('|')))
        .flat_map(|row| row.split('|'))
        .filter_map(|cell| cell.trim().strip_prefix('`')?.strip_suffix('`'))
        .filter_map(|command| command.strip_prefix("ployrix-gateway "))
        .map(|command| command.split_whitespace().collect())
        .collect()
}

/// An example is copied before the options are read about, so nothing it
/// needs may be left out.
#[test]
fn the_examples_of_the_command_line_page_are_complete() {
    let pages = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../website/src/content/docs");
    let [english, turkish] = ["manage/cli.md", "tr/manage/cli.md"]
        .map(|page| std::fs::read_to_string(pages.join(page)).expect("page"));
    let commands = in_tables(&english);
    assert_eq!(commands, in_tables(&turkish), "the same in both languages");
    assert!(commands.len() > 15, "{commands:?}");
    for words in commands {
        let ran = cli_output(
            std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
                .args(&words)
                .env("PLOYRIX_GATEWAY_URL", "http://127.0.0.1:9")
                .env("PLOYRIX_GATEWAY_TOKEN", "none")
                .env_remove("PLOYRIX_GATEWAY_TOKEN_FILE"),
        );
        let said = String::from_utf8_lossy(&ran.stderr);
        assert_ne!(ran.status.code(), Some(2), "{}: {said}", words.join(" "));
    }
}

/// The running configuration holds password hashes. A file that the shell
/// makes can be read by every account of the server; `--output` makes one for
/// its owner alone.
#[test]
fn no_page_puts_the_running_configuration_where_everybody_reads_it() {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../");
    let mut folders = vec![docs.join("website/src/content/docs"), docs.join("docs")];
    let mut exports = 0;
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("folder") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                folders.push(path);
            } else if let Ok(page) = std::fs::read_to_string(&path) {
                exports += page.matches("config export --output").count();
                assert!(!page.contains("config export >"), "{}", path.display());
            }
        }
    }
    assert!(exports > 20, "{exports}");
}
