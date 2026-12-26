//! The advanced editor: a part of the configuration as pretty JSON in the
//! operator's `$VISUAL` / `$EDITOR` (`vi` without either). The terminal
//! leaves raw mode and the alternate screen while the editor runs and is
//! put back afterwards. The text goes to a file only the operator can read
//! (0600) in a private folder (0700) that is removed afterwards; values the
//! API redacts for readers are never written to it.

use ratatui::Terminal;
use ratatui::backend::Backend;
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroizing;

/// Set while an editor runs: an interrupt then belongs to the editor (vi
/// uses Ctrl-C), not to the management center.
pub static EDITING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Private folders that exist now, so a second SIGTERM or SIGHUP, which
/// ends the process without running destructors, can still remove them.
static OPEN: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// Removes every private folder still open (the exit path on a second
/// signal; `PrivateDir`'s drop does it otherwise).
pub fn remove_open_dirs() {
    let dirs = std::mem::take(&mut *OPEN.lock().unwrap_or_else(|e| e.into_inner()));
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// A private folder in the system's temporary folder, removed (with what
/// it holds) when dropped.
#[derive(Debug)]
pub struct PrivateDir(PathBuf);

impl PrivateDir {
    pub fn new() -> Result<Self, String> {
        let name = format!(
            "ployrix-manage-{}",
            ployrix_security::random_token().map_err(|e| e.to_string())?
        );
        let path = std::env::temp_dir().join(name);
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            b.mode(0o700);
        }
        // `create`, not `create_all`: a name that exists already (someone
        // else's folder) is an error, never reused.
        b.create(&path)
            .map_err(|e| format!("a private temporary folder: {e}"))?;
        OPEN.lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(path.clone());
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        OPEN.lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|p| *p != self.0);
    }
}

/// The editor's command: `$EDITOR` words as arguments (never a shell),
/// the file last, and without the variables that carry the gateway API
/// token: the editor (and its plugins) need no credential.
fn editor_process(program: &str, args: &[String], file: &Path) -> Command {
    use ployrix_gateway_admin::client::{TOKEN_ENV, TOKEN_FILE_ENV};
    let mut c = Command::new(program);
    c.args(args)
        .arg(file)
        .env_remove(TOKEN_ENV)
        .env_remove(TOKEN_FILE_ENV);
    c
}

/// Writes `text` to a new owner-only file in a private folder, runs the
/// editor on it with the terminal handed over, and answers the text as
/// saved. The folder and file are removed in every case.
pub fn edit(
    text: &str,
    name: &str,
    terminal: &mut ratatui::DefaultTerminal,
) -> Result<Zeroizing<String>, String> {
    let dir = PrivateDir::new()?;
    let file = dir.path().join(name);
    super::build::write_new_private(&file, text.as_bytes())?;
    let words = super::build::editor_command(
        std::env::var("VISUAL").ok().as_deref(),
        std::env::var("EDITOR").ok().as_deref(),
    );
    let (program, args) = words.split_first().ok_or("no editor")?;

    EDITING.store(true, std::sync::atomic::Ordering::SeqCst);
    super::restore_terminal();
    let status = editor_process(program, args, &file).status();
    let back = resume(terminal);
    EDITING.store(false, std::sync::atomic::Ordering::SeqCst);
    back?;

    let status = status.map_err(|e| {
        format!(
            "the editor {} did not start: {e} (set $VISUAL or $EDITOR)",
            ployrix_gateway_admin::client::sanitize(program)
        )
    })?;
    if !status.success() {
        return Err(format!(
            "the editor ended with {status}; nothing was changed"
        ));
    }
    let bytes = super::build::read_regular(&file, super::build::MAX_CONFIG_FILE)?;
    String::from_utf8(bytes)
        .map(Zeroizing::new)
        .map_err(|_| "the edited file is not UTF-8 text".to_owned())
}

/// Puts the terminal back into raw mode on the alternate screen and
/// redraws everything.
fn resume(terminal: &mut ratatui::DefaultTerminal) -> Result<(), String> {
    crossterm::terminal::enable_raw_mode().map_err(|e| e.to_string())?;
    crossterm::execute!(std::io::stdout(), crossterm::terminal::EnterAlternateScreen)
        .map_err(|e| e.to_string())?;
    clear(terminal).map_err(|e| e.to_string())
}

/// Clears the screen, so that the next frame is drawn whole. As
/// `Terminal::clear`, which asks the terminal first where its cursor is: one
/// that does not say so within two seconds is a failure there, and what was
/// written in the editor would be lost with it.
fn clear<B: Backend>(terminal: &mut Terminal<B>) -> Result<(), B::Error> {
    let size = terminal.size()?;
    terminal.resize(size.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::{ClearType, TestBackend, WindowSize};
    use ratatui::layout::{Position, Size};

    #[test]
    fn the_private_folder_is_owner_only_and_removed() {
        let d = PrivateDir::new().unwrap();
        let p = d.path().to_path_buf();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        super::super::build::write_new_private(&p.join("x.json"), b"{}").unwrap();
        drop(d);
        assert!(!p.exists(), "removed with its file");
    }

    #[test]
    fn open_folders_are_removed_on_the_signal_exit_path() {
        let d = PrivateDir::new().unwrap();
        let p = d.path().to_path_buf();
        super::super::build::write_new_private(&p.join("doc.json"), b"{}").unwrap();
        remove_open_dirs();
        assert!(!p.exists(), "removed without the drop running");
        drop(d);
        assert!(!OPEN.lock().unwrap().contains(&p));
    }

    /// A terminal that does not say where its cursor is, or says it late.
    struct Silent(TestBackend);

    impl Backend for Silent {
        type Error = std::io::Error;

        fn draw<'a, I>(&mut self, content: I) -> std::io::Result<()>
        where
            I: Iterator<Item = (u16, u16, &'a ratatui::buffer::Cell)>,
        {
            self.0.draw(content).map_err(|e| match e {})
        }
        fn hide_cursor(&mut self) -> std::io::Result<()> {
            self.0.hide_cursor().map_err(|e| match e {})
        }
        fn show_cursor(&mut self) -> std::io::Result<()> {
            self.0.show_cursor().map_err(|e| match e {})
        }
        fn get_cursor_position(&mut self) -> std::io::Result<Position> {
            Err(std::io::ErrorKind::TimedOut.into())
        }
        fn set_cursor_position<P: Into<Position>>(&mut self, at: P) -> std::io::Result<()> {
            self.0.set_cursor_position(at).map_err(|e| match e {})
        }
        fn clear(&mut self) -> std::io::Result<()> {
            self.0.clear().map_err(|e| match e {})
        }
        fn clear_region(&mut self, what: ClearType) -> std::io::Result<()> {
            self.0.clear_region(what).map_err(|e| match e {})
        }
        fn size(&self) -> std::io::Result<Size> {
            self.0.size().map_err(|e| match e {})
        }
        fn window_size(&mut self) -> std::io::Result<WindowSize> {
            self.0.window_size().map_err(|e| match e {})
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush().map_err(|e| match e {})
        }
    }

    #[test]
    fn a_terminal_that_does_not_say_where_its_cursor_is_loses_no_text() {
        let mut t = Terminal::new(Silent(TestBackend::new(10, 1))).unwrap();
        t.draw(|f| f.render_widget("a frame", f.area())).unwrap();
        // What the editor left behind.
        t.backend_mut().0.clear().unwrap();
        clear(&mut t).unwrap();
        t.draw(|f| f.render_widget("a frame", f.area())).unwrap();
        t.backend().0.assert_buffer_lines(["a frame   "]);
    }

    #[test]
    fn the_editor_gets_no_api_token() {
        use ployrix_gateway_admin::client::{TOKEN_ENV, TOKEN_FILE_ENV};
        let c = editor_process("vi", &["-n".to_owned()], Path::new("/tmp/x.json"));
        let removed: Vec<_> = c
            .get_envs()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        assert!(removed.contains(&TOKEN_ENV.to_owned()), "{removed:?}");
        assert!(removed.contains(&TOKEN_FILE_ENV.to_owned()), "{removed:?}");
        let args: Vec<_> = c
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, ["-n", "/tmp/x.json"]);
    }
}
