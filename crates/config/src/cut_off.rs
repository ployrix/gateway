//! Output whose reader is gone, as in `ployrix-gateway route list | head -3`.

/// What a shell says of a program that a closed pipe ended.
const CLOSED_PIPE: i32 = 141;

/// Ends the program without a word once nobody reads its output any more.
/// `println!` panics there, which is a message nobody understands and in a
/// release "Aborted". For the start of `main`.
pub fn end_quietly() {
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        let said = panic.payload().downcast_ref::<String>();
        if said.is_some_and(|said| is_closed_pipe(said)) {
            std::process::exit(CLOSED_PIPE);
        }
        before(panic);
    }));
}

/// Whether this is what `println!` or `eprintln!` says of a closed pipe.
fn is_closed_pipe(said: &str) -> bool {
    let printing = "failed printing to std";
    said.starts_with(printing) && said.ends_with("(os error 32)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_closed_pipe_ends_quietly() {
        for std in ["stdout", "stderr"] {
            let e = |code| std::io::Error::from_raw_os_error(code);
            let said = |code| format!("failed printing to {std}: {}", e(code));
            assert!(is_closed_pipe(&said(32)), "{}", said(32));
            // A full disk is worth a word.
            assert!(!is_closed_pipe(&said(28)), "{}", said(28));
        }
        assert!(!is_closed_pipe("Broken pipe (os error 32)"));
    }
}
