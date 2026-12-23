//! Keys, mouse and resizes from the terminal, for programs that must end
//! when the terminal does.
//!
//! crossterm reads a terminal that is gone (a closed window, a dropped SSH
//! connection) again and again without returning: neither the end of the
//! input nor an I/O error ends its loop. The program then stays behind with
//! one core busy, and never gets to look at the hangup signal it was sent.
//! So the terminal is looked at before crossterm is.

use crossterm::event;
use std::io;
use std::time::{Duration, Instant};

/// Longest sleep before crossterm is asked again: a new window size comes
/// as a signal, which only it sees.
const LOOK: Duration = Duration::from_millis(250);

/// Whether an event is there within `timeout`. An error when the terminal
/// is gone.
pub(crate) fn poll(timeout: Duration) -> io::Result<bool> {
    let until = Instant::now() + timeout;
    loop {
        // What crossterm has already read or been told needs no waiting.
        still_there(Duration::ZERO)?;
        if event::poll(Duration::ZERO)? {
            return Ok(true);
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        still_there(left.min(LOOK))?;
    }
}

/// The next event, however long it takes. An error when the terminal is
/// gone.
pub(crate) fn read() -> io::Result<event::Event> {
    while !poll(Duration::from_secs(1))? {}
    event::read()
}

/// Waits until there is input, at most `timeout`; an error when there never
/// will be again.
#[cfg(unix)]
fn still_there(timeout: Duration) -> io::Result<()> {
    use rustix::event::{PollFd, PollFlags, Timespec};
    let stdin = rustix::stdio::stdin();
    let dev_tty;
    // The same choice as crossterm's.
    let terminal = if rustix::termios::isatty(stdin) {
        stdin
    } else {
        dev_tty = std::fs::File::options().read(true).open("/dev/tty")?;
        std::os::fd::AsFd::as_fd(&dev_tty)
    };
    let mut fds = [PollFd::new(&terminal, PollFlags::IN)];
    let wait = Timespec::try_from(timeout).ok();
    match rustix::event::poll(&mut fds, wait.as_ref()) {
        Ok(_) => {}
        Err(rustix::io::Errno::INTR) => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    let now = fds[0].revents();
    // Readable with nothing to read is the end of the input. (A system
    // that cannot wait on this kind of terminal says NVAL: no verdict.)
    let ended = now.contains(PollFlags::IN)
        && rustix::io::ioctl_fionread(terminal).is_ok_and(|bytes| bytes == 0);
    if ended || now.intersects(PollFlags::HUP | PollFlags::ERR) {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the terminal is gone",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn still_there(timeout: Duration) -> io::Result<()> {
    event::poll(timeout).map(drop)
}
