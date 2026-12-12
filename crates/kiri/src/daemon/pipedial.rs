//! Windows named pipes a containerd client serves for its task's stdio
//! (`\\.\pipe\…`), reached from the daemon in WSL (DESIGN.md 5, 6).
//!
//! The daemon cannot open a Windows pipe. kiri-win can: the containerd
//! bridge (`kiri bridge`, run by kiri-win for `\\.\pipe\kiri-cri`)
//! listens on `pipe-dial.sock` beside cri.sock; the daemon connects
//! there and names the pipe on one line. The bridge asks kiri-win
//! (`DIAL` frame), which opens the pipe only if its server process belongs
//! to the user kiri-win runs as, and answers `+` (then the pipe's bytes,
//! both ways, on this connection) or `-` and why.

use std::fs::File;
use std::io::{self, Write};
use std::path::PathBuf;

/// Where the bridge takes dial requests.
pub fn socket_path() -> io::Result<PathBuf> {
    Ok(super::containerd::socket_path()?.with_file_name("pipe-dial.sock"))
}

/// The longest pipe name accepted (Windows' own limit is 256 characters).
pub const MAX_NAME: usize = 256;

/// Whether `name` is a local named pipe's name: `\\.\pipe\` and a plain
/// rest (no line breaks, no NUL, not empty).
pub fn valid_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix(r"\\.\pipe\") else { return false };
    !rest.is_empty() && name.len() <= MAX_NAME && !name.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0)
}

/// Connects to a client's named pipe through kiri-win.
pub fn dial(name: &str) -> io::Result<File> {
    if !valid_name(name) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{name:?} is not a local named pipe")));
    }
    let mut s = std::os::unix::net::UnixStream::connect(socket_path()?)
        .map_err(|e| io::Error::new(e.kind(), format!("no pipe relay (is this Kiri for Windows?): {e}")))?;
    s.write_all(format!("{name}\n").as_bytes())?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    let mut answer = String::new();
    // One byte at a time: what follows the answer line is the pipe's.
    let mut b = [0u8; 1];
    loop {
        let n = io::Read::read(&mut s, &mut b)?;
        if n == 0 || b[0] == b'\n' || answer.len() > 512 {
            break;
        }
        answer.push(b[0] as char);
    }
    s.set_read_timeout(None)?;
    match answer.strip_prefix('+') {
        Some(_) => Ok(File::from(std::os::fd::OwnedFd::from(s))),
        None => Err(io::Error::other(format!("{name}: {}", answer.strip_prefix('-').unwrap_or(&answer)))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_names() {
        assert!(valid_name(r"\\.\pipe\ctr-abc-stdout"));
        assert!(valid_name(r"\\.\PIPE\x"));
        for bad in [r"\\.\pipe\", r"\\server\pipe\x", r"C:\x", "/tmp/fifo", "\\\\.\\pipe\\a\nb", &format!(r"\\.\pipe\{}", "x".repeat(300))] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
}
