//! Zero-allocation CRI log line encoder (`<RFC3339Nano> stdout|stderr F|P <text>\n`,
//! lines split at [`MAX_LINE`] = 16 KiB) shared between the daemon (desktop/VM
//! path) and the per-pod keeper's log-writer thread (design.md K4, Piece 3l-1).
//!
//! Nothing in this module allocates, frees, or locks, so the keeper's
//! log-writer thread can run safely alongside raw `clone3` forks (K4, R3).

use crate::Stream;

/// Maximum payload bytes per CRI log line before splitting (`P` then `F`).
pub const MAX_LINE: usize = 16 * 1024;

/// Length of an RFC3339Nano UTC timestamp (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`).
pub const RFC3339_UTC_LEN: usize = 30;

/// Maximum length of one formatted CRI log line (timestamp + `" stderr F "` +
/// `MAX_LINE` + `'\n'`).
pub const MAX_FORMATTED_LINE: usize = RFC3339_UTC_LEN + 10 + MAX_LINE + 1;

/// Formats `(unix_secs, nsec)` as UTC RFC3339Nano (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`)
/// into `buf` without allocating or calling into libc.
pub fn format_rfc3339_utc(secs: i64, nsec: u32, buf: &mut [u8; RFC3339_UTC_LEN]) -> &[u8] {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    let ns = nsec.min(999_999_999);

    let y = year.clamp(0, 9999) as u32;
    put_digits(buf, 0, y, 4);
    buf[4] = b'-';
    put_digits(buf, 5, month, 2);
    buf[7] = b'-';
    put_digits(buf, 8, day, 2);
    buf[10] = b'T';
    put_digits(buf, 11, hour, 2);
    buf[13] = b':';
    put_digits(buf, 14, min, 2);
    buf[16] = b':';
    put_digits(buf, 17, sec, 2);
    buf[19] = b'.';
    put_digits(buf, 20, ns, 9);
    buf[29] = b'Z';
    buf
}

#[inline]
fn put_digits(buf: &mut [u8], pos: usize, mut val: u32, width: usize) {
    let mut i = width;
    while i > 0 {
        i -= 1;
        buf[pos + i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
#[inline]
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Fixed-capacity partial-line buffer for one container stream (stdout or
/// stderr). Never allocates after construction.
pub struct PendingLine {
    /// One extra byte past [`MAX_LINE`] distinguishes a `MAX_LINE`-byte line
    /// terminated by `\n` (emitted `F`) from one continuing past `MAX_LINE`
    /// (emitted `P`).
    buf: [u8; MAX_LINE + 1],
    len: usize,
}

impl core::fmt::Debug for PendingLine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingLine").field("len", &self.len).finish()
    }
}

impl Default for PendingLine {
    fn default() -> Self {
        Self::new()
    }
}

impl PendingLine {
    pub const fn new() -> Self {
        Self { buf: [0u8; MAX_LINE + 1], len: 0 }
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Resets the partial buffer to empty.
    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Appends `data` to the pending line buffer, formatting every complete or
    /// 16 KiB-split CRI line into `out` and passing filled slices to `emit`.
    /// When `end` is `true`, flushes any remaining unterminated partial line as `P`.
    ///
    /// `out` must be at least `ts.len() + 10 + MAX_LINE + 1` bytes (or at least
    /// [`MAX_FORMATTED_LINE`] for standard UTC RFC3339Nano timestamps).
    pub fn encode_chunk(
        &mut self,
        stream: Stream,
        mut data: &[u8],
        end: bool,
        ts: &[u8],
        out: &mut [u8],
        mut emit: impl FnMut(&[u8]),
    ) {
        let mut out_len = 0usize;

        while !data.is_empty() {
            let space = self.buf.len() - self.len;
            let take = data.len().min(space);
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];

            // Drain every complete or >MAX_LINE chunk currently in `self.buf[..self.len]`.
            let mut start = 0usize;
            loop {
                let rest = &self.buf[start..self.len];
                if rest.is_empty() {
                    break;
                }
                let nl = rest.iter().position(|&b| b == b'\n');
                match nl {
                    Some(i) if i <= MAX_LINE => {
                        let mut text = &rest[..i];
                        if text.ends_with(b"\r") {
                            text = &text[..text.len() - 1];
                        }
                        write_line(stream, ts, true, text, out, &mut out_len, &mut emit);
                        start += i + 1;
                    }
                    _ if rest.len() > MAX_LINE => {
                        write_line(stream, ts, false, &rest[..MAX_LINE], out, &mut out_len, &mut emit);
                        start += MAX_LINE;
                    }
                    _ => break,
                }
            }
            if start > 0 {
                let rem = self.len - start;
                if rem > 0 {
                    self.buf.copy_within(start..self.len, 0);
                }
                self.len = rem;
            }
        }

        if end && self.len > 0 {
            let text_len = self.len;
            let mut text = &self.buf[..text_len];
            // Unterminated trailing bytes at EOF have no '\n', so emit them as P
            // (matching containerd/CRI-O) so kubelet does not append a newline.
            while text.len() > MAX_LINE {
                write_line(stream, ts, false, &text[..MAX_LINE], out, &mut out_len, &mut emit);
                text = &text[MAX_LINE..];
            }
            write_line(stream, ts, false, text, out, &mut out_len, &mut emit);
            self.len = 0;
        }

        if out_len > 0 {
            emit(&out[..out_len]);
        }
    }
}

#[inline]
fn stream_tag(stream: Stream, full: bool) -> &'static [u8] {
    match (stream, full) {
        (Stream::Stdout, true) => b" stdout F ",
        (Stream::Stdout, false) => b" stdout P ",
        (Stream::Stderr, true) => b" stderr F ",
        (Stream::Stderr, false) => b" stderr P ",
    }
}

#[inline]
fn write_line(
    stream: Stream,
    ts: &[u8],
    full: bool,
    text: &[u8],
    out: &mut [u8],
    out_len: &mut usize,
    emit: &mut impl FnMut(&[u8]),
) {
    let tag = stream_tag(stream, full);
    let need = ts.len() + tag.len() + text.len() + 1;
    if *out_len + need > out.len() && *out_len > 0 {
        emit(&out[..*out_len]);
        *out_len = 0;
    }
    if need <= out.len() {
        let p = *out_len;
        out[p..p + ts.len()].copy_from_slice(ts);
        let p = p + ts.len();
        out[p..p + tag.len()].copy_from_slice(tag);
        let p = p + tag.len();
        out[p..p + text.len()].copy_from_slice(text);
        let p = p + text.len();
        out[p] = b'\n';
        *out_len = p + 1;
    } else {
        // Fallback if caller passed an unusually small scratch slice.
        emit(ts);
        emit(tag);
        emit(text);
        emit(b"\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    fn run_enc(stream: Stream, chunks: &[&[u8]], ts: &str) -> String {
        let mut p = PendingLine::new();
        let mut scratch = vec![0u8; MAX_FORMATTED_LINE * 2];
        let mut out = Vec::new();
        for (i, c) in chunks.iter().enumerate() {
            p.encode_chunk(stream, c, i + 1 == chunks.len(), ts.as_bytes(), &mut scratch, |s| out.extend_from_slice(s));
        }
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn rfc3339_utc_formats_known_timestamps_without_allocating() {
        let mut buf = [0u8; RFC3339_UTC_LEN];
        assert_eq!(format_rfc3339_utc(0, 0, &mut buf), b"1970-01-01T00:00:00.000000000Z");
        assert_eq!(format_rfc3339_utc(1_700_000_000, 123_456_789, &mut buf), b"2023-11-14T22:13:20.123456789Z");
        assert_eq!(format_rfc3339_utc(1_709_164_800, 5, &mut buf), b"2024-02-29T00:00:00.000000005Z");
    }

    #[test]
    fn lines_join_crlf_and_split_at_16k() {
        assert_eq!(run_enc(Stream::Stdout, &[b"a\nb", b"c\n"], "T"), "T stdout F a\nT stdout F bc\n");
        assert_eq!(run_enc(Stream::Stderr, &[b"no newline"], "T"), "T stderr P no newline\n");
        assert_eq!(run_enc(Stream::Stdout, &[b"crlf\r\n"], "T"), "T stdout F crlf\n");
        assert_eq!(run_enc(Stream::Stdout, &[b"\n"], "T"), "T stdout F \n");

        // Exact 16 KiB line terminated by \n is a single F line.
        let mut exact = vec![b'a'; MAX_LINE];
        exact.push(b'\n');
        let s = run_enc(Stream::Stdout, &[&exact], "T");
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("T stdout F ") && lines[0].len() == 11 + MAX_LINE);

        // 2 * MAX_LINE + 5 splits into P, P, F.
        let mut long = vec![b'x'; MAX_LINE * 2 + 5];
        long.push(b'\n');
        let s = run_enc(Stream::Stdout, &[&long], "T");
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("T stdout P ") && lines[0].len() == 11 + MAX_LINE);
        assert!(lines[1].starts_with("T stdout P ") && lines[1].len() == 11 + MAX_LINE);
        assert_eq!(lines[2], "T stdout F xxxxx");
    }
}
