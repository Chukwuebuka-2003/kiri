//! WebSocket (RFC 6455), server side, the part the Kubernetes streaming
//! protocols use: binary/text messages, ping/pong, close. With SHA-1 and
//! base64 for the handshake and `base64.channel.k8s.io`.

use std::io::{self, Read, Write};

/// A message's largest size this server accepts.
const MAX_MESSAGE: usize = 1 << 20;

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// `Sec-WebSocket-Accept` for a key.
pub fn accept(key: &str) -> String {
    base64(&sha1(format!("{}{GUID}", key.trim()).as_bytes()))
}

pub fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

pub fn base64_decode(s: &[u8]) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    if s.is_empty() {
        return Some(Vec::new());
    }
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((s.len() / 4) * 3);
    for (idx, chunk) in s.chunks_exact(4).enumerate() {
        let last = idx + 1 == s.len() / 4;
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !last {
            return None;
        }
        if pad2 && !pad3 {
            return None;
        }
        let c = if pad2 { 0 } else { val(chunk[2])? };
        let d = if pad3 { 0 } else { val(chunk[3])? };
        let n = (u32::from(a) << 18) | (u32::from(b) << 12) | (u32::from(c) << 6) | u32::from(d);
        out.push((n >> 16) as u8);
        if !pad2 {
            out.push((n >> 8) as u8);
        }
        if !pad3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// What a client's frames come to.
#[derive(Debug, PartialEq, Eq)]
pub enum Msg {
    Binary(Vec<u8>),
    Text(Vec<u8>),
    Ping(Vec<u8>),
    Close,
}

/// Reads one whole message (continuations joined). Control frames come
/// as they are.
pub fn read_msg(r: &mut dyn Read) -> io::Result<Msg> {
    const MAX_PONG_BURST: usize = 64;
    const MAX_CONTINUATIONS: usize = 1024;
    let mut whole: Vec<u8> = Vec::new();
    let mut kind = None;
    let mut pongs = 0usize;
    let mut frames = 0usize;
    loop {
        let mut h = [0u8; 2];
        r.read_exact(&mut h)?;
        let fin = h[0] & 0x80 != 0;
        let op = h[0] & 0x0f;
        let masked = h[1] & 0x80 != 0;
        let mut len = u64::from(h[1] & 0x7f);
        if len == 126 {
            let mut b = [0u8; 2];
            r.read_exact(&mut b)?;
            len = u64::from(u16::from_be_bytes(b));
        } else if len == 127 {
            let mut b = [0u8; 8];
            r.read_exact(&mut b)?;
            len = u64::from_be_bytes(b);
        }
        if !masked {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "websocket: a client frame must be masked"));
        }
        // RFC 6455 section 5.5: control frames MUST NOT be fragmented and
        // MUST have a payload length of 125 bytes or less.
        if op >= 0x8 && (!fin || len > 125) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "websocket: invalid control frame"));
        }
        let n = usize::try_from(len)
            .ok()
            .filter(|&n| n <= MAX_MESSAGE && whole.len().checked_add(n).is_some_and(|total| total <= MAX_MESSAGE))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "websocket: message too large"))?;
        let mut mask = [0u8; 4];
        r.read_exact(&mut mask)?;
        let mut data = vec![0u8; n];
        r.read_exact(&mut data)?;
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
        match op {
            0x8 => return Ok(Msg::Close),
            0x9 => return Ok(Msg::Ping(data)),
            0xA => {
                pongs += 1;
                if pongs > MAX_PONG_BURST {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "websocket: too many consecutive pong frames"));
                }
                continue;
            }
            0x0 if kind.is_some() => {
                frames += 1;
                if frames > MAX_CONTINUATIONS {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "websocket: too many continuation frames"));
                }
                whole.extend(data);
            }
            0x1 | 0x2 if kind.is_none() => {
                kind = Some(op);
                whole = data;
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("websocket: unexpected opcode {op}"))),
        }
        if fin {
            return Ok(if kind == Some(0x1) { Msg::Text(whole) } else { Msg::Binary(whole) });
        }
    }
}

/// A server frame (never masked).
pub fn frame(op: u8, data: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(data.len() + 10);
    f.push(0x80 | op);
    match data.len() {
        n if n < 126 => f.push(n as u8),
        n if n <= 0xffff => {
            f.push(126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            f.push(127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    f.extend_from_slice(data);
    f
}

pub fn write_text(w: &mut dyn Write, data: &[u8]) -> io::Result<()> {
    w.write_all(&frame(0x1, data))?;
    w.flush()
}

pub fn write_binary(w: &mut dyn Write, data: &[u8]) -> io::Result<()> {
    w.write_all(&frame(0x2, data))?;
    w.flush()
}

pub fn write_close(w: &mut dyn Write) -> io::Result<()> {
    w.write_all(&frame(0x8, &1000u16.to_be_bytes()))?;
    w.flush()
}

pub fn write_pong(w: &mut dyn Write, data: &[u8]) -> io::Result<()> {
    w.write_all(&frame(0xA, data))?;
    w.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_accept_matches_rfc() {
        // RFC 6455 section 1.3.
        assert_eq!(accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn sha1_and_base64() {
        assert_eq!(base64(&sha1(b"")), "2jmj7l5rSw0yVb/vlWAYkK/YBwk=");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64_decode(b"").unwrap(), b"");
        assert_eq!(base64_decode(b"Zg==").unwrap(), b"f");
        assert_eq!(base64_decode(b"Zm8=").unwrap(), b"fo");
        assert_eq!(base64_decode(b"Zm9v").unwrap(), b"foo");
        assert_eq!(base64_decode(base64(b"hello world\n").as_bytes()).unwrap(), b"hello world\n");
        assert!(base64_decode(b"abc").is_none());
        assert!(base64_decode(b"a=bc").is_none());
        assert!(base64_decode(b"ab=c").is_none());
        let long = vec![b'a'; 1000];
        assert_eq!(sha1(&long).len(), 20);
    }

    fn masked(op: u8, fin: bool, data: &[u8]) -> Vec<u8> {
        let mask = [1u8, 2, 3, 4];
        let mut f = vec![if fin { 0x80 } else { 0 } | op];
        if data.len() < 126 {
            f.push(0x80 | data.len() as u8);
        } else {
            f.push(0x80 | 126);
            f.extend_from_slice(&(data.len() as u16).to_be_bytes());
        }
        f.extend_from_slice(&mask);
        f.extend(data.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        f
    }

    #[test]
    fn reads_fragments_and_controls() {
        let mut b = masked(0x9, true, b"p");
        b.extend(masked(0x2, false, b"ab"));
        b.extend(masked(0x0, true, &vec![b'c'; 300]));
        b.extend(masked(0x8, true, b""));
        let mut r = &b[..];
        assert_eq!(read_msg(&mut r).unwrap(), Msg::Ping(b"p".to_vec()));
        let mut want = b"ab".to_vec();
        want.extend(vec![b'c'; 300]);
        assert_eq!(read_msg(&mut r).unwrap(), Msg::Binary(want));
        assert_eq!(read_msg(&mut r).unwrap(), Msg::Close);
    }

    #[test]
    fn unmasked_is_refused() {
        let b = frame(0x2, b"x");
        assert!(read_msg(&mut &b[..]).is_err());
    }

    #[test]
    fn rejects_invalid_control_frames_and_pong_flood() {
        // Fragmented ping control frame is invalid per RFC 6455.
        let frag_ping = masked(0x9, false, b"hi");
        assert!(read_msg(&mut &frag_ping[..]).is_err());

        // Control frame > 125 bytes is invalid.
        let big_ping = masked(0x9, true, &vec![b'p'; 126]);
        assert!(read_msg(&mut &big_ping[..]).is_err());

        // Consecutive Pong flood is bounded and rejected.
        let mut flood = Vec::new();
        for _ in 0..70 {
            flood.extend(masked(0xA, true, b""));
        }
        assert!(read_msg(&mut &flood[..]).is_err());
    }
}
