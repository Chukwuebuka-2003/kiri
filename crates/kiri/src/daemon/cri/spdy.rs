//! The SPDY/3.1 subset the Kubernetes streaming protocols use
//! (remotecommand and portforward; crictl's default, and older kubelets):
//! frames, and the zlib header blocks with SPDY's dictionary (DESIGN.md
//! 11.6). The clients (moby/spdystream) do no flow control, so neither
//! does this; window updates are read and ignored.

use std::io::{self, Read, Write};

/// The dictionary both directions' header zlib streams start with.
const DICT: &[u8; 1423] = include_bytes!("spdy_dict.bin");
/// A frame's largest body this server accepts.
const MAX_FRAME: usize = 1 << 20;
/// A header block's largest decompressed size, and most headers.
const MAX_HEADERS: usize = 64 << 10;
const MAX_HEADER_COUNT: usize = 64;

pub const SYN_STREAM: u16 = 1;
pub const SYN_REPLY: u16 = 2;
pub const RST_STREAM: u16 = 3;
pub const PING: u16 = 6;
pub const GOAWAY: u16 = 7;
pub const HEADERS: u16 = 8;
pub const FLAG_FIN: u8 = 1;

pub type Headers = Vec<(String, String)>;

pub fn header<'a>(h: &'a Headers, name: &str) -> Option<&'a str> {
    h.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

/// One frame from the client.
#[derive(Debug)]
pub enum Frame {
    Data { stream: u32, fin: bool, data: Vec<u8> },
    Syn { stream: u32, headers: Headers },
    Rst { stream: u32 },
    Ping(u32),
    GoAway,
    /// SETTINGS, WINDOW_UPDATE (no flow control), HEADERS: nothing here.
    Other,
}

/// Inflates the client's header blocks: one zlib stream for the whole
/// connection, its window starting with the dictionary.
pub struct Inflater {
    st: Box<miniz_oxide::inflate::core::DecompressorOxide>,
    window: Vec<u8>,
    pos: usize,
    header: Vec<u8>,
    started: bool,
}

const WINDOW: usize = 32 * 1024;

impl Default for Inflater {
    fn default() -> Self {
        let mut window = vec![0u8; WINDOW];
        window[..DICT.len()].copy_from_slice(DICT);
        Inflater { st: Box::default(), window, pos: DICT.len(), header: Vec::new(), started: false }
    }
}

impl Inflater {
    /// The bytes a header block holds.
    pub fn inflate(&mut self, mut input: &[u8]) -> io::Result<Vec<u8>> {
        use miniz_oxide::inflate::core::{decompress, inflate_flags::TINFL_FLAG_HAS_MORE_INPUT};
        use miniz_oxide::inflate::TINFLStatus;
        let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, format!("SPDY header block: {m}"));
        if !self.started {
            // The zlib header: CMF, FLG, and with FDICT the dictionary's
            // id (SPDY's, whatever it says).
            self.header.extend_from_slice(input);
            let need = if self.header.len() >= 2 && self.header[1] & 0x20 != 0 { 6 } else { 2 };
            if self.header.len() < need {
                return Ok(Vec::new());
            }
            if self.header[0] & 0x0f != 8 || (u16::from(self.header[0]) << 8 | u16::from(self.header[1])) % 31 != 0 {
                return Err(bad("not zlib"));
            }
            let rest = self.header.split_off(need);
            self.started = true;
            let out = self.inflate_raw(&rest)?;
            return Ok(out);
        }
        let mut out = Vec::new();
        while !input.is_empty() {
            let (status, used, made) = decompress(&mut self.st, input, &mut self.window, self.pos, TINFL_FLAG_HAS_MORE_INPUT);
            out.extend_from_slice(&self.window[self.pos..self.pos + made]);
            self.pos = (self.pos + made) & (WINDOW - 1);
            input = &input[used..];
            if out.len() > MAX_HEADERS {
                return Err(bad("too large"));
            }
            match status {
                TINFLStatus::NeedsMoreInput | TINFLStatus::HasMoreOutput => {}
                TINFLStatus::Done => return Err(bad("the stream ended")),
                _ => return Err(bad("corrupt")),
            }
            if used == 0 && made == 0 {
                break;
            }
        }
        // Whatever is still inside the decompressor's buffers (a block
        // that ends exactly here): flushed with no more input.
        loop {
            let (status, _, made) = decompress(&mut self.st, &[], &mut self.window, self.pos, TINFL_FLAG_HAS_MORE_INPUT);
            out.extend_from_slice(&self.window[self.pos..self.pos + made]);
            self.pos = (self.pos + made) & (WINDOW - 1);
            if out.len() > MAX_HEADERS {
                return Err(bad("too large"));
            }
            if made == 0 || !matches!(status, TINFLStatus::HasMoreOutput | TINFLStatus::NeedsMoreInput) {
                break;
            }
        }
        Ok(out)
    }

    fn inflate_raw(&mut self, input: &[u8]) -> io::Result<Vec<u8>> {
        self.inflate(input)
    }
}

fn u32_at(b: &[u8], i: usize) -> io::Result<u32> {
    b.get(i..i + 4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]])).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SPDY frame too short"))
}

/// Parses a decompressed header block.
pub fn parse_headers(b: &[u8]) -> io::Result<Headers> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "SPDY header block malformed");
    let n = u32_at(b, 0)? as usize;
    if n > MAX_HEADER_COUNT {
        return Err(bad());
    }
    let mut at = 4;
    let mut out = Vec::with_capacity(n);
    let take = |at: &mut usize| -> io::Result<String> {
        let len = u32_at(b, *at)? as usize;
        let s = b.get(*at + 4..*at + 4 + len).ok_or_else(bad)?;
        *at += 4 + len;
        Ok(String::from_utf8_lossy(s).into_owned())
    };
    for _ in 0..n {
        let k = take(&mut at)?;
        let v = take(&mut at)?;
        // Several values are NUL separated: the first is enough here.
        out.push((k.to_ascii_lowercase(), v.split('\0').next().unwrap_or_default().to_owned()));
    }
    Ok(out)
}

/// Reads one frame.
pub fn read_frame(r: &mut dyn Read, inf: &mut Inflater) -> io::Result<Frame> {
    let mut h = [0u8; 8];
    r.read_exact(&mut h)?;
    let len = (usize::from(h[5]) << 16) | (usize::from(h[6]) << 8) | usize::from(h[7]);
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "SPDY frame too large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    let flags = h[4];
    if h[0] & 0x80 == 0 {
        let stream = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) & 0x7fff_ffff;
        return Ok(Frame::Data { stream, fin: flags & FLAG_FIN != 0, data: body });
    }
    let version = (u16::from(h[0] & 0x7f) << 8) | u16::from(h[1]);
    if version != 3 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("SPDY version {version}")));
    }
    let typ = (u16::from(h[2]) << 8) | u16::from(h[3]);
    Ok(match typ {
        SYN_STREAM => {
            let stream = u32_at(&body, 0)? & 0x7fff_ffff;
            let block = body.get(10..).unwrap_or_default();
            let headers = parse_headers(&inf.inflate(block)?)?;
            Frame::Syn { stream, headers }
        }
        HEADERS | SYN_REPLY => {
            // Their header blocks still move the zlib stream along.
            if let Some(block) = body.get(4..) {
                inf.inflate(block)?;
            }
            Frame::Other
        }
        RST_STREAM => Frame::Rst { stream: u32_at(&body, 0)? & 0x7fff_ffff },
        PING => Frame::Ping(u32_at(&body, 0)?),
        GOAWAY => Frame::GoAway,
        _ => Frame::Other,
    })
}

/// Writes frames: the header blocks as stored (uncompressed) deflate
/// blocks in one zlib stream, which any inflater reads.
pub struct Writer {
    w: Box<dyn Write + Send>,
    zlib_started: bool,
}

impl Writer {
    pub fn new(w: Box<dyn Write + Send>) -> Writer {
        Writer { w, zlib_started: false }
    }

    fn control(&mut self, typ: u16, flags: u8, body: &[u8]) -> io::Result<()> {
        let len = body.len() as u32;
        let mut f = Vec::with_capacity(8 + body.len());
        f.extend_from_slice(&[0x80, 3, (typ >> 8) as u8, typ as u8, flags, (len >> 16) as u8, (len >> 8) as u8, len as u8]);
        f.extend_from_slice(body);
        self.w.write_all(&f)?;
        self.w.flush()
    }

    fn header_block(&mut self, headers: &[(&str, &str)]) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&(headers.len() as u32).to_be_bytes());
        for (k, v) in headers {
            raw.extend_from_slice(&(k.len() as u32).to_be_bytes());
            raw.extend_from_slice(k.as_bytes());
            raw.extend_from_slice(&(v.len() as u32).to_be_bytes());
            raw.extend_from_slice(v.as_bytes());
        }
        let mut out = Vec::new();
        if !self.zlib_started {
            out.extend_from_slice(&[0x78, 0x01]);
            self.zlib_started = true;
        }
        for chunk in raw.chunks(0xffff) {
            let n = chunk.len() as u16;
            out.push(0); // not final, stored
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(&(!n).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        // A sync flush's empty stored block: Go's inflater reads the next
        // block's header as soon as one ends, and it must be in this frame.
        out.extend_from_slice(&[0, 0, 0, 0xff, 0xff]);
        out
    }

    pub fn syn_reply(&mut self, stream: u32, headers: &[(&str, &str)]) -> io::Result<()> {
        let mut body = stream.to_be_bytes().to_vec();
        body.extend(self.header_block(headers));
        self.control(SYN_REPLY, 0, &body)
    }

    pub fn rst(&mut self, stream: u32, status: u32) -> io::Result<()> {
        let mut body = stream.to_be_bytes().to_vec();
        body.extend_from_slice(&status.to_be_bytes());
        self.control(RST_STREAM, 0, &body)
    }

    pub fn ping(&mut self, id: u32) -> io::Result<()> {
        self.control(PING, 0, &id.to_be_bytes())
    }

    pub fn goaway(&mut self, last: u32) -> io::Result<()> {
        let mut body = last.to_be_bytes().to_vec();
        body.extend_from_slice(&0u32.to_be_bytes());
        self.control(GOAWAY, 0, &body)
    }

    /// Data on a stream, in frames of at most 32 KiB; `fin` ends it.
    pub fn data(&mut self, stream: u32, data: &[u8], fin: bool) -> io::Result<()> {
        let mut chunks: Vec<&[u8]> = data.chunks(32 * 1024).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        let last = chunks.len() - 1;
        for (i, c) in chunks.into_iter().enumerate() {
            let len = c.len() as u32;
            let flags = if fin && i == last { FLAG_FIN } else { 0 };
            let mut f = Vec::with_capacity(8 + c.len());
            f.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
            f.extend_from_slice(&[flags, (len >> 16) as u8, (len >> 8) as u8, len as u8]);
            f.extend_from_slice(c);
            self.w.write_all(&f)?;
        }
        self.w.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client's SYN_STREAM header block, compressed with the dictionary
    /// as Go's zlib writer does it (flate2 here has no dictionary, so the
    /// test uses a stored block behind an FDICT header; the dictionary is
    /// still in the window, which the second block's back reference uses).
    #[test]
    fn inflates_stored_and_dictionary_refs() {
        let mut w = Writer::new(Box::new(Vec::new()));
        let block = w.header_block(&[("streamtype", "stdout")]);
        let mut inf = Inflater::default();
        let out = inf.inflate(&block).unwrap();
        assert_eq!(parse_headers(&out).unwrap(), vec![("streamtype".to_owned(), "stdout".to_owned())]);
        // A second block on the same stream.
        let block2 = w.header_block(&[("port", "80")]);
        assert_eq!(parse_headers(&inf.inflate(&block2).unwrap()).unwrap(), vec![("port".to_owned(), "80".to_owned())]);
    }

    #[test]
    fn dictionary_back_references_resolve() {
        // Fixed-Huffman block: a match of length 7 at distance
        // DICT.len() - 4 ("options" at the dictionary's start), then end.
        let mut bits: Vec<u8> = Vec::new();
        let mut push = |v: u32, n: u32, rev: bool| {
            for i in 0..n {
                let bit = if rev { (v >> (n - 1 - i)) & 1 } else { (v >> i) & 1 };
                bits.push(bit as u8);
            }
        };
        push(0, 1, false); // BFINAL 0
        push(1, 2, false); // fixed Huffman
        // length 7: code 261 (7-bit 0000101), no extra bits
        push(0b0000101, 7, true);
        // distance 1419 = DICT.len() - 4: code 20 (base 1025, 9 extra bits)
        push(20, 5, true);
        push(1419 - 1025, 9, false);
        push(0, 7, true); // end of block (256)
        // Then an empty stored block (sync flush), byte aligned.
        while !bits.len().is_multiple_of(8) {
            bits.push(0);
        }
        let mut bytes: Vec<u8> = bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, b)| a | (b << i))).collect();
        bytes.extend_from_slice(&[0, 0, 0, 0xff, 0xff]);
        let mut stream = vec![0x78, 0xbb, 0, 0, 0, 0];
        stream.extend(bytes);
        let mut inf = Inflater::default();
        assert_eq!(inf.inflate(&stream).unwrap(), b"options");
    }

    /// Three SYN_STREAMs as a Go client sends them (zlib with SPDY's
    /// dictionary, sync flushed), made with Python's zlib.
    #[test]
    fn reads_a_clients_syn_streams() {
        let b = include_bytes!("testdata_spdy_syn.bin");
        let mut r = &b[..];
        let mut inf = Inflater::default();
        for (id, t) in [(1, "error"), (3, "stdin"), (5, "stdout")] {
            match read_frame(&mut r, &mut inf).unwrap() {
                Frame::Syn { stream, headers } => {
                    assert_eq!(stream, id);
                    assert_eq!(header(&headers, "streamType"), Some(t));
                }
                f => panic!("{f:?}"),
            }
        }
    }

    #[test]
    fn data_frames_split_and_fin() {
        let buf: std::sync::Arc<std::sync::Mutex<Vec<u8>>> = Default::default();
        struct W(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl Write for W {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut w = Writer::new(Box::new(W(buf.clone())));
        w.data(3, &vec![7u8; 40 * 1024], true).unwrap();
        let b = buf.lock().unwrap().clone();
        let mut r = &b[..];
        let mut inf = Inflater::default();
        match read_frame(&mut r, &mut inf).unwrap() {
            Frame::Data { stream: 3, fin: false, data } => assert_eq!(data.len(), 32 * 1024),
            f => panic!("{f:?}"),
        }
        match read_frame(&mut r, &mut inf).unwrap() {
            Frame::Data { stream: 3, fin: true, data } => assert_eq!(data.len(), 8 * 1024),
            f => panic!("{f:?}"),
        }
    }

    #[test]
    fn rejects_oversized_header_block_inflation() {
        use flate2::{Compress, Compression, FlushCompress};
        let payload = vec![b'A'; MAX_HEADERS + 16 * 1024];
        let mut c = Compress::new(Compression::best(), true);
        let mut out = vec![0u8; 4096];
        c.compress(&payload, &mut out, FlushCompress::Sync).unwrap();
        out.truncate(c.total_out() as usize);
        let mut inf = Inflater::default();
        let err = inf.inflate(&out).unwrap_err();
        assert!(err.to_string().contains("too large"), "unexpected error: {err}");
    }
}
