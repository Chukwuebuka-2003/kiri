//! HTTP/2 `:authority` sanitizer for Unix-socket gRPC clients (`grpc-go` 1.70+).
//!
//! Modern `grpc-go` (shipped in Kubernetes 1.34+ `kubelet` and `k3s` v1.37+)
//! dials Unix domain sockets with a percent-encoded socket path in the HTTP/2
//! `:authority` pseudo-header (e.g. `%2Frun%2Fkiri%2Fcri.sock`). `h2` validates
//! `:authority` via `http::uri::Authority`, which rejects `%` in hostnames with
//! `RST_STREAM(PROTOCOL_ERROR)` before `tonic` ever sees the request.
//!
//! [`H2AuthStream`] wraps an admitted stream and inspects incoming HTTP/2
//! `HEADERS` frames. Only when a literal `:authority` value fails
//! `http::uri::Authority` parsing is it rewritten in place to a valid ASCII
//! hostname of the **exact same uncompressed byte length**, updating only the
//! 24-bit frame length. Because HPACK dynamic table entry size
//! (`name.len() + value.len() + 32`) depends solely on uncompressed byte
//! lengths and the HPACK indexing representation is unchanged, dynamic table
//! indices, sizes, evictions, and subsequent indexed references remain
//! bit-for-bit identical for the lifetime of the connection. Non-`HEADERS`
//! frames (`DATA`, `SETTINGS`, `PING`, `WINDOW_UPDATE`, …) stream without
//! buffering.

use std::io;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// HTTP/2 client connection preface (RFC 9113 §3.5).
const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// HTTP/2 frame header size in bytes.
const FRAME_HEADER_LEN: usize = 9;
/// HTTP/2 `HEADERS` frame type (RFC 9113 §6.2).
const FRAME_TYPE_HEADERS: u8 = 0x01;
/// `HEADERS` frame flags.
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;

/// Maximum `HEADERS` payload buffered for inspection. Well above `MAX_HEADER_LIST`
/// (16 KiB); anything larger streams untouched so `h2` enforces its own limits.
const MAX_SANITIZE_FRAME: usize = 64 << 10;
/// Default RFC 9113 `SETTINGS_MAX_FRAME_SIZE`: a rewritten frame never crosses
/// this boundary (falls back to Huffman encoding if plain encoding would).
const DEFAULT_MAX_FRAME_SIZE: usize = 16_384;

/// Wrapper around a server-side transport stream that sanitizes invalid
/// percent-encoded `:authority` pseudo-headers on incoming HTTP/2 `HEADERS`
/// frames before `h2` parses them.
#[derive(Debug)]
pub(super) struct H2AuthStream<S> {
    inner: S,
    state: State,
    /// Bytes ready to hand to the caller (`out_pos..out.len()`).
    out: Vec<u8>,
    out_pos: usize,
    /// Raw bytes read from `inner` not yet consumed by the frame state machine.
    in_buf: Vec<u8>,
    eof: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Preface,
    FrameHeader,
    BufferHeaders { total: usize },
    ForwardPayload { remaining: usize },
    Passthrough,
}

impl<S> H2AuthStream<S> {
    pub(super) fn new(inner: S) -> Self {
        Self {
            inner,
            state: State::Preface,
            out: Vec::new(),
            out_pos: 0,
            in_buf: Vec::new(),
            eof: false,
        }
    }

    /// Advances the framing state machine using bytes already in `self.in_buf`.
    fn process_in_buf(&mut self) {
        loop {
            match self.state {
                State::Preface => {
                    let check = self.in_buf.len().min(H2_PREFACE.len());
                    if self.in_buf[..check] != H2_PREFACE[..check] {
                        self.state = State::Passthrough;
                        self.out.extend_from_slice(&self.in_buf);
                        self.in_buf.clear();
                        return;
                    }
                    if self.in_buf.len() < H2_PREFACE.len() {
                        return;
                    }
                    self.out.extend_from_slice(&self.in_buf[..H2_PREFACE.len()]);
                    self.in_buf.drain(..H2_PREFACE.len());
                    self.state = State::FrameHeader;
                }
                State::FrameHeader => {
                    if self.in_buf.len() < FRAME_HEADER_LEN {
                        return;
                    }
                    let len = ((self.in_buf[0] as usize) << 16)
                        | ((self.in_buf[1] as usize) << 8)
                        | (self.in_buf[2] as usize);
                    let ftype = self.in_buf[3];
                    if ftype == FRAME_TYPE_HEADERS && len <= MAX_SANITIZE_FRAME {
                        self.state = State::BufferHeaders { total: FRAME_HEADER_LEN + len };
                    } else {
                        self.out.extend_from_slice(&self.in_buf[..FRAME_HEADER_LEN]);
                        self.in_buf.drain(..FRAME_HEADER_LEN);
                        self.state = if len == 0 {
                            State::FrameHeader
                        } else {
                            State::ForwardPayload { remaining: len }
                        };
                    }
                }
                State::BufferHeaders { total } => {
                    if self.in_buf.len() < total {
                        return;
                    }
                    let mut frame: Vec<u8> = self.in_buf.drain(..total).collect();
                    rewrite_headers_frame(&mut frame);
                    self.out.extend_from_slice(&frame);
                    self.state = State::FrameHeader;
                }
                State::ForwardPayload { remaining } => {
                    if remaining == 0 {
                        self.state = State::FrameHeader;
                        continue;
                    }
                    if self.in_buf.is_empty() {
                        return;
                    }
                    let take = remaining.min(self.in_buf.len());
                    self.out.extend_from_slice(&self.in_buf[..take]);
                    self.in_buf.drain(..take);
                    let left = remaining - take;
                    self.state = if left == 0 {
                        State::FrameHeader
                    } else {
                        State::ForwardPayload { remaining: left }
                    };
                }
                State::Passthrough => {
                    if !self.in_buf.is_empty() {
                        self.out.extend_from_slice(&self.in_buf);
                        self.in_buf.clear();
                    }
                    return;
                }
            }
        }
    }

    fn drain_out(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        let avail = self.out.len() - self.out_pos;
        if avail == 0 {
            return false;
        }
        let n = avail.min(buf.remaining());
        buf.put_slice(&self.out[self.out_pos..self.out_pos + n]);
        self.out_pos += n;
        if self.out_pos == self.out.len() {
            self.out.clear();
            self.out_pos = 0;
        }
        true
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for H2AuthStream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            if this.drain_out(buf) {
                return Poll::Ready(Ok(()));
            }
            this.process_in_buf();
            if this.drain_out(buf) {
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }

            // Direct zero-copy fast paths when no framed bytes are buffered.
            match this.state {
                State::Passthrough if this.in_buf.is_empty() => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                State::ForwardPayload { remaining } if this.in_buf.is_empty() && remaining > 0 => {
                    let cap = buf.remaining().min(remaining);
                    let mut sub = buf.take(cap);
                    return match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            // SAFETY: `sub` wrote `n` initialized bytes into `buf`'s unfilled region.
                            unsafe { buf.assume_init(n) };
                            buf.advance(n);
                            if n == 0 {
                                this.eof = true;
                            } else if n >= remaining {
                                this.state = State::FrameHeader;
                            } else {
                                this.state = State::ForwardPayload { remaining: remaining - n };
                            }
                            Poll::Ready(Ok(()))
                        }
                    };
                }
                _ => {}
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        this.eof = true;
                        if !this.in_buf.is_empty() {
                            this.out.extend_from_slice(&this.in_buf);
                            this.in_buf.clear();
                        }
                        if this.drain_out(buf) {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    this.in_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for H2AuthStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Rewrites any invalid literal `:authority` value in an HTTP/2 `HEADERS`
/// frame to a valid `http::uri::Authority` of identical uncompressed length.
/// Malformed or valid frames are left byte-for-byte untouched so `h2` handles
/// them directly.
fn rewrite_headers_frame(frame: &mut Vec<u8>) {
    if frame.len() < FRAME_HEADER_LEN || frame[3] != FRAME_TYPE_HEADERS {
        return;
    }
    let payload_len = ((frame[0] as usize) << 16) | ((frame[1] as usize) << 8) | (frame[2] as usize);
    if FRAME_HEADER_LEN + payload_len != frame.len() {
        return;
    }
    let flags = frame[4];
    let mut hdr_start = FRAME_HEADER_LEN;
    let mut hdr_end = frame.len();
    if flags & FLAG_PADDED != 0 {
        if hdr_start >= hdr_end {
            return;
        }
        let pad_len = frame[hdr_start] as usize;
        hdr_start += 1;
        if pad_len > hdr_end - hdr_start {
            return;
        }
        hdr_end -= pad_len;
    }
    if flags & FLAG_PRIORITY != 0 {
        if hdr_end - hdr_start < 5 {
            return;
        }
        hdr_start += 5;
    }

    let block = &frame[hdr_start..hdr_end];
    let mut edits: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    let mut pos = 0usize;
    while pos < block.len() {
        let b = block[pos];
        if b & 0x80 != 0 {
            // Indexed Header Field (RFC 7541 §6.1)
            let Some((_, n)) = decode_int(&block[pos..], 7) else { return };
            pos += n;
        } else if b & 0xe0 == 0x20 {
            // Dynamic Table Size Update (RFC 7541 §6.3)
            let Some((_, n)) = decode_int(&block[pos..], 5) else { return };
            pos += n;
        } else {
            // Literal Header Field (RFC 7541 §6.2)
            let prefix = if b & 0xc0 == 0x40 { 6 } else { 4 };
            let Some((name_idx, n)) = decode_int(&block[pos..], prefix) else { return };
            pos += n;
            let is_authority = if name_idx == 1 {
                // Static table index 1 is `:authority`.
                true
            } else if name_idx == 0 {
                let Some((name_h, name_bytes, consumed)) = parse_hpack_str(&block[pos..]) else { return };
                pos += consumed;
                if name_h {
                    huffman_decode(name_bytes).as_deref() == Some(b":authority".as_slice())
                } else {
                    name_bytes == b":authority"
                }
            } else {
                false
            };

            let val_field_start = pos;
            let Some((val_h, val_bytes, consumed)) = parse_hpack_str(&block[pos..]) else { return };
            pos += consumed;
            let val_field_end = pos;

            if is_authority {
                let decoded_owned;
                let raw: &[u8] = if val_h {
                    let Some(d) = huffman_decode(val_bytes) else { return };
                    decoded_owned = d;
                    &decoded_owned
                } else {
                    val_bytes
                };
                if !raw.is_empty() && !is_valid_authority(raw) {
                    let clean = sanitize_authority(raw);
                    let old_span = val_field_end - val_field_start;
                    let mut encoded = encode_hpack_str(&clean, false);
                    let projected = payload_len.saturating_sub(old_span).saturating_add(encoded.len());
                    if projected > DEFAULT_MAX_FRAME_SIZE && payload_len <= DEFAULT_MAX_FRAME_SIZE {
                        // Prefer Huffman so we never push a valid frame across
                        // the default 16 KiB SETTINGS_MAX_FRAME_SIZE limit.
                        encoded = encode_hpack_str(&clean, true);
                        if payload_len.saturating_sub(old_span).saturating_add(encoded.len()) > DEFAULT_MAX_FRAME_SIZE {
                            // `'a'` has the shortest RFC 7541 Huffman code (5 bits),
                            // so encoding all `'a'` is always <= the original wire length.
                            let min_clean = vec![b'a'; raw.len()];
                            encoded = encode_hpack_str(&min_clean, true);
                        }
                    }
                    edits.push((hdr_start + val_field_start, hdr_start + val_field_end, encoded));
                }
            }
        }
    }

    if edits.is_empty() {
        return;
    }

    let mut new_frame = Vec::with_capacity(frame.len() + 32);
    let mut cursor = 0usize;
    for (start, end, replacement) in edits {
        new_frame.extend_from_slice(&frame[cursor..start]);
        new_frame.extend_from_slice(&replacement);
        cursor = end;
    }
    new_frame.extend_from_slice(&frame[cursor..]);

    let new_payload_len = new_frame.len() - FRAME_HEADER_LEN;
    if new_payload_len > 0x00ff_ffff {
        return;
    }
    new_frame[0] = ((new_payload_len >> 16) & 0xff) as u8;
    new_frame[1] = ((new_payload_len >> 8) & 0xff) as u8;
    new_frame[2] = (new_payload_len & 0xff) as u8;
    *frame = new_frame;
}

fn is_valid_authority(raw: &[u8]) -> bool {
    tonic::codegen::http::uri::Authority::try_from(raw).is_ok()
}

/// Produces a valid `http::uri::Authority` with the exact same byte length as
/// `raw` (requires `!raw.is_empty()`). Keeps ASCII alphanumerics and safe
/// interior dots, replacing percent-escapes/slashes/etc. with `-` (or `x` at
/// boundaries).
fn sanitize_authority(raw: &[u8]) -> Vec<u8> {
    let n = raw.len();
    let mut out = Vec::with_capacity(n);
    for (i, &b) in raw.iter().enumerate() {
        let edge = i == 0 || i + 1 == n;
        let c = if b.is_ascii_alphanumeric() {
            b.to_ascii_lowercase()
        } else if !edge && b == b'.' && out.last().copied() != Some(b'.') {
            b'.'
        } else if !edge {
            b'-'
        } else {
            b'x'
        };
        out.push(c);
    }
    if is_valid_authority(&out) {
        out
    } else {
        vec![b'x'; n]
    }
}

/// Decodes an HPACK integer with an `N`-bit prefix (RFC 7541 §5.1).
fn decode_int(buf: &[u8], prefix_bits: u8) -> Option<(usize, usize)> {
    let first = *buf.first()?;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (first & mask) as usize;
    if val < mask as usize {
        return Some((val, 1));
    }
    let mut shift = 0u32;
    let mut idx = 1usize;
    loop {
        let b = *buf.get(idx)?;
        idx += 1;
        if shift >= 28 {
            return None;
        }
        val = val.checked_add(((b & 0x7f) as usize) << shift)?;
        shift += 7;
        if b & 0x80 == 0 {
            return Some((val, idx));
        }
    }
}

/// Encodes an HPACK integer with an `N`-bit prefix and fixed high bits.
fn encode_int(out: &mut Vec<u8>, high_bits: u8, prefix_bits: u8, mut val: usize) {
    let mask = (1usize << prefix_bits) - 1;
    if val < mask {
        out.push(high_bits | (val as u8));
        return;
    }
    out.push(high_bits | (mask as u8));
    val -= mask;
    while val >= 128 {
        out.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

/// Parses an HPACK string literal (RFC 7541 §5.2), returning
/// `(is_huffman, raw_payload_bytes, total_bytes_consumed)`.
fn parse_hpack_str(buf: &[u8]) -> Option<(bool, &[u8], usize)> {
    let first = *buf.first()?;
    let h = (first & 0x80) != 0;
    let (len, header_len) = decode_int(buf, 7)?;
    let end = header_len.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some((h, &buf[header_len..end], end))
}

fn encode_hpack_str(raw: &[u8], huffman: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if huffman {
        let encoded = huffman_encode(raw);
        encode_int(&mut out, 0x80, 7, encoded.len());
        out.extend_from_slice(&encoded);
    } else {
        encode_int(&mut out, 0x00, 7, raw.len());
        out.extend_from_slice(raw);
    }
    out
}

/// RFC 7541 Appendix B Huffman code table: `(code, bit_length)` for bytes 0..=255.
const HUFFMAN_TABLE: [(u32, u8); 256] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28),
    (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
    (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
    (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
    (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28),
    (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
    (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11),
    (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6),
    (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
    (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
    (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7),
    (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7),
    (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
    (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13),
    (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
    (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
    (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
    (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5),
    (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15),
    (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
    (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
    (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23),
    (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23),
    (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23),
    (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
    (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23),
    (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
    (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22),
    (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24),
    (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23),
    (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
    (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23),
    (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22),
    (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19),
    (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
    (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27),
    (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25),
    (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27),
    (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26),
    (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27),
    (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21),
    (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
    (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25),
    (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26),
    (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27),
    (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
    (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
];

#[derive(Clone, Copy)]
struct TrieNode {
    child: [u16; 2],
    sym: Option<u8>,
}

fn huffman_trie() -> &'static [TrieNode] {
    static TRIE: OnceLock<Vec<TrieNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![TrieNode { child: [0, 0], sym: None }];
        for (sym, &(code, len)) in HUFFMAN_TABLE.iter().enumerate() {
            let mut cur = 0usize;
            for shift in (0..len).rev() {
                let bit = ((code >> shift) & 1) as usize;
                let next = nodes[cur].child[bit] as usize;
                if next == 0 {
                    let id = nodes.len() as u16;
                    nodes.push(TrieNode { child: [0, 0], sym: None });
                    nodes[cur].child[bit] = id;
                    cur = id as usize;
                } else {
                    cur = next;
                }
            }
            nodes[cur].sym = Some(sym as u8);
        }
        nodes
    })
}

/// Decodes an RFC 7541 Huffman-encoded byte string, validating EOS/padding.
fn huffman_decode(src: &[u8]) -> Option<Vec<u8>> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(src.len() * 2);
    let mut cur = 0usize;
    let mut pending_bits = 0u8;
    let mut all_ones = true;
    for &byte in src {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            let next = trie[cur].child[bit] as usize;
            if next == 0 {
                return None;
            }
            cur = next;
            pending_bits += 1;
            all_ones &= bit == 1;
            if let Some(sym) = trie[cur].sym {
                out.push(sym);
                cur = 0;
                pending_bits = 0;
                all_ones = true;
            }
        }
    }
    if pending_bits >= 8 || (pending_bits > 0 && !all_ones) {
        return None;
    }
    Some(out)
}

/// Encodes `src` using the RFC 7541 Appendix B Huffman code with EOS 1-padding.
fn huffman_encode(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    let mut acc = 0u64;
    let mut bits = 0u8;
    for &b in src {
        let (code, len) = HUFFMAN_TABLE[b as usize];
        acc = (acc << len) | (code as u64);
        bits += len;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 {
        let pad = 8 - bits;
        let last = ((acc << pad) | ((1u64 << pad) - 1)) & 0xff;
        out.push(last as u8);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn huffman_table_satisfies_exact_kraft_equality_and_prefix_freedom() {
        // Every 30-bit prefix is covered by exactly one of the 256 symbols or
        // the 30-bit EOS code (0x3fffffff).
        let mut sum: u64 = 1; // 2^(30 - 30) for EOS
        for &(code, len) in &HUFFMAN_TABLE {
            assert!((5..=30).contains(&len));
            assert!(code < (1u32 << len));
            sum += 1u64 << (30 - len);
        }
        assert_eq!(sum, 1u64 << 30, "RFC 7541 Huffman table must be a complete prefix code");

        // All 256 byte values round-trip cleanly.
        let all: Vec<u8> = (0u8..=255).collect();
        let enc = huffman_encode(&all);
        assert_eq!(huffman_decode(&enc).as_deref(), Some(all.as_slice()));
    }

    #[test]
    fn huffman_matches_rfc7541_appendix_c4_vectors() {
        assert_eq!(huffman_encode(b"www.example.com"), [0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff]);
        assert_eq!(huffman_encode(b"no-cache"), [0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]);
        assert_eq!(huffman_encode(b"custom-key"), [0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f]);
        assert_eq!(huffman_encode(b"custom-value"), [0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf]);
        assert_eq!(huffman_decode(&[0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff]).as_deref(), Some(b"www.example.com".as_slice()));
    }

    fn make_headers_frame(stream_id: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut f = Vec::with_capacity(FRAME_HEADER_LEN + len);
        f.push(((len >> 16) & 0xff) as u8);
        f.push(((len >> 8) & 0xff) as u8);
        f.push((len & 0xff) as u8);
        f.push(FRAME_TYPE_HEADERS);
        f.push(flags);
        f.extend_from_slice(&stream_id.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn rewrites_grpc_go_percent_encoded_unix_authority_preserving_uncompressed_length() {
        let orig_auth = b"%2Frun%2Fkiri%2Fcri.sock";
        assert!(!is_valid_authority(orig_auth));

        // Realistic grpc-go 1.83 HEADERS block:
        // :method POST (0x83), :scheme http (0x86),
        // :path /runtime.v1.RuntimeService/Version (0x44 + literal),
        // :authority %2Frun%2Fkiri%2Fcri.sock (0x41 + Huffman literal, indexed!),
        // content-type application/grpc (0x5f + literal).
        let mut block = Vec::new();
        block.push(0x83); // :method POST
        block.push(0x86); // :scheme http
        block.push(0x44); // :path (indexed)
        block.extend_from_slice(&encode_hpack_str(b"/runtime.v1.RuntimeService/Version", true));
        block.push(0x41); // :authority (incremental indexing!)
        block.extend_from_slice(&encode_hpack_str(orig_auth, true));
        block.push(0x5f); // content-type (static index 31)
        block.extend_from_slice(&encode_hpack_str(b"application/grpc", true));

        let mut frame = make_headers_frame(1, 0x04, &block);
        rewrite_headers_frame(&mut frame);

        // Parse back the rewritten frame length and extract the rewritten :authority.
        let new_len = ((frame[0] as usize) << 16) | ((frame[1] as usize) << 8) | (frame[2] as usize);
        assert_eq!(new_len + FRAME_HEADER_LEN, frame.len());

        // Find the 0x41 (:authority) entry in the rewritten block.
        let rblock = &frame[FRAME_HEADER_LEN..];
        let mut pos = 2; // skip 0x83, 0x86
        assert_eq!(rblock[pos], 0x44);
        pos += 1;
        let (_, _, c) = parse_hpack_str(&rblock[pos..]).unwrap();
        pos += c;
        assert_eq!(rblock[pos], 0x41, "HPACK indexing bit must stay identical");
        pos += 1;
        let (h, val, c) = parse_hpack_str(&rblock[pos..]).unwrap();
        pos += c;
        let decoded = if h { huffman_decode(val).unwrap() } else { val.to_vec() };
        assert_eq!(decoded.len(), orig_auth.len(), "uncompressed byte length must match for HPACK dynamic table accounting");
        assert!(is_valid_authority(&decoded), "rewritten authority {:?} must be valid", String::from_utf8_lossy(&decoded));
        // Following header (content-type) must remain intact.
        assert_eq!(rblock[pos], 0x5f);
    }

    #[test]
    fn leaves_valid_authority_and_padded_priority_frames_intact() {
        let mut block = Vec::new();
        block.push(0x83);
        block.push(0x41);
        block.extend_from_slice(&encode_hpack_str(b"localhost", true));
        let original = make_headers_frame(1, 0x04, &block);
        let mut copy = original.clone();
        rewrite_headers_frame(&mut copy);
        assert_eq!(copy, original, "valid authority must not be modified");

        // PADDED + PRIORITY frame with invalid authority.
        let mut payload = Vec::new();
        payload.push(3); // pad_len = 3
        payload.extend_from_slice(&[0, 0, 0, 0, 15]); // 5-byte PRIORITY
        payload.push(0x01); // :authority without indexing
        payload.extend_from_slice(&encode_hpack_str(b"%2Ftmp%2Fs.sock", false));
        payload.extend_from_slice(&[0, 0, 0]); // 3 bytes padding
        let mut padded = make_headers_frame(3, 0x04 | FLAG_PADDED | FLAG_PRIORITY, &payload);
        rewrite_headers_frame(&mut padded);
        // Trailing 3 zero pad bytes preserved, authority fixed in-place.
        assert_eq!(&padded[padded.len() - 3..], &[0, 0, 0]);
        let (h, val, _) = parse_hpack_str(&padded[FRAME_HEADER_LEN + 1 + 5 + 1..]).unwrap();
        assert!(!h);
        assert_eq!(val.len(), b"%2Ftmp%2Fs.sock".len());
        assert!(is_valid_authority(val));
    }

    #[test]
    fn stream_handles_one_byte_reads_data_frames_and_passthrough() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            // 1. HTTP/2 stream with preface + SETTINGS + HEADERS (bad :authority) + DATA, read 1 byte at a time.
            let (mut client, server) = tokio::io::duplex(4096);
            let mut wrapped = H2AuthStream::new(server);

            let mut wire = Vec::new();
            wire.extend_from_slice(H2_PREFACE);
            // Empty SETTINGS frame (type 0x04)
            wire.extend_from_slice(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0]);
            // HEADERS frame with percent-encoded :authority
            let mut hblock = vec![0x41];
            hblock.extend_from_slice(&encode_hpack_str(b"%2Frun%2Fkiri%2Fcri.sock", true));
            wire.extend_from_slice(&make_headers_frame(1, 0x04, &hblock));
            // DATA frame (type 0x00, 5 bytes)
            wire.extend_from_slice(&[0, 0, 5, 0x00, 0x01, 0, 0, 0, 1]);
            wire.extend_from_slice(b"hello");

            let writer = tokio::spawn(async move {
                client.write_all(&wire).await.unwrap();
                client.shutdown().await.unwrap();
            });

            let mut out = Vec::new();
            let mut one = [0u8; 1];
            while wrapped.read(&mut one).await.unwrap() == 1 {
                out.push(one[0]);
            }
            writer.await.unwrap();

            assert!(out.starts_with(H2_PREFACE));
            assert!(out.ends_with(b"hello"));
            // Verify the HEADERS frame inside `out` has been rewritten.
            let hdr_off = H2_PREFACE.len() + FRAME_HEADER_LEN; // after SETTINGS
            assert_eq!(out[hdr_off + 3], FRAME_TYPE_HEADERS);
            let hlen = ((out[hdr_off] as usize) << 16) | ((out[hdr_off + 1] as usize) << 8) | (out[hdr_off + 2] as usize);
            let (h, val, _) = parse_hpack_str(&out[hdr_off + FRAME_HEADER_LEN + 1..hdr_off + FRAME_HEADER_LEN + hlen]).unwrap();
            let decoded = if h { huffman_decode(val).unwrap() } else { val.to_vec() };
            assert!(is_valid_authority(&decoded));
            assert_eq!(decoded.len(), b"%2Frun%2Fkiri%2Fcri.sock".len());

            // 2. Non-HTTP/2 traffic passes through verbatim.
            let (mut client2, server2) = tokio::io::duplex(256);
            let mut wrapped2 = H2AuthStream::new(server2);
            client2.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            client2.shutdown().await.unwrap();
            let mut plain = Vec::new();
            wrapped2.read_to_end(&mut plain).await.unwrap();
            assert_eq!(plain, b"GET / HTTP/1.1\r\n\r\n");
        });
    }
}
