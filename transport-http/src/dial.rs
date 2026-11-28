// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DIAL SIDE'S HTTP/1.1 KEEP-ALIVE FAST PATH (SR6). A dialled HTTP/1.1 conn holds no hyper connection
//! until a request needs one: while it holds none, an exchange is served here, in the trait calls
//! themselves: no task on the conn's executor, no hub lock, one walk of each head. What this session writes
//! and tells, and when, is hyper's client, call for call: the same wire bytes under the same labels (sealed
//! places included), the same end marks (the hub's own [`Wire`] and verdict), the same STREAM_* records,
//! NO_NEW_STREAMS, BUSY, WAKE_AT and CLOSE.
//!
//! WHICH REQUEST IS TAKEN. Only a request whose bytes are all in the one `emit` that opens it (a whole
//! head, or a head with its whole body of a stated length, under 256 KiB), with no line that changes how
//! hyper frames or keeps the conn (`connection`, `transfer-encoding`, `upgrade`, `expect`), a method other
//! than CONNECT, and a target hyper writes as given. Anything else, decided before a byte of it is read
//! into the session, makes hyper's client connection, exactly as `begin` made it before the fast path
//! (numbered after the fast path's streams, with what the fast path still owed handed to the hub), and
//! hyper then serves the conn for its life.
//!
//! THE ANSWER. hyper never saw a fast request, so the answer is read here to the end, as hyper's client
//! reads it ([`Dial::head`], [`Dial::body`]): httparse with hyper's configuration and limits (100 lines,
//! the 400 KiB read bound, 64 KiB names), hyper's gating of a head re-read until its end can be in the
//! bytes, 1xx skipped (101: the head, then the conn is over), hyper's decoder choice (204/304/HEAD,
//! `transfer-encoding` last coding, content-length lists, close-delimited), its chunked decoder state for
//! state (extension and trailer limits), its keep-alive rules (HTTP/1.0, `connection` tokens), and what its
//! connection does after the answer (a byte past the answer on an idle conn, the end of the conn). A failure
//! is hyper's: STREAM_RESET with RESET_PROTOCOL, and the conn is over.

use busbar_plugin_sdk::fail::{
    failed::{F_LIMIT, F_PROTOCOL},
    refused, Fail,
};
use busbar_plugin_sdk::kinds::transport::transport::{
    tag, CloseRec, StreamBody, StreamFlow, StreamHead, WakeAt, CLOSE_GRACEFUL, CR_REVOKED,
    SH_END_STREAM,
};
use busbar_plugin_sdk::memio::records::{
    self, piece, StreamReset, WireEnd, END_FAILED, WIRE_CONTROL, WIRE_PAYLOAD,
};
use busbar_plugin_sdk::memio::{Ended, MemIo, MemLabels, MemStream, Shape};
use busbar_plugin_sdk::records::{tag as generic, Full, Records, Reply, U32Rec, U64Rec, Writer};
use zeroize::Zeroize;

use crate::fast::{grow_wiped, put, wipe_free, HOLD_MAX};
use crate::hub::{Call, Wire, HIGH_WATER, RESET_PROTOCOL, RESET_TIMEOUT};
use crate::settings::Settings;
use crate::{h1, target, wire};

/// hyper's first read of a head (its read buffer's first size).
const READ_FIRST: usize = h1::FIRST_READ;
/// hyper's read buffer bound: a head not whole in this many bytes is too large.
const READ_MAX: usize = HOLD_MAX;
/// hyper's most lines in a head (and in a chunked body's trailers).
const MAX_HEADERS: usize = 100;
/// The most bytes one STREAM_BODY record carries.
const PIECE: usize = 16 * 1024;
/// hyper's bound on a chunked body's extension bytes, over the whole body.
const EXTENSIONS_LIMIT: u64 = 16 * 1024;
/// hyper's bound on a chunked body's trailer bytes.
const TRAILER_LIMIT: usize = 16 * 1024;
/// hyper's largest content length (`DecodedLength::MAX_LEN`).
const LEN_MAX: u64 = u64::MAX - 2;
/// The most lines a request the fast path takes may carry.
const LINES_MAX: usize = 64;
/// The longest method the fast path takes.
const METHOD_MAX: usize = 20;

fn refuse(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, text)
}

/// The bytes of `part`, a view into `whole`, as (offset, length).
fn span(whole: &[u8], part: &[u8]) -> (u32, u32) {
    let at = (part.as_ptr() as usize).saturating_sub(whole.as_ptr() as usize);
    (
        u32::try_from(at).unwrap_or(u32::MAX),
        u32::try_from(part.len()).unwrap_or(u32::MAX),
    )
}

fn at(bytes: &[u8], (from, len): (u32, u32)) -> &[u8] {
    let from = from as usize;
    bytes
        .get(from..from.saturating_add(len as usize))
        .unwrap_or_default()
}

/// A sealed record's body: the name and the sealed value's length (`wire::read_request_head`'s reading).
fn sealed(body: &[u8]) -> Option<(&[u8], u32)> {
    let fixed = body.get(..8)?;
    let name_len = u32::from_le_bytes([fixed[0], fixed[1], fixed[2], fixed[3]]);
    let len = u32::from_le_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
    let name = body.get(8..)?;
    if u32::try_from(name.len()).ok()? != name_len || name.is_empty() || len == 0 {
        return None;
    }
    Some((name, len))
}

/// One line of an engine's request head: offsets into its records. `sealed`: the sealed value's length (0:
/// a plain line, whose value is `value`).
#[derive(Clone, Copy)]
struct Line {
    name: (u32, u32),
    value: (u32, u32),
    sealed: u32,
}

/// What the fast path reads of an engine's request head, in one walk of its records.
struct ReqHead {
    method: (u32, u32),
    path: (u32, u32),
    authority: Option<(u32, u32)>,
    body_len: Option<u64>,
}

/// Reads `bytes` as a dialled request's head the fast path takes, with every check of
/// `wire::read_request_head`. `None`: hyper's (it refuses the head, or the fast path does not take it).
fn read_request(
    bytes: &[u8],
    lines: &mut Vec<Line>,
    queries: &mut Vec<((u32, u32), u32)>,
) -> Option<ReqHead> {
    lines.clear();
    queries.clear();
    let (mut method, mut path, mut authority, mut body_len) = (None, None, None, None);
    let mut saw_sealed_pair = false;
    let named = |lines: &[Line], name: &[u8]| {
        lines
            .iter()
            .any(|l| at(bytes, l.name).eq_ignore_ascii_case(name))
    };
    for rec in Records::new(bytes) {
        let rec = rec.ok()?;
        match rec.tag {
            generic::H_SEALED_QUERY => {
                if saw_sealed_pair {
                    return None;
                }
                let (name, len) = sealed(rec.body)?;
                queries.push((span(bytes, name), len));
            }
            generic::H_SEALED_PAIR => {
                let (name, len) = sealed(rec.body)?;
                if !h1::field_name(name) || lines.len() >= LINES_MAX || named(&lines[..], name) {
                    return None;
                }
                lines.push(Line {
                    name: span(bytes, name),
                    value: (0, 0),
                    sealed: len,
                });
                saw_sealed_pair = true;
            }
            generic::H_METHOD => {
                let m = rec.text().ok()?;
                if m.is_empty()
                    || m.len() > METHOD_MAX
                    || !m.bytes().all(|b| b.is_ascii_uppercase())
                    || m == "CONNECT"
                {
                    return None;
                }
                method = Some(span(bytes, m.as_bytes()));
            }
            generic::H_PATH => path = Some(span(bytes, rec.body)),
            generic::H_AUTHORITY => authority = Some(span(bytes, rec.text().ok()?.as_bytes())),
            generic::H_SCHEME => {
                rec.text().ok()?;
            }
            generic::H_BODY_LEN => {
                let n: U64Rec = rec.pod().ok()?;
                body_len = Some(n.value);
            }
            generic::PAIR => {
                let (name, value) = rec.pair().ok()?;
                let name = name.as_bytes();
                if !h1::field_name(name) || !h1::field_value(value) || lines.len() >= LINES_MAX {
                    return None;
                }
                if lines
                    .iter()
                    .any(|l| l.sealed != 0 && at(bytes, l.name).eq_ignore_ascii_case(name))
                {
                    return None;
                }
                lines.push(Line {
                    name: span(bytes, name),
                    value: span(bytes, value),
                    sealed: 0,
                });
            }
            _ => {}
        }
    }
    Some(ReqHead {
        method: method?,
        path: path?,
        authority,
        body_len,
    })
}

/// hyper's chunked decoder states.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ck {
    Start,
    Size,
    SizeLws,
    Ext,
    SizeLf,
    Body,
    BodyCr,
    BodyLf,
    Trailer,
    TrailerLf,
    EndCr,
    EndLf,
    End,
}

/// A chunked body under way, as hyper's decoder holds it.
struct Chunked {
    st: Ck,
    size: u64,
    ext: u64,
    trailers: Option<Vec<u8>>,
    count: usize,
}

/// How an answer's body is read (hyper's `Decoder`).
enum Dec {
    Length(u64),
    Chunked(Chunked),
    Eof,
}

enum Phase {
    /// Waiting for the answer's head; `partial`: the bytes hyper had when its last read of it was partial.
    Head {
        partial: Option<usize>,
    },
    Body(Dec),
}

/// The one exchange the fast path has in flight: its request is whole on the wire.
struct Exchange {
    id: u64,
    head_method: bool,
    /// The request ceiling's deadline (the exchange's sleep, from the request's `emit`).
    deadline: u64,
    phase: Phase,
    keep_alive: bool,
}

/// A header map's lines: (name, value) spans, as offsets into the head's bytes.
type Lines = [((u32, u32), (u32, u32))];

/// What reading the answer came to.
enum Outcome {
    More,
    Done,
    Fail,
}

/// A record told to the engine.
enum Told<'a> {
    Head {
        stream: u64,
        end: bool,
        status: u16,
        bytes: &'a [u8],
        lines: &'a Lines,
    },
    Body {
        stream: u64,
        bytes: &'a [u8],
    },
    Trailers {
        stream: u64,
        bytes: &'a [u8],
        lines: &'a Lines,
    },
    End(u64),
    Reset {
        stream: u64,
        code: u32,
    },
}

/// PAIR records of `lines` (offsets into `bytes`) in a header map's order: names lowered, lines of one name
/// together where the first of them stood.
fn put_lines(w: &mut impl Writer, bytes: &[u8], lines: &Lines) -> Result<(), Full> {
    let mut lowered = [0u8; 64];
    let mut long = Vec::new();
    for (i, (name, _)) in lines.iter().enumerate() {
        let name = at(bytes, *name);
        if lines[..i]
            .iter()
            .any(|(seen, _)| at(bytes, *seen).eq_ignore_ascii_case(name))
        {
            continue;
        }
        let lower: &[u8] = if name.len() <= lowered.len() {
            let l = &mut lowered[..name.len()];
            l.copy_from_slice(name);
            l.make_ascii_lowercase();
            l
        } else {
            long.clear();
            long.extend(name.iter().map(u8::to_ascii_lowercase));
            &long
        };
        let lower = std::str::from_utf8(lower).unwrap_or_default();
        for (other, value) in &lines[i..] {
            if at(bytes, *other).eq_ignore_ascii_case(name) {
                w.put_pair(generic::PAIR, lower, at(bytes, *value))?;
            }
        }
    }
    Ok(())
}

fn put_told(w: &mut impl Writer, t: &Told<'_>) -> Result<(), Full> {
    match *t {
        Told::Head {
            stream,
            end,
            status,
            bytes,
            lines,
        } => w.put_pod_nested(
            tag::STREAM_HEAD,
            &StreamHead {
                stream,
                flags: if end { SH_END_STREAM } else { 0 },
                _r: 0,
            },
            |n| {
                n.put_pod(
                    generic::H_STATUS,
                    &U32Rec {
                        value: u32::from(status),
                        _r: 0,
                    },
                )?;
                put_lines(n, bytes, lines)
            },
        ),
        Told::Body { stream, bytes } => w.put_pod_tail(
            tag::STREAM_BODY,
            &StreamBody {
                stream,
                flags: 0,
                _r: 0,
            },
            bytes,
        ),
        Told::Trailers {
            stream,
            bytes,
            lines,
        } => w.put_pod_nested(tag::STREAM_TRAILERS, &StreamFlow { stream }, |n| {
            put_lines(n, bytes, lines)
        }),
        Told::End(stream) => w.put_pod(tag::STREAM_END, &StreamFlow { stream }),
        Told::Reset { stream, code } => StreamReset {
            stream,
            code,
            flags: 0,
        }
        .put(w),
    }
}

/// The values of the lines named `want` (any case), in order.
fn values<'a>(
    bytes: &'a [u8],
    lines: &'a Lines,
    want: &'static str,
) -> impl Iterator<Item = &'a [u8]> + 'a {
    lines
        .iter()
        .filter(move |(n, _)| at(bytes, *n).eq_ignore_ascii_case(want.as_bytes()))
        .map(move |(_, v)| at(bytes, *v))
}

/// hyper's `is_complete_fast`: the end of a head can be in `bytes` past what was read before.
fn is_complete_fast(bytes: &[u8], prev_len: usize) -> bool {
    let start = prev_len.saturating_sub(3).min(bytes.len());
    let bytes = &bytes[start..];
    for (i, b) in bytes.iter().copied().enumerate() {
        if b == b'\r' {
            if bytes[i + 1..].chunks(3).next() == Some(&b"\n\r\n"[..]) {
                return true;
            }
        } else if b == b'\n'
            && (bytes.get(i + 1) == Some(&b'\n')
                || bytes[i + 1..].chunks(2).next() == Some(&b"\r\n"[..]))
        {
            return true;
        }
    }
    false
}

/// A chunk size digit.
fn hex(size: u64, b: u8) -> Option<u64> {
    let d = match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => return None,
    };
    size.checked_mul(16)?.checked_add(u64::from(d))
}

/// A trailer byte, under hyper's bound.
fn push_trailer(ck: &mut Chunked, b: u8) -> Result<(), ()> {
    let Some(t) = ck.trailers.as_mut() else {
        return Err(());
    };
    grow_wiped(t, 1);
    t.push(b);
    if t.len() >= TRAILER_LIMIT {
        return Err(());
    }
    Ok(())
}

/// hyper's chunked decoder over `buf` from `at`: the data goes to `acc`. `Ok(true)`: the body is over.
/// `late` (bytes past the request ceiling, [`Late`]): ONE data frame at most, cut at hyper's read buffer.
fn decode_chunked(
    ck: &mut Chunked,
    buf: &[u8],
    at: &mut usize,
    acc: &mut Vec<u8>,
    eof: bool,
    late: Option<Late>,
) -> Result<bool, ()> {
    loop {
        match ck.st {
            Ck::End => return Ok(true),
            Ck::Body => {
                let avail = buf.len() - *at;
                if avail == 0 {
                    return if eof { Err(()) } else { Ok(false) };
                }
                let mut n = usize::try_from(ck.size).map_or(avail, |s| s.min(avail));
                if let Some(late) = late {
                    n = n.min(late.buffered(*at, buf.len()) - *at);
                }
                grow_wiped(acc, n);
                acc.extend_from_slice(&buf[*at..*at + n]);
                *at += n;
                ck.size -= n as u64;
                if ck.size == 0 {
                    ck.st = Ck::BodyCr;
                }
                if late.is_some() {
                    // hyper's exchange took this one frame before its sleep ended it.
                    return Ok(false);
                }
                continue;
            }
            _ => {}
        }
        let Some(&b) = buf.get(*at) else {
            return if eof { Err(()) } else { Ok(false) };
        };
        *at += 1;
        ck.st = match ck.st {
            Ck::Start => {
                ck.size = hex(ck.size, b).ok_or(())?;
                Ck::Size
            }
            Ck::Size => match b {
                b'\t' | b' ' => Ck::SizeLws,
                b';' => Ck::Ext,
                b'\r' => Ck::SizeLf,
                _ => {
                    ck.size = hex(ck.size, b).ok_or(())?;
                    Ck::Size
                }
            },
            Ck::SizeLws => match b {
                b'\t' | b' ' => Ck::SizeLws,
                b';' => Ck::Ext,
                b'\r' => Ck::SizeLf,
                _ => return Err(()),
            },
            Ck::Ext => match b {
                b'\r' => Ck::SizeLf,
                b'\n' => return Err(()),
                _ => {
                    ck.ext += 1;
                    if ck.ext >= EXTENSIONS_LIMIT {
                        return Err(());
                    }
                    Ck::Ext
                }
            },
            Ck::SizeLf => {
                if b != b'\n' {
                    return Err(());
                }
                if ck.size == 0 {
                    Ck::EndCr
                } else {
                    Ck::Body
                }
            }
            Ck::BodyCr => {
                if b != b'\r' {
                    return Err(());
                }
                Ck::BodyLf
            }
            Ck::BodyLf => {
                if b != b'\n' {
                    return Err(());
                }
                Ck::Start
            }
            Ck::Trailer => {
                push_trailer(ck, b)?;
                if b == b'\r' {
                    Ck::TrailerLf
                } else {
                    Ck::Trailer
                }
            }
            Ck::TrailerLf => {
                if b != b'\n' {
                    return Err(());
                }
                if ck.count >= MAX_HEADERS {
                    return Err(());
                }
                ck.count += 1;
                push_trailer(ck, b)?;
                Ck::EndCr
            }
            Ck::EndCr => {
                if b == b'\r' {
                    if ck.trailers.is_some() {
                        push_trailer(ck, b)?;
                    }
                    Ck::EndLf
                } else {
                    if ck.trailers.is_some() {
                        push_trailer(ck, b)?;
                    } else {
                        let mut t = Vec::with_capacity(64);
                        t.push(b);
                        ck.trailers = Some(t);
                    }
                    Ck::Trailer
                }
            }
            Ck::EndLf => {
                if b != b'\n' {
                    return Err(());
                }
                if ck.trailers.is_some() {
                    push_trailer(ck, b)?;
                }
                Ck::End
            }
            Ck::Body | Ck::End => ck.st,
        };
    }
}

/// hyper's adaptive read size (`ReadStrategy::Adaptive`): how many bytes its connection reads next, and
/// whether one short read already asked for a smaller size.
#[derive(Clone, Copy)]
struct ReadSize {
    next: usize,
    decrease_now: bool,
}

impl ReadSize {
    const FIRST: ReadSize = ReadSize {
        next: READ_FIRST,
        decrease_now: false,
    };

    /// hyper's `ReadStrategy::record`: a read that fills the size doubles it (up to the read buffer's
    /// bound); a size shrinks to its lower power of two only after two reads in a row below that.
    fn record(&mut self, bytes_read: usize) {
        if bytes_read >= self.next {
            self.next = self.next.saturating_mul(2).min(READ_MAX);
            self.decrease_now = false;
        } else {
            let decr_to = (usize::MAX >> (self.next.leading_zeros() + 2)) + 1;
            if bytes_read < decr_to {
                if self.decrease_now {
                    self.next = decr_to.max(READ_FIRST);
                    self.decrease_now = false;
                } else {
                    self.decrease_now = true;
                }
            } else {
                self.decrease_now = false;
            }
        }
    }

    /// hyper's connection reading `len` bytes that wait in the pipe: one read of the current size (or what
    /// is left) at a time.
    fn read_all(&mut self, mut len: usize) {
        while len > 0 {
            let n = self.next.min(len);
            self.record(n);
            len -= n;
        }
    }
}

/// An ingest at or past the request ceiling with no timer call between (hyper's timer fires in the same
/// run as its connection reads the bytes): hyper's connection hands its exchange the answer's head and
/// one body frame, cut where its read buffer ends, and then the exchange's sleep ends it. `old`: the
/// bytes hyper had read before this call; `size`: its read size then, at which it reads the call's own.
#[derive(Clone, Copy)]
struct Late {
    old: usize,
    size: ReadSize,
}

impl Late {
    /// Where hyper's read buffer ends when its decoder reads at `pos` (`total`: every byte here).
    fn buffered(self, pos: usize, total: usize) -> usize {
        let mut end = self.old;
        let mut size = self.size;
        while end <= pos && end < total {
            let n = size.next.min(total - end);
            size.record(n);
            end += n;
        }
        end.min(total)
    }
}

/// Moves the bytes past `n` to the front of `v`, wiping what they leave behind.
fn consume(v: &mut Vec<u8>, n: usize) {
    let n = n.min(v.len());
    if n == 0 {
        return;
    }
    let left = v.len() - n;
    v.copy_within(n.., 0);
    v[left..].zeroize();
    v.truncate(left);
}

/// The image's say on each labelled record as it leaves: the hub's `Leaving`, for the fast requests whose
/// output has not ended.
struct Leaving<'a> {
    reqs: &'a mut Vec<(u64, Wire)>,
}

impl Leaving<'_> {
    fn open(&self, stream: u64) -> Option<&Wire> {
        self.reqs
            .iter()
            .find(|(id, w)| *id == stream && w.told && !w.ended)
            .map(|(_, w)| w)
    }
}

impl Shape for Leaving<'_> {
    fn label(&self, stream: u64, class: u32) -> (u64, u32) {
        match self.open(stream) {
            Some(w) if class == WIRE_PAYLOAD && !w.refusal => (stream, WIRE_PAYLOAD),
            Some(_) => (stream, WIRE_CONTROL),
            None => (0, WIRE_CONTROL),
        }
    }

    fn wrote(&mut self, stream: u64, class: u32, len: usize) {
        if class != WIRE_PAYLOAD {
            return;
        }
        if let Some((_, w)) = self
            .reqs
            .iter_mut()
            .find(|(id, w)| *id == stream && w.told && !w.ended && !w.refusal)
        {
            w.payload_out = w.payload_out.saturating_add(len as u64);
        }
    }

    fn sealed(&self, stream: u64, _slot: u32, _offset: u32, _len: u32) -> Option<u64> {
        self.open(stream).map(|_| stream)
    }

    fn end(&mut self, stream: u64, how: Ended) -> Option<(u64, u32, u32)> {
        let (_, w) = self
            .reqs
            .iter_mut()
            .find(|(id, w)| *id == stream && !w.ended)?;
        // A successful end is stated only after the engine's END piece (rule L5): until then it waits.
        if !w.told || (!matches!(how, Ended::Failed(_)) && !w.engine_ended) {
            w.serializer = Some(how);
            return None;
        }
        let (how, arg) = w.verdict(how);
        w.ended = true;
        Some((stream, how, arg))
    }
}

/// One `emit`'s pieces, as `ClientSession::emit` takes them: the stream, the piece set, the lone piece's
/// argument (or HEAD's flags), and one entry per piece that carries bytes.
#[derive(Clone, Copy)]
pub(crate) struct Pieces<'a> {
    pub(crate) stream: u64,
    pub(crate) pieces: u32,
    pub(crate) arg: u32,
    pub(crate) blobs: &'a [&'a [u8]],
}

/// The fast path's state of one dialled HTTP/1.1 conn.
pub(crate) struct Dial {
    io: MemStream,
    labels: MemLabels,
    /// The highest stream number given (hyper's numbering continues after it).
    pub(crate) highest: u64,
    ex: Option<Exchange>,
    /// The output of each request whose end mark has not left yet (an answer with no room for its parts
    /// keeps them in the pipe; the next request's follow them), in stream order.
    reqs: Vec<(u64, Wire)>,
    /// The far end's bytes read and not yet consumed (wiped as they are).
    rbuf: Vec<u8>,
    /// hyper's read size after every byte the conn has read.
    read_size: ReadSize,
    /// The far end shut its side.
    eof: bool,
    /// hyper's connection would be over: nothing is read or written again, and the next answer that may
    /// say CLOSE says it.
    over: bool,
    /// The far end takes no new stream (an answer said `connection: close`), and whether that was told.
    pub(crate) no_new: bool,
    pub(crate) no_new_told: bool,
    /// The far end's last answer was HTTP/1.0 (hyper then writes the next request as HTTP/1.0).
    v10: bool,
    /// Records owed to the engine that no answer had room for.
    events: Reply,
    /// End marks this session states itself.
    ends: Vec<WireEnd>,
    /// The encoded request head, the body pieces being told: kept while the conn is active, wiped.
    buf: Vec<u8>,
    acc: Vec<u8>,
    /// The request's lines and sealed queries, the answer's lines (offsets), kept while the conn is active.
    lines: Vec<Line>,
    queries: Vec<((u32, u32), u32)>,
    hdrs: Vec<((u32, u32), (u32, u32))>,
    marks: Vec<(usize, u32)>,
}

impl Dial {
    pub(crate) fn new(io: MemStream, labels: MemLabels) -> Dial {
        Dial {
            io,
            labels,
            highest: 0,
            ex: None,
            reqs: Vec::new(),
            rbuf: Vec::new(),
            read_size: ReadSize::FIRST,
            eof: false,
            over: false,
            no_new: false,
            no_new_told: false,
            v10: false,
            events: Reply::new(),
            ends: Vec::new(),
            buf: Vec::new(),
            acc: Vec::new(),
            lines: Vec::new(),
            queries: Vec::new(),
            hdrs: Vec::new(),
            marks: Vec::new(),
        }
    }

    /// What the fast path still owes, for the hub when hyper's connection takes the conn: the records no
    /// answer had room for, its own end marks, and the output state of each request whose bytes are still
    /// in the pipe (their labels are named for those streams).
    pub(crate) fn hand_over(&mut self) -> (Reply, Vec<WireEnd>, Vec<(u64, Wire)>) {
        (
            std::mem::take(&mut self.events),
            std::mem::take(&mut self.ends),
            std::mem::take(&mut self.reqs),
        )
    }

    fn known(&self, stream: u64) -> Result<(), Fail> {
        if stream != 0 && stream <= self.highest {
            Ok(())
        } else {
            Err(Fail::refused_because(
                refused::R_NOT_FOUND,
                "no such stream on this conn",
            ))
        }
    }

    /// Tells `t`: into the answer, unless older records wait or it has no room (then it waits too).
    fn tell(&mut self, out: &mut impl Writer, t: &Told<'_>) {
        if self.events.as_bytes().is_empty() && put_told(out, t).is_ok() {
            return;
        }
        let _ = put_told(&mut self.events, t);
    }

    /// The records owed from earlier answers go first.
    fn drain_owed(&mut self, out: &mut impl Writer) {
        if !self.events.as_bytes().is_empty() && out.put_records(&self.events).is_ok() {
            self.events = Reply::new();
        }
    }

    /// hyper's connection is over: what it read goes, wiped.
    fn close_conn(&mut self) {
        self.over = true;
        self.no_new = true;
        self.ex = None;
        wipe_free(&mut self.rbuf);
    }

    /// The pieces of one `emit` (see `ClientSession::emit`): `Ok(false)` hands the set, untouched, to
    /// hyper's client (a request the fast path does not take); `Ok(true)`: answered here.
    pub(crate) fn emit(
        &mut self,
        now: u64,
        set: Pieces<'_>,
        settings: &Settings,
        mio: &mut MemIo,
        out: &mut impl Writer,
    ) -> Result<bool, Fail> {
        let Pieces {
            stream,
            pieces,
            arg,
            blobs,
        } = set;
        if pieces & piece::TOGETHER != 0 {
            if pieces & !piece::TOGETHER != 0 {
                return Err(refuse("RESET, REFUSE, CONSUMED and CLOSE each come alone"));
            }
            if pieces & (piece::HEAD | piece::BODY) == piece::HEAD | piece::BODY
                && blobs
                    .get(1)
                    .is_some_and(|body| body.len() as u64 > settings.body_max)
            {
                return Err(Fail::failed_because(
                    F_LIMIT,
                    "the request body is over limits.request_body_max_bytes",
                ));
            }
            let mut it = blobs.iter().copied();
            let mut next = || {
                it.next()
                    .ok_or_else(|| refuse("a piece that carries bytes has no entry"))
            };
            let whole = pieces == (piece::HEAD | piece::END)
                || (pieces == piece::HEAD && arg & SH_END_STREAM != 0);
            if pieces & piece::HEAD != 0 {
                if stream != 0 {
                    return Err(refuse(
                        "a request head opens a stream: it comes on stream 0",
                    ));
                }
                let head = next()?;
                if self.over || self.no_new || self.ex.is_some() {
                    records::put_stream_busy(out)?;
                    return Ok(true);
                }
                let body: Option<&[u8]> = if whole {
                    Some(&[][..])
                } else if pieces == piece::HEAD | piece::BODY | piece::END {
                    blobs.get(1).copied()
                } else {
                    None
                };
                let taken = match body {
                    Some(body) => self.take(now, head, body, whole, settings),
                    _ => None,
                };
                let Some(id) = taken else {
                    return Ok(false);
                };
                out.put_pod(tag::STREAM_OPENED, &StreamFlow { stream: id })?;
                self.finish(mio, out, now, Call::Emit)?;
                return Ok(true);
            }
            // Pieces for a stream whose request is whole on the wire: hyper's queue takes none of them.
            if pieces & piece::BODY != 0 {
                next()?;
                self.known(stream)?;
            }
            if pieces & piece::TRAILERS != 0 {
                let pairs = next()?;
                self.known(stream)?;
                wire::read_pairs(pairs)?;
            }
            if pieces & piece::END != 0 {
                self.known(stream)?;
            }
            self.finish(mio, out, now, Call::Emit)?;
            return Ok(true);
        }
        match pieces {
            piece::CLOSE => {
                if arg == CR_REVOKED {
                    if self.ex.is_some() {
                        self.close_conn();
                    }
                    self.over = true;
                } else if self.ex.is_none() {
                    // hyper's connection, with no request in flight, ends with its sender.
                    self.over = true;
                }
                self.finish(mio, out, now, Call::Goodbye)?;
                return Ok(true);
            }
            piece::RESET | piece::REFUSE => {
                self.known(stream)?;
                if self.ex.as_ref().is_some_and(|e| e.id == stream) {
                    // The exchange gives its request up, and hyper's connection with it.
                    self.close_conn();
                }
            }
            piece::CONSUMED => {
                return Err(refuse(
                    "this session stated no S_MULTIPLEX: it takes no CONSUMED",
                ))
            }
            p if p & piece::IDLE != 0 => {
                return Err(refuse("a dialled conn takes no idle notice"));
            }
            _ => return Err(Fail::unsupported()),
        }
        self.finish(mio, out, now, Call::Emit)?;
        Ok(true)
    }

    /// Takes the request in `head` (and its whole `body`) as the conn's next stream and writes it as hyper's
    /// client writes it: the request line, the lines in a header map's order with the lines `open` and
    /// hyper add, the sealed places marked, the body. `None`: hyper's.
    fn take(
        &mut self,
        now: u64,
        head: &[u8],
        body: &[u8],
        whole: bool,
        settings: &Settings,
    ) -> Option<u64> {
        let req = read_request(head, &mut self.lines, &mut self.queries)?;
        if req.body_len.is_some_and(|n| n > settings.body_max) {
            return None;
        }
        let m = body.len() as u64;
        if !whole && (req.body_len != Some(m) || body.len() >= HIGH_WATER) {
            return None;
        }
        let is = |l: &Line, name: &str| at(head, l.name).eq_ignore_ascii_case(name.as_bytes());
        let mut cl_lines = 0usize;
        for l in &self.lines {
            if ["connection", "transfer-encoding", "upgrade", "expect"]
                .iter()
                .any(|n| is(l, n))
            {
                return None;
            }
            if is(l, "content-length") {
                if l.sealed != 0 {
                    return None;
                }
                cl_lines += 1;
                if !whole && (cl_lines > 1 || h1::from_digits(at(head, l.value)) != Some(m)) {
                    return None;
                }
            }
        }
        let method = at(head, req.method);
        let mut target = target::encode_target(at(head, req.path)).ok()?;
        let spans = if self.queries.is_empty() {
            Vec::new()
        } else {
            let qs: Vec<(&[u8], u32)> = self
                .queries
                .iter()
                .map(|(name, len)| (at(head, *name), *len))
                .collect();
            wire::seal_target(&mut target, &qs)
        };
        if !h1::plain_target(&target) {
            target.zeroize();
            return None;
        }
        #[cfg(test)]
        crate::hub::cost::walked_out(1);
        let host = if self.lines.iter().any(|l| is(l, "host")) {
            None
        } else {
            req.authority
                .map(|a| at(head, a))
                .filter(|a| h1::field_value(a))
        };
        let length = match req.body_len {
            Some(n) if cl_lines == 0 => Some(n),
            None if whole && cl_lines == 0 && matches!(method, b"POST" | b"PUT" | b"PATCH") => {
                Some(0)
            }
            _ => None,
        };

        // The head, as hyper's `Client::encode` writes it: fillers left out, their places marked.
        self.buf.zeroize();
        grow_wiped(
            &mut self.buf,
            head.len() + target.len() + host.map_or(0, <[u8]>::len) + 96,
        );
        self.marks.clear();
        let buf = &mut self.buf;
        let marks = &mut self.marks;
        buf.extend_from_slice(method);
        buf.push(b' ');
        let mut from = 0usize;
        for (offset, len) in &spans {
            let (offset, len) = (*offset as usize, *len as usize);
            buf.extend_from_slice(target.get(from..offset).unwrap_or_default());
            marks.push((buf.len(), len as u32));
            from = offset + len;
        }
        buf.extend_from_slice(target.get(from..).unwrap_or_default());
        buf.extend_from_slice(if self.v10 {
            b" HTTP/1.0\r\n"
        } else {
            b" HTTP/1.1\r\n"
        });
        let lines = &self.lines;
        for (i, l) in lines.iter().enumerate() {
            let name = at(head, l.name);
            if lines[..i]
                .iter()
                .any(|seen| at(head, seen.name).eq_ignore_ascii_case(name))
            {
                continue;
            }
            for other in &lines[i..] {
                if !at(head, other.name).eq_ignore_ascii_case(name) {
                    continue;
                }
                buf.extend(name.iter().map(u8::to_ascii_lowercase));
                buf.extend_from_slice(b": ");
                if other.sealed != 0 {
                    marks.push((buf.len(), other.sealed));
                } else {
                    buf.extend_from_slice(at(head, other.value));
                }
                buf.extend_from_slice(b"\r\n");
            }
        }
        if let Some(host) = host {
            buf.extend_from_slice(b"host: ");
            buf.extend_from_slice(host);
            buf.extend_from_slice(b"\r\n");
        }
        if let Some(n) = length {
            use std::io::Write as _;
            let _ = write!(buf, "content-length: {n}\r\n");
        }
        if self.v10 {
            // hyper keeps an HTTP/1.0 conn alive by asking for it.
            buf.extend_from_slice(b"connection: keep-alive\r\n");
        }
        buf.extend_from_slice(b"\r\n");
        target.zeroize();

        let id = self.highest + 1;
        self.highest = id;
        let mut was = 0usize;
        for (slot, (mark, len)) in self.marks.iter().enumerate() {
            put(&mut self.io, &self.labels, id, false, &self.buf[was..*mark]);
            self.labels
                .sealed(id, u32::try_from(slot).unwrap_or(u32::MAX), 0, *len);
            was = *mark;
        }
        put(&mut self.io, &self.labels, id, false, &self.buf[was..]);
        let sent = if whole { &[][..] } else { body };
        put(&mut self.io, &self.labels, id, true, sent);
        self.labels.end(id, Ended::Flush);
        self.reqs.push((
            id,
            Wire {
                told: true,
                handed: true,
                engine_ended: true,
                body_given: if whole { 0 } else { m },
                ..Wire::default()
            },
        ));
        let limit = u64::try_from(settings.request_timeout.as_nanos()).unwrap_or(u64::MAX);
        self.ex = Some(Exchange {
            id,
            head_method: method == b"HEAD",
            deadline: now.saturating_add(limit),
            phase: Phase::Head { partial: None },
            keep_alive: true,
        });
        Some(id)
    }

    /// Bytes from the conn (empty: its end).
    pub(crate) fn ingest(
        &mut self,
        now: u64,
        bytes: &[u8],
        mio: &mut MemIo,
        out: &mut impl Writer,
    ) -> Result<(), Fail> {
        self.drain_owed(out);
        if !self.over {
            if self.ex.is_none() {
                // hyper's connection between exchanges reads a byte as an unexpected message, and the end of
                // the conn as its end: either way it is over.
                self.close_conn();
            } else {
                let late = self
                    .ex
                    .as_ref()
                    .is_some_and(|e| now >= e.deadline)
                    .then_some(Late {
                        old: self.rbuf.len(),
                        size: self.read_size,
                    });
                self.read_size.read_all(bytes.len());
                if bytes.is_empty() {
                    self.eof = true;
                } else {
                    grow_wiped(&mut self.rbuf, bytes.len());
                    self.rbuf.extend_from_slice(bytes);
                }
                self.read(out, late);
                if late.is_some() && self.ex.is_some() {
                    // The answer did not end (nor fail) within what hyper handed the exchange.
                    self.time_out(out);
                }
            }
        }
        self.finish(mio, out, now, Call::Ingest)
    }

    /// The conn's own timer: the request ceiling.
    pub(crate) fn timer(
        &mut self,
        now: u64,
        mio: &mut MemIo,
        out: &mut impl Writer,
    ) -> Result<(), Fail> {
        self.drain_owed(out);
        if !self.over && self.ex.as_ref().is_some_and(|e| now >= e.deadline) {
            self.time_out(out);
        }
        self.finish(mio, out, now, Call::Ingest)
    }

    /// The exchange outran `limits.upstream_request_timeout_secs`: reset, and hyper's connection goes.
    fn time_out(&mut self, out: &mut impl Writer) {
        if let Some(id) = self.ex.as_ref().map(|e| e.id) {
            self.tell(
                out,
                &Told::Reset {
                    stream: id,
                    code: RESET_TIMEOUT,
                },
            );
        }
        self.close_conn();
    }

    /// Reads the answer from what arrived.
    fn read(&mut self, out: &mut impl Writer, late: Option<Late>) {
        let Some(mut ex) = self.ex.take() else {
            return;
        };
        let mut at = 0usize;
        let outcome = loop {
            if matches!(ex.phase, Phase::Body(_)) {
                break self.body(&mut ex, &mut at, out, late);
            }
            if let Some(outcome) = self.head(&mut ex, &mut at, out) {
                break outcome;
            }
        };
        consume(&mut self.rbuf, at);
        match outcome {
            Outcome::More => self.ex = Some(ex),
            Outcome::Fail => {
                self.tell(
                    out,
                    &Told::Reset {
                        stream: ex.id,
                        code: RESET_PROTOCOL,
                    },
                );
                self.close_conn();
            }
            Outcome::Done => {
                // hyper's connection after the answer: kept alive, or over (it may not be kept, a byte past
                // the answer is an unexpected message, the far end shut its side).
                if !ex.keep_alive || !self.rbuf.is_empty() || self.eof {
                    self.close_conn();
                }
            }
        }
    }

    /// The answer's head, as hyper's client parses it. `None`: the head was read and the body follows
    /// (`ex.phase` is the body's).
    fn head(
        &mut self,
        ex: &mut Exchange,
        at: &mut usize,
        out: &mut impl Writer,
    ) -> Option<Outcome> {
        loop {
            let Phase::Head { partial } = ex.phase else {
                return None;
            };
            let have = self.rbuf.len() - *at;
            if have == 0 {
                ex.phase = Phase::Head { partial: None };
                return Some(if self.eof {
                    Outcome::Fail
                } else {
                    Outcome::More
                });
            }
            let mut parsed = None;
            let mut tried = partial;
            // hyper's first read of a head is at most READ_FIRST bytes; after a partial read it parses again
            // only when the end of a head can be in what it read since.
            if tried.is_none() {
                let limit = have.min(READ_FIRST);
                match self.parse(*at, limit) {
                    Err(()) => return Some(Outcome::Fail),
                    Ok(Some(p)) => parsed = Some(p),
                    Ok(None) => tried = Some(limit),
                }
            }
            if parsed.is_none() {
                if let Some(prev) = tried.filter(|prev| have > *prev) {
                    let limit = have.min(READ_MAX);
                    let view = &self.rbuf[*at..*at + limit];
                    if is_complete_fast(view, prev) {
                        match self.parse(*at, limit) {
                            Err(()) => return Some(Outcome::Fail),
                            Ok(Some(p)) => parsed = Some(p),
                            Ok(None) => {}
                        }
                    }
                }
            }
            let Some((len, code, version)) = parsed else {
                let held = have.min(READ_MAX);
                if held >= READ_MAX {
                    return Some(Outcome::Fail);
                }
                ex.phase = Phase::Head {
                    partial: Some(held),
                };
                return Some(if self.eof {
                    Outcome::Fail
                } else {
                    Outcome::More
                });
            };
            if code == 100 || (102..=199).contains(&code) {
                // An informational answer: skipped, and the next head is read from what follows it.
                *at += len;
                ex.phase = Phase::Head { partial: None };
                continue;
            }
            // hyper's decoder.
            let lines = &self.hdrs[..];
            let bytes = &self.rbuf[*at..];
            let named = |want: &'static str| values(bytes, lines, want);
            let upgrade = code == 101;
            let dec = if upgrade || code == 204 || code == 304 || ex.head_method {
                None
            } else if let Some(last) = named("transfer-encoding").last() {
                if version == 0 {
                    return Some(Outcome::Fail);
                }
                if h1::is_chunked(last) {
                    Some(Dec::Chunked(Chunked {
                        st: Ck::Start,
                        size: 0,
                        ext: 0,
                        trailers: None,
                        count: 0,
                    }))
                } else {
                    Some(Dec::Eof)
                }
            } else {
                let mut length: Option<u64> = None;
                let mut any = false;
                let mut bad = false;
                for value in named("content-length") {
                    any = true;
                    let Some(text) = h1::to_str(value) else {
                        bad = true;
                        break;
                    };
                    for v in text.split(',') {
                        match h1::from_digits(v.trim().as_bytes()) {
                            Some(n) if length.is_none_or(|l| l == n) => length = Some(n),
                            _ => bad = true,
                        }
                    }
                }
                match (any, bad, length) {
                    (false, _, _) => Some(Dec::Eof),
                    (true, false, Some(n)) if n > LEN_MAX => return Some(Outcome::Fail),
                    (true, false, Some(0)) => None,
                    (true, false, Some(n)) => Some(Dec::Length(n)),
                    _ => return Some(Outcome::Fail),
                }
            };
            // hyper's keep-alive: HTTP/1.1 keeps unless a `connection` line says close; HTTP/1.0 only when one
            // says keep-alive (and a close said once is never undone).
            let mut keep = version == 1;
            let mut saw_close = false;
            for value in named("connection") {
                if saw_close || h1::has_token(value, "close") {
                    saw_close = true;
                    keep = false;
                } else if !keep {
                    keep = h1::has_token(value, "keep-alive");
                }
            }
            // The exchange's own reading of `connection: close` (its first line): no new stream.
            let closing = named("connection")
                .next()
                .is_some_and(|v| h1::has_token(v, "close"));
            #[cfg(test)]
            crate::hub::cost::walked_in(1);
            let head_at = *at;
            let end = dec.is_none();
            let t = Told::Head {
                stream: ex.id,
                end,
                status: code,
                bytes: &self.rbuf[head_at..],
                lines: &self.hdrs,
            };
            if !self.events.as_bytes().is_empty() || put_told(out, &t).is_err() {
                let _ = put_told(&mut self.events, &t);
            }
            self.v10 = version == 0;
            if closing {
                self.no_new = true;
            }
            ex.keep_alive = keep && !upgrade;
            *at += len;
            return match dec {
                None => Some(Outcome::Done),
                Some(dec) => {
                    ex.phase = Phase::Body(dec);
                    None
                }
            };
        }
    }

    /// Parses `limit` bytes from `from` as a response head: `(length, status, version)` and its lines in
    /// `self.hdrs` (offsets from `from`). `Ok(None)`: not whole yet; `Err`: hyper refuses it.
    fn parse(&mut self, from: usize, limit: usize) -> Result<Option<(usize, u16, u8)>, ()> {
        let view = &self.rbuf[from..from + limit];
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut res = httparse::Response::new(&mut headers);
        let len = match res.parse(view) {
            Ok(httparse::Status::Complete(len)) => len,
            Ok(httparse::Status::Partial) => return Ok(None),
            Err(_) => return Err(()),
        };
        let (Some(code), Some(version)) = (res.code, res.version) else {
            return Err(());
        };
        if code < 100 {
            return Err(());
        }
        self.hdrs.clear();
        for h in res.headers.iter() {
            if h.name.len() >= 1 << 16 {
                return Err(());
            }
            self.hdrs
                .push((span(view, h.name.as_bytes()), span(view, h.value)));
        }
        Ok(Some((len, code, version)))
    }

    /// The answer's body, as hyper's decoder reads it, told as STREAM_BODY (then STREAM_TRAILERS and
    /// STREAM_END once it is over).
    fn body(
        &mut self,
        ex: &mut Exchange,
        at: &mut usize,
        out: &mut impl Writer,
        late: Option<Late>,
    ) -> Outcome {
        let eof = self.eof;
        let total = self.rbuf.len();
        // Past the ceiling, one frame: what hyper's read buffer holds (or its next read, when empty).
        let avail = match late {
            Some(late) => late.buffered(*at, total) - *at,
            None => total - *at,
        };
        let r = match &mut ex.phase {
            Phase::Body(Dec::Length(rem)) => {
                let n = usize::try_from(*rem).map_or(avail, |r| r.min(avail));
                grow_wiped(&mut self.acc, n);
                self.acc.extend_from_slice(&self.rbuf[*at..*at + n]);
                *at += n;
                *rem -= n as u64;
                if *rem == 0 {
                    Ok(true)
                } else if eof {
                    Err(())
                } else {
                    Ok(false)
                }
            }
            Phase::Body(Dec::Eof) => {
                grow_wiped(&mut self.acc, avail);
                self.acc.extend_from_slice(&self.rbuf[*at..*at + avail]);
                *at += avail;
                Ok(eof)
            }
            Phase::Body(Dec::Chunked(ck)) => {
                decode_chunked(ck, &self.rbuf, at, &mut self.acc, eof, late)
            }
            Phase::Head { .. } => Ok(false),
        };
        // The body read so far.
        let mut acc = std::mem::take(&mut self.acc);
        for piece in acc.chunks(PIECE) {
            self.tell(
                out,
                &Told::Body {
                    stream: ex.id,
                    bytes: piece,
                },
            );
        }
        acc.zeroize();
        self.acc = acc;
        match r {
            Err(()) => Outcome::Fail,
            Ok(false) => Outcome::More,
            Ok(true) => {
                let trailers = match &mut ex.phase {
                    Phase::Body(Dec::Chunked(ck)) => ck.trailers.take().map(|t| (t, ck.count)),
                    _ => None,
                };
                if let Some((mut t, count)) = trailers {
                    let told = self.trailers(ex.id, &t, count, out);
                    t.zeroize();
                    if told.is_err() {
                        return Outcome::Fail;
                    }
                }
                self.tell(out, &Told::End(ex.id));
                Outcome::Done
            }
        }
    }

    /// A chunked body's trailers (hyper's `decode_trailers`), told.
    fn trailers(
        &mut self,
        id: u64,
        t: &[u8],
        count: usize,
        out: &mut impl Writer,
    ) -> Result<(), ()> {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let slots = headers.get_mut(..count).ok_or(())?;
        let parsed = match httparse::parse_headers(t, slots) {
            Ok(httparse::Status::Complete((_, parsed))) => parsed,
            _ => return Err(()),
        };
        let mut lines = std::mem::take(&mut self.hdrs);
        lines.clear();
        for h in parsed.iter() {
            if !h1::field_value(h.value) {
                self.hdrs = lines;
                return Err(());
            }
            lines.push((span(t, h.name.as_bytes()), span(t, h.value)));
        }
        self.tell(
            out,
            &Told::Trailers {
                stream: id,
                bytes: t,
                lines: &lines,
            },
        );
        self.hdrs = lines;
        Ok(())
    }

    /// `hub::finish` for the fast path, in its order: the bytes as labelled parts with the end marks
    /// reached (the events were told as they were read), the end marks this session states itself,
    /// NO_NEW_STREAMS, one WAKE_AT, CLOSE once the conn is over.
    pub(crate) fn finish(
        &mut self,
        mio: &mut MemIo,
        out: &mut impl Writer,
        now: u64,
        call: Call,
    ) -> Result<(), Fail> {
        let left = {
            let mut leaving = Leaving {
                reqs: &mut self.reqs,
            };
            mio.flush(out, &mut leaving)
        };
        if left.fault {
            return Err(Fail::failed_because(
                F_PROTOCOL,
                "the serializer wrote a byte it stated no label for",
            ));
        }
        if call == Call::Goodbye {
            for (id, w) in self.reqs.iter_mut() {
                if !w.ended {
                    w.ended = true;
                    self.ends.push(WireEnd {
                        stream: *id,
                        how: END_FAILED,
                        arg: 0,
                    });
                }
            }
        }
        self.reqs.retain(|(_, w)| !w.ended);
        let mut ends_left = false;
        while let Some(end) = self.ends.pop() {
            if end.put(out).is_err() {
                self.ends.push(end);
                ends_left = true;
                break;
            }
        }
        if call == Call::Ingest
            && !self.no_new_told
            && !self.over
            && self.no_new
            && records::put_no_new_streams(out).is_ok()
        {
            self.no_new_told = true;
        }
        let waiting = !self.events.as_bytes().is_empty();
        let unfinished = waiting || left.full || ends_left;
        let closed = self.over && !unfinished && left.held == 0;
        match call {
            Call::Goodbye => {
                out.put_pod(
                    tag::CLOSE,
                    &CloseRec {
                        how: CLOSE_GRACEFUL,
                        _r: 0,
                    },
                )?;
            }
            _ => {
                let wake = if unfinished || (closed && call != Call::Ingest) {
                    Some(now)
                } else {
                    self.ex.as_ref().map(|e| e.deadline)
                };
                if let Some(ns) = wake {
                    out.put_pod(tag::WAKE_AT, &WakeAt { mono_ns: ns })?;
                }
                if closed && call == Call::Ingest {
                    out.put_pod(
                        tag::CLOSE,
                        &CloseRec {
                            how: CLOSE_GRACEFUL,
                            _r: 0,
                        },
                    )?;
                }
            }
        }
        Ok(())
    }
}

/// The far end's bytes and the heads this session encoded are wiped before their blocks are freed.
impl Drop for Dial {
    fn drop(&mut self) {
        self.rbuf.zeroize();
        self.buf.zeroize();
        self.acc.zeroize();
    }
}
