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

use std::borrow::Cow;
use std::collections::VecDeque;

use busbar_plugin_sdk::fail::{
    failed::{F_LIMIT, F_PROTOCOL},
    Fail,
};
use busbar_plugin_sdk::memio::records::{self, piece, WireEnd, END_FAILED, WIRE_CONTROL};
use busbar_plugin_sdk::memio::{Ended, MemIo, MemLabels, MemStream, Shape};
use busbar_plugin_sdk::typed::transport::{
    close, piece as pc, Backlog, Head, HeadBuf, HeadWrite, Name,
};
use busbar_plugin_sdk::typed::Full;
use zeroize::{Zeroize, Zeroizing};

use crate::fast::{grow_wiped, known, put, wipe_free, HOLD_MAX};
use crate::h1::{at, span, NameGroups};
use crate::hub::{Call, Event, Wire, HIGH_WATER, RESET_PROTOCOL, RESET_TIMEOUT};
use crate::settings::Settings;
use crate::{h1, invalid, target, wire};
use crate::{Put, WireOutput};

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
    for rec in Head::of(bytes).fields() {
        let rec = rec.ok()?;
        match rec.name {
            Name::SealedQuery => {
                if saw_sealed_pair {
                    return None;
                }
                let (name, len) = rec.value.sealed()?;
                queries.push((span(bytes, name), len));
            }
            Name::SealedPair => {
                let (name, len) = rec.value.sealed()?;
                if !h1::field_name(name) || lines.len() >= LINES_MAX {
                    return None;
                }
                lines.push(Line {
                    name: span(bytes, name),
                    value: (0, 0),
                    sealed: len,
                });
                saw_sealed_pair = true;
            }
            Name::Method => {
                let m = rec.value.text().ok()?;
                if m.is_empty()
                    || m.len() > METHOD_MAX
                    || !m.bytes().all(|b| b.is_ascii_uppercase())
                    || m == "CONNECT"
                {
                    return None;
                }
                method = Some(span(bytes, m.as_bytes()));
            }
            Name::Path => path = Some(span(bytes, rec.value.bytes())),
            Name::Authority => authority = Some(span(bytes, rec.value.text().ok()?.as_bytes())),
            Name::Scheme => {
                rec.value.text().ok()?;
            }
            Name::BodyLen => {
                body_len = Some(rec.value.number().ok()?);
            }
            Name::Pair => {
                let (name, value) = rec.value.pair().ok()?;
                let name = name.as_bytes();
                if !h1::field_name(name) || !h1::field_value(value) || lines.len() >= LINES_MAX {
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
fn put_lines(
    w: &mut impl HeadWrite,
    bytes: &[u8],
    lines: &Lines,
    groups: &mut NameGroups,
) -> Result<(), Full> {
    let mut lowered = [0u8; 64];
    let mut long = Vec::new();
    groups.build(lines.len(), |i| at(bytes, lines[i].0));
    for first in groups.firsts() {
        let name = at(bytes, lines[first].0);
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
        for i in groups.members(first) {
            w.pair(lower, at(bytes, lines[i].1))?;
        }
    }
    Ok(())
}

fn put_told(w: &mut impl Put, t: &Told<'_>, groups: &mut NameGroups) -> Result<(), Full> {
    match *t {
        Told::Head {
            stream,
            end,
            status,
            bytes,
            lines,
        } => w.head_with(stream, end, |n| {
            n.status(u32::from(status))?;
            put_lines(n, bytes, lines, groups)
        }),
        Told::Body { stream, bytes } => w.body(stream, 0, bytes),
        Told::Trailers {
            stream,
            bytes,
            lines,
        } => w.trailers_with(stream, |n| put_lines(n, bytes, lines, groups)),
        Told::End(stream) => w.stream_end(stream),
        Told::Reset { stream, code } => w.reset(stream, code, 0),
    }
}

impl Told<'_> {
    /// Record sizes include the stream prefix and the nested status and PAIR records.
    fn fits_before_control(&self, out: &mut impl Put) -> bool {
        let (base, lines): (usize, &Lines) = match self {
            Told::Head { lines, .. } => (40, lines),
            Told::Trailers { lines, .. } => (16, lines),
            Told::Body { bytes, .. } => return out.fits_before_control(24 + bytes.len()),
            Told::End(_) => return out.fits_before_control(16),
            Told::Reset { .. } => return out.fits_before_control(24),
        };
        lines
            .iter()
            .try_fold(base, |total, &((_, name), (_, value))| {
                let pair = 8usize
                    .checked_add(name as usize)?
                    .checked_add(value as usize)?;
                total.checked_add(HeadBuf::room(pair)?)
            })
            .is_some_and(|need| out.fits_before_control(need))
    }
}

/// One atomic SDK backlog per deferred record so a smaller answer can take a prefix.
#[derive(Default)]
struct Events {
    owed: VecDeque<Event>,
    wrote: bool,
    full: bool,
}

impl Events {
    fn tell(&mut self, out: &mut impl Put, t: &Told<'_>, groups: &mut NameGroups) {
        if self.owed.is_empty() && t.fits_before_control(out) && put_told(out, t, groups).is_ok() {
            self.wrote = true;
            return;
        }
        let mut record = Backlog::new();
        if put_told(&mut record, t, groups).is_err() {
            self.full = true;
        } else {
            let stream = match *t {
                Told::Head { stream, .. }
                | Told::Body { stream, .. }
                | Told::Trailers { stream, .. }
                | Told::End(stream)
                | Told::Reset { stream, .. } => stream,
            };
            self.owed.push_back(Event::Raw {
                stream,
                records: record,
            });
        }
    }

    /// Drain in order before wire output. Only the final record can use the control slot, and
    /// only when the connection needs neither a wake nor a close.
    fn drain(&mut self, out: &mut impl Put, control: bool) -> Result<(), Fail> {
        let mut progressed = false;
        while let Some(record) = self.owed.front() {
            let needs_tail = self.owed.len() > 1 || control;
            if (needs_tail && !record.fits_before_control(out)) || record.write_one(out).is_err() {
                if !progressed {
                    return Err(Fail::failed_because(
                        F_LIMIT,
                        "the answer cannot fit the first deferred response record",
                    ));
                }
                break;
            }
            self.owed.pop_front();
            progressed = true;
        }
        Ok(())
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
            .find(|(id, w)| *id == stream && w.open())
            .map(|(_, w)| w)
    }

    fn get(&mut self, stream: u64) -> Option<&mut Wire> {
        self.reqs
            .iter_mut()
            .find(|(id, _)| *id == stream)
            .map(|(_, w)| w)
    }
}

impl Shape for Leaving<'_> {
    fn label(&self, stream: u64, class: u32) -> (u64, u32) {
        self.open(stream)
            .map_or((0, WIRE_CONTROL), |w| w.label(stream, class))
    }

    fn wrote(&mut self, stream: u64, class: u32, len: usize) {
        if let Some(w) = self.get(stream) {
            w.wrote(class, len);
        }
    }

    fn sealed(&self, stream: u64, _slot: u32, _offset: u32, _len: u32) -> Option<u64> {
        self.open(stream).map(|_| stream)
    }

    fn end(&mut self, stream: u64, how: Ended) -> Option<(u64, u32, u32)> {
        let (how, arg) = self.get(stream)?.end(how)?;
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
    pub(crate) notice: crate::hub::CloseNotice,
    /// The far end's last answer was HTTP/1.0 (hyper then writes the next request as HTTP/1.0).
    pub(crate) v10: bool,
    /// Records owed to the engine that no answer had room for.
    events: Events,
    /// The previous answer deferred wire output for lack of space.
    wire_pending: bool,
    /// End marks this session states itself.
    ends: Vec<WireEnd>,
    /// The encoded request head, the body pieces being told: kept while the conn is active, wiped.
    buf: Vec<u8>,
    acc: Vec<u8>,
    /// The request's lines and sealed queries, the answer's lines (offsets), kept while the conn is active.
    lines: Vec<Line>,
    groups: NameGroups,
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
            notice: crate::hub::CloseNotice::default(),
            v10: false,
            events: Events::default(),
            wire_pending: false,
            ends: Vec::new(),
            buf: Vec::new(),
            acc: Vec::new(),
            lines: Vec::new(),
            groups: NameGroups::default(),
            queries: Vec::new(),
            hdrs: Vec::new(),
            marks: Vec::new(),
        }
    }

    /// What the fast path still owes, for the hub when hyper's connection takes the conn: the records no
    /// answer had room for, its own end marks, and the output state of each request whose bytes are still
    /// in the pipe (their labels are named for those streams).
    pub(crate) fn hand_over(&mut self) -> (VecDeque<Event>, Vec<WireEnd>, Vec<(u64, Wire)>) {
        (
            std::mem::take(&mut self.events.owed),
            std::mem::take(&mut self.ends),
            std::mem::take(&mut self.reqs),
        )
    }

    /// Tells `t`: into the answer, unless older records wait or it has no room (then it waits too).
    fn tell(&mut self, out: &mut impl Put, t: &Told<'_>) {
        self.events.tell(out, t, &mut self.groups);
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
        out: &mut impl Put,
    ) -> Result<bool, Fail> {
        let Pieces {
            stream,
            pieces,
            arg,
            blobs,
        } = set;
        if pieces & piece::TOGETHER != 0 {
            if pieces & !piece::TOGETHER != 0 {
                return Err(invalid("RESET, REFUSE, CONSUMED and CLOSE each come alone"));
            }
            let mut it = blobs.iter().copied();
            let mut next = || {
                it.next()
                    .ok_or_else(|| invalid("a piece that carries bytes has no entry"))
            };
            let whole = pieces == (piece::HEAD | piece::END)
                || (pieces == piece::HEAD && arg & pc::END_STREAM != 0);
            if pieces & piece::HEAD != 0 {
                if stream != 0 {
                    return Err(invalid(
                        "a request head opens a stream: it comes on stream 0",
                    ));
                }
                if self.over || self.no_new || self.ex.is_some() {
                    records::put_stream_busy(out)?;
                    return Ok(true);
                }
                let head = next()?;
                if pieces & piece::BODY != 0
                    && blobs
                        .get(1)
                        .is_some_and(|b| b.len() as u64 > settings.body_max)
                {
                    return Err(Fail::failed_because(
                        F_LIMIT,
                        "the request body is over limits.request_body_max_bytes",
                    ));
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
                out.opened(id)?;
                self.finish(mio, out, now, Call::Emit, false)?;
                return Ok(true);
            }
            // Pieces for a stream whose request is whole on the wire: hyper's queue takes none of them.
            if pieces & piece::BODY != 0 {
                next()?;
                known(self.highest, stream)?;
            }
            if pieces & piece::TRAILERS != 0 {
                let pairs = next()?;
                known(self.highest, stream)?;
                wire::read_pairs(pairs)?;
            }
            if pieces & piece::END != 0 {
                known(self.highest, stream)?;
            }
            self.finish(mio, out, now, Call::Emit, false)?;
            return Ok(true);
        }
        match pieces {
            piece::CLOSE => {
                if arg == close::REVOKED {
                    if self.ex.is_some() {
                        self.close_conn();
                    }
                    self.over = true;
                } else if self.ex.is_none() {
                    // hyper's connection, with no request in flight, ends with its sender.
                    self.over = true;
                }
                self.finish(mio, out, now, Call::Goodbye, false)?;
                return Ok(true);
            }
            piece::RESET | piece::REFUSE => {
                known(self.highest, stream)?;
                self.events.owed.retain(|event| event.stream() != stream);
                if let Some((_, wire)) = self.reqs.iter_mut().find(|(id, _)| *id == stream) {
                    wire.cancelled = true;
                }
                if self.ex.as_ref().is_some_and(|e| e.id == stream) {
                    // The exchange gives its request up, and hyper's connection with it.
                    self.close_conn();
                }
            }
            piece::CONSUMED => {
                return Err(invalid(
                    "this session stated no S_MULTIPLEX: it takes no CONSUMED",
                ))
            }
            p if p & piece::IDLE != 0 => {
                return Err(invalid("a dialled conn takes no idle notice"));
            }
            _ => return Err(Fail::unsupported()),
        }
        self.finish(mio, out, now, Call::Emit, false)?;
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
        if req.body_len.is_some_and(|n| n != m)
            || (!whole && (req.body_len.is_none() || body.len() >= HIGH_WATER))
        {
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
                if cl_lines > 1 || h1::from_digits(at(head, l.value)) != Some(m) {
                    return None;
                }
            }
        }
        let lines = &self.lines;
        self.groups.build(lines.len(), |i| at(head, lines[i].name));
        // Reordering a repeated sealed name would change its slot. Leave it to hyper.
        if self.groups.firsts().any(|first| {
            self.groups
                .members(first)
                .skip(1)
                .any(|i| lines[first].sealed != 0 || lines[i].sealed != 0)
        }) {
            return None;
        }
        let method = at(head, req.method);
        let mut owned_target = None;
        let (target, spans) = match target::encode_target_borrowed(at(head, req.path)).ok()? {
            Cow::Borrowed(path) if self.queries.is_empty() => (path, Vec::new()),
            encoded => {
                let target = owned_target.insert(Zeroizing::new(encoded.into_owned()));
                let queries = self
                    .queries
                    .iter()
                    .map(|(name, len)| (at(head, *name), *len));
                let spans = wire::seal_target(target, queries);
                (target.as_slice(), spans)
            }
        };
        if !h1::plain_target(target) {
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
        // Spare capacity is never written without passing through `grow_wiped`.
        self.buf.as_mut_slice().zeroize();
        self.buf.clear();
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
        for first in self.groups.firsts() {
            let name = at(head, lines[first].name);
            for i in self.groups.members(first) {
                let other = &lines[i];
                if name.iter().any(u8::is_ascii_uppercase) {
                    let start = buf.len();
                    buf.extend_from_slice(name);
                    buf[start..].make_ascii_lowercase();
                } else {
                    buf.extend_from_slice(name);
                }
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
            buf.extend_from_slice(b"content-length: ");
            h1::push_u64(buf, n);
            buf.extend_from_slice(b"\r\n");
        }
        if self.v10 {
            // hyper keeps an HTTP/1.0 conn alive by asking for it.
            buf.extend_from_slice(b"connection: keep-alive\r\n");
        }
        buf.extend_from_slice(b"\r\n");
        drop(owned_target);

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
        out: &mut impl Put,
    ) -> Result<(), Fail> {
        let deferred = !self.events.owed.is_empty();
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
        self.finish(mio, out, now, Call::Ingest, deferred)
    }

    /// The conn's own timer: the request ceiling.
    pub(crate) fn timer(
        &mut self,
        now: u64,
        mio: &mut MemIo,
        out: &mut impl Put,
    ) -> Result<(), Fail> {
        let deferred = !self.events.owed.is_empty();
        if !self.over && self.ex.as_ref().is_some_and(|e| now >= e.deadline) {
            self.time_out(out);
        }
        self.finish(mio, out, now, Call::Ingest, deferred)
    }

    /// The exchange outran `limits.upstream_request_timeout_secs`: reset, and hyper's connection goes.
    fn time_out(&mut self, out: &mut impl Put) {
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
    fn read(&mut self, out: &mut impl Put, late: Option<Late>) {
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
    fn head(&mut self, ex: &mut Exchange, at: &mut usize, out: &mut impl Put) -> Option<Outcome> {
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
            self.events.tell(out, &t, &mut self.groups);
            self.v10 = version == 0;
            if saw_close {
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
        let mut empty = [];
        let mut headers = [std::mem::MaybeUninit::uninit(); MAX_HEADERS];
        let mut res = httparse::Response::new(&mut empty);
        let len = match httparse::ParserConfig::default().parse_response_with_uninit_headers(
            &mut res,
            view,
            &mut headers,
        ) {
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
        out: &mut impl Put,
        late: Option<Late>,
    ) -> Outcome {
        let eof = self.eof;
        let total = self.rbuf.len();
        // Past the ceiling, one frame: what hyper's read buffer holds (or its next read, when empty).
        let avail = match late {
            Some(late) => late.buffered(*at, total) - *at,
            None => total - *at,
        };
        let mut direct: Option<(usize, usize)> = None;
        let r = match &mut ex.phase {
            Phase::Body(Dec::Length(rem)) => {
                let n = usize::try_from(*rem).map_or(avail, |r| r.min(avail));
                let start = *at;
                *at += n;
                *rem -= n as u64;
                if n > 0 {
                    direct = Some((start, start + n));
                }
                if *rem == 0 {
                    Ok(true)
                } else if eof {
                    Err(())
                } else {
                    Ok(false)
                }
            }
            Phase::Body(Dec::Eof) => {
                let start = *at;
                *at += avail;
                if avail > 0 {
                    direct = Some((start, start + avail));
                }
                Ok(eof)
            }
            Phase::Body(Dec::Chunked(ck)) => {
                decode_chunked(ck, &self.rbuf, at, &mut self.acc, eof, late)
            }
            Phase::Head { .. } => Ok(false),
        };
        if let Some((start, end)) = direct {
            debug_assert!(self.acc.is_empty());
            for piece in self.rbuf[start..end].chunks(PIECE) {
                self.events.tell(
                    out,
                    &Told::Body {
                        stream: ex.id,
                        bytes: piece,
                    },
                    &mut self.groups,
                );
            }
        } else if !self.acc.is_empty() {
            // Chunked decoding accumulated decoded bytes in self.acc.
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
            // Only the bytes held are wiped (every byte ever held was wiped so), not the whole capacity, which
            // stays at the largest read the conn has seen.
            acc.as_mut_slice().zeroize();
            acc.clear();
            self.acc = acc;
        }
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
    fn trailers(&mut self, id: u64, t: &[u8], count: usize, out: &mut impl Put) -> Result<(), ()> {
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
    fn finish(
        &mut self,
        mio: &mut MemIo,
        out: &mut impl Put,
        now: u64,
        call: Call,
        deferred: bool,
    ) -> Result<(), Fail> {
        if self.events.full {
            return Err(Fail::failed_because(
                F_LIMIT,
                "a response record exceeds the backlog limit",
            ));
        }
        // While a record was waiting, `tell` queued every new record behind it. We now know whether
        // the last record also needs room for a deadline, a close or a retry of pending wire output.
        if deferred {
            // MemIo may own an unwritten WIRE_END even after Leaving retired its request.
            let control = self.over
                || self.notice.pending()
                || self.ex.is_some()
                || !self.reqs.is_empty()
                || !self.ends.is_empty()
                || !mio.is_settled();
            self.events.drain(out, control)?;
        }
        let progressed = std::mem::take(&mut self.events.wrote) || deferred;
        let waiting = !self.events.owed.is_empty();
        let mut wire = WireOutput::new(out);
        let left = {
            let mut leaving = Leaving {
                reqs: &mut self.reqs,
            };
            mio.flush(&mut wire, &mut leaving)
        };
        if left.fault {
            return Err(Fail::failed_because(
                F_PROTOCOL,
                "the serializer wrote a byte it stated no label for",
            ));
        }
        if call == Call::Goodbye {
            if left.full {
                return Err(Fail::failed_because(
                    F_LIMIT,
                    "the goodbye answer cannot fit all pending output",
                ));
            }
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
            if end.put(&mut wire).is_err() {
                self.ends.push(end);
                ends_left = true;
                break;
            }
        }
        wire.check_retry(
            &mut self.wire_pending,
            left.full || ends_left,
            call == Call::Ingest && !progressed && !waiting,
        )?;
        let pending = waiting || left.full || ends_left;
        let notice = self.notice.write(
            &mut wire,
            call,
            self.no_new && !self.over,
            pending || self.over || self.ex.is_some(),
            !progressed && !pending,
        )?;
        let unfinished = pending || notice;
        let closed = self.over && !unfinished && left.held == 0;
        match call {
            Call::Goodbye => {
                if ends_left {
                    return Err(Fail::failed_because(
                        F_LIMIT,
                        "the goodbye answer cannot fit all stream end marks",
                    ));
                }
                out.close(close::GRACEFUL)?;
            }
            _ => {
                let wake = if unfinished || (closed && call != Call::Ingest) {
                    Some(now)
                } else {
                    self.ex.as_ref().map(|e| e.deadline)
                };
                if let Some(ns) = wake {
                    out.wake_at(ns)?;
                }
                if closed && call == Call::Ingest {
                    out.close(close::GRACEFUL)?;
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
