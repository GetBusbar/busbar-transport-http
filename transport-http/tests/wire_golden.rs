// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE 1.5.5 WIRE GOLDEN: a historical diagnostic, not the 1.6 acceptance contract.
//! The golden is what the PUBLISHED 1.5.5 binary put on the wire.

mod common;

use std::mem::size_of;
use std::path::PathBuf;

use busbar_contract::abi::host::service::SCHEME_PLAIN;
use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::transport::{
    slot, BeginIn, ConnFacts, EmitIn, EncodeIn, FramerOut, FramerSink, IngestIn, LocateIn,
    SIDE_DIAL,
};
use busbar_plugin_test::{Buf, Called, Host, Image, Loans, Opened, Transport};
use serde_json::Value;

use common::{frame_name, h2_frames, H2Frame};

/// The port the door is handed; the recording's `<PORT>` stands for whatever port the run bound.
const PORT: u16 = 40123;

/// The port a wire-exact recording pinned, read off its `host` / `:authority`; `None` where the
/// recording masked it.
fn recorded_port(r: &Recorded) -> Option<u16> {
    r.headers
        .iter()
        .find(|(n, _)| n == "host" || n == ":authority")
        .and_then(|(_, v)| v.rsplit_once(':'))
        .and_then(|(_, p)| p.parse().ok())
}

/// The cells this suite must find, at the least: the h1 dialect set, the h2 bearer, the token
/// mint, a GET, the header-order pair.
const REQUIRED: &[&str] = &[
    "egress.auth__cred-identity__anthropic",
    "egress.auth__cred-identity__openai",
    "egress.auth__cred-identity__gemini",
    "egress.auth__h2__bearer",
    "egress.auth__oauth-cc__mint-refresh",
    "egress.fetch__plugins__url",
    "ops.raw__header-order",
];

/// Busbar's own capture cells at the pin, never a copy in this repo (the fleet template deletes
/// one): `BUSBAR_WIRE_GOLDEN_DIR` names the cells dir itself; otherwise `BUSBAR_GOLDEN_DIR`
/// (plugin CI's busbar checkout, `testing/shadow-oracle/golden`) or `BUSBAR_CHECKOUT` (a busbar
/// tree) leads to it.
fn golden_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("BUSBAR_WIRE_GOLDEN_DIR") {
        return PathBuf::from(d);
    }
    if let Some(d) = std::env::var_os("BUSBAR_GOLDEN_DIR") {
        return PathBuf::from(d).join("1.5.5/cells");
    }
    if let Some(d) = std::env::var_os("BUSBAR_CHECKOUT") {
        return PathBuf::from(d).join("testing/shadow-oracle/golden/1.5.5/cells");
    }
    PathBuf::from("<BUSBAR_GOLDEN_DIR unset: no busbar golden at the pin>")
}

/// One request the 1.5.5 binary sent, as the capture recorded it.
struct Recorded {
    cell: String,
    proto: String,
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    raw: Option<String>,
    h2: Option<Value>,
}

fn recorded() -> Vec<Recorded> {
    let dir = golden_dir();
    let mut out = Vec::new();
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("the 1.5.5 wire golden is missing at {}: {e}", dir.display()))
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    names.sort();
    for p in names {
        let cell = p.file_stem().unwrap().to_string_lossy().into_owned();
        let v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        if !v
            .get("applied")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|x| x == "capture"))
        {
            continue;
        }
        let Some(ups) = v.pointer("/body/json/upstream").and_then(Value::as_array) else {
            continue;
        };
        for u in ups {
            let proto = u["proto"].as_str().unwrap_or_default().to_string();
            if proto != "h1" && proto != "h2c" {
                continue;
            }
            out.push(Recorded {
                cell: cell.clone(),
                proto,
                method: u["method"].as_str().unwrap_or_default().to_string(),
                path: u["path"].as_str().unwrap_or_default().to_string(),
                headers: u["headers"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|h| {
                                (
                                    h[0].as_str().unwrap_or_default().to_string(),
                                    h[1].as_str().unwrap_or_default().to_string(),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                body: u["body"].as_str().unwrap_or_default().as_bytes().to_vec(),
                raw: u.get("raw").and_then(Value::as_str).map(str::to_string),
                h2: u.get("h2").filter(|x| !x.is_null()).cloned(),
            });
        }
    }
    out
}

/// The plane's own fields: what the http connection adds itself is taken out, so the door has to
/// add it back: `host`/`:authority`, `content-length`, the pseudo-fields, and 1.5.5's
/// client-default `accept: */*` where it trails the caller's fields (THE DESIGN §5: "When the
/// caller sets none, the http door adds `accept: */*`").
fn plane_fields(r: &Recorded) -> Vec<(String, String)> {
    let mut own: Vec<(String, String)> = r
        .headers
        .iter()
        .filter(|(n, _)| {
            let n = n.to_ascii_lowercase();
            !n.starts_with(':') && n != "host" && n != "content-length"
        })
        .cloned()
        .collect();
    if own
        .last()
        .is_some_and(|(n, v)| n.eq_ignore_ascii_case("accept") && v == "*/*")
    {
        own.pop();
    }
    own
}

const WIRE_CAP: usize = 1 << 20;

/// Lends the sink every crossing of a connection is lent (its clock at `now_ns`); answers the key
/// to its wire buffer.
fn lend(s: &mut Loans<FramerSink>, now_ns: u64) -> Buf<u8> {
    s.now_monotonic_ns(now_ns)
        .now_unix_ns(1_790_000_000_000_000_000);
    let _ = (s.frame(WIRE_CAP), s.pieces(64));
    s.wire(WIRE_CAP)
}

/// Lends `$i` (an `in` with a framer sink) the connection's sink: the key to its wire buffer.
macro_rules! lend_sink {
    ($i:expr, $now:expr) => {{
        let mut wire = None;
        $i.sink(|s| wire = Some(lend(s, $now)));
        wire.expect("the sink was built")
    }};
}

/// The door, opened with a settings blob through the facade's host, framing one dialled
/// connection.
struct Door {
    // Dropped first (CLOSE runs), then the host that bound it.
    t: Opened<Transport>,
    _host: Host,
    framing: u64,
    now_ns: u64,
    /// Every byte the door handed the host for the far end, in order.
    sent: Vec<u8>,
    /// The target the connection was dialled to.
    target: String,
}

/// A framer answer, READY: the framing it named and the wire bytes it yielded, copied out.
fn framed<In>(called: Called<'_, In, FramerOut>, wire: &Buf<u8>, op: &str) -> (u64, Vec<u8>) {
    match called {
        Called::Ready(a) => {
            assert_eq!(
                a.outcome(),
                Outcome::Ready,
                "door op {op} did not answer READY: {:?}",
                a.error()
            );
            let n = a.get(|o| o.yielded).wire_len as usize;
            (a.get(|o| o.framing), a.read(wire)[..n].to_vec())
        }
        Called::Pending(p) => {
            p.leak_loans();
            panic!("door op {op} answered SHORT");
        }
    }
}

impl Door {
    fn open_at(settings: &str, agreed: &str, target: &str) -> Self {
        let host = Host::new(busbar_contract::services::test_caller_binding());
        let t = host
            .open(
                Image::<Transport>::linked(busbar_transport_http::door),
                "http",
                settings.as_bytes(),
            )
            .expect("the http door opens");
        let mut door = Self {
            t,
            _host: host,
            framing: 0,
            now_ns: 5_000_000_000,
            sent: Vec::new(),
            target: target.to_owned(),
        };
        let mut b = Loans::<BeginIn>::new();
        b.side(SIDE_DIAL)
            .scheme(SCHEME_PLAIN)
            .target(target)
            .facts(|l| {
                l.push(|f| {
                    f.size(size_of::<ConnFacts>() as u32)
                        .agreed_protocol(agreed);
                });
            });
        let wire = lend_sink!(b, door.now_ns);
        let (framing, sent) = framed(door.t.call::<{ slot::BEGIN }>(b), &wire, "begin");
        door.framing = framing;
        door.sent.extend_from_slice(&sent);
        door
    }

    /// Render `fields` + `body` as the one request message, and send it on `stream`.
    fn request(
        &mut self,
        stream: u64,
        method: &str,
        path: &str,
        fields: &[(String, String)],
        body: &[u8],
    ) {
        let mut all = vec![
            ("method".to_owned(), method.to_owned()),
            ("path".to_owned(), path.to_owned()),
        ];

        let mut fields = fields.to_vec();
        for line in self.defaults(&self.target.clone()).split("\r\n") {
            if let Some((n, v)) = line.split_once(": ") {
                if !fields.iter().any(|(f, _)| f.eq_ignore_ascii_case(n)) {
                    fields.push((n.to_owned(), v.to_owned()));
                }
            }
        }

        if !body.is_empty()
            && !fields
                .iter()
                .any(|(f, _)| f.eq_ignore_ascii_case("content-length"))
        {
            fields.push(("content-length".to_owned(), body.len().to_string()));
        }
        all.extend(fields);
        let mut e = Loans::<EncodeIn>::new();
        e.fields(|l| {
            for (n, v) in &all {
                l.push(|f| {
                    f.name(n).value(v);
                });
            }
        })
        .body(body);
        let wire = lend_sink!(e, self.now_ns);
        let (_, message) = framed(self.t.call::<{ slot::ENCODE }>(e), &wire, "encode");
        let mut m = Loans::<EmitIn>::new();
        m.framing(self.framing)
            .stream(stream)
            .bytes(&message)
            .end_of_frame(1);
        let wire = lend_sink!(m, self.now_ns);
        let (_, sent) = framed(self.t.call::<{ slot::EMIT }>(m), &wire, "emit");
        self.sent.extend_from_slice(&sent);
    }

    /// The far end sent `bytes`.
    fn ingest(&mut self, bytes: &[u8]) {
        let mut i = Loans::<IngestIn>::new();
        i.framing(self.framing).bytes(bytes);
        let wire = lend_sink!(i, self.now_ns);
        let (_, sent) = framed(self.t.call::<{ slot::INGEST }>(i), &wire, "ingest");
        self.sent.extend_from_slice(&sent);
    }
}

/// `locate` of `target` on `d` (READY), its buffers lent as the host lends them: the defaults
/// bytes it wrote and the length statement it asked for.
fn locate(d: &mut Door, target: &str) -> (String, u8) {
    let mut i = Loans::<LocateIn>::new();
    i.target(target);
    let _ = (i.authority_buf(512), i.name_buf(512), i.alpn_buf(64));
    let defaults = i.defaults_buf(512);
    match d.t.call::<{ slot::LOCATE }>(i) {
        Called::Ready(a) => {
            assert_eq!(
                a.outcome(),
                Outcome::Ready,
                "door op locate did not answer READY: {:?}",
                a.error()
            );
            let n = a.get(|o| o.defaults_written) as usize;
            (
                String::from_utf8_lossy(&a.read(&defaults)[..n]).into_owned(),
                a.get(|o| o.states_length),
            )
        }
        Called::Pending(p) => {
            p.leak_loans();
            panic!("door op locate answered SHORT");
        }
    }
}

impl Door {
    /// THE FRAMER'S OWN HEAD LINES `locate` states for `target` (`LocateIn::defaults_buf`): what
    /// the host adds to a request head that does not carry them, before the auth signs it.
    fn defaults(&mut self, target: &str) -> String {
        locate(self, target).0
    }
}

fn door_h1(r: &Recorded) -> String {
    let settings = r#"{"advanced.upstream_http1_only":true}"#;
    let pinned = recorded_port(r);
    let port = pinned.unwrap_or(PORT);
    let mut door = Door::open_at(settings, "http/1.1", &format!("http://127.0.0.1:{port}"));
    door.request(1, &r.method, &r.path, &plane_fields(r), &r.body);
    let sent = String::from_utf8_lossy(&door.sent).into_owned();
    match pinned {
        Some(_) => sent,
        None => sent.replace(&format!(":{PORT}"), ":<PORT>"),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The door's frame, in the recording's shape (the capture mock's `frames_before_end` entry).
fn frame_view((t, flags, stream, p): &H2Frame) -> Value {
    let mut v = serde_json::json!({
        "type": frame_name(*t), "flags": flags, "stream": stream, "length": p.len(),
    });
    if *t == 4 && flags & 1 == 0 {
        v["settings"] = Value::Array(
            p.chunks(6)
                .map(|c| {
                    serde_json::json!([
                        u16::from_be_bytes([c[0], c[1]]),
                        u32::from_be_bytes([c[2], c[3], c[4], c[5]])
                    ])
                })
                .collect(),
        );
    }
    if *t == 6 {
        v["opaque"] = Value::String(hex(p));
    }
    if *t == 8 && p.len() == 4 {
        v["increment"] =
            serde_json::json!(u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff);
    }
    v
}

/// Compare one recorded h2 request's header block with the door's, field by field.
fn compare_block(cell: &str, want_fields: &[Value], block: &[u8]) -> Result<(), String> {
    let mut at = 0usize;
    for f in want_fields {
        let name = f["name"].as_str().unwrap_or_default();
        let bytes = f["bytes"].as_str().unwrap_or_default();
        if bytes == "<PORT-BEARING>" {
            let idx = f["index"].as_u64().unwrap_or(0);
            let huff = f["huffman_value"].as_bool().unwrap_or(false);
            if f["repr"] != "literal-incremental" || idx != 1 {
                return Err(format!(
                    "{cell}: a masked field other than :authority ({f})"
                ));
            }
            let (Some(&b0), Some(&b1)) = (block.get(at), block.get(at + 1)) else {
                return Err(format!("{cell}: the door's block ends before {name}"));
            };
            if b0 != 0x41 || (b1 & 0x80 != 0) != huff || b1 & 0x7f == 0x7f {
                return Err(format!(
                    "{cell}: {name}: the door wrote {b0:#04x} {b1:#04x}, 1.5.5 wrote literal-incremental index 1 huffman={huff}"
                ));
            }
            at += 2 + usize::from(b1 & 0x7f);
            continue;
        }
        let want: Vec<u8> = (0..bytes.len() / 2)
            .map(|i| u8::from_str_radix(&bytes[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let got = block.get(at..at + want.len()).unwrap_or(&[]);
        if got != want.as_slice() {
            return Err(format!(
                "{cell}: field {name}: 1.5.5 wrote {} ({}), the door wrote {}",
                bytes,
                f["repr"],
                hex(&block[at.min(block.len())..(at + want.len()).min(block.len())])
            ));
        }
        at += want.len();
    }
    if at != block.len() {
        return Err(format!(
            "{cell}: the door's block carries {} bytes past 1.5.5's fields: {}",
            block.len() - at,
            hex(&block[at..])
        ));
    }
    Ok(())
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len() / 2)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Whether `frames` carry `stream`'s END_STREAM (a DATA or HEADERS with flag 0x1), and where.
fn end_of(frames: &[H2Frame], stream: u64) -> Option<usize> {
    frames
        .iter()
        .position(|(t, f, st, _)| (*t == 0 || *t == 1) && f & 1 != 0 && u64::from(*st) == stream)
}

/// One WINDOW_UPDATE frame crediting `increment` to `stream` (0 = the connection).
fn window_update(stream: u32, increment: u32) -> Vec<u8> {
    let mut f = vec![0, 0, 4, 8, 0];
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(&increment.to_be_bytes());
    f
}

/// Every recorded request on ONE h2 connection, driven through ONE door framing, with the far
/// end's side replayed from the recording (the module doc).
fn check_h2_connection(cell: &str, reqs: &[&Recorded]) -> Result<(), String> {
    let pinned = reqs.first().and_then(|r| recorded_port(r));
    let target = format!("http://127.0.0.1:{}", pinned.unwrap_or(PORT));
    let mut door = Door::open_at(
        r#"{"advanced.upstream_h2_prior_knowledge":true}"#,
        "",
        &target,
    );

    let (mut s2c_read, mut credited) = (0usize, 0usize);
    for r in reqs {
        let h2 =
            r.h2.as_ref()
                .ok_or_else(|| format!("{cell}: an h2c entry with no h2 detail"))?;
        let stream = h2["stream"].as_u64().unwrap_or(1);
        let s2c = unhex(h2["s2c_before"].as_str().unwrap_or_default());

        if stream > 1 && s2c.len() > s2c_read {
            door.ingest(&s2c[s2c_read..]);
            s2c_read = s2c.len();
        }
        door.request(stream, &r.method, &r.path, &plane_fields(r), &r.body);

        loop {
            let (_, frames) = h2_frames(&door.sent);
            if end_of(&frames, stream).is_some() {
                break;
            }
            let before = door.sent.len();
            if s2c.len() > s2c_read {
                door.ingest(&s2c[s2c_read..]);
                s2c_read = s2c.len();
            } else {
                let data: Vec<u32> = frames
                    .iter()
                    .filter(|(t, _, _, _)| *t == 0)
                    .map(|(_, _, _, p)| p.len() as u32)
                    .collect();
                let mut wu = Vec::new();
                for (st, len) in frames
                    .iter()
                    .filter(|(t, _, _, _)| *t == 0)
                    .map(|(_, _, st, p)| (*st, p.len() as u32))
                    .skip(credited)
                {
                    wu.extend(window_update(0, len));
                    wu.extend(window_update(st, len));
                }
                credited = data.len();
                if !wu.is_empty() {
                    door.ingest(&wu);
                }
            }
            if door.sent.len() == before {
                return Err(format!(
                    "{cell} stream {stream}: the door stalled before END_STREAM"
                ));
            }
        }
        let (preface, all) = h2_frames(&door.sent);
        if preface != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
            return Err(format!("{cell}: the door's preface is {}", hex(&preface)));
        }
        let end = end_of(&all, stream).expect("the loop above ends the stream");
        let frames = &all[..=end];
        let want = h2["frames_before_end"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let got: Vec<Value> = frames.iter().map(frame_view).collect();
        let port_bearing = |w: &Value| w["length"] == "<PORT-BEARING>";
        let lines = |fs: &[Value]| {
            fs.iter()
                .map(|f| {
                    format!(
                        "{}(flags={},stream={},len={})",
                        f["type"], f["flags"], f["stream"], f["length"]
                    )
                })
                .collect::<Vec<_>>()
                .join(" ")
        };
        let same = want.len() == got.len()
            && want.iter().zip(&got).all(|(w, g)| {
                if port_bearing(w) {
                    let mut w = w.clone();
                    w["length"] = g["length"].clone();
                    &w == g
                } else {
                    w == g
                }
            });
        if !same {
            return Err(format!(
                "{cell} stream {stream}: frames differ\n  1.5.5: {}\n  door:  {}",
                lines(&want),
                lines(&got)
            ));
        }

        let data: Vec<u8> = frames
            .iter()
            .filter(|(kind, _, id, _)| *kind == 0 && u64::from(*id) == stream)
            .flat_map(|(_, _, _, bytes)| bytes.iter().copied())
            .collect();
        if data != r.body {
            return Err(format!(
                "{cell} stream {stream}: DATA bytes differ from the recorded request"
            ));
        }
        let block: Vec<u8> = frames
            .iter()
            .filter(|(t, _, st, _)| (*t == 1 || *t == 9) && u64::from(*st) == stream)
            .flat_map(|(_, _, _, p)| p.clone())
            .collect();
        let fields = h2["fields"].as_array().cloned().unwrap_or_default();
        compare_block(cell, &fields, &block)?;
    }
    Ok(())
}

/// The value of an HTTP/1.1 message's `content-length` field.
fn content_length(msg: &str) -> Option<String> {
    let head = msg.split("\r\n\r\n").next()?;
    head.split("\r\n")
        .find_map(|l| l.strip_prefix("content-length: "))
        .map(str::to_string)
}

/// Whether a recorded body carries one of the recorder's masks (`<JWT>`, `<PKCE>`, `<REQUEST-ID>`…).
fn has_mask(body: &[u8]) -> bool {
    let t = String::from_utf8_lossy(body);
    let mut rest = t.as_ref();
    while let Some(i) = rest.find('<') {
        rest = &rest[i + 1..];
        let Some(j) = rest.find('>') else { break };
        if j > 0
            && rest[..j]
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'-')
        {
            return true;
        }
        rest = &rest[j..];
    }
    false
}

#[test]
#[ignore = "historical wire/HPACK diagnostic; preserve the original oracle without gating 1.6 on it"]
fn the_door_puts_1_5_5_s_recorded_wire_bytes_on_the_wire() {
    let all = recorded();
    let cells: std::collections::BTreeSet<&str> = all.iter().map(|r| r.cell.as_str()).collect();
    for want in REQUIRED {
        assert!(
            cells.contains(want),
            "the 1.5.5 wire golden has no `{want}` cell in {}",
            golden_dir().display()
        );
    }
    let mut failures = Vec::new();
    let (mut h1, mut h2) = (0, 0);
    let mut length_masked = 0;
    for r in all.iter().filter(|r| r.proto == "h1") {
        let want = r.raw.as_deref().expect("an h1 capture keeps its raw bytes");
        let mut got = door_h1(r);

        if let (Some(w), Some(g)) = (content_length(want), content_length(&got)) {
            if w != g && (w == "<LEN>" || has_mask(&r.body)) {
                if g != r.body.len().to_string() {
                    failures.push(format!(
                        "{} {} {}: the door's content-length {g} is not the {}-byte body it was handed",
                        r.cell,
                        r.method,
                        r.path,
                        r.body.len()
                    ));
                    continue;
                }
                got = got.replacen(
                    &format!("content-length: {g}\r\n"),
                    &format!("content-length: {w}\r\n"),
                    1,
                );
                length_masked += 1;
            }
        }
        if got == want {
            h1 += 1;
        } else {
            failures.push(format!(
                "{} {} {}:\n  1.5.5: {want:?}\n  door:  {got:?}",
                r.cell, r.method, r.path
            ));
        }
    }
    let mut by_cell: std::collections::BTreeMap<&str, Vec<&Recorded>> = Default::default();
    for r in all.iter().filter(|r| r.proto == "h2c") {
        by_cell.entry(r.cell.as_str()).or_default().push(r);
    }
    for (cell, reqs) in by_cell {
        match check_h2_connection(cell, &reqs) {
            Ok(()) => h2 += reqs.len(),
            Err(e) => failures.push(e),
        }
    }
    println!(
        "PROOF wire golden: {h1} h1 requests ({length_masked} with a masked body length) and {h2} h2 requests byte-identical to 1.5.5"
    );
    assert!(
        failures.is_empty(),
        "{} differ from 1.5.5:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Secured HTTP/2 requests use the `https` scheme while preserving the other 1.5.5 request fields.
#[test]
fn an_h2_request_over_a_secured_connection_says_scheme_https() {
    let mut door = Door::open_at("{}", "h2", "https://api.example.com");
    let fields = vec![
        ("authorization".to_string(), "Bearer x".to_string()),
        ("content-type".to_string(), "application/json".to_string()),
    ];
    door.request(1, "POST", "/v1/chat/completions", &fields, b"{}");
    let (preface, frames) = h2_frames(&door.sent);
    assert_eq!(preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    let block = &frames
        .iter()
        .find(|(t, _, st, _)| *t == 1 && *st == 1)
        .expect("a HEADERS frame on stream 1")
        .3;
    assert_eq!(
        &block[..2],
        &[0x83, 0x87],
        ":method POST then :scheme https, both indexed"
    );
}

#[test]
fn locate_states_the_framers_own_head_lines() {
    let mut door = Door::open_at("{}", "http/1.1", "http://127.0.0.1:9");
    assert_eq!(
        door.defaults("http://127.0.0.1:9"),
        "accept: */*\r\nhost: 127.0.0.1:9\r\n"
    );
    assert_eq!(
        door.defaults("https://api.example.com/v1"),
        "accept: */*\r\nhost: api.example.com\r\n"
    );
    assert_eq!(
        door.defaults("https://api.example.com:8443/v1"),
        "accept: */*\r\nhost: api.example.com:8443\r\n"
    );
    assert_eq!(
        door.defaults("http://[::1]:80/"),
        "accept: */*\r\nhost: [::1]\r\n"
    );
}

/// `locate` asks the host to state the request length.
#[test]
fn locate_asks_the_host_to_state_the_length() {
    let mut door = Door::open_at("{}", "http/1.1", "http://127.0.0.1:9");
    let (_, states_length) = locate(&mut door, "http://127.0.0.1:9");
    assert_eq!(states_length, 1);
}
