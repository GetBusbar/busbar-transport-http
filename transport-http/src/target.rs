// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The request target as the URL parser serialises it: a space in a path goes out as `%20`,
//! never refused. Core hands the framer `H_PATH` (path and query as core stated them);
//! this is the one place it becomes the bytes of a request line.

use std::borrow::Cow;

/// Why a target cannot be written.
pub const REFUSED: &str = "a request target holds CR, LF or NUL";

fn hex(out: &mut Vec<u8>, b: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.extend_from_slice(&[b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
}

fn in_path_set(b: u8) -> bool {
    b <= 0x20 || b >= 0x7f || matches!(b, b'"' | b'<' | b'>' | b'`' | b'{' | b'}')
}

fn in_query_set(b: u8) -> bool {
    b <= 0x20 || b >= 0x7f || matches!(b, b'"' | b'#' | b'<' | b'>' | b'\'')
}

fn is_dot(seg: &[u8]) -> bool {
    seg == b"." || seg.eq_ignore_ascii_case(b"%2e")
}

fn is_dot_dot(seg: &[u8]) -> bool {
    matches!(seg.len(), 2 | 4 | 6)
        && [&b".."[..], b".%2e", b"%2e.", b"%2e%2e"]
            .iter()
            .any(|d| seg.eq_ignore_ascii_case(d))
}

/// Whether the target is origin form and contains only bytes literal in both path and query, with no dots.
fn literal_origin_form(target: &[u8]) -> bool {
    target.starts_with(b"/")
        && target.iter().all(|&b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'/' | b'?' | b'&' | b'=' | b'-' | b'_' | b'~' | b':')
        })
}

/// `target` as written on the request line, built in one pass into the one buffer it returns: no copy of the
/// stated target (a query can carry a credential) is made on the way.
///
/// # Errors
///
/// [`REFUSED`]: the target holds CR, LF or NUL.
pub fn encode_target(target: &[u8]) -> Result<Vec<u8>, &'static str> {
    encode_target_borrowed(target).map(Cow::into_owned)
}

/// Like [`encode_target`], borrowing an already encoded literal origin-form target.
pub(crate) fn encode_target_borrowed(target: &[u8]) -> Result<Cow<'_, [u8]>, &'static str> {
    if literal_origin_form(target) {
        return Ok(Cow::Borrowed(target));
    }
    if target.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(REFUSED);
    }

    // The implicit slash precedes URL normalization, so only trailing C0/space is trimmed.
    let end = target
        .iter()
        .rposition(|b| *b > 0x20)
        .map_or(0, |at| at + 1);
    let kept = &target[..end];
    let kept = kept
        .iter()
        .position(|b| *b == b'#')
        .map_or(kept, |at| &kept[..at]);
    let (path, query) = match kept.iter().position(|b| *b == b'?') {
        Some(at) => (&kept[..at], Some(&kept[at + 1..])),
        None => (kept, None),
    };

    let mut out: Vec<u8> = Vec::with_capacity(kept.len().saturating_mul(3).saturating_add(1));
    // The path without its tabs, `\` read as `/`, after the leading `/` (a relative path is given one).
    let mut bytes = path
        .iter()
        .filter(|b| **b != b'\t')
        .map(|&b| if b == b'\\' { b'/' } else { b });
    if matches!(path.first(), Some(b'/' | b'\\')) {
        bytes.next();
    }
    // Each segment is written as `/` and its encoded bytes, and resolved when it ends: a `.` is taken back,
    // a `..` is taken back with the segment before it (to that one's `/`; no encoded byte is a `/`). Encoding
    // changes neither spelling of a dot, so the written segment is the one judged.
    loop {
        let at = out.len();
        out.push(b'/');
        let last = loop {
            match bytes.next() {
                Some(b'/') => break false,
                None => break true,
                Some(b) if in_path_set(b) => hex(&mut out, b),
                Some(b) => out.push(b),
            }
        };
        let dots = is_dot_dot(&out[at + 1..]);
        if dots || is_dot(&out[at + 1..]) {
            out.truncate(at);
            if dots {
                out.truncate(out.iter().rposition(|b| *b == b'/').unwrap_or(0));
            }
            if last {
                out.push(b'/');
            }
        }
        if last {
            break;
        }
    }
    if let Some(query) = query {
        out.push(b'?');
        for &b in query.iter().filter(|b| **b != b'\t') {
            if in_query_set(b) {
                hex(&mut out, b);
            } else {
                out.push(b);
            }
        }
    }
    Ok(Cow::Owned(out))
}
