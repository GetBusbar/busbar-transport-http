// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Single-pass request-target normalization and percent-encoding for HTTP request lines.

use std::borrow::Cow;

/// Error reason returned when a request target contains CR, LF, or NUL.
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

const LITERAL_ORIGIN_LUT: [bool; 256] = {
    let mut lut = [false; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        lut[b] = c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'/' | b'?' | b'&' | b'=' | b'-' | b'_' | b'~' | b':' | b'.'
            );
        b += 1;
    }
    lut
};

// Only a path segment that is `.` or `..` is rewritten; any other dot is literal.
fn literal_origin_form(target: &[u8]) -> bool {
    target.first() == Some(&b'/')
        && target.iter().all(|&b| LITERAL_ORIGIN_LUT[usize::from(b)])
        && !target
            .split(|&b| b == b'?')
            .next()
            .unwrap_or_default()
            .split(|&b| b == b'/')
            .any(|segment| matches!(segment, b"." | b".."))
}

/// Normalize and percent-encode `target` in one pass without intermediate copies (queries may hold credentials).
///
/// # Errors
///
/// Returns [`REFUSED`] if `target` contains CR, LF, or NUL.
pub fn encode_target(target: &[u8]) -> Result<Vec<u8>, &'static str> {
    encode_target_borrowed(target).map(Cow::into_owned)
}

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
    let mut bytes = path
        .iter()
        .filter(|b| **b != b'\t')
        .map(|&b| if b == b'\\' { b'/' } else { b });
    if matches!(path.first(), Some(b'/' | b'\\')) {
        bytes.next();
    }
    // Percent-encoding never alters `.`, `..`, or `%2e`, so dot segments can be resolved in place.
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
