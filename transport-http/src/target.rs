// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The request target as the URL parser serialises it: a space in a model name goes out as `%20`,
//! never refused. Core hands the framer the plane's `H_PATH` (path and query as the plane stated them);
//! this is the one place it becomes the bytes of a request line.

use zeroize::Zeroize;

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

/// `target` as written on the request line.
///
/// # Errors
///
/// [`REFUSED`]: the target holds CR, LF or NUL.
pub fn encode_target(target: &[u8]) -> Result<Vec<u8>, &'static str> {
    if target.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(REFUSED);
    }

    let start = target
        .iter()
        .position(|b| *b > 0x20)
        .unwrap_or(target.len());
    let end = target
        .iter()
        .rposition(|b| *b > 0x20)
        .map_or(start, |at| at + 1);
    let mut filtered: Vec<u8> = Vec::with_capacity(end - start);
    filtered.extend(target[start..end].iter().copied().filter(|b| *b != b'\t'));
    let kept = filtered
        .iter()
        .position(|b| *b == b'#')
        .map_or(&filtered[..], |at| &filtered[..at]);
    let (path, query) = match kept.iter().position(|b| *b == b'?') {
        Some(at) => (&kept[..at], Some(&kept[at + 1..])),
        None => (kept, None),
    };

    let mut absolute: Vec<u8> = Vec::with_capacity(path.len().saturating_add(1));
    if path.first().is_none_or(|b| *b != b'/' && *b != b'\\') {
        absolute.push(b'/');
    }
    absolute.extend(path.iter().map(|&b| if b == b'\\' { b'/' } else { b }));
    // The segments after the leading `/`, resolved as they are met: each kept one is written as
    // `/` and its encoded bytes, and a `..` takes back the last one written (to its `/`; no
    // encoded byte is a `/`), so no list of segments is kept.
    let last = absolute
        .iter()
        .filter(|b| **b == b'/')
        .count()
        .saturating_sub(1);
    let mut out: Vec<u8> = Vec::with_capacity(kept.len().saturating_mul(3).saturating_add(1));
    for (i, seg) in absolute.split(|b| *b == b'/').skip(1).enumerate() {
        if is_dot_dot(seg) {
            let back = out.iter().rposition(|b| *b == b'/').unwrap_or(0);
            out.truncate(back);
            if i == last {
                out.push(b'/');
            }
        } else if is_dot(seg) {
            if i == last {
                out.push(b'/');
            }
        } else {
            out.push(b'/');
            for &b in seg {
                if in_path_set(b) {
                    hex(&mut out, b);
                } else {
                    out.push(b);
                }
            }
        }
    }
    if out.is_empty() {
        out.push(b'/');
    }
    if let Some(query) = query {
        out.push(b'?');
        for &b in query {
            if in_query_set(b) {
                hex(&mut out, b);
            } else {
                out.push(b);
            }
        }
    }
    // The scratch copies held the stated target (a query can carry a credential): wiped before they drop.
    filtered.zeroize();
    absolute.zeroize();
    Ok(out)
}
