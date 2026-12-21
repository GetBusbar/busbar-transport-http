// SPDX-License-Identifier: Apache-2.0
//! Minimal definite-length DER reader for copying the lab client CA subject into minted leaves.

use base64::Engine as _;

#[derive(Clone, Copy, Debug)]
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    raw: &'a [u8],
}

fn read(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), String> {
    let (&tag, rest) = input.split_first().ok_or("DER: no tag")?;
    if tag & 0x1f == 0x1f {
        return Err("DER: a multi-octet tag".into());
    }
    let (&first, rest) = rest.split_first().ok_or("DER: no length")?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return Err("DER: an indefinite or oversized length".into());
        }
        let (octets, rest) = rest.split_at(n);
        (
            octets
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | usize::from(*b)),
            rest,
        )
    };
    if rest.len() < len {
        return Err("DER: truncated contents".into());
    }
    let (content, after) = rest.split_at(len);
    let raw = input
        .get(..input.len() - after.len())
        .ok_or("DER: bad framing")?;
    Ok((Tlv { tag, content, raw }, after))
}

fn children(mut content: &[u8]) -> Result<Vec<Tlv<'_>>, String> {
    let mut out = Vec::new();
    while !content.is_empty() {
        let (tlv, rest) = read(content)?;
        out.push(tlv);
        content = rest;
    }
    Ok(out)
}

/// Decode the first PEM block labelled `label` into DER bytes.
pub fn pem(text: &str, label: &str) -> Result<Vec<u8>, String> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text
        .find(&begin)
        .ok_or_else(|| format!("no {label} PEM block"))?
        + begin.len();
    let stop = text
        .get(start..)
        .and_then(|t| t.find(&end))
        .ok_or_else(|| format!("an unterminated {label} PEM block"))?;
    let body: String = text
        .get(start..start + stop)
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|e| format!("{label} PEM: {e}"))
}

/// Extract the raw DER-encoded subject Name from an X.509 certificate.
pub fn subject(der: &[u8]) -> Result<&[u8], String> {
    let (outer, _) = read(der)?;
    let tbs = children(outer.content)?;
    let tbs = children(tbs.first().ok_or("certificate: no tbsCertificate")?.content)?;
    // [0] version is optional; serial, signature, issuer, validity, subject follow.
    let at = usize::from(tbs.first().is_some_and(|v| v.tag == 0xa0));
    Ok(tbs.get(at + 4).ok_or("certificate: no subject")?.raw)
}

/// `(oid_bytes, string_tag, value_bytes)` for a single Name attribute.
pub type Attribute<'a> = (&'a [u8], u8, &'a [u8]);

/// Parse all RDN attributes from a DER-encoded X.509 Name.
pub fn name(raw: &[u8]) -> Result<Vec<Attribute<'_>>, String> {
    let (seq, _) = read(raw)?;
    let mut out = Vec::new();
    for rdn in children(seq.content)? {
        for atv in children(rdn.content)? {
            let f = children(atv.content)?;
            let (Some(oid), Some(value)) = (f.first(), f.get(1)) else {
                return Err("a Name attribute without type and value".into());
            };
            out.push((oid.content, value.tag, value.content));
        }
    }
    Ok(out)
}

/// Decode DER OID content octets into numeric arcs.
pub fn arcs(oid: &[u8]) -> Result<Vec<u64>, String> {
    let mut out = Vec::new();
    let mut acc: u64 = 0;
    for (i, b) in oid.iter().enumerate() {
        acc = acc
            .checked_mul(128)
            .and_then(|a| a.checked_add(u64::from(b & 0x7f)))
            .ok_or("OID: an arc overflows")?;
        if b & 0x80 == 0 {
            if out.is_empty() {
                let first = acc.min(80) / 40;
                out.push(first);
                out.push(acc - first * 40);
            } else {
                out.push(acc);
            }
            acc = 0;
        } else if i + 1 == oid.len() {
            return Err("OID: a truncated arc".into());
        }
    }
    Ok(out)
}
