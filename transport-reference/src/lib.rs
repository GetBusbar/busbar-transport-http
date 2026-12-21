// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Loadable reference transport wrapping `busbar_plugin_sdk::memio::reference::Line` for adapter
//! boundary and fault-injection tests (`{"break":"L1"}`..`L7`/`L9`).

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

use busbar_plugin_sdk::fail::{refused::R_INVALID, Fail};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::memio::records::Answer;
use busbar_plugin_sdk::memio::reference::{Break, Line};
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{tag as generic, Out, U32Rec, Writer};
use busbar_plugin_sdk::transport::{self, ConnInfo};
use busbar_plugin_sdk::types::{Bytes, Slice};
use busbar_plugin_sdk::Transport;

/// Reference transport instance with optional fault-injection rule.
#[derive(Debug)]
pub struct Reference {
    breaks: Option<Break>,
}

fn rule(config: &[u8]) -> Result<Option<Break>, Fail> {
    const RULES: [(&[u8], Break); 8] = [
        (b"\"L1\"", Break::L1),
        (b"\"L2\"", Break::L2),
        (b"\"L3\"", Break::L3),
        (b"\"L4\"", Break::L4),
        (b"\"L5\"", Break::L5),
        (b"\"L6\"", Break::L6),
        (b"\"L7\"", Break::L7),
        (b"\"L9\"", Break::L9),
    ];
    const KEY: &[u8] = b"\"break\"";
    let named = RULES
        .iter()
        .find(|(name, _)| config.windows(name.len()).any(|w| w == *name))
        .map(|(_, rule)| *rule);
    if named.is_none() && config.windows(KEY.len()).any(|w| w == KEY) {
        return Err(Fail::refused_because(
            R_INVALID,
            "the reference transport breaks one of L1..L7, L9",
        ));
    }
    Ok(named)
}

fn taken(out: &mut Out<'_>, n: usize) -> Result<(), Fail> {
    let value = u32::try_from(n)
        .map_err(|_| Fail::refused_because(R_INVALID, "an input longer than TAKEN can state"))?;
    out.put_pod(transport::tag::TAKEN, &U32Rec { value, _r: 0 })?;
    Ok(())
}

fn sealed_len(head: &[u8]) -> Option<u32> {
    Answer::new(head).find_map(|rec| match rec {
        Ok(busbar_plugin_sdk::memio::records::Rec::Other(
            generic::H_SEALED_PAIR | generic::H_SEALED_QUERY,
            body,
        )) => {
            let len = body.get(4..8)?;
            Some(u32::from_le_bytes([len[0], len[1], len[2], len[3]]))
        }
        _ => None,
    })
}

impl Transport for Reference {
    type Session = Line;

    fn begin(&self, _h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<Line, Fail> {
        if conn.role != transport::ROLE_SERVER {
            return Err(Fail::unsupported());
        }
        let mut line = match self.breaks {
            Some(rule) => Line::breaking(rule),
            None => Line::new(),
        };
        line.begin(out)?;
        Ok(line)
    }

    fn ingest(
        &self,
        _h: &Host,
        s: &mut Line,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // `Line` buffers incomplete lines internally, so report the entire input as consumed.
        taken(out, bytes.get().len())?;
        s.ingest(bytes.get(), out)?;
        Ok(())
    }

    fn emit(
        &self,
        _h: &Host,
        s: &mut Line,
        stream: u64,
        pieces: u32,
        _arg: u32,
        _credit: u64,
        parts: Slice<'_, Bytes<'_>>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let mut lent: [&[u8]; 4] = [&[]; 4];
        let n = parts.get().len().min(lent.len());
        for (slot, part) in lent.iter_mut().zip(parts.get()) {
            *slot = part.get();
        }
        let sealed = (pieces & transport::E_HEAD != 0)
            .then(|| sealed_len(lent[0]))
            .flatten();
        // `Line` encodes the first H_STATUS record body rather than raw header records.
        s.emit(stream, pieces, &lent[..n], sealed, out)?;
        Ok(())
    }

    fn timer(&self, _h: &Host, _s: &mut Line, out: &mut Out<'_>) -> Result<(), Fail> {
        taken(out, 0)
    }

    fn offer(&self, _h: &Host, _role: u32, _out: &mut Out<'_>) -> Result<(), Fail> {
        Ok(())
    }
}

impl Open for Reference {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let breaks = config.with(rule)?;
        Ok(Reference { breaks })
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        rule(config).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(
            transport::M_BEGIN
                | transport::M_INGEST
                | transport::M_EMIT
                | transport::M_TIMER
                | transport::M_OFFER,
        );
        d.facts(transport::FB_SERVER);
        d.item_text(transport::tag::D_LISTENER_SLOT, "listen");
    }
}

busbar_plugin_sdk::plugin!(Transport, Reference);
