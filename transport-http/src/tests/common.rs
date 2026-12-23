// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared test helpers for driving transport sessions and decoding record replies.

use busbar_plugin_sdk::records::{tag as generic, Fixed, Records, Reply, U32Rec, Writer};
use busbar_plugin_sdk::transport::tag;

impl crate::Put for Fixed<'_> {
    #[inline]
    fn has_room(&mut self, need: usize) -> bool {
        self.capacity().saturating_sub(self.len()) >= need
    }
}

impl crate::Put for Reply {
    #[inline]
    fn has_room(&mut self, need: usize) -> bool {
        crate::REPLY_CAP.saturating_sub(self.len()) >= need
    }
}

pub(crate) type Answer = Vec<(u16, Vec<u8>)>;

pub(crate) const H2_OPENING: &[u8] =
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

pub(crate) fn expand_slab_bytes(answer: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    #[cfg(not(feature = "answer-slab"))]
    {
        std::borrow::Cow::Borrowed(answer)
    }
    #[cfg(feature = "answer-slab")]
    {
        use busbar_plugin_sdk::records::U64Rec;
        use busbar_plugin_sdk::slab::{
            encode_slab_head, flags as sf, part_cls, validate_slab, TAG_ANSWER_SLAB,
        };
        use busbar_plugin_sdk::transport as tp;

        let mut recs = Records::new(answer);
        let Some(Ok(first)) = recs.next() else {
            return std::borrow::Cow::Borrowed(answer);
        };
        if first.tag != TAG_ANSWER_SLAB {
            return std::borrow::Cow::Borrowed(answer);
        }
        assert!(recs.next().is_none(), "ANSWER_SLAB must be the sole record");
        let slab = validate_slab(first.body).expect("valid AnswerSlab");
        let hdr = slab.header();
        let f = hdr.flags;
        let mut rep = Reply::new();

        if f & sf::T_SESSION != 0 {
            rep.put_pod(
                tp::tag::SESSION,
                &tp::SessionRec {
                    flags: if f & sf::T_SESSION_MULTIPLEX != 0 {
                        tp::S_MULTIPLEX
                    } else {
                        0
                    },
                    stream_window: hdr.stream as u32,
                    conn_window: (hdr.stream >> 32) as u32,
                    _r: 0,
                },
            )
            .expect("session");
        }
        if f & sf::T_STREAM_BUSY != 0 {
            rep.put(tp::tag::STREAM_BUSY, &[]).expect("busy");
            return std::borrow::Cow::Owned(rep.as_bytes().to_vec());
        }
        if f & sf::T_TAKEN != 0 {
            rep.put_pod(tp::tag::TAKEN, &U64Rec { value: hdr.taken })
                .expect("taken");
        }
        if f & sf::T_HEAD != 0 {
            let mut head_buf = Reply::new();
            encode_slab_head(slab, &mut head_buf).expect("encode_slab_head");
            let sh_flags = if f & sf::T_END_STREAM != 0 {
                tp::SH_END_STREAM
            } else {
                0
            };
            rep.put_pod_tail(
                tp::tag::STREAM_HEAD,
                &tp::StreamHead {
                    stream: hdr.stream,
                    flags: sh_flags,
                    _r: 0,
                },
                head_buf.as_bytes(),
            )
            .expect("head");
        }
        if f & sf::T_BODY != 0 {
            rep.put_pod_tail(
                tp::tag::STREAM_BODY,
                &tp::StreamBody {
                    stream: hdr.stream,
                    flags: 0,
                    _r: 0,
                },
                slab.bytes_span(hdr.body),
            )
            .expect("body");
        }
        for pt in slab.parts() {
            match pt.cls {
                part_cls::WIRE_CONTROL | part_cls::WIRE_PAYLOAD => {
                    let class = if pt.cls == part_cls::WIRE_PAYLOAD {
                        tp::WIRE_PAYLOAD
                    } else {
                        tp::WIRE_CONTROL
                    };
                    rep.put_pod_tail(
                        tp::tag::WIRE_PART,
                        &tp::WirePart {
                            stream: pt.stream,
                            class,
                            _r: 0,
                        },
                        slab.bytes_span(pt.bytes),
                    )
                    .expect("wire_part");
                }
                part_cls::WIRE_SEALED => {
                    rep.put_pod(
                        tp::tag::WIRE_SEALED,
                        &tp::WireSealed {
                            stream: pt.stream,
                            slot: pt.flags,
                            offset: pt.bytes.off,
                            len: pt.bytes.len,
                            _r: 0,
                        },
                    )
                    .expect("wire_sealed");
                }
                part_cls::WIRE_END => {
                    rep.put_pod(
                        tp::tag::WIRE_END,
                        &tp::WireEnd {
                            stream: pt.stream,
                            how: pt.bytes.off,
                            arg: pt.bytes.len,
                        },
                    )
                    .expect("wire_end");
                }
                part_cls::STREAM_BODY => {
                    rep.put_pod_tail(
                        tp::tag::STREAM_BODY,
                        &tp::StreamBody {
                            stream: pt.stream,
                            flags: pt.flags,
                            _r: 0,
                        },
                        slab.bytes_span(pt.bytes),
                    )
                    .expect("part body");
                }
                part_cls::STREAM_END => {
                    rep.put_pod(tp::tag::STREAM_END, &U64Rec { value: pt.stream })
                        .expect("part end");
                }
                part_cls::STREAM_OPENED => {
                    rep.put_pod(tp::tag::STREAM_OPENED, &U64Rec { value: pt.stream })
                        .expect("opened");
                }
                part_cls::STREAM_RESET => {
                    rep.put_pod(
                        tp::tag::STREAM_RESET,
                        &tp::StreamReset {
                            stream: pt.stream,
                            code: pt.bytes.off,
                            flags: pt.flags,
                        },
                    )
                    .expect("reset");
                }
                part_cls::STREAM_FULL => {
                    rep.put_pod(tp::tag::STREAM_FULL, &U64Rec { value: pt.stream })
                        .expect("full");
                }
                part_cls::STREAM_WRITABLE => {
                    rep.put_pod(tp::tag::STREAM_WRITABLE, &U64Rec { value: pt.stream })
                        .expect("writable");
                }
                other => panic!("unexpected AnswerSlab part class {other}"),
            }
        }
        if f & sf::T_STREAM_END != 0 {
            rep.put_pod(tp::tag::STREAM_END, &U64Rec { value: hdr.stream })
                .expect("stream_end");
        }
        if f & sf::T_NO_NEW_STREAMS != 0 {
            rep.put(tp::tag::NO_NEW_STREAMS, &[]).expect("no_new");
        }
        if f & sf::HAS_WAKE_AT != 0 {
            rep.put_pod(
                tp::tag::WAKE_AT,
                &tp::WakeAt {
                    mono_ns: hdr.wake_at,
                },
            )
            .expect("wake_at");
        }
        if f & (sf::T_CLOSE_GRACEFUL | sf::T_CLOSE_ABORT) != 0 {
            rep.put_pod(
                tp::tag::CLOSE,
                &tp::CloseRec {
                    how: if f & sf::T_CLOSE_ABORT != 0 {
                        tp::CLOSE_ABORT
                    } else {
                        tp::CLOSE_GRACEFUL
                    },
                    _r: 0,
                },
            )
            .expect("close");
        }
        for rec in slab.ext_records() {
            let rec = rec.expect("ext rec");
            rep.put(rec.tag, rec.body).expect("ext put");
        }
        std::borrow::Cow::Owned(rep.as_bytes().to_vec())
    }
}

pub(crate) fn read(reply: &Reply) -> Answer {
    let bytes = expand_slab_bytes(reply.as_bytes());
    Records::new(&bytes)
        .map(|rec| match rec {
            Ok(rec) => (rec.tag, rec.body.to_vec()),
            Err(_) => panic!("an answer is not well-formed records"),
        })
        .collect()
}

pub(crate) fn stream(body: &[u8]) -> u64 {
    u64::from_le_bytes(
        body[..8]
            .try_into()
            .expect("a stream record names its stream"),
    )
}

pub(crate) fn written(answer: &Answer) -> Vec<u8> {
    answer
        .iter()
        .flat_map(|(t, body)| match *t {
            tag::WIRE_PART => &body[16..],
            _ => &[][..],
        })
        .copied()
        .collect()
}

pub(crate) fn count(answer: &Answer, t: u16) -> usize {
    answer.iter().filter(|(got, _)| *got == t).count()
}

pub(crate) fn status(status: u32, lines: &[(&str, &str)]) -> Reply {
    let mut w = Reply::new();
    w.put_pod(
        generic::H_STATUS,
        &U32Rec {
            value: status,
            _r: 0,
        },
    )
    .expect("status");
    for (name, value) in lines {
        w.put_pair(generic::PAIR, name, value.as_bytes())
            .expect("line");
    }
    w
}

pub(crate) fn pairs(lines: &[(&str, &str)]) -> Vec<u8> {
    let mut w = Reply::new();
    for (name, value) in lines {
        w.put_pair(generic::PAIR, name, value.as_bytes())
            .expect("pair");
    }
    w.as_bytes().to_vec()
}

pub(crate) fn dateless(wire: &[u8]) -> String {
    String::from_utf8_lossy(wire)
        .split_inclusive("\r\n")
        .filter(|line| !line.starts_with("date: "))
        .collect()
}

/// Encodes an HTTP/2 HEADERS frame (END_STREAM | END_HEADERS) for a body-less
/// `GET https://test/` on `stream`.
pub(crate) fn h2_get(stream: u32) -> Vec<u8> {
    let mut frame = b"\x00\x00\x09\x01\x05".to_vec();
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(b"\x82\x86\x84\x41\x04test");
    frame
}

/// Two different field names with the same `h1::name_bit` fingerprint: 65 names cannot have 64
/// different bits.
#[cfg(feature = "answer-slab")]
pub(crate) fn colliding_names() -> (String, String) {
    let names: Vec<String> = (0..65).map(|i| format!("x-n{i}")).collect();
    for (i, a) in names.iter().enumerate() {
        for b in &names[i + 1..] {
            if crate::h1::name_bit(a.as_bytes()) == crate::h1::name_bit(b.as_bytes()) {
                return (a.clone(), b.clone());
            }
        }
    }
    unreachable!("65 names have at most 64 fingerprints")
}
