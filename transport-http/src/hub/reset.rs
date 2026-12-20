// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Once the request body is gone, hyper exposes only cancellation by
//! dropping the response. h2 emits RST_STREAM(CANCEL) for that drop.
//! Its Failed label identifies the exact end of the encoded RST_STREAM,
//! so we can supply the caller's reason without parsing frames, looking
//! inside DATA, or counting the sealed bytes absent from this pipe.

use std::collections::{BTreeMap, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use busbar_plugin_sdk::memio::MemStream;

use super::Hub;

#[derive(Default)]
pub(super) struct Resets {
    // A stream can retire before h2 encodes its reset.
    pub(super) requested: BTreeMap<u32, u32>,
    pub(super) encoded: u64,
    // Exclusive end offsets, in serializer order.
    reasons: VecDeque<(u64, [u8; 4])>,
}

impl Resets {
    pub(super) fn reason(&mut self, wire: u32, code: u32) -> u32 {
        let Some(reason) = self.requested.remove(&wire) else {
            return code;
        };
        if code != u32::from(h2::Reason::CANCEL) {
            return code;
        }
        self.reasons.push_back((self.encoded, reason.to_be_bytes()));
        reason
    }
}

/// Limit each write to the next reason boundary. Only the four reason
/// bytes change, and only bytes accepted by MemIo advance the cursor.
pub(crate) struct DialIo {
    io: MemStream,
    hub: Arc<Hub>,
    written: u64,
}

impl DialIo {
    pub(crate) fn new(io: MemStream, hub: Arc<Hub>) -> Self {
        Self {
            io,
            hub,
            written: 0,
        }
    }
}

impl hyper::rt::Read for DialIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for DialIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        let mut st = this.hub.lock();
        let reasons = &mut st.resets.reasons;
        let bytes = match reasons.front() {
            Some((end, code)) => {
                let left = (*end - this.written) as usize;
                if left > code.len() {
                    &buf[..buf.len().min(left - code.len())]
                } else {
                    &code[code.len() - left..][..buf.len().min(left)]
                }
            }
            None => buf,
        };
        let n = std::task::ready!(Pin::new(&mut this.io).poll_write(cx, bytes))?;
        this.written += n as u64;
        if reasons.front().is_some_and(|(end, _)| *end == this.written) {
            reasons.pop_front();
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
