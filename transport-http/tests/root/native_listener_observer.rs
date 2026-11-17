// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Observation only: every call and declaration remains the admitted native port's.

use std::sync::{Arc, Mutex};

use busbar_plugin_abi::records::{tag, Records, U32Rec};
use busbar_ports::transport::{
    ConnIn, TransportEvent, TransportOut, TransportPort, TransportSession,
};
use busbar_ports::PortError;

pub(super) struct ObservedNativeHttp {
    inner: Arc<dyn TransportPort>,
    begins: Mutex<Vec<(u32, u32)>>,
    heads: Mutex<Vec<u32>>,
}

impl ObservedNativeHttp {
    pub(super) fn new(inner: Arc<dyn TransportPort>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            begins: Mutex::new(Vec::new()),
            heads: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn accepting_begins(&self) -> usize {
        self.begins
            .lock()
            .unwrap()
            .iter()
            .filter(|(role, flags)| {
                *role == busbar_plugin_abi::transport::ROLE_SERVER
                    && *flags == busbar_plugin_abi::transport::CONN_ACCEPT
            })
            .count()
    }

    pub(super) fn response_heads(&self, status: u32) -> usize {
        self.heads
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| **seen == status)
            .count()
    }
}

impl TransportPort for ObservedNativeHttp {
    fn listener_slots(&self) -> &[Box<str>] {
        self.inner.listener_slots()
    }
    fn alpn(&self, role: u32) -> &[Box<str>] {
        self.inner.alpn(role)
    }
    fn defaults(&self, role: u32) -> &[(Box<str>, Box<str>)] {
        self.inner.defaults(role)
    }
    fn protocols(&self) -> &[Box<str>] {
        self.inner.protocols()
    }
    fn facts(&self) -> u64 {
        self.inner.facts()
    }
    fn begin(
        &self,
        input: &ConnIn<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<TransportSession, PortError> {
        self.begins.lock().unwrap().push((input.role, input.flags));
        self.inner.begin(input, sink)
    }
    fn ingest(
        &self,
        session: &mut TransportSession,
        bytes: &[u8],
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        self.inner.ingest(session, bytes, sink)
    }
    fn emit(
        &self,
        session: &mut TransportSession,
        stream: u64,
        piece: u32,
        arg: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        if piece == busbar_plugin_abi::transport::E_HEAD {
            for record in Records::new(bytes) {
                let record = record.expect("the actual native response head has valid records");
                if record.tag == tag::H_STATUS {
                    self.heads
                        .lock()
                        .unwrap()
                        .push(record.pod::<U32Rec>().unwrap().value);
                }
            }
        }
        self.inner.emit(session, stream, piece, arg, bytes, sink)
    }
    fn timer(
        &self,
        session: &mut TransportSession,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        self.inner.timer(session, sink)
    }
    fn datagram(
        &self,
        session: &mut TransportSession,
        path: u32,
        secured: bool,
        bytes: &[u8],
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        self.inner.datagram(session, path, secured, bytes, sink)
    }
    fn event(
        &self,
        session: &mut TransportSession,
        event: TransportEvent<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        self.inner.event(session, event, sink)
    }
}
