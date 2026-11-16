// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WIPE PROOF of this crate's unit tests, a canary scan (owner ruling Q24), with no `unsafe`.
//! The crate's one test allocator is the plugin test facade's [`Watch`] (SDK-SAFE-TEST-HOST 3.4).
//! While a [`Probe`] runs its closure, every block the calling thread frees (a grown buffer's old
//! block included) is scanned for the secret the test planted, and one block the test names
//! ([`block_of`]) is read as it is freed. Production code still registers each owned secret
//! payload under a label (`#[cfg(test)]` [`watch`] and [`watch_through`]), so a test still asserts
//! its payloads were reached; the scan is the proof that none was freed holding the secret.

use std::cell::RefCell;

use busbar_plugin_test::{Block, Freed, Watch};

/// THE ONE TEST ALLOCATOR of this crate's unit tests: a plain system allocator until a [`Probe`]
/// arms it.
#[global_allocator]
static ALLOCATOR: Watch = Watch::new();

/// One registered payload: where its allocation starts and how much of it is initialized.
#[derive(Debug)]
struct Record {
    label: &'static str,
    at: *const u8,
    len: usize,
}

thread_local! {
    /// The payloads registered while this thread runs a [`Probe`]; `None` while none runs.
    static REGISTRY: RefCell<Option<Vec<Record>>> = const { RefCell::new(None) };
}

/// Register only an initialized Vec/String/OsString byte payload, at its allocation's start. The
/// caller retains ordinary ownership; nothing is read through the registration.
pub(super) fn watch(label: &'static str, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let at = bytes.as_ptr();
    REGISTRY.with(|registry| {
        let mut registry = registry.borrow_mut();
        let Some(records) = registry.as_mut() else {
            return;
        };
        if let Some(record) = records
            .iter_mut()
            .find(|record| record.at == at && record.label == label)
        {
            record.len = record.len.max(bytes.len());
        } else {
            records.push(Record {
                label,
                at,
                len: bytes.len(),
            });
        }
    });
}

/// Register the payload that starts at `start`'s allocation and runs through the end of `through`
/// (a later slice of the same allocation), so a slice held at an offset of one wiped buffer is still
/// registered: the whole prefix up to and including it is the payload.
pub(super) fn watch_through(label: &'static str, start: &[u8], through: &[u8]) {
    let end = (through.as_ptr() as usize).saturating_add(through.len());
    let len = end.saturating_sub(start.as_ptr() as usize);
    if through.is_empty() || len < start.len() {
        return;
    }
    REGISTRY.with(|registry| {
        let mut registry = registry.borrow_mut();
        let Some(records) = registry.as_mut() else {
            return;
        };
        records.push(Record {
            label,
            at: start.as_ptr(),
            len,
        });
    });
}

/// Inside a [`Probe`]: the payload last registered as `label` is the scope's one named block, its
/// registered prefix read as it is freed ([`Report::block`]). The last call wins.
pub(super) fn block_of(label: &str) {
    let named = REGISTRY.with(|registry| {
        registry.borrow().as_ref().and_then(|records| {
            records
                .iter()
                .rev()
                .find(|record| record.label == label)
                .map(|record| (record.at, record.len))
        })
    });
    let (at, len) = named.unwrap_or_else(|| panic!("no payload was registered for {label}"));
    ALLOCATOR.block(at, len);
}

/// This thread's registrations, kept while a [`Probe`] runs and dropped however it ends.
struct Registering;

impl Registering {
    fn start() -> Self {
        REGISTRY.with(|registry| {
            let mut registry = registry.borrow_mut();
            assert!(registry.is_none(), "one probe per test thread");
            *registry = Some(Vec::with_capacity(64));
        });
        Self
    }

    fn finish(self) -> Vec<Record> {
        REGISTRY
            .with(|registry| registry.borrow_mut().take())
            .unwrap_or_default()
    }
}

impl Drop for Registering {
    fn drop(&mut self) {
        let _ = REGISTRY.try_with(|registry| {
            if let Ok(mut registry) = registry.try_borrow_mut() {
                *registry = None;
            }
        });
    }
}

/// One wipe proof's scope.
pub(super) struct Probe;

impl Probe {
    /// Runs `f` with every block this thread frees meanwhile scanned for `canary` (the secret the
    /// test planted) and every payload registration kept.
    pub(super) fn run(canary: &'static [u8], f: impl FnOnce()) -> Report {
        Self::keeping(canary, f).1
    }

    /// [`Probe::run`], answering what `f` answered: it is dropped after the scope, so a value the
    /// test owns that holds its own copy of the secret (an answer owning the loans that lent it)
    /// is never scanned.
    pub(super) fn keeping<R>(canary: &'static [u8], f: impl FnOnce() -> R) -> (R, Report) {
        let registering = Registering::start();
        let mut kept = None;
        let freed = ALLOCATOR.armed_here(canary, || kept = Some(f()));
        let records = registering.finish();
        (kept.expect("the scope ran"), Report { records, freed })
    }
}

/// What one [`Probe`] saw: the payloads registered, and what the scope freed.
pub(super) struct Report {
    records: Vec<Record>,
    freed: Freed,
}

impl Report {
    /// Each of `labels` was registered, some payload was, and no block freed in the scope (a
    /// grown buffer's old block included) still held the planted secret.
    pub(super) fn assert_wiped(&self, labels: &[&str]) {
        for label in labels {
            assert!(
                self.records.iter().any(|record| record.label == *label),
                "no initialized payload was registered for {label}: {:?}",
                self.records
            );
        }
        assert!(!self.records.is_empty(), "the probe must observe a payload");
        assert_eq!(
            self.freed.blocks_containing_canary, 0,
            "every block freed in the scope is wiped of the planted secret: {:?}",
            self.freed
        );
    }

    pub(super) fn allocations(&self) -> usize {
        self.records.len()
    }

    pub(super) fn allocations_for(&self, label: &str) -> usize {
        self.records
            .iter()
            .filter(|record| record.label == label)
            .count()
    }

    /// What the block named by [`block_of`] held as it was freed; `None` if it was not freed in
    /// the scope.
    pub(super) fn block(&self) -> Option<Block> {
        self.freed.block
    }

    /// What the scope freed.
    pub(super) fn freed(&self) -> Freed {
        self.freed
    }
}

#[test]
fn an_unwiped_payload_is_detected_without_reading_its_spare_capacity() {
    let report = Probe::run(b"!", || {
        let mut payload = Vec::with_capacity(16_384);
        payload.resize(8193, 0);
        payload[8192] = b'!';
        watch("control", &payload);
        block_of("control");

        drop(Vec::<u8>::with_capacity(8192));
        drop(payload);
    });
    assert_eq!(report.allocations(), 1);
    assert_eq!(report.allocations_for("control"), 1);
    assert!(
        report.block().is_some(),
        "the negative control was actually freed"
    );
    assert_eq!(
        report.block(),
        Some(Block {
            nonzero: true,
            canary: true
        }),
        "a complete read must detect the nonzero byte in the final chunk"
    );
    assert!(
        report.freed().blocks_containing_canary >= 1,
        "the scan finds the unwiped payload too"
    );
}

#[test]
fn a_held_payload_has_a_matched_free_and_is_wiped_on_linux() {
    let report = Probe::run(b"!!!!!!!!!!!!!!!!", || {
        let mut payload = Vec::with_capacity(16_384);
        payload.resize(8193, b'!');
        watch("held control", &payload);
        block_of("held control");
        drop(busbar_contract::abi::sdk::cred::Held::new(payload));
    });
    assert_eq!(report.allocations(), 1);
    assert_eq!(report.allocations_for("held control"), 1);
    assert_eq!(
        report.block(),
        Some(Block {
            nonzero: false,
            canary: false
        }),
        "the held payload's own free is observed, wiped"
    );
    report.assert_wiped(&["held control"]);
}

#[test]
fn a_live_payload_has_no_deallocation_receipt() {
    let payload = b"still owned".to_vec();
    let report = Probe::run(b"still owned", || {
        watch("live", &payload);
        block_of("live");
    });
    assert_eq!(report.allocations(), 1);
    assert_eq!(
        report.block(),
        None,
        "registration is not a destruction receipt"
    );
    drop(payload);
}

/// The actual Encode slot must release its normalized target on both success and every later
/// refusal path. It is entered through the plugin test facade's host (core's real dispatcher); the
/// loans that lend the target own a copy of it, so each answer (which owns its loans) is dropped
/// after the scope.
#[test]
fn encode_keeps_target_wiping_custody_on_success_short_sink_and_invalid_fields() {
    use busbar_contract::abi::mechanism::call::Outcome;
    use busbar_contract::abi::transport::{slot, EncodeIn};
    use busbar_plugin_test::{Called, Host, Image, Loans, Transport};
    let target = format!(
        "/credential-{}/../target?key={}",
        " ".repeat(1024),
        "target-secret".repeat(100)
    );
    let host = Host::new(busbar_contract::services::test_caller_binding());
    let mut t = host
        .open(Image::<Transport>::linked(crate::door::door), "http", b"")
        .expect("the door opens");
    for (capacity, invalid_field) in [(16_384, false), (0, false), (16_384, true)] {
        let mut i = Loans::<EncodeIn>::new();
        let mut wire = None;
        i.method(b"GET").target(target.as_bytes());
        if invalid_field {
            i.fields(|list| {
                list.push(|f| {
                    f.name(b"bad:name").value(b"value");
                });
            });
        }
        i.sink(|s| {
            if capacity != 0 {
                wire = Some(s.wire(capacity));
            }
        });
        let (called, report) = Probe::keeping(b"target-secret", || t.call::<{ slot::ENCODE }>(i));
        let a = match called {
            Called::Ready(a) => a,
            Called::Pending(p) => {
                p.leak_loans();
                panic!("ENCODE answered SHORT");
            }
        };
        let result = a.outcome();
        assert_eq!(
            result,
            if capacity != 0 && !invalid_field {
                Outcome::Ready
            } else {
                Outcome::Failed
            }
        );
        let wire_len = a.get(|o| o.yielded).wire_len;
        if result == Outcome::Ready {
            let wire = a.read(wire.as_ref().expect("a wire was lent"));
            assert!(wire[..wire_len as usize]
                .windows(13)
                .any(|bytes| bytes == b"target-secret"));
        } else {
            assert_eq!(wire_len, 0);
        }
        drop(a);
        report.assert_wiped(&["target filtered", "target path", "target encoded"]);
    }
}
