// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Terminal handoff retires the actual door token, after every caller-owned byte is drained.
//!
//! Through the plugin test facade's host (SDK-SAFE-TEST-HOST 3.2): a test door is opened by core's
//! real admission and dispatcher, with no `unsafe`. It is this door's table with two test slots in
//! it: TIMER plants an accepted framing ([`Seed`]) or answers whether a framing is reachable
//! ([`Probe`]), as [`TIMED`] says ([`Timed`]), and CLOSE is the door's own, its answers counted
//! ([`Closing`]). DETACH, OPEN and every other slot are the door's own.

use super::*;
use crate::door::guest::tests::TestLine as _;
use busbar_contract::abi::transport::{slot, FramerYield};
// The facade's loans, over the door module's own `Loans` (its policy loans) the glob brings in.
use busbar_plugin_test::{Called, Host, Image, Loans, Transport};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

const REQUEST: &[u8] = b"GET /ws HTTP/1.1\r\nhost: busbar.test\r\nconnection: upgrade\r\nupgrade: websocket\r\nauthorization: Bearer detach-custody-canary\r\n\r\n\x81\x02hi";

/// What the test door's TIMER runs.
#[derive(Clone, Copy)]
enum Timing {
    /// [`Seed`].
    Seed,
    /// [`Probe`].
    Probe,
}

thread_local! {
    /// What [`Timed`] runs next. A kind op crosses on the calling thread.
    static TIMED: Cell<Timing> = const { Cell::new(Timing::Seed) };
}

/// The door's CLOSE answers ([`Closing`]): READY, and anything else. Process-wide, because the
/// loader crosses a lifecycle slot on its own thread; [`SERIAL`] keeps this module's tests, the
/// only ones that open this test door, from closing it at once.
static CLOSED_READY: AtomicUsize = AtomicUsize::new(0);
static CLOSED_OTHER: AtomicUsize = AtomicUsize::new(0);

/// One test door open at a time, so each counts only its own CLOSE.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Seed;
impl SafeSlot for Seed {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = FramingIn;
    type Out = FramerOut;
    type State = State;
    fn call(
        p: sdk::Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, FramingIn>,
        mut o: Out<'_, FramerOut>,
    ) -> Outcome {
        let instance = p.get().unwrap().life();
        let mut accepted = Accepted::accept(1, vec![guest::Line::any(1)]);
        accepted.ingest(
            if i.framing == 0 {
                REQUEST
            } else {
                b"PRI * HTTP/2.0\r\n"
            },
            false,
        );
        accepted.drive(1);
        let token = instance
            .framings
            .insert_with(|| Held::Accept(Box::new(accepted)))
            .unwrap();
        o.set(|out| &out.framing, token);
        Outcome::Ready
    }
}

struct Probe;
impl SafeSlot for Probe {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = FramingIn;
    type Out = FramerOut;
    type State = State;
    fn call(
        p: sdk::Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, FramingIn>,
        mut o: Out<'_, FramerOut>,
    ) -> Outcome {
        if p.get().unwrap().life().framings.reach(i.framing).is_ok() {
            Outcome::Ready
        } else {
            o.error("probe: the framing is not reachable");
            Outcome::Refused
        }
    }
}

/// The test door's TIMER: [`Seed`] or [`Probe`], as [`TIMED`] says.
struct Timed;
impl SafeSlot for Timed {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = FramingIn;
    type Out = FramerOut;
    type State = State;
    fn call(
        p: sdk::Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, FramingIn>,
        o: Out<'_, FramerOut>,
    ) -> Outcome {
        match TIMED.with(Cell::get) {
            Timing::Seed => <Seed as SafeSlot>::call(p, i, o),
            Timing::Probe => <Probe as SafeSlot>::call(p, i, o),
        }
    }
}

/// CLOSE, the door's own, its answer counted ([`CLOSED_READY`], [`CLOSED_OTHER`]): the facade's
/// host closes an instance as it drops it and answers the test nothing. A close that panics counts
/// nothing.
struct Closing;
impl SafeSlot for Closing {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = InHead;
    type Out = OutHead;
    type State = State;
    fn call(
        p: sdk::Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, InHead>,
        o: Out<'_, OutHead>,
    ) -> Outcome {
        let closed = <life::Close<Instance> as SafeSlot>::call(p, i, o);
        if closed == Outcome::Ready {
            CLOSED_READY.fetch_add(1, Ordering::SeqCst);
        } else {
            CLOSED_OTHER.fetch_add(1, Ordering::SeqCst);
        }
        closed
    }
}

/// The test door: the slot list of this door's own `plugin_door!`, TIMER and CLOSE swapped.
/// Its own module, importing exactly what its table names: a glob of the door module would bring
/// the door's own `door` and `MACRO_DOOR`, which the names this macro expands would clash with.
mod test_door {
    use super::super::{
        life, Accept, Adopt, Arrival, Begin, Cancel, Detach, Dial, Emit, Encode, Finish, Flush,
        Ingest, Instance, Listen, Locate, Ops, Read, Refuse, Safe, Shut, Write, STATEMENT,
    };
    use super::{Closing, Timed};

    busbar_contract::plugin_door! {
        ops: Ops,
        statement: STATEMENT,
        lifecycle: {
            validate: Safe<life::Validate<Instance>>,
            open: Safe<life::Open<Instance>>,
            refresh: Safe<life::Refresh<Instance>>,
            retire: Safe<life::Retire<Instance>>,
            tick: Safe<life::Tick<Instance>>,
            drive: Safe<life::Drive<Instance>>,
            cancel: Safe<Cancel>,
            release: Safe<life::Release<Instance>>,
            close: Safe<Closing>,
        },
        kind_ops: {
            listen: Safe<Listen>,
            accept: Safe<Accept>,
            dial: Safe<Dial>,
            read: Safe<Read>,
            write: Safe<Write>,
            flush: Safe<Flush>,
            shut: Safe<Shut>,
            arrival: Safe<Arrival>,
            locate: Safe<Locate>,
            begin: Safe<Begin>,
            ingest: Safe<Ingest>,
            emit: Safe<Emit>,
            encode: Safe<Encode>,
            refuse: Safe<Refuse>,
            finish: Safe<Finish>,
            detach: Safe<Detach>,
            adopt: Safe<Adopt>,
            timer: Safe<Timed>,
        },
    }
}

/// What one DETACH answered: its outcome, its yield, and the whole frame buffer it was lent.
struct Detached {
    outcome: Outcome,
    yielded: FramerYield,
    frame: Vec<u8>,
}

/// The test door, opened through the facade's host; dropping it closes the instance, and the
/// door's CLOSE answers READY.
struct Door {
    // Dropped first (CLOSE runs), then the host that bound it, then the turn.
    t: Option<busbar_plugin_test::Opened<Transport>>,
    _host: Host,
    _serial: std::sync::MutexGuard<'static, ()>,
}

impl Door {
    fn open() -> Self {
        let serial = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let host = Host::new(busbar_contract::services::test_caller_binding());
        let t = host
            .open(
                Image::<Transport>::linked(test_door::MACRO_DOOR.door_fn()),
                "http-detach-tests",
                b"",
            )
            .expect("OPEN answers READY with an instance");
        Self {
            t: Some(t),
            _host: host,
            _serial: serial,
        }
    }

    fn opened(&mut self) -> &mut busbar_plugin_test::Opened<Transport> {
        self.t.as_mut().expect("the instance is open")
    }

    /// TIMER on `framing`, running `timing`: its outcome, and the framing it named.
    fn timer(&mut self, timing: Timing, framing: u64) -> (Outcome, u64) {
        TIMED.with(|t| t.set(timing));
        let mut i = Loans::<FramingIn>::new();
        i.framing(framing);
        match self.opened().call::<{ slot::TIMER }>(i) {
            Called::Ready(a) => (a.outcome(), a.get(|o| o.framing)),
            Called::Pending(p) => {
                p.leak_loans();
                panic!("TIMER answered SHORT");
            }
        }
    }

    fn seed(&mut self, partial_h2: bool) -> u64 {
        let (outcome, framing) = self.timer(Timing::Seed, u64::from(partial_h2));
        assert_eq!(outcome, Outcome::Ready);
        framing
    }

    fn reachable(&mut self, token: u64) -> bool {
        self.timer(Timing::Probe, token).0 == Outcome::Ready
    }

    fn detach(&mut self, token: u64, wire: usize, frame: usize) -> Detached {
        let mut i = Loans::<FramingIn>::new();
        let mut keys = None;
        i.framing(token).sink(|s| {
            keys = Some((s.wire(wire), s.frame(frame)));
            s.now_monotonic_ns(1);
        });
        let (_wire_key, frame_key) = keys.expect("the sink was built");
        match self.opened().call::<{ slot::DETACH }>(i) {
            Called::Ready(a) => Detached {
                outcome: a.outcome(),
                yielded: a.get(|o| o.yielded),
                frame: a.read(&frame_key).to_vec(),
            },
            Called::Pending(p) => {
                p.leak_loans();
                panic!("DETACH answered SHORT");
            }
        }
    }
}

impl Drop for Door {
    fn drop(&mut self) {
        let before = (
            CLOSED_READY.load(Ordering::SeqCst),
            CLOSED_OTHER.load(Ordering::SeqCst),
        );
        drop(self.t.take());
        if std::thread::panicking() {
            return;
        }
        let after = (
            CLOSED_READY.load(Ordering::SeqCst),
            CLOSED_OTHER.load(Ordering::SeqCst),
        );
        assert_eq!(
            (after.0 - before.0, after.1 - before.1),
            (1, 0),
            "CLOSE answers READY"
        );
    }
}

#[test]
fn partial_detach_retains_the_token_until_caller_owned_bytes_are_fully_drained() {
    let mut door = Door::open();
    let token = door.seed(false);
    let mut received = Vec::new();
    for _ in 0..REQUEST.len() {
        let out = door.detach(token, 3, 3);
        let outcome = out.outcome;
        assert_eq!(outcome, Outcome::Ready);
        assert_eq!(
            out.yielded.wire_len, 0,
            "the unanswered upgrade has no response"
        );
        received.extend_from_slice(&out.frame[..out.yielded.frame_len as usize]);
        if out.yielded.flags & YIELD_MORE != 0 {
            assert!(
                door.reachable(token),
                "MORE keeps the remaining custody live"
            );
        } else {
            assert_eq!(out.yielded.flags, YIELD_ENDED);
            assert!(
                !door.reachable(token),
                "ENDED retires the old framing without Finish"
            );
            assert_eq!(
                received, REQUEST,
                "retirement cannot wipe the caller's transferred bytes"
            );
            let next = door.seed(false);
            assert_ne!(next, token);
            assert_eq!(next as u32, token as u32, "the retired slot is reusable");
            assert!(
                !door.reachable(token),
                "reuse cannot revive the old generation"
            );
            assert!(door.reachable(next));
            return;
        }
    }
    panic!("bounded three-byte drains must finish");
}

#[test]
fn a_refused_detach_keeps_the_original_framing_available() {
    let mut door = Door::open();
    let token = door.seed(true);
    let outcome = door.detach(token, 8, 8).outcome;
    assert_eq!(outcome, Outcome::Refused);
    assert!(
        door.reachable(token),
        "a partial HTTP/2 preface was not handed off"
    );
}
