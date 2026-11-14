// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE GUEST LIST an accepted connection is framed under: the listener's lines as `begin` lent
//! them (`BeginIn::lines`, in the kernel's match order), owned for the framing's life; the match
//! of a decoded head against them in the contract's ONE route vocabulary
//! (`abi::transport::route::RouteView`: `path_and_fields_match`, then `admits`); and the strip of
//! what a line's auth named, so the plane never sees a credential.

use std::sync::{Arc, Mutex, PoisonError};

use busbar_contract::abi::host::service::AuthRef;
use busbar_contract::abi::sdk::services::Place;
use busbar_contract::abi::sdk::Lent;
use busbar_contract::abi::transport::route::{field_holds, LineEntry, RouteView};

/// One guest-list line, owned: what the door matches against and calls the auth handle with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// The kernel's id for the line.
    pub line: u32,
    /// `POINT_*`: the points its auth needs; `0` for a `none` line.
    pub points: u32,
    /// Its auth handle.
    pub auth: AuthRef,
    /// The size gate's limit at the body point; `0` without it.
    pub body_limit: u64,
    methods: u32,
    path_form: u32,
    path: String,
    fields: Vec<(u32, String, Vec<u8>)>,
    rung: u32,
}

impl Line {
    /// A line from a decoded immutable policy loan.
    #[must_use]
    pub fn from_policy(line: &busbar_contract::abi::transport::guest_policy::GuestLine) -> Self {
        Self {
            line: line.line,
            points: line.points,
            auth: line.auth,
            body_limit: line.body_limit,
            methods: line.methods,
            path_form: line.path_form,
            path: line.path.clone(),
            fields: line.fields.clone(),
            rung: line.rung,
        }
    }

    /// The line the host lent, copied out; `None` when its route's path or a predicate name is
    /// not UTF-8 (`Lent::<LineEntry>::route_view`).
    #[must_use]
    pub fn of(l: Lent<'_, LineEntry>) -> Option<Self> {
        let e = *l.get();
        let v = l.route_view()?;
        Some(Self {
            line: e.line,
            points: e.points,
            auth: e.auth,
            body_limit: e.body_limit,
            methods: v.methods,
            path_form: v.path_form,
            path: String::from(v.path),
            fields: {
                let mut fields = Vec::with_capacity(v.fields.len());
                fields.extend(
                    v.fields
                        .iter()
                        .map(|(op, n, val)| (*op, String::from(*n), Vec::from(*val))),
                );
                fields
            },
            rung: v.rung,
        })
    }

    /// Whether the line the host lent is this one, read in place (nothing copied but the route
    /// view's predicate list).
    #[must_use]
    pub fn same(&self, l: Lent<'_, LineEntry>) -> bool {
        let e = *l.get();
        let Some(v) = l.route_view() else {
            return false;
        };
        e.line == self.line
            && e.points == self.points
            && e.auth == self.auth
            && e.body_limit == self.body_limit
            && v.methods == self.methods
            && v.path_form == self.path_form
            && v.path == self.path
            && v.rung == self.rung
            && v.fields.len() == self.fields.len()
            && v.fields
                .iter()
                .zip(&self.fields)
                .all(|((op, n, val), (o, name, value))| op == o && n == name && *val == &value[..])
    }

    /// The line's route without its predicates: whether its path holds, at no allocation.
    fn path_view(&self) -> RouteView<'_> {
        RouteView {
            methods: self.methods,
            path_form: self.path_form,
            path: &self.path,
            fields: Vec::new(),
            rung: self.rung,
        }
    }
}

/// How many listeners' guest lists an instance keeps copied.
const LISTS_KEPT: usize = 16;

/// THE GUEST LISTS AN INSTANCE HAS COPIED, one per listener, shared by every connection it
/// accepts: `begin` compares the lent list with these in place and copies it only when it is new
/// (a listener's list is the same for every connection; a changed one is copied afresh).
#[derive(Default)]
pub struct Lists(Mutex<Kept>);

/// The kept lists, each stamped with when it was last used: the least recently used goes first.
#[derive(Default)]
pub struct Kept {
    /// The last stamp given.
    clock: u64,
    /// Each list and its stamp, in no order.
    lists: Vec<(u64, Arc<[Line]>)>,
}

impl Lists {
    /// The list `same` recognises, else the one `copy` makes (kept for the next `begin`); `None`
    /// when `copy` answers none.
    pub fn shared(
        &self,
        same: impl Fn(&[Line]) -> bool,
        copy: impl FnOnce() -> Option<Vec<Line>>,
    ) -> Option<Arc<[Line]>> {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let kept = &mut *kept;
        kept.clock += 1;
        let now = kept.clock;
        // One pass: the list `same` recognises (counted as just used), and the least recently used.
        let (mut oldest, mut oldest_stamp) = (0, u64::MAX);
        for (at, (stamp, list)) in kept.lists.iter_mut().enumerate() {
            if same(&list[..]) {
                *stamp = now;
                return Some(Arc::clone(list));
            }
            if *stamp < oldest_stamp {
                (oldest, oldest_stamp) = (at, *stamp);
            }
        }
        let l: Arc<[Line]> = copy()?.into();
        if kept.lists.len() == LISTS_KEPT {
            kept.lists[oldest] = (now, Arc::clone(&l));
        } else {
            kept.lists.push((now, Arc::clone(&l)));
        }
        Some(l)
    }
}

/// What the guest list says of one request head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Matched {
    /// The first line, in list order, whose path and predicates hold and whose methods admit the
    /// method: its index.
    Line(usize),
    /// No line admits the method, and this one (the first in list order) has its path and
    /// predicates hold: `REFUSE_METHOD_MISS` on it.
    MethodMiss(usize),
    /// No line's path and predicates hold: `REFUSE_NO_ROUTE`.
    NoRoute,
}

/// Match `method`, `path` and the head's field lines against `lines`, in list order.
#[must_use]
pub fn matched(lines: &[Line], method: &str, path: &str, fields: &[(&str, &[u8])]) -> Matched {
    let mut miss = None;
    for (n, l) in lines.iter().enumerate() {
        let v = l.path_view();
        if !v.path_and_fields_match(path, &[]) {
            continue;
        }
        // Every predicate, read where the line keeps it, as the route's own match reads it.
        if !l
            .fields
            .iter()
            .all(|(op, name, value)| field_holds(*op, name, value, fields))
        {
            continue;
        }
        if v.admits(method) {
            return Matched::Line(n);
        }
        miss.get_or_insert(n);
    }
    miss.map_or(Matched::NoRoute, Matched::MethodMiss)
}

/// `query` without every key `names` lists as a query key ([`Place::Query`]); the pairs kept, in
/// order and as the far side spelled them.
#[must_use]
pub fn stripped_query(query: &str, names: &[(String, Place)]) -> Option<String> {
    let mut kept = String::new();
    let mut first = true;
    for pair in query.split('&') {
        let key = decoded(pair.split_once('=').map_or(pair, |(k, _)| k));
        if names
            .iter()
            .any(|(n, place)| *place == Place::Query && n.as_bytes() == key.as_slice())
        {
            continue;
        }
        if !first {
            kept.push('&');
        }
        first = false;
        kept.push_str(pair);
    }
    (!kept.is_empty()).then_some(kept)
}

/// Decode query components with the same percent and plus handling as 1.5.5's `pct_decode`.
fn decoded(s: &str) -> Vec<u8> {
    if !s.contains('+') {
        return busbar_contract::abi::sdk::url::percent_decode(s.as_bytes());
    }
    let mut spaced = Vec::with_capacity(s.len());
    spaced.extend(s.bytes().map(|b| if b == b'+' { b' ' } else { b }));
    busbar_contract::abi::sdk::url::percent_decode(&spaced)
}

/// Whether field line `name` is one `names` lists as a field line ([`Place::Field`]), compared
/// ASCII case-insensitively.
#[must_use]
pub fn strips_field(name: &str, names: &[(String, Place)]) -> bool {
    names
        .iter()
        .any(|(n, place)| *place == Place::Field && n.eq_ignore_ascii_case(name))
}

#[cfg(test)]
#[path = "tests/guest_tests.rs"]
mod tests;
