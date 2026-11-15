// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE GUEST LIST an accepted connection is framed under: the listener's lines as `begin` lent
//! them (`BeginIn::lines`, in the kernel's match order), owned for the framing's life; the match
//! of a decoded head against them in the contract's ONE route vocabulary
//! (`abi::transport::route`: `path_matches` and `field_holds`, then `RouteView::admits`); and the
//! strip of what a line's auth named, so the plane never sees a credential.

use std::sync::{Arc, Mutex, PoisonError};

use busbar_contract::abi::auth::POINT_PEER;
use busbar_contract::abi::host::service::AuthRef;
use busbar_contract::abi::sdk::services::Place;
use busbar_contract::abi::sdk::Lent;
use busbar_contract::abi::transport::route::{field_holds, path_matches, LineEntry, RouteView};

/// One guest-list line, owned: what the door matches against and calls the auth handle with. It
/// is the contract's own decoded line, so a stream's policy loan is matched where it lies, never
/// copied line by line.
pub use busbar_contract::abi::transport::guest_policy::GuestLine as Line;

/// A kept guest list, in match order: read as a slice of [`Line`]s.
#[derive(Debug, Default)]
pub struct Lines(pub Vec<Line>);

impl std::ops::Deref for Lines {
    type Target = [Line];
    fn deref(&self) -> &[Line] {
        &self.0
    }
}

/// A kept list's distinct peer-point auths, in list order: read as a slice.
#[derive(Debug, Default)]
pub struct Peers(pub Vec<AuthRef>);

impl std::ops::Deref for Peers {
    type Target = [AuthRef];
    fn deref(&self) -> &[AuthRef] {
        &self.0
    }
}

/// The line the host lent, copied out; `None` when its route's path or a predicate name is not
/// UTF-8 (`Lent::<LineEntry>::route_view`). Each text is copied into the line's own field.
#[must_use]
pub fn line_of(l: Lent<'_, LineEntry>) -> Option<Line> {
    let e = *l.get();
    let v = l.route_view()?;
    let mut line = Line {
        line: e.line,
        points: e.points,
        auth: e.auth,
        body_limit: e.body_limit,
        methods: v.methods,
        path_form: v.path_form,
        path: String::new(),
        fields: Vec::with_capacity(v.fields.len()),
        rung: v.rung,
    };
    v.path.clone_into(&mut line.path);
    for &(op, name, value) in &v.fields {
        line.fields.push((op, String::new(), Vec::new()));
        if let Some((_, kept_name, kept_value)) = line.fields.last_mut() {
            name.clone_into(kept_name);
            value.clone_into(kept_value);
        }
    }
    Some(line)
}

/// The lent list, copied out whole ([`line_of`] each, into the kept list's own storage); `None`
/// when any line's route is not text.
#[must_use]
pub fn copied<'a>(lent: impl Iterator<Item = Lent<'a, LineEntry>>) -> Option<Arc<Lines>> {
    let mut kept = Arc::new(Lines(Vec::with_capacity(lent.size_hint().0)));
    let lines = Arc::get_mut(&mut kept)?;
    for l in lent {
        lines.0.push(line_of(l)?);
    }
    Some(kept)
}

/// Whether the line the host lent is `line`, read in place (nothing copied but the route view's
/// predicate list).
#[must_use]
pub fn same(line: &Line, l: Lent<'_, LineEntry>) -> bool {
    let e = *l.get();
    let Some(v) = l.route_view() else {
        return false;
    };
    e.line == line.line
        && e.points == line.points
        && e.auth == line.auth
        && e.body_limit == line.body_limit
        && v.methods == line.methods
        && v.path_form == line.path_form
        && v.path == line.path
        && v.rung == line.rung
        && v.fields.len() == line.fields.len()
        && v.fields
            .iter()
            .zip(&line.fields)
            .all(|((op, n, val), (o, name, value))| op == o && n == name && *val == &value[..])
}

/// The line's route without its predicates (an empty list allocates nothing): what its methods
/// admit.
fn path_view(line: &Line) -> RouteView<'_> {
    RouteView {
        methods: line.methods,
        path_form: line.path_form,
        path: &line.path,
        fields: Vec::new(),
        rung: line.rung,
    }
}

/// The distinct auth handles `lines` call at the peer point, in list order: what an accepted
/// connection checks once before any stream, read off the list when it is kept ([`Lists`]).
#[must_use]
pub fn peers_of(lines: &[Line]) -> Arc<Peers> {
    let mut kept = Arc::new(Peers::default());
    if let Some(peers) = Arc::get_mut(&mut kept) {
        peers.0.extend(
            lines
                .iter()
                .enumerate()
                .filter(|(at, l)| {
                    l.points & POINT_PEER != 0
                        && !lines[..*at]
                            .iter()
                            .any(|e| e.points & POINT_PEER != 0 && e.auth == l.auth)
                })
                .map(|(_, l)| l.auth),
        );
    }
    kept
}

/// A kept guest list and its peer auths ([`peers_of`]).
pub type Listed = (Arc<Lines>, Arc<Peers>);

/// How many listeners' guest lists an instance keeps copied.
const LISTS_KEPT: usize = 16;

/// THE GUEST LISTS AN INSTANCE HAS COPIED, one per listener, shared by every connection it
/// accepts, kept under where the host lent each (`BeginIn::lines`): `begin` compares the lent
/// list with the one kept under its key, in place, and copies it only when it is new (a
/// listener's list is the same for every connection; a changed one is copied afresh).
#[derive(Default)]
pub struct Lists(Mutex<foldhash::HashMap<usize, Listed>>);

impl Lists {
    /// The list kept under `key` when `same` recognises it, else the one `copy` makes (kept under
    /// `key` for the next `begin`), each with its peer auths; `None` when `copy` answers none. A new key at `LISTS_KEPT`
    /// lists lets every kept list go first.
    pub fn shared(
        &self,
        key: usize,
        same: impl Fn(&[Line]) -> bool,
        copy: impl FnOnce() -> Option<Arc<Lines>>,
    ) -> Option<Listed> {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((l, p)) = kept.get(&key) {
            if same(&l[..]) {
                return Some((Arc::clone(l), Arc::clone(p)));
            }
        }
        let l = copy()?;
        let p = peers_of(&l);
        if kept.len() >= LISTS_KEPT && !kept.contains_key(&key) {
            kept.clear();
        }
        kept.insert(key, (Arc::clone(&l), Arc::clone(&p)));
        Some((l, p))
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
        if !path_matches(l.path_form, &l.path, path) {
            continue;
        }
        if !l
            .fields
            .iter()
            .all(|(op, name, value)| field_holds(*op, name, value, fields))
        {
            continue;
        }
        if path_view(l).admits(method) {
            return Matched::Line(n);
        }
        miss.get_or_insert(n);
    }
    miss.map_or(Matched::NoRoute, Matched::MethodMiss)
}

/// `query` without every key `names` lists as a query key ([`Place::Query`]), written onto the
/// end of `out`: the pairs kept, in order and as the far side spelled them, `&` between them.
/// `true` when that wrote anything.
pub fn stripped_query(query: &str, names: &[(String, Place)], out: &mut String) -> bool {
    let start = out.len();
    let mut first = true;
    for pair in query.split('&') {
        let key = pair.split_once('=').map_or(pair, |(k, _)| k);
        if names
            .iter()
            .any(|(n, place)| *place == Place::Query && decodes_to(key, n.as_bytes()))
        {
            continue;
        }
        if !first {
            out.push('&');
        }
        first = false;
        out.push_str(pair);
    }
    out.len() > start
}

/// Whether query component `raw` decodes to `name`, with the same percent and plus handling as
/// 1.5.5's `pct_decode` (a `+` is a space; `%XX`, two hex digits of either case, its octet; any
/// other byte, a `%` not followed by two hex digits included, itself), read in place.
fn decodes_to(raw: &str, name: &[u8]) -> bool {
    let hex = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let s = raw.as_bytes();
    let mut want = name.iter();
    let mut i = 0;
    while let Some(&c) = s.get(i) {
        let (b, step) = match c {
            b'%' => match (
                s.get(i + 1).copied().and_then(hex),
                s.get(i + 2).copied().and_then(hex),
            ) {
                (Some(hi), Some(lo)) => ((hi << 4) | lo, 3),
                _ => (c, 1),
            },
            b'+' => (b' ', 1),
            _ => (c, 1),
        };
        if want.next() != Some(&b) {
            return false;
        }
        i += step;
    }
    want.next().is_none()
}

/// Remove from `headers` every field line `names` lists as a field line ([`Place::Field`]), compared
/// ASCII case-insensitively (each name is looked up in its lower-case form, every line of it
/// removed).
pub fn strip_fields(headers: &mut http::HeaderMap, names: &[(String, Place)]) {
    for (n, place) in names {
        if *place == Place::Field {
            let _ = headers.remove(n.as_str());
        }
    }
}

/// Whether field line `name` is one `names` lists as a field line ([`Place::Field`]), compared
/// ASCII case-insensitively.
#[cfg(test)]
#[must_use]
pub fn strips_field(name: &str, names: &[(String, Place)]) -> bool {
    names
        .iter()
        .any(|(n, place)| *place == Place::Field && n.eq_ignore_ascii_case(name))
}

#[cfg(test)]
#[path = "tests/guest_tests.rs"]
pub(crate) mod tests;
