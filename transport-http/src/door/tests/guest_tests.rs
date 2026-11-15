// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::abi::host::service::AuthRef;
use busbar_contract::abi::transport::route::{
    FIELD_PRESENT, FIELD_VALUE_PREFIX, METHOD_GET, METHOD_POST, PATH_EXACT, PATH_PREFIX,
};

/// [`super::stripped_query`] into a fresh string, for the cells: `None` when no pair is kept.
fn stripped_query(query: &str, names: &[(String, Place)]) -> Option<String> {
    let mut kept = String::new();
    super::stripped_query(query, names, &mut kept).then_some(kept)
}

fn line(id: u32, methods: u32, form: u32, path: &str, fields: &[(u32, &str)]) -> Line {
    let valued: Vec<(u32, &str, &[u8])> = fields.iter().map(|(op, n)| (*op, *n, &[][..])).collect();
    valued_line(id, methods, form, path, &valued)
}

/// [`line`] whose predicates carry a value (the prefix of a `FIELD_VALUE_PREFIX`).
fn valued_line(
    id: u32,
    methods: u32,
    form: u32,
    path: &str,
    fields: &[(u32, &str, &[u8])],
) -> Line {
    Line {
        line: id,
        points: 0,
        auth: AuthRef { id: 1, mac: 1 },
        body_limit: 0,
        methods,
        path_form: form,
        path: path.to_owned(),
        fields: fields
            .iter()
            .map(|(op, n, v)| (*op, (*n).to_owned(), v.to_vec()))
            .collect(),
        rung: 0,
    }
}

/// The first line in list order whose route holds and whose methods admit wins; a predicate line
/// that does not hold is passed over; a path that holds with no method admitted is a miss on the
/// first such line; nothing holding is no route.
#[test]
fn the_guest_list_matches_in_order() {
    let lines = [
        line(
            1,
            METHOD_POST,
            PATH_EXACT,
            "/v1/messages",
            &[(FIELD_PRESENT, "x-api-key")],
        ),
        line(2, METHOD_POST, PATH_EXACT, "/v1/messages", &[]),
        line(3, METHOD_GET, PATH_PREFIX, "/v1", &[]),
    ];
    let key: &[(&str, &[u8])] = &[("X-Api-Key", b"k")];
    assert_eq!(
        matched(&lines, "POST", "/v1/messages", key),
        Matched::Line(0)
    );
    assert_eq!(
        matched(&lines, "POST", "/v1/messages", &[]),
        Matched::Line(1)
    );
    assert_eq!(
        matched(&lines, "GET", "/v1/messages", key),
        Matched::Line(2)
    );
    assert_eq!(
        matched(&lines, "DELETE", "/v1/messages", &[]),
        Matched::MethodMiss(1)
    );
    assert_eq!(matched(&lines, "GET", "/nope", &[]), Matched::NoRoute);
    assert_eq!(matched(&[], "GET", "/", &[]), Matched::NoRoute);
}

/// A line whose predicate carries a value prefix holds only for a request whose field starts with
/// it; one that lacks it falls through to the later line.
#[test]
fn a_value_prefix_line_needs_its_prefix() {
    let lines = [
        valued_line(
            1,
            METHOD_POST,
            PATH_EXACT,
            "/v1/messages",
            &[(FIELD_VALUE_PREFIX, "authorization", b"Bearer ")],
        ),
        line(2, METHOD_POST, PATH_EXACT, "/v1/messages", &[]),
    ];
    let with = |v: &'static [u8]| -> [(&'static str, &'static [u8]); 1] { [("Authorization", v)] };
    assert_eq!(
        matched(&lines, "POST", "/v1/messages", &with(b"Bearer x")),
        Matched::Line(0)
    );
    assert_eq!(
        matched(&lines, "POST", "/v1/messages", &with(b"Basic x")),
        Matched::Line(1)
    );
    assert_eq!(
        matched(&lines[..1], "POST", "/v1/messages", &with(b"Basic x")),
        Matched::NoRoute
    );
}

/// A query key is stripped case-sensitively, as spelled, with or without a value; a field name
/// ASCII case-insensitively; a name in one place never strips the other.
#[test]
fn the_strip_reads_each_place_by_its_own_rule() {
    let names = vec![
        ("key".to_owned(), Place::Query),
        ("X-Api-Key".to_owned(), Place::Field),
    ];
    assert_eq!(
        stripped_query("a=1&key=s&Key=k&key&b", &names).as_deref(),
        Some("a=1&Key=k&b")
    );
    assert_eq!(stripped_query("key=s", &names), None);
    assert!(strips_field("x-api-key", &names));
    assert!(!strips_field("key", &names));
    assert_eq!(
        stripped_query("x-api-key=1", &names).as_deref(),
        Some("x-api-key=1")
    );
}

/// Query keys are compared after percent-decoding, matching the 1.5.5 inbound query reader.
#[test]
fn a_query_key_is_compared_as_it_decodes() {
    let names = vec![("key".to_owned(), Place::Query)];
    assert_eq!(
        stripped_query("a=1&%6Bey=s&k%65y&Key=k&ke+y=x&%zzkey=y", &names).as_deref(),
        Some("a=1&Key=k&ke+y=x&%zzkey=y")
    );
    // An escape at the very tail of a key decodes; a truncated one stays as written, with no panic.
    assert_eq!(
        stripped_query("a=1&ke%79=s&ke%79", &names).as_deref(),
        Some("a=1")
    );
    assert_eq!(stripped_query("%6", &names).as_deref(), Some("%6"));
    assert_eq!(stripped_query("key%", &names).as_deref(), Some("key%"));
    assert_eq!(stripped_query("ke%7", &names).as_deref(), Some("ke%7"));
    let spaced = vec![("a b".to_owned(), Place::Query)];
    assert_eq!(
        stripped_query("a+b=1&a%20b=2&c=3", &spaced).as_deref(),
        Some("c=3")
    );
}

/// The kept lists: a list kept under its key that `same` recognises is the kept `Arc` and `copy`
/// never runs; a new key, or a changed list under a kept key, is copied and kept; a new key at
/// `LISTS_KEPT` lists lets the kept ones go.
#[test]
fn the_kept_lists_are_reused_by_key_and_bounded() {
    let list = |id: u32| -> Option<Arc<Lines>> {
        Some(Arc::new(Lines(vec![line(
            id,
            METHOD_GET,
            PATH_EXACT,
            "/",
            &[],
        )])))
    };
    let by_id = |id: u32| move |kept: &[Line]| kept.first().is_some_and(|l| l.line == id);
    let lists = Lists::default();

    let first = lists.shared(0, by_id(0), || list(0)).expect("copied").0;
    let again = lists
        .shared(0, by_id(0), || panic!("a kept list is not copied again"))
        .expect("kept")
        .0;
    assert!(Arc::ptr_eq(&first, &again), "the kept copy is shared");

    // A changed list lent where a kept one was is copied afresh.
    let changed = lists.shared(0, by_id(1), || list(1)).expect("copied").0;
    assert!(!Arc::ptr_eq(&first, &changed));
    assert!(
        lists.shared(2, by_id(2), || None).is_none(),
        "copy answered none"
    );

    // Fill to the bound: every kept list is reused.
    for key in 1..LISTS_KEPT {
        let id = u32::try_from(key).expect("a small key");
        lists.shared(key, by_id(id), || list(id)).expect("copied");
    }
    let reused = lists
        .shared(0, by_id(1), || panic!("still kept"))
        .expect("kept")
        .0;
    assert!(Arc::ptr_eq(&changed, &reused));

    // A new key at the bound lets the kept lists go.
    lists.shared(100, by_id(100), || list(100)).expect("copied");
    let mut copies = 0;
    lists
        .shared(0, by_id(1), || {
            copies += 1;
            list(1)
        })
        .expect("recopied");
    assert_eq!(copies, 1, "the kept lists went at the bound");
}

/// The accepted side's own cells' lines.
pub(crate) trait TestLine: Sized {
    /// A `none` line taking every method on every path (a path holds `/`).
    fn any(line: u32) -> Self;
    /// [`TestLine::any`] whose auth needs `points`, holding a body to `body_limit` at the body
    /// point.
    fn any_needing(line: u32, points: u32, body_limit: u64) -> Self;
}

impl TestLine for Line {
    fn any(line: u32) -> Self {
        use busbar_contract::abi::transport::route::{METHOD_ANY, PATH_CONTAINS};
        Self {
            line,
            points: 0,
            auth: AuthRef { id: 1, mac: 1 },
            body_limit: 0,
            methods: METHOD_ANY,
            path_form: PATH_CONTAINS,
            path: "/".to_owned(),
            fields: Vec::new(),
            rung: 0,
        }
    }

    fn any_needing(line: u32, points: u32, body_limit: u64) -> Self {
        Self {
            points,
            body_limit,
            ..Self::any(line)
        }
    }
}

#[test]
fn query_stripping_distinguishes_escaped_plus_and_literal_plus() {
    let names = vec![("a+b".to_owned(), Place::Query)];
    assert_eq!(
        stripped_query("a+b=space&a%2Bb=secret&a%2bb=secret&%zz=kept", &names).as_deref(),
        Some("a+b=space&%zz=kept")
    );
}

/// A field the auth names goes in every spelling and every line of it; a query name strips no
/// field, and a field nothing names stays.
#[test]
fn a_stripped_field_goes_whatever_its_case() {
    let names = vec![
        ("X-Api-Key".to_owned(), Place::Field),
        ("key".to_owned(), Place::Query),
    ];
    let mut headers = http::HeaderMap::new();
    headers.append("x-api-key", http::HeaderValue::from_static("1"));
    headers.append("x-api-key", http::HeaderValue::from_static("2"));
    headers.append("key", http::HeaderValue::from_static("3"));
    headers.append("other", http::HeaderValue::from_static("4"));
    strip_fields(&mut headers, &names);
    assert!(!headers.contains_key("x-api-key"));
    assert!(headers.contains_key("key"), "a query name strips no field");
    assert!(headers.contains_key("other"));
    for name in headers.keys() {
        assert!(
            !strips_field(name.as_str(), &names),
            "{name} is kept as the one-name rule reads it"
        );
    }
}
