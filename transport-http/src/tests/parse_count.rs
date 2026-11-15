// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Heads parsed on this thread (test builds only): `head_parsed_once` reads it.

thread_local! {
    pub(crate) static HEAD_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
