// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules: the texts the door words only when an op fails
//! or is refused, kept out of line and outside the request-path marker. Nothing here runs for an
//! op that succeeds.

/// The words of a failing op: what it met, formatted once as it fails.
#[cold]
#[inline(never)]
pub(crate) fn failure_text(text: std::fmt::Arguments<'_>) -> String {
    std::fmt::format(text)
}
