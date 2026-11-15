// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `http` transport: ONE framer entry, claiming the `http`, `https` and `sse` schemes.  A
//! plugin exports one entry and its schemes are its claims.

#![cfg_attr(not(test), forbid(unsafe_code))]
#![deny(unsafe_code)]
#![deny(missing_docs)]

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod claims;

mod cold;

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod door;

/// The validated ABI entry and generated registration constant.
pub use door::{door, MACRO_DOOR};
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod message;
mod meta;

// The SDK's sans-IO hyper drive (`busbar_contract::hyper_io!`), expanded at the crate root as the
// contract's own code: its single real-clock read and its executor and timer tables are the SDK's
// (`busbar-contract` `sdk_hyper`), judged by core's rules, not this transport's.
busbar_contract::hyper_io!(::bytes::Bytes);
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod raw;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod transport;

pub(crate) use message::{complete_message, request_target, retry_after_secs, EgressHead};

/// THE TRANSPORT AXIS ENTRY: what the composition root folds for this row: its key, the layers it
/// declares (none: the carrier is the connector's choice) and its door.
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod linked {
    /// The row's registry key: the entry's first claim.
    pub const KEY: &str = crate::meta::KEY;
    /// The layers this framer declares it is built over: none. The connector chooses the carrier
    /// from the target's scheme: no transport names another.
    pub const COMPOSES_OVER: &[&str] = crate::meta::COMPOSES_OVER;
    /// Whether this transport carries sessions: no, as every claim row states.
    pub const SESSION: bool = crate::meta::SESSION;

    /// The `http` framer's memory-ABI door: the one entry, linked here and exported by the
    /// dropped-in build alike.
    pub use crate::door::{door, MACRO_DOOR};
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[allow(unsafe_code)]
#[path = "tests/wipe_probe.rs"]
mod wipe_probe;

// Source-owned integration tests are compiled only by the assembling host test harness.
