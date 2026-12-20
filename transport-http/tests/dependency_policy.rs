// SPDX-License-Identifier: Apache-2.0
//! Exercise both build scripts with the same dependency graph fixtures.

#[path = "../build.rs"]
mod transport;

#[path = "../../transport-http-plugin/build.rs"]
mod plugin;
