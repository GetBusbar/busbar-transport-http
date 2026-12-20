// SPDX-License-Identifier: Apache-2.0
//! Exercise both build scripts with the same dependency graph fixtures.

#[allow(dead_code)]
#[path = "../build.rs"]
mod transport;

#[allow(dead_code)]
#[path = "../../transport-http-plugin/build.rs"]
mod plugin;
