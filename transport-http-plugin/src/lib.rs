// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `http` transport as a droppable busbar plugin: the `cdylib` a signed tarball carries (`kind: transport`,
//! identity `busbar-transport-http`, former name `http`). It re-exports the logic crate's header and, built
//! with the `dropped-in` feature, exports it as this image's ONE symbol, `busbar_plugin`, with
//! `busbar_plugin_abi::export!`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_transport_http::PLUGIN;

#[cfg(feature = "dropped-in")]
busbar_plugin_abi::export!(busbar_transport_http::PLUGIN);
