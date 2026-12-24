# busbar-transport-http

`busbar-transport-http` is the `http` transport for Busbar 1.6.0. It handles HTTP/1.1 and HTTP/2 framing on the `transport` plugin kind. It is linked into the default Busbar 1.6.0 distribution. Core-only builds can load it as a signed drop-in plugin.

| Kind | Module / Alias | Crate | Busbar | License |
|---|---|---|---|---|
| `transport` | `http` (identity `busbar-transport-http`) | `busbar-transport-http` (linked), `busbar-transport-http-plugin` (drop-in) | 1.6.0 | Apache-2.0 |

[Busbar](https://github.com/GetBusbar/busbar) · [Plugin Guide](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

## Overview

A `kind: transport` plugin is a framer. Busbar core owns:

- listeners and sockets
- TLS and ALPN
- accepting and dialling connections
- the routing and authentication of every request
- every refusal decision

This plugin turns the bytes of an accepted connection into HTTP/1.1 or HTTP/2 streams (server role). It also turns the streams core opens on a dialled connection into bytes (client role). It drives hyper's server and client over the SDK's in-plugin `MemIo`. It opens no socket, dials nothing and does no TLS.

| Capability | Behavior |
|---|---|
| Roles | Server (accepted connections) and client (dialled connections). Datagram sessions are refused. |
| Listener slots | `listen`, `admin_listen` |
| Protocol selection | Accepted connections choose HTTP/2 or HTTP/1.1 by ALPN, or by the h2 preface when there is no ALPN. |
| ALPN offer | **Listener:** advertises `h2` and `http/1.1`. **Dial:** offers `h2` only, `http/1.1` only, or both, depending on settings, then sends the one default head line `accept: */*`. |
| Refusal | `emit(E_REFUSE)` answers with a status response whose body is core's text. If a head was already sent, the stream is aborted. |
| Close | `emit(E_CLOSE)` is hyper's graceful shutdown: an h2 `GOAWAY` on HTTP/2 and nothing on HTTP/1.1. |
| Idle | Between messages, an HTTP/1.1 server session releases hyper's connection and its buffers, wiped, and rebuilds them at the next byte. HTTP/2 keeps its connection. A dial refuses the idle notice. |
| Upgrade | `UPGRADE` is answered only to a `101` head, on a stream whose request asked to upgrade and carried no body, and only for the first request on the connection. The plugin writes nothing for the 101 and hands over the bytes it read after the request's head. It keeps up to 64 KiB of these leftover bytes; if there are more, it returns `F_LIMIT` before emitting `UPGRADE`. |
| Streaming | An SSE response is carried incrementally as body data. `STREAM_FULL` and `STREAM_WRITABLE` bound each stream's outbound queue. |
| Flow control | A dialled HTTP/2 connection, and an accepted one that negotiated `h2` by ALPN, reports multiplexing and its two windows. It reopens a stream's window only when the engine grants `CONSUMED` credit. An accepted cleartext connection found to be HTTP/2 by its preface reports neither, reopens its windows as it reads, and refuses `CONSUMED`. An HTTP/1.1 connection also reports neither and refuses `CONSUMED`. |
| Reset limit | An accepted HTTP/2 connection counts requests the peer resets before they are answered; each answered request takes one off the count. Past 200 the connection ends with `GOAWAY` `ENHANCE_YOUR_CALM`. |
| Dial back-pressure | A dial answers `STREAM_BUSY` when it cannot carry a request now. It reports `NO_NEW_STREAMS` when the far end is closing (`GOAWAY`, `connection: close`). It marks a reset `RESET_NOT_PROCESSED` only when the far end guarantees it did not act on the stream. |
| Output model | Every byte either role writes is a labelled wire part. Each part names its stream (`0` is the connection's own control) and its class: control (heads, framing, connection frames) or payload (body bytes from the engine). Parts are written in the order hyper encoded them. |
| Sealed values | A sealed header or query value never enters this plugin. Its place is emitted as `WIRE_SEALED` and the engine writes those bytes. Each stream's output ends with one `WIRE_END` (`END_FLUSH`, `END_SHUTDOWN` or `END_FAILED`). `END_FLUSH` and `END_SHUTDOWN` are stated only after the engine's END piece; `END_FAILED` can come before it. |

## Configuration (Busbar 1.6.0)

`http` is linked into the default Busbar 1.6.0 binary, so it needs no plugin setup. It is configured under the `http` module name, which is the plugin's former name.

In `busbar.yaml`, the upstream protocol switches are under `outbound` and the limits under `limits`:

```yaml
outbound:
  h2_prior_knowledge: false   # cleartext HTTP/2 by prior knowledge on dials
  http1_only: false           # pin dials to HTTP/1.1 (wins over prior knowledge)

limits:
  upstream_request_timeout_secs: 300
  request_body_max_bytes: 33554432   # 32 MiB
```

In a core-only build, enable drop-in plugins and place the signed `busbar-transport-http-plugin` tarball in the plugin directory:

```yaml
plugins:
  enabled: true
  dir: plugins
```

### Plugin settings

The settings object core passes to the plugin uses four flat, dotted keys. They are the plugin's schema (`transport-http/settings.schema.json`):

| Setting | Default | Effect |
|---|---|---|
| `advanced.upstream_h2_prior_knowledge` | `false` | Uses HTTP/2 without protocol negotiation, including on cleartext dials. |
| `advanced.upstream_http1_only` | `false` | Restricts dials to HTTP/1.1. Takes precedence over prior knowledge. |
| `limits.upstream_request_timeout_secs` | `300` | Bounds the wait for the upstream response head on each dialled exchange. Once response headers arrive, response body streaming is unbounded by this timeout; the plugin has no stalled-body guard. |
| `limits.request_body_max_bytes` | `33554432` (32 MiB) | Bounds a dialled request body. Applies to the whole length, or to each piece the engine emits on an open HTTP/2 request body. |

ALPN offered on a TLS dial:

| `upstream_h2_prior_knowledge` | `upstream_http1_only` | Offer |
|---|---|---|
| any | `true` | `http/1.1` |
| `true` | `false` | `h2` |
| `false` | `false` | `h2`, `http/1.1` |

Validation:

- Empty or blank settings mean `{}`.
- Counts must be integers above zero and flags must be booleans.
- Unknown keys, `null` values and wrong types are refused with `R_CONFIG`.
  - A count that is out of range, `null` or not an integer is refused with an error that names its key.
  - A parse error, unknown key or flag that is not a boolean (`null` included) is refused with a fixed reason and the list of accepted keys. The reason never quotes the input.
  - A document that is not a JSON object is refused with `settings: the document must be an object`.

## Upgrading from 1.5.5

- **Plugin settings keys are unchanged.** The four settings above keep their 1.5.5 paths and defaults.
- **The upstream protocol switches moved in `busbar.yaml`.** `advanced.upstream_h2_prior_knowledge` is now `outbound.h2_prior_knowledge`, and `advanced.upstream_http1_only` is now `outbound.http1_only`. The legacy keys are still accepted with a warning; move them to `outbound.*`.
- **The `limits.*` operator keys are unchanged.** `limits.upstream_request_timeout_secs` and `limits.request_body_max_bytes` keep their paths.
- **No data migration.** The plugin stores no data and has no older settings shape, because no 1.5.5 config can hold a transport instance. Its `open` migration is a single read that always finds the current shape and writes nothing back.
- **Request targets match 1.5.5.** Upstream request targets are encoded byte-for-byte the way the 1.5.5 client serialised them. The unit tests in `transport-http/src/tests/target_tests.rs` check this.

## Building & Testing

The minimum Rust version is 1.98. No crate in the workspace compiles `unsafe` code.

```sh
# Linked logic crate (the rlib a Busbar build registers)
cargo build -p busbar-transport-http

# Drop-in image (the cdylib exporting `busbar_plugin`)
cargo build --release -p busbar-transport-http-plugin --features dropped-in

# Unit tests (settings, target encoder, head records) and the wire golden
cargo test --workspace
```

Only the drop-in image is built with `dropped-in`. A Busbar build that links the plugin must not carry the exported symbol. The `golden` feature of `busbar-transport-http` is test-only.

The third workspace member, `transport-reference`, is a test image that the engine uses to check its transport adapter.

The workspace excludes `testing/conformance/capabilities`. CI tests the conformance tooling separately with

```sh
cargo test --locked --manifest-path testing/conformance/capabilities/Cargo.toml
```

The transport and migrate conformance cases are in `testing/conformance/cases.toml`. They run against the built release cdylib named by `BUSBAR_PLUGIN_CDYLIB`.

### Conformance

`testing/conformance/suites.tsv` runs `tls` (`testssl.sh`), `tls-assert` (OURS), and `h2` (`h2spec`).
TLSfuzzer protocol conformance runs directly in `GetBusbar/busbar`, which owns `busbar-host`'s production TLS listener and carrier.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
