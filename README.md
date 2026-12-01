<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-transport-http

First-party signed kind:transport plugin cdylib: the http transport, packaged as a droppable busbar plugin. Drop the signed tarball into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `transport` | `http` | `busbar-transport-http-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-transport-http` is the `http` framer of the MIN-3 transport kind (ABI-MIN3-INTERFACE §8.7). Busbar's
core owns listeners, sockets, TLS, ALPN, accept and dial, and decides every route, authentication and refusal;
this plugin turns the bytes of an accepted conn into HTTP/1.1 or HTTP/2 streams, and the streams core opens on a
dialled conn into bytes. An SSE response is carried incrementally as body data. The plugin drives hyper's server
and client over the SDK's in-plugin `MemIo`, and opens no socket of its own.

* `offer`: a listener advertises `h2` and `http/1.1`; a dial offers `h2`, `http/1.1` or both (settings below),
  then the one default head line `accept: */*`.
* `emit(E_REFUSE)`: a status response with core's text as the body (a head already sent: an abort).
* `emit(E_CLOSE)`: hyper's graceful shutdown (an h2 GOAWAY; nothing on HTTP/1.1).
* UPGRADE is answered only to a `101` head on a stream whose request asked to upgrade; the plugin writes nothing
  for the 101 and hands over the bytes it read after the request's head (first request of the conn only).
  The plugin retains up to 64 KiB of leftover bytes. If they exceed that limit, it returns `F_LIMIT` before emitting `UPGRADE`.
* STREAM_FULL / STREAM_WRITABLE bound each stream's outbound queue.

## Config

Configured under the `http` module name (the former name of the plugin). The settings keep their 1.5.5 paths:

| Setting | Default | Effect |
|---|---|---|
| `advanced.upstream_h2_prior_knowledge` | `false` | Use HTTP/2 without protocol negotiation, including on cleartext dials. |
| `advanced.upstream_http1_only` | `false` | Restrict dials to HTTP/1.1; this takes precedence over prior knowledge. |
| `limits.upstream_request_timeout_secs` | `300` | Bound each dialled exchange from its head through the end of its response body. On an HTTP/2 request whose body is open (no length stated, no end with the head) it bounds only the wait for the response head; the engine bounds the rest. |
| `limits.request_body_max_bytes` | `33554432` (32 MiB) | Bound a dialled request body: its whole length, or on an open HTTP/2 request body each piece the engine emits. |

Counts must be positive integers, flags must be booleans, and unknown settings are refused. The plugin has no
data and no older settings shape (no 1.5.5 config can hold a transport instance), so `open`'s own migration is a
single read of the current shape and writes nothing back.

## Build

CI builds the release image with the `dropped-in` feature of `busbar-transport-http-plugin`.

## Tests

The plugin's plain unit tests cover the settings, the target encoder and the head records; `testing/conformance/cases.toml` (the transport and migrate cases) is run in CI by `busbar-plugin-conformance` against the built image.

## License

Apache-2.0. See [LICENSE](LICENSE).
