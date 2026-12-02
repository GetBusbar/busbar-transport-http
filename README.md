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

### Conformance profile: TLSfuzzer probes NOT APPLICABLE by design

Third-party suites run unmodified. `testing/conformance/tlsfuzzer-applicability.tsv` lists every script and probe that
does not apply, with its reason. A `probe` row names the exact answer the subject must give, verbatim (the alert, the
close, or the answer that arrives where an absent message was expected). `tf_probe_na` (tlsfuzzer-deal.sh) excuses a
failed probe only when every run of it ended with that answer. Any other outcome fails the run; it is never skipped.

These features are absent by design. The listener answers the probe's GET (`ApplicationData(len=224)`) where upstream
expects the message:

| probe | absent feature | why (RFC) |
|---|---|---|
| test-tls13-connection-abort "After NewSessionTicket"; test-tls13-session-resumption "session resumption - PSK_ONLY" | a TLS 1.3 ticket for a client that does not offer psk_dhe_ke | Resumption uses psk_dhe_ke only, the stricter choice: psk_ke has no forward secrecy. A server never selects a mode the client did not list (RFC 8446 4.2.9), and tickets are optional (4.6.1). With psk_dhe_ke the ticket is issued and resumption passes. |
| test-tls13-keyupdate-from-server "post-handshake KeyUpdate msg from server" | a server-initiated KeyUpdate on GET /keyupdate | Either peer MAY send KeyUpdate (RFC 8446 4.6.3). No endpoint triggers one; client KeyUpdates are answered (test-tls13-keyupdate). |
| test-renegotiation-disabled-client-cert (profiles 0, 9) "try secure renegotiation", "try insecure (legacy) renegotiation" | a HelloRequest after GET /secure/test | Renegotiation is disabled: there is none in TLS 1.3 (RFC 8446), it is forbidden under HTTP/2 (RFC 9113 9.2.1), and it is optional in TLS 1.2 (RFC 5746). |

The table's other `probe` rows are suites, groups and signature schemes the listener does not offer: TLS 1.2 CBC, RSA key exchange and DHE (extended-master-secret and downgrade-protection), CCM, x448,
secp521r1, FFDHE, brainpool, P-384/P-521 with a P-256 certificate, and TLS 1.1 and below. Each one asserts its
handshake_failure or protocol_version alert.

## License

Apache-2.0. See [LICENSE](LICENSE).
