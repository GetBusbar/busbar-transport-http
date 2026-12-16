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
| Flow control | An HTTP/2 connection reports multiplexing and its two windows. It reopens a stream's window only when the engine grants `CONSUMED` credit. An HTTP/1.1 connection reports neither. |
| Dial back-pressure | A dial answers `STREAM_BUSY` when it cannot carry a request now. It reports `NO_NEW_STREAMS` when the far end is closing (`GOAWAY`, `connection: close`). It marks a reset `RESET_NOT_PROCESSED` only when the far end guarantees it did not act on the stream. |
| Output model | Every byte either role writes is a labelled wire part. Each part names its stream (`0` is the connection's own control) and its class: control (heads, framing, connection frames) or payload (body bytes from the engine). Parts are written in the order hyper encoded them. |
| Sealed values | A sealed header or query value never enters this plugin. Its place is emitted as `WIRE_SEALED` and the engine writes those bytes. Each stream's output ends with one `WIRE_END` (`END_FLUSH`, `END_SHUTDOWN` or `END_FAILED`), stated only after the engine's END piece. |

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
| `limits.upstream_request_timeout_secs` | `300` | Bounds each dialled exchange, from its head to the end of its response body. On an HTTP/2 request whose body is open (no length stated, no end with the head), it bounds only the wait for the response head; the engine bounds the rest. |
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
  - A count out of range is refused with an error that names its key.
  - A parse error, unknown key or wrong type is refused with the parser's error and the list of accepted keys.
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

The workspace has two more members:

- `transport-reference`: a test image (one message per line) that the engine's transport adapter is proven against.
- `testing/conformance/capabilities`: conformance tooling.

The transport and migrate conformance cases are in `testing/conformance/cases.toml`. They run against the built release cdylib named by `BUSBAR_PLUGIN_CDYLIB`.

### Conformance profile: TLSfuzzer probes not applicable by design

Third-party suites run unmodified. `testing/conformance/tlsfuzzer-applicability.tsv` lists every script and probe that does not apply, with its reason.

- A `probe` row gives the exact answer the subject must give, verbatim: the alert, the close, or the answer that arrives where an absent message was expected.
- A failed probe is excused only when every run of it ended with that answer.
- Any other outcome fails the run. A probe is never skipped.

These behaviors are by design:

- **First three rows:** the listener answers the probe's GET (`ApplicationData(len=302)`, an answer that carries HSTS and nosniff) where upstream expects the message.
- **Malformed-extension and x448 rows:** these assert the `decode_error` and `handshake_failure` refusals.

| probe | absent feature | why (RFC) |
|---|---|---|
| test-tls13-connection-abort "After NewSessionTicket"; test-tls13-session-resumption "session resumption - PSK_ONLY" | a TLS 1.3 ticket for a client that does not offer psk_dhe_ke | Resumption uses psk_dhe_ke only, the stricter choice: psk_ke has no forward secrecy. A server never selects a mode the client did not list (RFC 8446 4.2.9), and tickets are optional (4.6.1). With psk_dhe_ke the ticket is issued and resumption passes. |
| test-tls13-keyupdate-from-server "post-handshake KeyUpdate msg from server" | a server-initiated KeyUpdate on GET /keyupdate | Either peer MAY send KeyUpdate (RFC 8446 4.6.3). No endpoint triggers one; client KeyUpdates are answered (test-tls13-keyupdate). |
| test-renegotiation-disabled-client-cert (profiles 0, 9) "try secure renegotiation", "try insecure (legacy) renegotiation" | a HelloRequest after GET /secure/test | Renegotiation is disabled: TLS 1.3 has none (RFC 8446), HTTP/2 forbids it (RFC 9113 9.2.1), and it is optional in TLS 1.2 (RFC 5746). |
| test-tls13-large-number-of-extensions "empty ... 2 to 4119" and "random payload ... 2 to 1047"; test-tls13-shuffled-extentions "HRR reversed order of unassigned extensions" 52 to 4148 | acceptance of malformed bodies for ids it implements | The "unassigned" id ranges include extensions the listener parses: 11 ec_point_formats (RFC 8422 5.1.2), 23 extended_master_secret (RFC 7627 5.1; empty is valid, random is not), 27 compress_certificate (RFC 8879 3) and 58 ticket_request (RFC 9149 3). A body that breaks the grammar is malformed, so the row asserts Alert(fatal, decode_error) (RFC 8446 6.2). The ECH id ranges (64768, 65037), which a server without ECH MUST ignore (RFC 8446 4.2), are never excused. |
| test-tls13-crfg-curves (7 x448 probes); test-tls13-ecdhe-curves (5 x448 probes) | the x448 group | The provider (aws-lc-rs) does not implement it. The listener serves secp521r1, so those probes run. The probe lists only that group, so the server MUST abort with handshake_failure (RFC 8446 4.1.1) before judging the key share; each row asserts that line. The "empty key share" probes are never excused. |
| test-fallback-scsv (profile 0, both entries) "sanity", "sanity - TLSv1.1", "sanity - SSL3.4 version negotiation" and the three "record X hello X" probes; test-tls13-0rtt-garbage "handshake with invalid 0-RTT and unknown version (downgrade to TLS 1.2)"; test-large-hello "multiple extensions N" | TLS 1.2 CBC and RSA key exchange suites, TLS 1.1; acceptance of a malformed empty ticket_request | The scripts hard-wire CBC or RSA key exchange suites (or TLS 1.1) with no option to choose another, and the listener is AEAD-only (RFC 9325 4.2). With no suite in common the answer is Alert(fatal, handshake_failure) (RFC 5246 7.4.1.3). The FALLBACK probes (RFC 7507) and the other 0-RTT probes are never excused. "multiple extensions N" sends empty ids 52 to 52+N, including 58 ticket_request (RFC 9149 3), so the row asserts Alert(fatal, decode_error) (RFC 8446 6.2). A probe that closes without an alert stays a failure. |
| test-tls13-version-negotiation "fallback from TLS 1.8 to 1.1"; test-tls13-eddsa (profile 13) "ed448 only"; test-ecdsa-sig-flexibility (profile 9) "connect with sha1+ecdsa only" and "connect with sha224+ecdsa only" | TLS 1.1; the ed448 scheme; SHA-1 and SHA-224 ECDSA | TLS 1.1 is not spoken (RFC 8996): Alert(fatal, protocol_version). aws-lc-rs has no ed448, so no scheme is in common: Alert(fatal, handshake_failure) (RFC 8446 4.2.3). SHA-1 and SHA-224 ECDSA signatures are refused (RFC 9155): Alert(fatal, handshake_failure). The other probes of these scripts are never excused. |
| test-aes-gcm-nonces "aes-256-gcm cipher" | none (an instrument defect) | Upstream test_aes_gcm_nonces.py:115 checks the -C suite against aes256CcmSuites instead of aes256GcmSuites. Under any -C the probe therefore offers no cipher suites (and without -C the sanity offers only CBC). An empty cipher_suites vector is malformed (RFC 5246 7.4.1.2), so the row asserts Alert(fatal, decode_error) (RFC 8446 6.2). An upstream fix is prepared. |
| test-aes-gcm-nonces closing check "aes-256-gcm Nonce monotonicity..." | none (the same instrument defect) | With the "aes-256-gcm cipher" probe emptied by the defect above, the script collects no AES-256-GCM nonces and the check ends "Not enough nonces collected, FAIL". A `check` row excuses exactly that result. The aes-128-gcm check still grades. Both rows are removed once the pinned tlsfuzzer carries the upstream fix. |
| test-tls13-keyupdate (all probes) | none: the script runs with its own `--coalescing` option | rustls answers any number of pending KeyUpdate(update_requested) with one KeyUpdate before its next application data record, which is all RFC 8446 4.6.3 requires. No probe is excused. |

The table's other `probe` rows cover suites, groups and signature schemes the listener does not offer:

- TLS 1.2 CBC, RSA key exchange and DHE (extended-master-secret and downgrade-protection)
- CCM
- x448
- FFDHE
- brainpool
- P-384/P-521 with a P-256 certificate
- TLS 1.1 and below

Each of these rows asserts its handshake_failure or protocol_version alert.

A group row is never excused for a group the listener supports. A guard test (`tests/tlsfuzzer_group_guard.rs`) checks every group row against the supported list given to the suites in the `--groups` row: aws-lc-rs `DEFAULT_KX_GROUPS`, which is x25519mlkem768, x25519, secp256r1 and secp384r1.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
