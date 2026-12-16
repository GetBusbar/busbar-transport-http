# Sourced by boot.sh (and its test, transport-http/tests/conformance_subject.rs): defines subject_config only.
#
# subject_config <dir> <port> <admin port> <plugins dir> <admin token sha256> <cert or empty> <key or empty>
#                [client_ca [client_auth]]:
# writes the subject's <dir>/config.yaml in the engine's current config format, stamped `config_version: 1`
# (engine-green 64b59aaf: busbar-contract src/upgrade.rs:29 CONFIG_FORMAT = 1, :195 STAMP_KEY, read by
# config_version at :251). Unstamped, the engine takes the file for a 1.5.5 config and runs its one-time upgrade
# (busbar-migrate), which is not the subject under test. Format-1 shapes (the engine's config.yaml): the
# operator credential is admin-tokens' `settings: {sha256}`; the chain names the built-in `keys` verifier (an empty
# chain is refused); plugins enabled (the master switch, default false: the candidate pack and companions in
# plugins.dir load only with it); both listeners are loopback, so neither states a plaintext acceptance unless it is cleartext.
# Empty cert and key: the cleartext listener, with its plaintext acceptance stated.
subject_config() {
  local d=$1 tls
  if [ -n "$6$7" ]; then
    tls=$(jq -cn --arg c "$6" --arg k "$7" --arg ca "${8:-}" --arg auth "${9:-}" \
      '{tls: ({cert: {file: $c}, key: {file: $k}}
              + (if $ca == "" then {} else {client_ca: {file: $ca}} end)
              + (if $auth == "" then {} else {client_auth: $auth} end))}')
  else
    tls='{"listen_insecure_transport": {"accept": ["plaintext"], "reason": "conformance lab: a throwaway loopback subject under test over cleartext h2c"}}'
  fi
  # Every plugin archive staged in plugins.dir, pinned by its exact SHA-256 (with plugins enabled the engine opens a
  # native bootstrap dependency only when the base config pins its archive: kernel appbuild.rs
  # validate_bootstrap_archive). A pinned file already present that hashes to its pin is used with no network.
  local fetch='[]' f sum
  for f in "$4"/*.tar.gz; do
    [ -f "$f" ] || continue
    sum=$( { sha256sum "$f" 2>/dev/null || shasum -a 256 "$f"; } | cut -d' ' -f1) || return 1
    fetch=$(jq -c --arg u "https://conformance.forge.example/plugins/${f##*/}" --arg s "$sum" '. + [{url: $u, sha256: $s}]' <<< "$fetch") || return 1
  done
  # The `keys` verifier's signing key (BUSBAR-3115: required, no default): a fresh ed25519 seed per run, 64 hex as
  # `busbar --generate-signing-key` prints it, no trailing newline (a `file` secret is its bytes), in this subject's
  # own directory (the run's temporary directory: never committed, never under CONFORMANCE_OUT).
  mkdir -p "$d" && od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$d/signing.key" || return 1
  jq -n --arg listen "127.0.0.1:$2" --arg admin "127.0.0.1:$3" --arg plugins "$4" --arg sha "$5" --arg key "$d/signing.key" --argjson tls "$tls" --argjson fetch "$fetch" \
    '{config_version: 1, listen: $listen, admin_listen: $admin, store: {module: "memory"}, providers: {},
      plugins: {enabled: true, dir: $plugins, fetch: $fetch},
      secrets: {file: {module: "file"}},
      "identity-providers": {"admin-tokens": {module: "admin-tokens", settings: {sha256: $sha}}},
      auth: {chain: ["keys"], admin_auth: ["admin-tokens"], signing_key: {file: $key}}} + $tls' > "$d/config.yaml"
}
