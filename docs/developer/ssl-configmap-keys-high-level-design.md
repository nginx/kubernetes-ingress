# High-Level Design: SSL ConfigMap Keys (`ssl-ecdh-curve`, `ssl-conf-command`, `proxy-ssl-conf-command`)

> Status: Proposal
>
> Milestone: 5.9.0

## Overview

NGINX Ingress Controller (NIC) exposes ConfigMap keys for TLS protocols
(`ssl-protocols`), TLS 1.2 and earlier cipher suites (`ssl-ciphers`), cipher
preference (`ssl-prefer-server-ciphers`), and Diffie-Hellman parameters
(`ssl-dhparam-file`). It does not expose keys for TLS key exchange groups
(`ssl_ecdh_curve`) or OpenSSL configuration commands (`ssl_conf_command`,
`proxy_ssl_conf_command`).

Operators who need post-quantum or CNSA 2.0 key exchange groups (`MLKEM1024`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), TLS 1.3 cipher suite restrictions
(`Ciphersuites TLS_AES_256_GCM_SHA384`), or OpenSSL tuning for upstream HTTPS
connections currently have to use ConfigMap `http-snippets` / `stream-snippets`
or resource-level snippets (only the latter require `-enable-snippets`). Snippets
bypass validation, so a typo fails `nginx -t` and puts NGINX into a reload
error.

This design adds three optional, validated main ConfigMap keys:

- `ssl-ecdh-curve` — configures `ssl_ecdh_curve` in `http` and `stream`.
- `ssl-conf-command` — configures one or more `ssl_conf_command` directives in
  `http` and `stream`.
- `proxy-ssl-conf-command` — configures one or more `proxy_ssl_conf_command`
  directives in `http`.

All three keys are rendered only when set, work identically on NGINX OSS and
NGINX Plus without snippets, and are validated in Go against an OpenSSL 3.5
grammar and allowlist verified across all NIC base OS images so bad values
emit a ConfigMap `Warning` event and are ignored instead of causing a reload
failure.

## Background

### Motivation

- **CNSA 2.0 compliance.** NSA's TLS 1.3 profile requires pure ML-KEM-1024
  (`MLKEM1024`) and only `TLS_AES_256_GCM_SHA384`. OpenSSL's defaults include
  neither restriction.
- **TLS 1.3 cipher suites.** OpenSSL's
  [`SSL_CTX_set_cipher_list`](https://docs.openssl.org/3.5/man3/SSL_CTX_set_cipher_list/)
  (`ssl_ciphers`) applies only to TLS 1.2 and earlier; restricting TLS 1.3
  suites requires `ssl_conf_command Ciphersuites ...`.
- **Hybrid PQC groups and OpenSSL 3.5 tiered syntax.** Groups such as
  `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` are not in OpenSSL's default
  list. OpenSSL 3.5
  [`SSL_CTX_set1_curves_list`](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
  supports tiered lists using `:`, `/`, `?`, and `*`.
- **Upstream HTTPS connections.** NGINX has no `proxy_ssl_ecdh_curve`
  directive; upstream groups and TLS 1.3 cipher suites require
  `proxy_ssl_conf_command`.

### NGINX directive semantics

| Directive | Modules | Syntax | Contexts | Default |
| --- | --- | --- | --- | --- |
| [`ssl_ecdh_curve`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve) | `ngx_http_ssl_module`, `ngx_stream_ssl_module` | `ssl_ecdh_curve curve;` | `http`, `server`; `stream`, `server` | `auto` |
| [`ssl_conf_command`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_conf_command) | `ngx_http_ssl_module`, `ngx_stream_ssl_module` | `ssl_conf_command name value;` (repeatable) | `http`, `server`; `stream`, `server` | none |
| [`proxy_ssl_conf_command`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_conf_command) | `ngx_http_proxy_module` | `proxy_ssl_conf_command name value;` (repeatable) | `http`, `server`, `location` | none |

- **Stream SSL availability.** Both NGINX OSS and NGINX Plus images include
  `ngx_stream_ssl_module`, so rendering `ssl_ecdh_curve` and `ssl_conf_command`
  in `stream` is valid in both editions.
- **Replacement inheritance.** NGINX inherits `ssl_conf_command` from `http`
  (or `stream`) into a `server` block only when that `server` defines none.
  `proxy_ssl_conf_command` follows the same replacement rule from `http` into
  `server` and `location` blocks.

## Goals

- Expose `ssl-ecdh-curve`, `ssl-conf-command`, and `proxy-ssl-conf-command` in
  the main ConfigMap without requiring snippets.
- Support NGINX OSS and NGINX Plus identically across `http` (all three keys)
  and `stream` (`ssl-ecdh-curve` and `ssl-conf-command`).
- Reject typos, unknown commands, malformed syntax, file-path commands, and
  injection payloads in Go validation with a ConfigMap `Warning` event so
  NGINX does not enter a reload error.
- Keep default `nginx.conf` output unchanged when the keys are unset.
- Track usage of the new keys in NIC telemetry.

## Non-Goals

- Per-resource overrides via Ingress annotations or VirtualServer,
  VirtualServerRoute, or TransportServer CRD fields.
- `grpc_ssl_conf_command` or `stream`-level `proxy_ssl_conf_command`.
- Invoking `nginx -t` or `openssl` subprocesses during ConfigMap parsing, or
  runtime OS/FIPS sniffing in Go.
- Helm chart changes (`controller.config.entries` already accepts arbitrary
  ConfigMap keys).

## User Contract

### ConfigMap Keys

| ConfigMap Key | Directive Rendered | Context | Format | Default |
| --- | --- | --- | --- | --- |
| `ssl-ecdh-curve` | `ssl_ecdh_curve <value>;` | `http`, `stream` | `auto` or OpenSSL 3.5 group list (`:` / `/` / `?` / `*`) | Omitted (not rendered; NGINX defaults to `auto`) |
| `ssl-conf-command` | `ssl_conf_command <name> <value>;` | `http`, `stream` | Newline-separated `<name> <value>` commands | Omitted (not rendered) |
| `proxy-ssl-conf-command` | `proxy_ssl_conf_command <name> <value>;` | `http` | Newline-separated `<name> <value>` commands | Omitted (not rendered) |

When a key is omitted, no directive is rendered. Setting a key to an empty or
whitespace-only string (`""`) is rejected with a ConfigMap `Warning` event and
ignored (matching `ssl-ciphers` and `ssl-protocols`). Explicitly setting
`ssl-ecdh-curve: "auto"` renders `ssl_ecdh_curve auto;`.

### Example: CNSA 2.0 Profile

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: nginx-config
  namespace: nginx-ingress
data:
  ssl-protocols: "TLSv1.3"
  ssl-ecdh-curve: "MLKEM1024"
  ssl-conf-command: |
    Ciphersuites TLS_AES_256_GCM_SHA384
  proxy-ssl-conf-command: |
    Groups MLKEM1024
    Ciphersuites TLS_AES_256_GCM_SHA384
```

Rendered directives:

```nginx
http {
    ...
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve MLKEM1024;
    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
    proxy_ssl_conf_command Groups MLKEM1024;
    proxy_ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
    ...
}

stream {
    ...
    ssl_ecdh_curve MLKEM1024;
    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
    ...
}
```

### Allowed Parameters

The allowed parameters below are sourced from OpenSSL 3.5 (`ssl/ssl_conf.c`
and `SSL_CONF_cmd(3)`) and verified against `nginx -t` across NIC's OpenSSL 3.5
base OS images. A few values work on some images only, or not on their own.
The list rules below accept them only next to a value that works on every
image.

#### TLS Groups (`ssl-ecdh-curve`, `Groups`, `Curves`)

- **Grammar:** Standalone `auto` (`ssl-ecdh-curve` only), or `/`-separated
  preference tuples of `:`-separated group entries with optional OpenSSL 3.5
  `?` (ignore if unsupported) and `*` (send key share) prefixes (at most one
  each per entry; at most four `*`-prefixed entries in the entire list; no empty
  segments or leading/trailing separators). Group names and standalone `auto`
  are matched case-sensitively.
- **Allowed group names:**
  - **ML-KEM PQC & hybrid:** `MLKEM512`, `MLKEM768`, `MLKEM1024`,
    `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`
  - **Classical ECDHE:** `X25519`, `X448`, `P-256`, `prime256v1`, `secp256r1`,
    `P-384`, `secp384r1`, `P-521`, `secp521r1`, `P-224`, `secp224r1`
  - **FFDHE:** `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144`, `ffdhe8192`
- **`X25519` and `X448`:** accepted only with the `?` prefix (for example
  `X25519MLKEM768:?X25519:P-256`). The FIPS images support neither group, so
  NGINX fails to load a list that names them without `?`. With `?`, OpenSSL
  skips them on the FIPS images and uses them on the other images.
- **A group that every image can use in TLS 1.3:** each list must name a
  group other than `X25519`, `X448`, `P-224` and `secp224r1`. A list of only
  `?X25519` or `?X448` loads on the FIPS images, but every handshake fails.
  TLS 1.3 does not define P-224, so with only `P-224` every TLS 1.3 client
  fails (`no suitable key share`) and HTTPS upstreams return `502`.

#### OpenSSL Commands (`ssl-conf-command`, `proxy-ssl-conf-command`)

Each non-empty line must be `<name> <value>` separated by ASCII space or tab
with no whitespace in `<value>`. Command names and values are matched
case-sensitively. Only the commands listed below are accepted; any other
OpenSSL command (including all file/directory/store commands such as
`Certificate`, `PrivateKey`, `ChainCA*`, `VerifyCA*`, `RequestCA*`,
`ClientCA*`, `DHParameters`, and `CipherString`) is rejected with a ConfigMap
`Warning` event and ignored. Additional OpenSSL commands can be added
additively later without changing the ConfigMap schema.

| Command | Allowed In | Allowed Values |
| --- | --- | --- |
| `Ciphersuites` | `ssl-conf-command`, `proxy-ssl-conf-command` | Colon-separated: `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_CCM_SHA256`, `TLS_AES_128_CCM_8_SHA256` |
| `Groups`, `Curves` | `proxy-ssl-conf-command` | Allowed TLS group list above (excluding `auto`) |
| `SignatureAlgorithms` | `ssl-conf-command`, `proxy-ssl-conf-command` | Colon-separated: `ECDSA+SHA256`, `ECDSA+SHA384`, `ECDSA+SHA512`, `RSA-PSS+SHA256`, `RSA-PSS+SHA384`, `RSA-PSS+SHA512`, `RSA+SHA256`, `RSA+SHA384`, `RSA+SHA512`, `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512`, `rsa_pss_rsae_sha256`, `rsa_pss_rsae_sha384`, `rsa_pss_rsae_sha512`, `rsa_pss_pss_sha256`, `rsa_pss_pss_sha384`, `rsa_pss_pss_sha512`, `rsa_pkcs1_sha256`, `rsa_pkcs1_sha384`, `rsa_pkcs1_sha512` |
| `ClientSignatureAlgorithms` | `ssl-conf-command` | Same as `SignatureAlgorithms` above |

Some allowed values pass `nginx -t` but break handshakes when a list contains
nothing else, so each list must also contain a value without that limitation:

- A `Ciphersuites` list must include a suite other than
  `TLS_CHACHA20_POLY1305_SHA256` and `TLS_AES_128_CCM_8_SHA256`. The FIPS
  provider has no ChaCha20, so with only ChaCha20 the FIPS images refuse every
  handshake (`no ciphers available`). OpenSSL rates CCM_8 at 64 bits of
  security and refuses it above security level 0, so with only CCM_8 every
  TLS 1.3 client fails and HTTPS upstreams return `502`.
- A `SignatureAlgorithms` or `ClientSignatureAlgorithms` list must include an
  ECDSA or RSA-PSS algorithm. TLS 1.3 handshakes cannot use RSA PKCS#1
  (`RSA+SHA*`, `rsa_pkcs1_*`; RFC 8446, section 4.2.3), so with only PKCS#1
  every TLS 1.3 client fails (`no suitable signature algorithm`).

`MinProtocol` and `MaxProtocol` are not accepted in either key. NGINX applies
`proxy_ssl_conf_command` after `proxy_ssl_protocols`, so an `http`-level
`MinProtocol` or `MaxProtocol` would override the protocols that EgressMTLS
policies set per location: `nginx -t` passes, then requests fail with `502`
and `no protocols available`. Client-side protocols stay with `ssl-protocols`,
and backend protocols with the EgressMTLS `protocols` field.

### Validation, Warnings, and Snippets

- **Newline-separated command format:** `ssl-conf-command` and
  `proxy-ssl-conf-command` use one `<name> <value>` entry per line because
  OpenSSL values already contain `:` and `/` (and future commands such as
  `Options` use `,`), `;` is an NGINX directive delimiter, and newline-separated
  lines preserve order and repeated commands while matching existing NIC
  ConfigMap keys such as `log-format`.
- Invalid values log an error, emit a Kubernetes `Warning` (`InvalidValue`)
  event on the ConfigMap, and are ignored so NGINX reload succeeds.
- Multi-line keys (`ssl-conf-command`, `proxy-ssl-conf-command`) use
  **all-or-nothing** semantics: any invalid line discards all entries for that
  key so a partial TLS policy is never silently applied.
- Blank lines and trailing newlines from YAML block scalars (`|`) are skipped;
  an empty or blank-only value is rejected.
- Defining `ssl_conf_command` in `server-snippets` or `stream-snippets`
  replaces the ConfigMap `ssl-conf-command` entries for that `server` block
  (same for `proxy_ssl_conf_command` in `server-snippets` /
  `location-snippets`).
- **OIDC and JWT upstream impact:** `proxy-ssl-conf-command` applies at the
  `http` level and is inherited by all `proxy_pass` locations without their own
  override, including internal OIDC IdP and JWT JWKS locations. Restricting
  upstream groups or cipher suites (for example, pure `Groups MLKEM1024`) will
  break OIDC and JWT handshakes if the IdP does not support them; include a
  classical fallback group (such as `MLKEM1024:P-384`) when targeting mixed
  upstreams or IdPs.

### Cross-OS and FIPS Compatibility

All four NIC `5.9.0` base environments (`alpine:3.24`, `debian:trixie-slim`,
`ubi10-minimal:10.3`, and `-alpine-fips` with the OpenSSL 3.5.9 FIPS provider
from `alpine-fips` 0.7.0) run OpenSSL 3.5 with ML-KEM support (`MLKEM512`/`768`/`1024`,
`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`).

- Empirical testing across `alpine:3.24`, `debian:trixie-slim`, and
  `ubi10-minimal:10.3` (all OpenSSL 3.5.10) confirmed identical group lists,
  signature algorithm lists, and `nginx -t` pass results for every allowed
  parameter above.
- Non-FIPS algorithms not needed by this feature (`brainpool*`, `ed25519`,
  `ed448`, `mldsa*`/`ML-DSA-*`) are excluded so the same allowlist applies
  cleanly across standard and FIPS images.
- With the OpenSSL 3.5.9 FIPS provider, `nginx -t` fails for any group list
  that names `X25519` or `X448` without the `?` prefix
  (`SSL_CTX_set1_curves_list(...) failed`).
- Runtime check on CI images built from the implementation (OSS and Plus on
  Debian, Alpine and UBI, and Plus Alpine FIPS): every allowed value passes
  `nginx -t`, in the form validation accepts and in every context where it is
  allowed, and TLS handshakes complete on `http` and `stream` listeners and to
  an HTTPS upstream. The exceptions are the values covered by the list rules
  above. On their own they break handshakes, and lists that also contain a
  value without that limitation work on every image.

## Acceptance Criteria

- `ssl-ecdh-curve` renders `ssl_ecdh_curve <value>;` in `http` and `stream` on
  both NGINX OSS and NGINX Plus.
- `ssl-conf-command` renders one `ssl_conf_command <name> <value>;` per line in
  `http` and `stream` on both NGINX OSS and NGINX Plus.
- `proxy-ssl-conf-command` renders one `proxy_ssl_conf_command <name> <value>;`
  per line in `http` only on both NGINX OSS and NGINX Plus.
- Every parameter in [Allowed Parameters](#allowed-parameters) is accepted by
  Go validation and loads cleanly in NGINX across all `5.9.0` base OS images,
  and every list that follows the list rules there completes TLS handshakes on
  all of them.
- Unknown groups (`X25519MLKEM768:NotAGroup`), `X25519` or `X448` without the
  `?` prefix, lists that break the list rules (only `P-224`, only `?X25519`,
  `Ciphersuites TLS_CHACHA20_POLY1305_SHA256`, `SignatureAlgorithms RSA+SHA256`),
  malformed separators (`::`,
  `//`, `auto:MLKEM1024`), unknown or unsupported commands (`Ciphersuite`,
  `Certificate`, `CipherString`, `MinProtocol`, `MaxProtocol`,
  `ClientSignatureAlgorithms` in `proxy-ssl-conf-command`), bad or wrong-case
  values (`TLS_AES_256_GCM_SHA256`, `Groups mlkem1024`,
  `SignatureAlgorithms ECDSA+Sha256`), empty values,
  carriage returns, non-ASCII spaces (U+00A0), and all NGINX directive
  delimiters are rejected with a ConfigMap `Warning` event and never written to
  `nginx.conf`.
- All three keys pass ConfigMap injection tests for both OSS and Plus.
- Telemetry reports the three key names when present in the main ConfigMap.

Must not break:

- Existing OSS and Plus default `nginx.conf` snapshots when the new keys are
  unset.
- Existing `ssl-protocols`, `ssl-ciphers`, `ssl-prefer-server-ciphers`, and
  `ssl-dhparam-file` ConfigMap behavior.
- Telemetry Avro schema (`make telemetry-schema` produces no diff).
- Helm chart rendering and snapshots (no chart changes).

## Architecture

```mermaid
flowchart TD
    CM["Main ConfigMap"] --> P["ConfigMap Parsing<br/>(Config Generation Layer)"]
    P --> V{"Pure-Go Grammar &<br/>Allowlist Validation<br/>(Validation Layer)"}
    V -->|Invalid| W["Log Error + Warning Event<br/>Ignore Key (All-or-Nothing)"]
    V -->|Valid| CP["Main Config Model"]
    CP --> T1["Main Template (OSS)"]
    CP --> T2["Main Template (Plus)"]
    T1 --> N["nginx.conf<br/>http {} and stream {}"]
    T2 --> N
```

- **Layer boundaries:** Validation owns OpenSSL 3.5 grammar and allowlist
  checks; config generation owns ConfigMap parsing and main config wiring;
  version 1 templates own rendering in both OSS and Plus `nginx.conf`;
  telemetry owns reporting the key names.
- **No changes required** in CRDs, controller sync loops, NGINX process
  management, or Helm charts.

## Security Model

- **No configuration injection.** Every accepted token matches an explicit
  ASCII allowlist, eliminating whitespace, quotes, backslashes, `;`, `{`, `}`,
  `#`, `$`, backticks, control characters, and non-ASCII whitespace.
- **No arbitrary file access.** All OpenSSL `SSL_CONF_cmd` file, directory, and
  store commands are disallowed.
- **Fail-safe parsing.** Invalid keys are dropped before config generation with
  all-or-nothing semantics on multi-line keys, preventing reload errors and
  partial TLS configurations.
- **No snippets or new RBAC.** Works with `-enable-snippets=false` and adds no
  new cluster permissions.

## Alternatives Considered

| Alternative | Why not |
| --- | --- |
| Character-class regex only (like `ssl-ciphers`) | Stops injection only; typos such as `X25519MLKEM768:NotAGroup`, `Ciphersuite`, or `TLS_AES_256_GCM_SHA256` still fail NGINX reload. |
| Probe values with `nginx -t` during ConfigMap parsing | Adds subprocess execution, temp files/certs, and layer violations to the validation path. |
| Runtime FIPS file/sysctl sniffing in Go | Brittle and inconsistent across container environments, and unnecessary once all `5.9.0` images ship OpenSSL 3.5 providers. |
| Dedicated single-value ConfigMap keys instead of `ssl-conf-command` / `proxy-ssl-conf-command` | Covering all PQC settings (`Groups`, `Ciphersuites`, `SignatureAlgorithms`, `ClientSignatureAlgorithms`) expands to 7 separate keys and requires new ConfigMap keys for any future OpenSSL command. Keeping the 3 keys avoids key explosion while allowing additive command expansion later. |
| Allow `CipherString` in `ssl-conf-command` | Duplicates `ssl-ciphers` and reintroduces `no cipher match` reload errors because arbitrary OpenSSL cipher strings cannot be validated with a simple allowlist. |

## Risks

- **OpenSSL updates.** Future OpenSSL releases adding new TLS groups or
  `SSL_CONF_cmd` options require an additive update to the validation
  allowlists.
- **`5.9.0` FIPS provider dependency.** ML-KEM support on `-alpine-fips`
  depends on the `5.9.0` upgrade of `alpine-fips` from OpenSSL FIPS Provider
  3.1.2 to 3.5.9; re-verify the full allowlist with `nginx -t` against the
  updated FIPS image before release.

## Ordered Implementation Plan

Changes are applied layer by layer in order:

1. **Validation layer** — Implement OpenSSL 3.5 group-list and `SSL_CONF_cmd`
   allowlist validation (citing OpenSSL 3.5 `ssl/ssl_conf.c`) with unit and
   escaping-contract tests.
2. **Main configuration generation** — Add configuration model fields with
   zero-value defaults, parse and validate the three ConfigMap keys (emitting
   warning events and ignoring invalid values all-or-nothing), and wire them
   into main config generation.
3. **Main templates (OSS and Plus)** — Render `ssl_ecdh_curve` and
   `ssl_conf_command` in `http` and `stream`, and `proxy_ssl_conf_command` in
   `http` only, in both OSS and Plus main templates.
4. **Telemetry** — Register the three new ConfigMap key names in telemetry
   collection and add unit test coverage.
5. **Unit, injection, and snapshot tests** — Add table-driven ConfigMap parsing
   and negative tests, register all three keys in the ConfigMap injection
   suite, and add OSS and Plus main-template snapshot fixtures.
6. **Integration tests** — Add end-to-end tests verifying TLS 1.3 cipher suite
   and key exchange group negotiation via ConfigMap, plus warning-event
   behavior on invalid values without reload failure (restoring `nginx-config`
   on teardown).
7. **ConfigMap reference documentation** — Document the three new keys, note
   that `ssl-ciphers` applies only to TLS 1.2 and earlier, note NGINX's
   replacement inheritance behavior for `ssl_conf_command` and
   `proxy_ssl_conf_command`, and warn that `proxy-ssl-conf-command` applies
   globally to `http` `proxy_pass` locations and can break OIDC and JWT if the
   IdP does not support the configured groups or cipher suites.
8. **Regenerate and verify** — Regenerate snapshots and run all test and lint
   gates.

## Verification

Definition of Done gates before completion:

- **Unit and negative tests:** Valid inputs, typos, malformed separators,
  disallowed commands, strict case-sensitivity across all command names, groups,
  and values (including `Groups mlkem1024` and
  `SignatureAlgorithms ECDSA+Sha256`), non-ASCII whitespace, and
  escaping-contract assertions all pass.
- **Injection tests:** ConfigMap injection suite passes for all three keys
  across OSS and Plus.
- **Runtime checks:** every allowed value passes `nginx -t`, and every list
  that follows the list rules completes TLS handshakes, on the OSS and Plus
  Debian, Alpine and UBI images and the Plus Alpine FIPS image.
- **Snapshot tests:** OSS and Plus fixtures added *before* running
  `make test-update-snaps`; `git diff -- '**/__snapshots__/**'` is non-empty,
  shows the new directives in both OSS and Plus snapshots (`http` + `stream`
  for `ssl_ecdh_curve` and `ssl_conf_command`; `http` only for
  `proxy_ssl_conf_command`), and leaves existing default snapshots unchanged.
- **Telemetry schema:** `make telemetry-schema` produces zero diff.
- **Integration tests:** End-to-end tests pass under `--strict-markers` without
  leaking `nginx-config` state.
- **CI gates:** `make format`, `make test`, and `make lint` all pass.
