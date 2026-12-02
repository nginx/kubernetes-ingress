# High-Level Design: JWT Policy Leeway

> Status: Proposal
>
> Milestone: 5.8.0
>
> Related work: [#6827](https://github.com/nginx/kubernetes-ingress/issues/6827)

## Overview

The JWT Policy configures NGINX Plus (`ngx_http_auth_jwt_module`) to authenticate client requests by verifying a JSON Web Token's signature and time-based claims (`exp` for Expiration Time and `nbf` for Not Before) against the Kubernetes node's local clock. By default, NGINX allows zero clock skew (`auth_jwt_leeway 0s`). If the Identity Provider (IdP) clock is even a few milliseconds ahead of the NGINX pod's clock when minting a token with an `nbf` claim, or slightly behind when a token nears `exp`, NGINX rejects valid client requests with `401 Unauthorized`.

Without snippets or a custom template, there is no way to configure clock-skew tolerance on a JWT Policy. Users who disable snippets for security cannot set [`auth_jwt_leeway`](https://nginx.org/en/docs/http/ngx_http_auth_jwt_module.html#auth_jwt_leeway).

This design adds an optional `leeway` field to `spec.jwt` in the Policy CRD. When set, NGINX Ingress Controller (NIC) renders `auth_jwt_leeway <time>;` alongside `auth_jwt` in the generated `server` or `location` block for both local Kubernetes Secret (`secret`) and remote JWKS (`jwksURI`) policies. Policies without the field, and the configuration NIC generates for them, do not change.

## Goals

- Configure `auth_jwt_leeway` natively via `spec.jwt.leeway` at every JWT Policy attachment point: VirtualServer `spec.policies`, VirtualServer `spec.routes[].policies`, and VirtualServerRoute `spec.subroutes[].policies`. See [Attachment Points](#attachment-points).
- Support `leeway` in both JWT key resolution modes: local Kubernetes Secret (`auth_jwt_key_file`) and remote JWKS URI (`auth_jwt_key_request`). See [Policy API](#policy-api).
- Work without snippets or custom templates on NGINX Plus.
- Reject at admission and during controller validation every value that is not a valid single-token NGINX time specification or could break NGINX configuration loading. See [Input Validation](#input-validation).
- Keep the change additive: no existing field, default, or behavior changes, and Policies without `leeway` render the exact same configuration as before. See [Compatibility](#compatibility).

## Non-Goals

- Adding a new `nginx.com/jwt-leeway` Ingress annotation or enabling JWT Policy on Ingress resources (`IsPolicySupportedOnIngress`).
- Global default leeway configuration in the ConfigMap (`http` context). Leeway is scoped to the Policy resource.
- Supporting JWT Policy on NGINX OSS (`ngx_http_auth_jwt_module` is an NGINX Plus commercial module).

## Background: How NGINX Verifies JWT Timestamps with Leeway

The design relies on the following NGINX Plus [`ngx_http_auth_jwt_module`](https://nginx.org/en/docs/http/ngx_http_auth_jwt_module.html#auth_jwt_leeway) behavior:

```nginx
server {
    auth_jwt "MyProductAPI";
    auth_jwt_leeway 30s;
    auth_jwt_key_file /etc/nginx/secrets/default-jwt-secret;

    location /api {
        proxy_pass http://backend;
    }
}
```

- **Syntax and Default.** `auth_jwt_leeway time;` defaults to `0s` and is valid in `http`, `server`, and `location` contexts. It was introduced in NGINX Plus R14 (`1.13.10`).
- **Claim Evaluation.** When verifying a token:
  - For `exp` (Expiration Time), NGINX accepts the token while `current_time <= exp + leeway`.
  - For `nbf` (Not Before), NGINX accepts the token when `current_time >= nbf - leeway`.
- **Key Source Independence.** `auth_jwt_leeway` applies to claim verification regardless of whether the signing key is loaded from a local file (`auth_jwt_key_file`) or a subrequest (`auth_jwt_key_request`).
- **Time Units.** NGINX parses the argument in milliseconds mode (`ngx_msec_t` via `ngx_conf_set_msec_slot` / `ngx_parse_time` with `is_sec = 0`), supporting `ms`, `s`, `m`, `h`, `d`, and `w` units (or compound values without spaces such as `1m30s`). If no suffix is provided, seconds (`s`) are assumed. Because `ngx_parse_time` in milliseconds mode rejects `M` (months) and `y` (years), those units are disallowed.
- **Directive Argument Count.** `auth_jwt_leeway` takes a single argument (`NGX_CONF_TAKE1`). Unquoted whitespace inside a compound duration (such as `auth_jwt_leeway 1m 30s;`) causes NGINX configuration parsing to fail with `invalid number of arguments in "auth_jwt_leeway" directive`.
- **Inheritance.** In NGINX, `auth_jwt_leeway` inherits from `server` into child `location` blocks unless overridden in the `location` block (for example, by setting `auth_jwt_leeway 0s;` or another duration).

## User Contract

### Policy API

`leeway` is a new optional field of `spec.jwt`.

| Field | Type | Default | Validation |
| --- | --- | --- | --- |
| `leeway` | string | empty (NGINX default `0s`) | Optional. 1 to 32 characters matching NGINX milliseconds-mode time format (`ms`, `s`, `m`, `h`, `d`, `w`; up to 9 digits per unit; `M` and `y` disallowed), with no whitespace, quotes, or NGINX special characters. |

When `leeway` is set on a valid JWT Policy:

- NIC renders `auth_jwt_leeway <leeway>;` in the same `server` or `location` block as `auth_jwt`.
- `leeway` can be combined with either `secret` or `jwksURI`.
- If `leeway` is omitted or empty, NIC does not render `auth_jwt_leeway`, preserving NGINX's default (`0s`).
- Setting `leeway: "0s"` explicitly renders `auth_jwt_leeway 0s;`, allowing a route-level JWT Policy to reset leeway inherited from a `server`-level JWT Policy.

#### Examples

JWT Policy using a remote JWKS URI with `leeway`:

```yaml
apiVersion: k8s.nginx.org/v1
kind: Policy
metadata:
  name: jwt-policy-jwks
  namespace: default
spec:
  jwt:
    realm: MyProductAPI
    jwksURI: https://idp.example.com:443/keys
    keyCache: 1h
    leeway: 30s
```

JWT Policy using a local Kubernetes Secret with `leeway`:

```yaml
apiVersion: k8s.nginx.org/v1
kind: Policy
metadata:
  name: jwt-policy-secret
  namespace: default
spec:
  jwt:
    realm: MyProductAPI
    secret: jwk-secret
    leeway: 5s
```

### Attachment Points

`auth_jwt_leeway` is rendered wherever the JWT Policy's `auth_jwt` directive is rendered:

| Reference | Where `auth_jwt` and `auth_jwt_leeway` run | Notes |
| --- | --- | --- |
| VirtualServer `spec.policies` | `server` | Inherited by all route and subroute locations unless overridden by a route/subroute JWT Policy. |
| VirtualServer `spec.routes[].policies` | Every location generated for the route | Applies to standard, split, and match locations for the route, and delegated VirtualServerRoute subroutes without policies of their own. |
| VirtualServerRoute `spec.subroutes[].policies` | Every location generated for the subroute | Applies to standard, split, and match locations for the subroute. |

These locations never render `auth_jwt_leeway`:
- Internal JWKS subrequest locations (`/_jwks_uri_server_*` and `/_jwks_uri_*`).
- ACME HTTP-01 challenge locations (`/.well-known/acme-challenge/`), which render `auth_jwt off;` when a route has a JWT Policy.
- Internal error/redirect locations (`@error_page_*`, `@return_*`).

#### Interaction with OIDC Policies at the Route / Subroute Level

- **NJS OIDC (`spec.oidc`):** NJS OIDC validates tokens using NGINX Plus's `ngx_http_auth_jwt_module` under the hood (`auth_jwt "" token=$session_jwt;` in the route/subroute `location` block). Because NGINX would otherwise inherit a server-level `auth_jwt_leeway` into child `location` blocks, when a `VirtualServer` `spec.policies` (server-level) JWT Policy configures a non-zero `leeway` and a route or subroute attaches an NJS OIDC Policy (`$l.OIDC`), NIC explicitly renders `auth_jwt_leeway 0s;` in the NJS OIDC route `location` block so the server-level JWT Policy's leeway does not affect the route's NJS OIDC session validation.
- **Native OIDC (`spec.oidcNative`):** Uses `ngx_http_oidc_module` (`auth_oidc`) and is unaffected by `auth_jwt_leeway`.

### Policy Status and Warnings

- The API server rejects an invalid `leeway` value at `kubectl apply` via the CRD OpenAPI pattern and length constraints, leaving any existing valid Policy untouched.
- NIC Go validation repeats the checks in `validateJWT()`. A Policy that fails validation is marked `Invalid` with a `Rejected` event, and routes referencing it return `500`, matching existing Policy error handling.
- Existing JWT Policy warnings (such as multiple JWT policies in the same context) are unchanged; the first JWT policy in a context wins along with its `leeway`.

## Acceptance Scenarios

Each scenario below maps to a test case. Because `auth_jwt_leeway` is a direct directive mapping with no cross-location post-processing, verification is covered by Go unit, snapshot, CRD schema, and injection tests *(unit)* plus end-to-end policy verification:

- *unit*: a Go test of validation, configuration generation, template snapshots, CRD schema, or configuration injection.
- *guard*: existing behavior that must remain unchanged.

### Rendering and Modes

- **Server-level Secret policy with leeway** *(unit)*: a JWT Policy with `secret` and `leeway: "30s"` attached to VirtualServer `spec.policies` renders `auth_jwt_leeway 30s;` in the `server` block before `auth_jwt_key_file`.
- **Server-level JWKS policy with leeway** *(unit)*: a JWT Policy with `jwksURI`, `keyCache: "1h"`, and `leeway: "500ms"` attached to VirtualServer `spec.policies` renders `auth_jwt_leeway 500ms;` in the `server` block alongside `auth_jwt_key_cache 1h;` and `auth_jwt_key_request`.
- **Route-level and Subroute-level JWT policy with leeway** *(unit)*: a JWT Policy with `leeway: "10s"` on a VirtualServer route or VirtualServerRoute subroute renders `auth_jwt_leeway 10s;` inside the generated `location` block (for both `secret` and `jwksURI`).
- **Explicit zero override** *(unit)*: a route-level JWT Policy with `leeway: "0s"` renders `auth_jwt_leeway 0s;` in the `location` block.
- **Server-level JWT policy with leeway and route/subroute-level NJS OIDC policy** *(unit)*: when a `VirtualServer` attaches a JWT Policy with `leeway: "30s"` at `spec.policies` and a route or subroute attaches an NJS OIDC Policy (`spec.oidc`), `auth_jwt_leeway 30s;` is rendered at the `server` level and `auth_jwt_leeway 0s;` is rendered in the route/subroute NJS OIDC `location` block so the server-level JWT leeway does not leak into the NJS OIDC route.
- **ACME challenge location** *(unit, guard)*: when `$l.ACMEChallenge` is true on a location with a JWT Policy that sets `leeway`, the location renders `auth_jwt off;` and does not render `auth_jwt_leeway`.
- **Multiple JWT policies in same context** *(unit, guard)*: when two JWT policies are attached to the same context, the first policy's `Leeway` is used and a duplicate JWT policy warning is recorded.

### Validation and Admission

- **Valid NGINX time strings accepted** *(unit)*: `"0s"`, `"500ms"`, `"5s"`, `"30s"`, `"1m"`, `"1m30s"`, `"2h"`, `"1d"`, and bare integer seconds `"10"` pass both CRD schema validation and `ValidatePolicy`.
- **Invalid time strings rejected** *(unit)*: `"-5s"`, `"1.5s"`, `"10ns"`, `"abc"`, `"1m 30s"` (contains space), unsupported milliseconds-mode units (`"1y"`, `"1M"`, `"1y500ms"`), per-component 9-digit overflow (`"1000000000s"` — parity check between CRD schema and Go validation), and strings longer than 32 characters are rejected by both the CRD schema and `ValidatePolicy` on `spec.jwt.leeway`.
- **No configuration injection** *(unit)*: payloads containing `;`, `{`, `}`, `\n`, `\r`, `"`, `'`, `$`, or backticks (such as `"5s; auth_jwt off"`) are rejected by both the CRD schema and `ValidatePolicy`.
- **NGINX OSS rejection unchanged** *(unit, guard)*: `ValidatePolicy` with `IsPlus: false` rejects the Policy at `spec.jwt`.

### Compatibility

- **No field, no change** *(unit, guard)*: when `leeway` is omitted (`""`), no `auth_jwt_leeway` directive or extra blank line is rendered, and all existing snapshots pass unchanged before adding a `Leeway` fixture.
- **Existing JWT tests pass** *(guard)*: all existing JWT unit tests in `pkg/apis/configuration/validation/policy_test.go` and `internal/configs/policy_test.go` pass without modification.

## Architecture

```mermaid
flowchart TD
    P["Policy with<br/>spec.jwt.leeway"] --> S{"CRD schema<br/>pattern & maxLength"}
    S -->|Rejected| X["Create or update fails<br/>stored Policy unchanged"]
    S -->|Accepted| V{"NIC validation<br/>validateJWT()"}
    V -->|Invalid| I["Policy status Invalid<br/>referencing blocks return 500"]
    V -->|Valid| G["addJWTAuthConfig()<br/>populates version2.JWTAuth.Leeway"]
    G --> T2["version2 configuration<br/>nginx-plus.virtualserver.tmpl"]
    T2 --> N["Write files and reload NGINX"]
```

The feature extends the existing JWT Policy pipeline:

1. The Kubernetes API server validates `spec.jwt.leeway` against the CRD schema (`maxLength: 32` and regex pattern).
2. NIC validates the Policy in `validateJWT()` and updates its status.
3. `addJWTAuthConfig()` copies `jwtAuth.Leeway` into `version2.JWTAuth.Leeway` for both the `Secret` and `JwksURI` branches.
4. `nginx-plus.virtualserver.tmpl` renders `auth_jwt_leeway {{ .Leeway }};` in the `server` and `location` blocks when `.Leeway` is non-empty.

The controller (`internal/k8s/`) needs no changes. The field references no new Secrets or Services, and `syncPolicy` already resyncs referencing VirtualServers when `policy.Spec` changes.

### Data Model

| Package | Change |
| --- | --- |
| `pkg/apis/configuration/v1` | Add `Leeway string` (`json:"leeway,omitempty"`) with kubebuilder markers to `JWTAuth`. Regenerate DeepCopy, apply configurations, CRD YAML, and CRD docs. |
| `pkg/apis/configuration/validation` | Validate `jwt.Leeway` in `validateJWT()` via a dedicated `validateJWTLeeway()` check enforcing `ContainsWhitespaceOrQuotes()`, `len <= 32`, and a compiled milliseconds-mode regex matching the CRD pattern (`w`, `d`, `h`, `m`, `s`, `ms` only; `\d{1,9}` per component). |
| `internal/configs/version2` | Add `Leeway string` to `JWTAuth`. |
| `internal/configs` | Populate `Leeway: jwtAuth.Leeway` in both `Secret` and `JwksURI` branches of `addJWTAuthConfig()`. |

### Rendering Rules

- In `internal/configs/version2/nginx-plus.virtualserver.tmpl`, both `server`-level and `location`-level JWT directives are rendered through the shared `{{- define "jwtAuth" }}` template helper (invoked via `{{- template "jwtAuth" (jwtAuthBlock ... ) }}`). Add `auth_jwt_leeway` inside the helper's `{{- with .Auth }}` block immediately after `auth_jwt`, preserving `{{ $.Indent }}` and the existing key-source and authorization rendering:

  ```nginx
  {{- define "jwtAuth" }}
  {{- with .Auth }}
  {{ $.Indent }}auth_jwt "{{ .Realm }}"{{ if .Token }} token={{ .Token }}{{ end }};
  {{- if .Leeway }}
  {{ $.Indent }}auth_jwt_leeway {{ .Leeway }};
  {{- end }}
  {{ $.Indent }}{{ if .Secret}}auth_jwt_key_file {{ .Secret }};{{ end }}
  {{- if .JwksURI.JwksHost }}
  {{ $.Indent }}{{ if .KeyCache }}auth_jwt_key_cache {{ .KeyCache }}{{ if .RefreshOnMiss }} refresh_on_miss{{ end }};{{ end }}
  {{ $.Indent }}auth_jwt_key_request /_jwks_uri_server_{{ .Key }};
  {{- end }}
  {{- if .RequireVariable }}
  {{ $.Indent }}auth_jwt_require {{ .RequireVariable }} error={{ .RequireErrorCode }};
  {{- end }}
  {{- end }}
  {{- end }}
  ```

- Whitespace-trimming actions (`{{- if .Leeway }}` / `{{- end }}`) ensure that when `Leeway` is empty, no blank line is emitted.
- `nginx.virtualserver.tmpl`, `nginx.ingress.tmpl`, and `nginx-plus.ingress.tmpl` do not change.

### Rendered Examples

VirtualServer `default/cafe` references `jwt-server-policy` (`leeway: 30s`) in `spec.policies`, overrides `/coffee` with `jwt-route-policy` (`leeway: 5s`), and attaches an NJS OIDC Policy (`oidc-route-policy`) on `/admin`:

```yaml
apiVersion: k8s.nginx.org/v1
kind: Policy
metadata:
  name: jwt-server-policy
spec:
  jwt:
    realm: CafeAPI
    jwksURI: https://idp.example.com/keys
    keyCache: 1h
    leeway: 30s
---
apiVersion: k8s.nginx.org/v1
kind: Policy
metadata:
  name: jwt-route-policy
spec:
  jwt:
    realm: CoffeeAPI
    secret: coffee-jwk
    leeway: 5s
---
apiVersion: k8s.nginx.org/v1
kind: Policy
metadata:
  name: oidc-route-policy
spec:
  oidc:
    authEndpoint: https://idp.example.com/authorize
    tokenEndpoint: https://idp.example.com/token
    jwksURI: https://idp.example.com/keys
    clientID: cafe-client
    clientSecret: oidc-secret
---
apiVersion: k8s.nginx.org/v1
kind: VirtualServer
metadata:
  name: cafe
spec:
  host: cafe.example.com
  policies:
  - name: jwt-server-policy
  upstreams:
  - name: tea
    service: tea-svc
    port: 80
  - name: coffee
    service: coffee-svc
    port: 80
  - name: admin
    service: admin-svc
    port: 80
  routes:
  - path: /tea
    action:
      pass: tea
  - path: /coffee
    policies:
    - name: jwt-route-policy
    action:
      pass: coffee
  - path: /admin
    policies:
    - name: oidc-route-policy
    action:
      pass: admin
```

Rendered configuration, abridged:

```nginx
server {
    server_name cafe.example.com;

    include oidc-conf.d/oidc_default_cafe.conf;
    ...

    auth_jwt "CafeAPI";
    auth_jwt_leeway 30s;
    auth_jwt_key_cache 1h;
    auth_jwt_key_request /_jwks_uri_server_default_jwt-server-policy;

    location = /_jwks_uri_server_default_jwt-server-policy {
        internal;
        ...
    }

    location /tea {
        # Inherits server-level auth_jwt and auth_jwt_leeway 30s.
        ...
        proxy_pass http://vs_default_cafe_tea;
    }

    location /coffee {
        # Route-level JWT Policy overrides server-level auth_jwt and leeway.
        auth_jwt "CoffeeAPI";
        auth_jwt_leeway 5s;
        auth_jwt_key_file /etc/nginx/secrets/default-coffee-jwk;
        ...
        proxy_pass http://vs_default_cafe_coffee;
    }

    location /admin {
        # Route-level NJS OIDC Policy resets server-level auth_jwt_leeway back to 0s
        # so the server-level JWT Policy does not affect NJS OIDC.
        auth_oidc off;
        auth_jwt "" token=$session_jwt;
        auth_jwt_leeway 0s;
        error_page 401 = @do_oidc_flow;
        auth_jwt_key_request /_jwks_uri;
        ...
        proxy_pass http://vs_default_cafe_admin;
    }
}
```

## Security Model

- **Bounded Clock-Skew Window.** `auth_jwt_leeway` only relaxes `exp` and `nbf` timestamp comparisons by the configured duration; cryptographic signature verification (`auth_jwt_key_file` / `auth_jwt_key_request`) is never bypassed.
- **Opt-In Only.** When `leeway` is omitted, NGINX's strict `0s` default remains in effect.
- **No Configuration Injection or Argument Splitting.** Rather than relying on `configs.ParseTime()` (which permits `\s*` between units, unrestricted `\d+`, and `y`/`M` units), both the CRD schema regex and NIC's `validateJWTLeeway()` enforce a whitespace-free milliseconds-mode pattern plus `ContainsWhitespaceOrQuotes()`, preventing values like `"1m 30s"` or `"5s\n..."` from splitting into multiple tokens or injecting directives in `nginx.conf`.
- **No Integer Overflow or Unsupported Units at Reload.** Restricting units to NGINX milliseconds mode (`w`, `d`, `h`, `m`, `s`, `ms` — rejecting `y` and `M`), bounding each unit to at most 9 digits (`\d{1,9}`), and bounding total length to 32 characters in both CRD and Go validation prevents `ngx_parse_time` rejections or overflows during NGINX reload.
- **No New Privileges.** The field references no Secrets or Services, requires no RBAC changes, and works with `-enable-snippets=false`.

### Input Validation

Each rule is checked twice with identical constraints, by the CRD schema and by NIC Go validation:

| Rule | CRD schema | NIC validation |
| --- | --- | --- |
| Valid NGINX milliseconds-mode time units (`w`, `d`, `h`, `m`, `s`, `ms`; up to 9 digits per unit; rejects `y` and `M`) | `pattern`: `^(\d{1,9}w)?(\d{1,9}d)?(\d{1,9}h)?(\d{1,9}m)?(\d{1,9}s?)?(\d{1,9}ms)?$` | `validateJWTLeeway()` matching the same compiled regex |
| At most 32 characters | `maxLength: 32` | `len(jwt.Leeway) <= 32` in `validateJWTLeeway()` |
| No whitespace, quotes, or NGINX special characters (`;`, `{`, `}`, `$`, `\n`) | Implied by `pattern` | `ContainsWhitespaceOrQuotes()` + regex match |

### Downgrade

An older NIC version ignores `spec.jwt.leeway` and renders no `auth_jwt_leeway` directive, reverting NGINX to its `0s` default. Tokens relying on clock-skew leeway may be rejected with `401 Unauthorized` after a downgrade if IdP and node clocks are out of sync.

## Observability and Scale

- **Configuration.** `nginx -T` shows the rendered `auth_jwt_leeway` directive. Policy status and Kubernetes events report validation failures.
- **Logs.** NGINX Plus logs JWT timestamp verification failures to the error log as before.
- **Cost.** Adds at most one directive (`auth_jwt_leeway`) per `server` or `location` block that references a JWT Policy with `leeway` set. Adds no shared memory, upstreams, locations, variables, or subrequests.
- **Telemetry.** Unchanged.

## Delivery Plan

| Order | Pull request | Contents |
| --- | --- | --- |
| 1 | High-level design | This document in `docs/developer/jwt-leeway-high-level-design.md` and index link in `docs/developer/README.md` |
| 2 | Implementation | API field and markers, generated code and CRDs, Go validation, `version2` config generation and NGINX Plus template, unit/snapshot/injection tests, and examples |
| 3 | Documentation, in `nginx/documentation` | Policy resource reference (`jwt.leeway`) |

### Requirements Traceability

| Requirement | Source | Design | Scenarios |
| --- | --- | --- | --- |
| Configure `auth_jwt_leeway` directly in `jwt` Policy without snippets | Issue [#6827](https://github.com/nginx/kubernetes-ingress/issues/6827) | [Policy API](#policy-api), [Rendering Rules](#rendering-rules) | [Rendering and Modes](#rendering-and-modes) |
| Compensate clock skew for `exp` and `nbf` claims | Issue [#6827](https://github.com/nginx/kubernetes-ingress/issues/6827) | [Background](#background-how-nginx-verifies-jwt-timestamps-with-leeway) | [Rendering and Modes](#rendering-and-modes) |
| Support both `secret` and `jwksURI` JWT Policies | Issue [#6827](https://github.com/nginx/kubernetes-ingress/issues/6827), NIC docs | [Policy API](#policy-api), [Data Model](#data-model) | [Rendering and Modes](#rendering-and-modes) |
| Preserve existing behavior when `leeway` is omitted | Compatibility | [Goals](#goals), [Rendering Rules](#rendering-rules) | [Compatibility](#compatibility) |

## Verification

- **Gates:** `make test`, `make lint`, `make test-update-snaps` with only the new NGINX Plus VirtualServer snapshot diff, and `make update-codegen` and `make update-crds` with no uncommitted changes.
