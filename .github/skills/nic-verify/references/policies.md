# Policies

## Covers

Policy resources and where they attach: a VirtualServer's `spec.policies` (server level), a VirtualServer route's `policies` (overrides the spec level), a VirtualServerRoute subroute's `policies`, and the `nginx.org/policies` and `nginx.com/policies` annotations on an Ingress.

## Setup

- Check the policy type's flags and edition first. OIDC needs `--set controller.enableOIDC=true`. WAF needs an App Protect image and `--set controller.appprotect.enable=true`. Plus-only fields are refused by `pkg/apis/configuration/validation/policy.go` when `isPlus` is false.
- Examples under `examples/custom-resources/`: `access-control`, `rate-limit`, `basic-auth`, `jwt`, `external-auth`, `cors`, `api-key`, `cache-policy`, `vsr-route-selector-policies`. Ingress variants are under `examples/ingress-resources/`.
- e2e: `tests/suite/test_*_policies*.py`, markers `policies` and `policies_<type>`, such as `policies_rl`, `policies_ac`, `policies_jwt` and `policies_cors`.

## Checks

- `kubectl get pol` shows `Valid`. An invalid Policy gets state `Invalid` and a `Rejected` event.
- The resource that references the policy stays `Valid`, and its file has the policy's directives at the level you attached it: `server` for the spec level, `location` for a route.
- Prove both sides: a request the policy allows, and one it refuses with the status code the type returns, such as `401`, `403` or `429`.
- Reference a missing or invalid policy. The VirtualServer stays applied with state `Warning`, an `AddedOrUpdatedWithWarning` event and the message `Policy <namespace>/<name> is missing or invalid`, and the affected location returns `500`. Other routes must keep working.
- Remove the policy reference and confirm the behaviour reverts.

## Gotchas

- For most types, a second policy of the same type in one context is ignored with a warning, so the resource shows `Warning`, not `Valid`. CORS is the exception: the later policy overwrites the earlier one.
- Every Secret the policy names must resolve. A missing Secret, or one without the keys its role needs, fails the policy and leads to the `500` case above.
- Rate limits count per window. Start each attempt in a fresh window, or the previous attempt's requests make the next one fail.
- Only the leader writes Policy status.
