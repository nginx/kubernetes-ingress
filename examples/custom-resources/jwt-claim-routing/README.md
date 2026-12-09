# JWT Claim Routing

> **NGINX Plus only.**

In this example, we deploy a cafe application and route requests to different upstreams based on the claims and JOSE
headers of a JWT. The token is validated first: claims are only used for routing after the signature, the expiry and
the policy's `authorization` rules have passed.

- `/coffee` (VirtualServer route) sends staff to the `staff` upstream, premium users to the `premium` upstream, and
  everyone else to the `regular` upstream.
- `/tea` (VirtualServerRoute subroute) returns a greeting when both the `kid` header and the `sub` claim match, and
  otherwise passes to the `tea` upstream.

## Prerequisites

1. Run `make secrets` command to generate the necessary secrets for the example.
1. Follow the [installation](https://docs.nginx.com/nginx-ingress-controller/install/manifests)
   instructions to deploy the Ingress Controller with NGINX Plus. Use a controller build **and** matching
   VirtualServer and VirtualServerRoute CRDs that support `jwtClaim` and `jwtHeader`. If testing the PR stack,
   use the templates layer or later; the examples layer alone does not implement routing.
1. Save the public IP address of the Ingress Controller into a shell variable:

    ```console
    IC_IP=XXX.YYY.ZZZ.III
    ```

1. Save the HTTP port of the Ingress Controller into a shell variable:

    ```console
    IC_HTTP_PORT=<port number>
    ```

## Step 1 - Deploy the Cafe Application

Create the `staff`, `premium`, `regular` and `tea` deployments and services:

```console
kubectl apply -f cafe.yaml
```

## Step 2 - Deploy the JWK Secret

Create a secret with the name `jwk-secret` that is used to validate the tokens:

```console
kubectl apply -f jwk-secret.yaml
```

## Step 3 - Deploy the JWT Policy

Create a policy with the name `cafe-jwt`. It reads the token from the `token` header, validates it with the secret
from the previous step, and requires the `aud` claim to contain `cafe-api`:

```console
kubectl apply -f jwt-policy.yaml
```

## Step 4 - Configure Routing

Create the VirtualServer and the VirtualServerRoute:

```console
kubectl apply -f cafe-virtual-server.yaml
kubectl apply -f tea-virtual-server-route.yaml
```

The `/coffee` route references `cafe-jwt` and has two matches:

- `jwtClaim: realm_access.roles` with the value `~(^|[ ,])barista([ ,]|$)` matches when the roles array contains
  `barista`, and sends the request to `staff`.
- `jwtClaim: user_details.level` with the value `~^Premium$` matches the nested claim exactly, and sends the request to
  `premium` with the `sub` claim in the `X-Client` header.

The `/tea` subroute references `cafe-jwt` itself and matches when the `kid` JOSE header is `0001` **and** the `sub`
claim is `alice` (`variable: $jwt_claim_sub`).

A route that uses JWT conditions must have a JWT policy at the VirtualServer, route or subroute level. Without one, the
route returns `500` and the resource gets a warning.

## Step 5 - Test the Configuration

Each token in this directory shows one outcome:

| Token | Claims | `/coffee` | `/tea` | Why |
| ----- | ------ | --------- | ------ | --- |
| `token-staff.jwt` | `aud: [cafe-api]`, `realm_access.roles: [staff, barista]`, `sub: alice` | `staff` | greeting | First `/coffee` match; both `/tea` conditions match |
| `token-premium.jwt` | `aud: [cafe-api]`, `user_details.level: Premium`, `sub: bob` | `premium` | `tea` | Second `/coffee` match |
| `token-premium-lowercase.jwt` | `aud: [cafe-api]`, `user_details.level: premium`, `sub: carol` | `regular` | `tea` | `~^Premium$` is case-sensitive |
| `token-regular.jwt` | `aud: [cafe-api]`, `sub: dave` | `regular` | `tea` | A missing claim never matches |
| `token-other-audience.jwt` | `aud: [other-api]`, `user_details.level: Premium` | `403` | `403` | The `authorization` rule fails before routing |
| `token-forged-premium.jwt` | premium claims, signed with the wrong key | `401` | `401` | The token is invalid, so its claims are never used |
| none | | `401` | `401` | No token |

A staff token reaches the `staff` upstream:

```console
curl --resolve cafe.example.com:$IC_HTTP_PORT:$IC_IP http://cafe.example.com:$IC_HTTP_PORT/coffee -H "token: `cat token-staff.jwt`"
```

```text
Server address: 10.244.0.6:8080
Server name: staff-6b6c9d7d6-5x2kq
...
```

A premium token reaches the `premium` upstream:

```console
curl --resolve cafe.example.com:$IC_HTTP_PORT:$IC_IP http://cafe.example.com:$IC_HTTP_PORT/coffee -H "token: `cat token-premium.jwt`"
```

```text
Server address: 10.244.0.7:8080
Server name: premium-7f9c8b5d4-q8w2n
...
```

A token with premium claims but an invalid signature is rejected before any route is chosen:

```console
curl -i --resolve cafe.example.com:$IC_HTTP_PORT:$IC_IP http://cafe.example.com:$IC_HTTP_PORT/coffee -H "token: `cat token-forged-premium.jwt`"
```

```text
HTTP/1.1 401 Unauthorized
...
```

Alice's token matches both `/tea` conditions:

```console
curl --resolve cafe.example.com:$IC_HTTP_PORT:$IC_IP http://cafe.example.com:$IC_HTTP_PORT/tea -H "token: `cat token-staff.jwt`"
```

```text
Welcome back, alice. Your tea is ready.
```

## Matching Semantics

JWT conditions keep the semantics of every other VirtualServer condition:

| Intent | `value` |
| ------ | ------- |
| Equals `Premium`, case-sensitive | `~^Premium$` |
| Equals `premium`, case-insensitive | `premium` |
| Array or space-delimited claim contains `barista` | `~(^\|[ ,])barista([ ,]\|$)` |
| Claim present and not empty | `!` |
| Claim missing or empty | `""` |
| Claim present and not `guest` | `!guest` |

- Plain values are case-insensitive. Use a `~` regular expression for a case-sensitive match.
- A missing claim never matches a value, a negated value or a regular expression. It only matches `""`.
- Anchor regular expressions: `~admin` also matches `superadmin`.
- Use `jwtClaim` for nested claims and arrays. `variable: $jwt_claim_<name>` only works for top-level claims.

## Notes

- Routing is not an access boundary between the targets of one route. Policies, including `authorization`, apply to
  the whole route. To restrict an upstream to certain claims, give it its own route with its own `authorization`.
- Don't route on claims that users can change at the identity provider, such as `email`, `name` or
  `preferred_username`.
- Pass tokens in a header or a cookie. Tokens passed as query arguments appear in the access log.
