# VirtualServer and VirtualServerRoute

## Covers

Routes and matches, traffic splits, actions (`pass`, `redirect`, `return`, `proxy`), error pages, upstream settings, TLS, and VirtualServerRoute delegation, including route selectors and cross-namespace routes.

## Setup

- The default install from the skill is enough. Snippets need `--set controller.enableSnippets=true`.
- Examples under `examples/custom-resources/`: `basic-configuration` (a VirtualServer with TLS), `basic-configuration-vsr`, `advanced-routing`, `traffic-splitting`, `path-matching`, `vsr-route-selector-crossnamespace`, `vsr-multiple-regex-routes`.
- e2e: `tests/suite/test_virtual_server*.py` and `tests/suite/test_v_s_route*.py`, markers `vs`, `vsr`, `vsr_routing`, `vsr_splits`, `vsr_error_pages`.

## Checks

- `kubectl get vs,vsr` shows `Valid`. The VirtualServer's file is `/etc/nginx/conf.d/vs_<namespace>_<name>.conf`. VirtualServerRoutes render into their VirtualServer's file and have no file of their own.
- Send traffic through the port-forward: `curl -sk --resolve cafe.example.com:8443:127.0.0.1 https://cafe.example.com:8443/coffee`.
- For matches and conditions, send one request that matches and one that falls through to the route's default action.
- For splits, send enough requests to reach every backend, 20 or more, and check the rough ratio. Small samples don't show the configured weights.
- For the rejection row, break a field the change touches, for example a `pass` to an upstream that doesn't exist. The VirtualServer gets state `Invalid` and a `Rejected` event naming the field, and its file is deleted. Its host then falls through to the default server: `404` over HTTP, and a refused TLS handshake over HTTPS (`ssl_reject_handshake on`), which curl reports as `unrecognized name` and status `000`.

## Gotchas

- A VirtualServerRoute that no valid VirtualServer references isn't served. It reports state `Warning` with a `NoVirtualServerFound` event (`VirtualServer is invalid or doesn't exist`), or an `Ignored` event when the VirtualServer doesn't accept it. Check the parent's `routes` and route selectors before debugging the VirtualServerRoute itself.
- A VirtualServerRoute subroute that sets no `policies` inherits the policies of the VirtualServer route that delegates to it (`internal/configs/virtualserver.go`).
- An upstream whose Service has no ready endpoints still renders, pointing at the internal `nginx-502-server.sock` server, so requests get `502`. Wait for the backend pods before you test.
- A VirtualServer and an Ingress can't share a host, even from different namespaces. The older resource keeps it. A newer VirtualServer shows state `Warning` and a `Rejected` event, `Host is taken by another resource`; an Ingress that loses all its hosts gets a `Rejected` event, `All hosts are taken by other resources`.
