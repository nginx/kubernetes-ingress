# TransportServer

## Covers

TCP and UDP load balancing on listeners defined in a GlobalConfiguration, and TLS passthrough on the built-in `tls-passthrough` listener.

## Setup

- TCP and UDP: create the GlobalConfiguration through the chart with the listeners your TransportServers name. The `basic-tcp-udp` example's `global-configuration.yaml` is named `nginx-configuration`, which the chart's flag doesn't point at, so skip that file and pass its listeners as values:

  ```sh
  --set controller.globalConfiguration.create=true \
  --set-json 'controller.globalConfiguration.spec={"listeners":[{"name":"dns-udp","port":5353,"protocol":"UDP"},{"name":"dns-tcp","port":5353,"protocol":"TCP"}]}'
  ```

  The chart then creates GlobalConfiguration `nic-nginx-ingress-controller` and passes it with `-global-configuration`.
- TLS passthrough: `--set controller.enableTLSPassthrough=true`. The listener is built in, named `tls-passthrough`, on port 443 unless `-tls-passthrough-port` sets another.
- Examples under `examples/custom-resources/`: `basic-tcp-udp`, `tls-passthrough`, `transport-server-sni`.
- e2e: `tests/suite/test_transport_server*.py`, markers `ts`, `ts_tcp`, `ts_udp`.

## Checks

- `kubectl get ts` shows `Valid`. The file is `/etc/nginx/stream-conf.d/ts_<namespace>_<name>.conf`. TLS passthrough host mappings are in `/etc/nginx/tls-passthrough-hosts.conf`.
- TCP: add the listener port to the port-forward (`5353:5353`), then `dig @127.0.0.1 -p 5353 kubernetes.io +tcp`.
- UDP: port-forward can't carry it. Run a client pod with `dig` against the controller pod's IP, for example `kubectl run dig --rm -i --restart=Never --image=<image with dig> -- dig @<pod IP> -p 5353 kubernetes.io`.
- TLS passthrough: `curl -sk --resolve app.example.com:8443:127.0.0.1 https://app.example.com:8443`, then `openssl s_client -connect 127.0.0.1:8443 -servername app.example.com` must show the backend's certificate, because NIC doesn't terminate passthrough traffic.

## Gotchas

- A TransportServer that names a listener the GlobalConfiguration doesn't define isn't served. It shows state `Warning` and a `Rejected` event with `Listener <name> doesn't exist`.
- Changing the GlobalConfiguration's listeners reloads NGINX for every TransportServer.
- Outside a port-forward, clients reach listener ports only through matching Service ports (`controller.service.customPorts`).
