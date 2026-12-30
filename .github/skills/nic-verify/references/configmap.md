# Global ConfigMap

## Covers

Keys in the controller's ConfigMap, `nic-nginx-ingress` for release `nic`, passed with `-nginx-configmaps`: main, `http` and `stream` settings in `nginx.conf`, and the defaults that every Ingress and VirtualServer inherits.

## Setup

- Set keys through the chart: `helm upgrade nic charts/nginx-ingress -n nginx-ingress --reuse-values --set-string controller.config.entries.<key>=<value>`. `--set-string` keeps values such as `on` or `10` as strings.
- Examples: `examples/ingress-resources/customization`, `examples/shared-examples/custom-log-format`, `examples/shared-examples/proxy-protocol`.
- e2e: `tests/suite/test_virtual_server_configmap_keys.py` (markers `vs`, `vs_config_map`), and `tests/suite/test_mgmt_configmap_keys.py` for the Plus management ConfigMap.

## Checks

- Main, `http` and `stream` keys render in `/etc/nginx/nginx.conf`. Server and location defaults render in every Ingress and VirtualServer file that doesn't override them.
- Watch the reload metrics. A ConfigMap change reloads NGINX for every resource, so also check that one unrelated host still answers.
- For the rejection row, set an invalid value for a known key. The controller logs an error naming the key and records a Warning event on the ConfigMap, with reason `InvalidValue` for most keys and `Ignored` for some: `kubectl -n nginx-ingress describe configmap nic-nginx-ingress`.

## Gotchas

- Unknown keys are ignored with no log line and no event. A typo looks like success; only the rendered config tells you.
- The ConfigMap's `*-snippets` keys render even with `-enable-snippets=false`. The flag gates snippets in Ingress, VirtualServer, VirtualServerRoute and TransportServer resources only. The exception is `disable-forwarded-headers`, which is ignored with a log line unless snippets are enabled.
- Ingress annotations and VirtualServer fields override ConfigMap defaults for their own resource.
- In the e2e suite the `nginx-config` ConfigMap lives for the whole session. Restore it in a fixture or a `finally` block, see `nic-testing`.
