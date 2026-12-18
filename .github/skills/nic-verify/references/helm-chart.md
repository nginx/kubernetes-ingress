# Helm Chart

## Covers

Chart values, templates and helpers under `charts/nginx-ingress`, and the controller flags and Kubernetes objects they produce.

## Setup

- Add the values under test to the skill's `helm install` command. For workload changes, test each `controller.kind` the change touches: `deployment` (the default), `daemonset` or `statefulset`.
- CI's `helm-tests` job in `.github/workflows/ci.yml` installs the chart in kind for OSS and Plus and checks that HTTP and HTTPS answer. Your run should go further and check what the value changes.

## Checks

- Render first: `helm template nic charts/nginx-ingress -n nginx-ingress --set <value>`, and read the args and objects the value changes. CI's Chart Lint job runs `helm lint charts/nginx-ingress`.
- After installing, read the flags the pod actually got: `kubectl -n nginx-ingress get deploy nic-nginx-ingress-controller -o jsonpath='{.spec.template.spec.containers[0].args}'`.
- Then check the behaviour the value enables, using the area file for that feature.
- Upgrades: install the latest published chart, then upgrade to your branch with the same values. Changed selectors and other immutable fields only fail here.

  ```sh
  helm install nic oci://ghcr.io/nginx/charts/nginx-ingress -n nginx-ingress --create-namespace <values>
  helm upgrade nic charts/nginx-ingress -n nginx-ingress <same values>
  ```

- For the rejection row, pass a value of the wrong type. `values.schema.json` must refuse it at `helm template` time.

## Gotchas

- `helm template` never renders `NOTES.txt`. Check it with `helm install nic charts/nginx-ingress -n nginx-ingress --dry-run=client`.
- Helm installs `crds/` only on the first install. See the skill's Gotchas.
- `--reuse-values` can carry the previous chart's defaults forward. To test a changed default, use a fresh install.
- A new key missing from `values.schema.json` still installs, without validation. A changed type or shape without a schema update breaks the install.
