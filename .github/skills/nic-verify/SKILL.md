---
name: nic-verify
description: 'Run a NIC change in a throwaway kind cluster and collect runtime evidence: build a local image, install it with the Helm chart, apply resources, then check status, events, generated NGINX config, reload metrics and traffic, including the rejection path. Use when asked to verify, smoke test or reproduce behaviour in a cluster, or to prove that a template, config generation, controller or Helm chart change works end to end.'
---

# Verifying NIC Changes in a Cluster

Unit and snapshot tests prove the text NIC renders. They can't show that the controller accepts the resource, that NGINX reloads with the new config, or that requests behave the way the change claims. This skill runs the change in a throwaway kind cluster and records that evidence.

## When a cluster run is needed

| Change | Evidence |
| --- | --- |
| Docs, CI workflows, Python test utilities | CI is enough |
| Validation only (`pkg/apis/**/validation/`, `internal/k8s/validation.go`) | Unit tests with negative cases. A cluster run is optional |
| Templates, `internal/configs/**`, `internal/k8s/**`, `internal/nginx/**` | Unit and snapshot tests, plus a cluster run |
| Helm chart | helmunit snapshots, plus an install with the values under test, see [helm-chart.md](references/helm-chart.md) |
| A directive shared by OSS and Plus | A cluster run for each edition the change touches |

## Ground rules

- A run takes several minutes and a few GB of disk. If the user didn't ask for one, ask before you start.
- Keep the run away from the user's clusters. Point `KUBECONFIG` at a scratch file before creating the cluster, so `kind`, `kubectl` and `helm` only see `kind-nic-verify`. If your shell doesn't keep variables between commands, prefix every command with `KUBECONFIG=/tmp/nic-verify/kubeconfig`.
- Before any `apply`, `delete` or `helm` command, check that `kubectl config current-context` prints `kind-nic-verify`.
- `nginx-repo.crt`, `nginx-repo.key` and `nginx-repo.jwt` stay in the repository root, where `.gitignore` covers them. Never print, copy or commit them. Pass the JWT with `--from-file`, never as a literal on the command line.
- `nginx -T` prints every included config file, which can contain credentials from policies. Grep for the directives you changed and quote only those lines.
- Delete the cluster at the end unless the user wants to keep it.

## 1. Preflight

```sh
docker info >/dev/null && kind version && kubectl version --client && helm version
ARCH=$(docker version --format '{{.Server.Arch}}')                               # amd64 or arm64, the kind node's architecture
K8S=$(sed -n 's/^K8S_CLUSTER_VERSION[ ?:]*= *\([^ #]*\).*/\1/p' tests/Makefile)  # node version the e2e suite pins
git rev-parse --short HEAD && git status --short                                 # record what you are testing
```

## 2. Build the image

Use a new tag for every build. Reusing a tag lets the node keep running an older image under the same name.

```sh
TAG=verify-$(date +%Y%m%d%H%M%S)
IMAGE=local/nginx-ingress
make debian-image PREFIX=$IMAGE TAG=$TAG ARCH=$ARCH
```

- The default `TARGET=local` compiles the binary on the host and needs Go. `TARGET=container` compiles it inside Docker instead.
- Plus: set `IMAGE=local/nginx-plus-ingress` and run `make debian-image-plus PREFIX=$IMAGE TAG=$TAG ARCH=$ARCH`. The build reads `nginx-repo.crt` and `nginx-repo.key` from the repository root as build secrets. The later steps use `$IMAGE`, so they load, install and remove the Plus image.
- Other variants and build details are in `nic-docker-images`.

## 3. Create the cluster and load the image

```sh
mkdir -p /tmp/nic-verify
export KUBECONFIG=/tmp/nic-verify/kubeconfig
kind create cluster --name nic-verify --image kindest/node:$K8S --wait 75s
docker save $IMAGE:$TAG | docker exec -i nic-verify-control-plane ctr --namespace=k8s.io images import -
```

The `docker save | ctr import` pipe is how the `helm-tests` job in `ci.yml` loads images into kind. It also works with Docker Desktop's containerd image store. If `kind create cluster` fails with `your configuration file uses an old API spec: "kubeadm.k8s.io/v1beta3"`, your `kind` release is too old for the pinned node image: upgrade `kind`, or drop `--image` to use the default node version of your `kind` release.

## 4. Install NIC

```sh
helm install nic charts/nginx-ingress -n nginx-ingress --create-namespace \
  --set controller.image.repository=$IMAGE \
  --set controller.image.tag=$TAG \
  --set controller.image.pullPolicy=Never \
  --set controller.service.type=NodePort \
  --set controller.telemetryReporting.enable=false \
  --wait
```

- `pullPolicy=Never` fails fast with `ErrImageNeverPull` when the image didn't load, instead of quietly pulling a published image.
- A `LoadBalancer` Service, the chart default, never gets an address in kind, so `--wait` would not finish. Use `NodePort`.
- Add the values the change needs, for example `--set controller.enableSnippets=true`. Each area file lists them.
- Plus: create the license Secret first, then add `--set controller.nginxplus=true` to the install:

  ```sh
  kubectl create namespace nginx-ingress
  kubectl -n nginx-ingress create secret generic license-token --from-file=license.jwt=nginx-repo.jwt --type=nginx.com/license
  ```

For release `nic`, the chart creates:

| Object | Name |
| --- | --- |
| Deployment and Service | `nic-nginx-ingress-controller` |
| Container | `nginx-ingress` |
| Global ConfigMap (`-nginx-configmaps`) | `nic-nginx-ingress` |
| IngressClass | `nginx` |

Check that the pod runs your build. The first log line prints the commit and whether the tree was dirty:

```sh
kubectl -n nginx-ingress logs deploy/nic-nginx-ingress-controller | head -1
# NGINX Ingress Controller Version=... Commit=<sha> Date=... DirtyState=<true|false> Arch=linux/<arch> Go=...
```

Expose the pod on the host. Run the port-forward in the background and restart it after every rollout, because it stays attached to one pod:

```sh
kubectl -n nginx-ingress port-forward deploy/nic-nginx-ingress-controller 8080:80 8443:443 9113:9113
```

Port 9113 serves the Prometheus metrics.

## 5. Exercise the change

1. Run `make secrets` once. The examples' TLS Secrets, such as `cafe-secret.yaml`, are generated and gitignored, so a fresh checkout doesn't have them.
2. Start from the closest example under `examples/` and apply its manifests in README order. Its commands work with `IC_IP=127.0.0.1 IC_HTTP_PORT=8080 IC_HTTPS_PORT=8443`.
3. Apply a variant that uses the change, then a variant that must be rejected.
4. To change controller flags, run `helm upgrade nic charts/nginx-ingress -n nginx-ingress --reuse-values --set ...`. After a rebuild, load the new tag and upgrade with `--set controller.image.tag=<new tag>`.

Requests sent while NGINX reloads can fail. Retry a few times with a short pause before you call a result a failure, see `docs/developer/e2e-flaky-tests.md`.

## 6. Evidence checklist

A change is verified when every row that applies passes.

| Check | Pass |
| --- | --- |
| Running build | The first log line shows the `Commit` and `DirtyState` you built |
| Status | `kubectl get vs,vsr,ts,pol -A` shows `Valid`, or `Warning` only where the change expects it |
| Events | `kubectl describe <kind> <name>` shows `AddedOrUpdated` and no `AddedOrUpdatedWithError` |
| Rendered config | The directive is in the resource's file, in the intended `http`, `server`, `location` or `stream` block |
| Reload | `nginx_ingress_controller_nginx_last_reload_status` is `1` and `nginx_ingress_controller_nginx_reload_errors_total` didn't grow |
| Behaviour | Requests show the new behaviour, and one request that the change must not affect still works |
| Rejection | An invalid variant gets a `Rejected` event and state `Invalid`, its config is removed, and other hosts are still served |
| Editions | When both templates changed, Plus gives the same results, and a Plus-only directive never appears in the OSS file |

```sh
kubectl -n nginx-ingress exec deploy/nic-nginx-ingress-controller -- grep -n '<directive>' /etc/nginx/conf.d/vs_<namespace>_<name>.conf
curl -s localhost:9113/metrics | grep -E 'nginx_ingress_controller_nginx_(last_reload_status|reload_errors_total)'
curl -sk --resolve cafe.example.com:8443:127.0.0.1 https://cafe.example.com:8443/coffee
```

Generated files in the controller pod:

| Resource | File |
| --- | --- |
| Ingress | `/etc/nginx/conf.d/<namespace>-<name>.conf`. A mergeable Ingress is one file named after the master |
| VirtualServer, with its VirtualServerRoutes | `/etc/nginx/conf.d/vs_<namespace>_<name>.conf` |
| TransportServer | `/etc/nginx/stream-conf.d/ts_<namespace>_<name>.conf` |
| Global ConfigMap keys | `/etc/nginx/nginx.conf` |

Report the commit, the edition, the commands you ran and the lines that prove each row: the state, the directive, the status codes. Name every row you couldn't run and why.

## 7. Clean up

```sh
kind delete cluster --name nic-verify
rm -rf /tmp/nic-verify
docker image rm -f $IMAGE:$TAG   # plain docker rmi can hang on Docker Desktop
```

Stop the port-forward too. A `TARGET=local` build also leaves the `nginx-ingress` and `nginx-ingress-<arch>` binaries in the repository root; they're gitignored. Leave the `make secrets` output in place: it's gitignored and other workflows use it.

## Gotchas

- Helm installs CRDs from `charts/nginx-ingress/crds` only on the first install. `helm upgrade` never updates them. On a reused cluster, run `kubectl apply -f config/crd/bases/` after changing `types.go`, or the API server prunes the new fields and the feature seems to do nothing.
- A wrong `ARCH` leaves the pod in `CrashLoopBackOff` with `exec format error`.
- `kubectl port-forward` carries TCP only. Test UDP listeners from a pod inside the cluster, see [transportserver.md](references/transportserver.md).
- The oldest resource wins a host conflict, by `creationTimestamp`, across every namespace the controller watches. A leftover from an earlier run keeps the host even if you switch namespaces: delete it, use a different host, or start from a fresh cluster. The newer resource shows state `Warning` and a `Rejected` event, `Host is taken by another resource`.
- With the default `-enable-config-safety=false`, a file that fails the reload stays on disk, and every later reload fails until the resource is fixed or deleted. Check `reload_errors_total` before blaming the next change. With `controller.enableConfigSafety=true`, NIC tests the config first and restores the previous file instead. Both show state `Invalid` and an `AddedOrUpdatedWithError` event.
- Only the leader writes resource status (`-enable-leader-election`, on by default). With one replica, that's the pod you're testing.
- Once the manual checks pass, the e2e suite can run the area's pytest markers against your image. See "Running Tests in Kind" in `tests/README.md`.

## Reference files by area

Read the file for the area the change touches. Each lists the examples to start from, the Helm values it needs, the checks that matter, and known traps.

| Area | File | Start from | e2e markers |
| --- | --- | --- | --- |
| VirtualServer and VirtualServerRoute | [virtualserver.md](references/virtualserver.md) | `basic-configuration`, `basic-configuration-vsr`, `advanced-routing`, `traffic-splitting` | `vs`, `vsr`, `vsr_routing`, `vsr_splits` |
| Ingress and annotations | [ingress.md](references/ingress.md) | `complete-example`, `mergeable-ingress-types`, `custom-annotations` | `ingresses`, `annotations` |
| Policies | [policies.md](references/policies.md) | `access-control`, `rate-limit`, `basic-auth`, `cors`, `jwt` | `policies`, `policies_<type>` |
| TransportServer | [transportserver.md](references/transportserver.md) | `basic-tcp-udp`, `tls-passthrough` | `ts`, `ts_tcp`, `ts_udp` |
| Global ConfigMap | [configmap.md](references/configmap.md) | `ingress-resources/customization`, `shared-examples/custom-log-format` | `vs_config_map` |
| Helm chart | [helm-chart.md](references/helm-chart.md) | The values under test | -- |

When a pull request changes user-visible behaviour in an area, update that area's file in the same pull request. When you verify a change in an area with no file yet, add one with the same four sections.
