# High-Level Design: Namespace-Scoped Installation

> Status: Proposal
>
> Milestone: 5.9.0

## Overview

NGINX Ingress Controller (NIC) assumes it is installed by someone with
cluster-admin rights. The Helm chart renders a ClusterRole, a
ClusterRoleBinding and an IngressClass by default, and installs CRDs. At
startup the controller reads its IngressClass and exits if it can't. In a
multi-tenant cluster, an application team that administers only its own
namespaces therefore can't install or run NIC.

This design splits installation into two phases:

1. **Platform phase.** A cluster admin applies the CRDs and one
   aggregate-to-admin manifest once per cluster, then installs one `platform`
   release per tenant. That release renders the tenant's IngressClass and a
   small read-only ClusterRole.
2. **Tenant phase.** An admin of the tenant's namespaces installs a `tenant`
   release. It renders only namespaced resources, and NIC runs with a Role in
   each watched namespace.

Both phases use the published `nginx-ingress` chart. The `installMode` value
selects which resources it renders, and `--skip-crds` leaves CRD installation to
the platform admin. A new flag, `-ingress-class-validation`, lets NIC start
without reading its IngressClass (#10783).

The community ingress-nginx project covers part of this with
`--watch-namespace` and the chart's `scope.enabled`. This design also separates
platform-owned and tenant-owned resources in the chart, and reports missing
prerequisites clearly.

## Goals

- Let an admin of the tenant's namespaces install, upgrade and remove NIC
  without cluster-scoped write permissions. See [Tenant RBAC](#tenant-rbac).
- Tenant mode renders only namespaced resources. The supported tenant install
  also skips Helm's CRD installation. See [Install Modes](#install-modes).
- Watch only the tenant's namespaces, using the existing `-watch-namespace`.
  See [Helm Values](#helm-values).
- Let NIC start without access to its IngressClass (#10783). See
  [CLI Flags](#cli-flags).
- Report missing CRDs and permissions clearly. See
  [Startup Behaviour](#startup-behaviour).
- Let several tenants run independent NIC installs, and leave the default
  install (`installMode: full`) unchanged. See
  [Compatibility and Upgrade](#compatibility-and-upgrade).

## Non-Goals

- Making IngressClass, CRDs, ClusterRoles or webhook configurations
  namespace-scoped, or letting namespace-only users create them.
- Provisioning platform-owned resources from the tenant release.
- Changing Kubernetes RBAC semantics.
- Label-based namespace watching (`-watch-namespace-label`) in tenant mode. It
  needs a cluster-wide Namespace watch.
- Changing how NIC selects resources by ingress class
  (`HasCorrectIngressClass()`).
- Supporting `platform` or `tenant` mode through the Helm operator. See
  [Helm Operator Compatibility](#helm-operator-compatibility).

## Background: How Kubernetes Scopes an Ingress Controller

The design relies on the following Kubernetes and Helm behaviour.

- **Cluster-scoped kinds.** IngressClass, ClusterRole, ClusterRoleBinding,
  CustomResourceDefinition, Namespace and Node have no namespace. Reading or
  writing them needs a ClusterRoleBinding. A RoleBinding grants access only
  inside its own namespace.
- **RBAC escalation prevention.** A user can create a Role only if they already
  hold every permission in it, or hold the `escalate` verb. The built-in
  `admin` ClusterRole, which namespace admins usually hold through a
  RoleBinding, grants no rights on NIC's CRDs. ClusterRoles labelled
  `rbac.authorization.k8s.io/aggregate-to-admin: "true"` are merged into
  `admin` automatically.
- **A namespace's own object.** The API server treats
  `GET /api/v1/namespaces/<name>` as a request in namespace `<name>`, so a Role
  can grant `get` on its own Namespace object. It can't grant `list` or
  `watch` on Namespaces.
- **Helm `crds/`.** Helm installs files in `crds/` before rendering templates,
  never upgrades or deletes them, and ignores only "already exists" errors.
  The API server checks permissions before existence, so a tenant without CRD
  rights gets "forbidden" even when the CRDs exist. `--skip-crds` disables this
  step. Helm values only control template rendering.
- **Release storage.** Helm stores release state in Secrets in the release
  namespace. Tenants can usually delete Secrets in their own namespace, so a
  platform release should not live there.

### What NIC Reads Today

| Read | Code | Scope | When denied today |
| --- | --- | --- | --- |
| IngressClass `get` | `validateIngressClass()` in `cmd/nginx-ingress/main.go` | Cluster | **Exit** (`strict`); not read (`skip`) |
| Own Pod `get` | `getControllerPod()` in `cmd/nginx-ingress` | Release namespace | **Exit** |
| ConfigMap `get` (`-nginx-configmaps`, `-mgmt-configmap`, zone sync) | `getStartupConfigMap()` in `cmd/nginx-ingress` | The namespace each flag points to | **Exit** |
| Namespace `kube-system` `get` | `GetClusterID()` in `internal/common_cluster_info` | Cluster | Agent v3: **exit** (`internal/nginx/manager.go`); license report: empty `cluster_id`; telemetry: empty field |
| Nodes `list` | `GetNodeCount()`, `getControllerZone()`, telemetry | Cluster | License: node count 0; zone routing off; telemetry: empty fields |
| IngressClasses `list`, Services `list` (all namespaces) | `IngressClassCount()`, `ServiceCounts()` in `internal/telemetry/cluster.go` | Cluster | Debug log, counts 0 |
| Startup Secrets `get` | `getAndValidateSecret()` in `cmd/nginx-ingress/main.go` | The namespace each flag points to | **Exit** |
| Ingress, Service, EndpointSlice, Pod, Secret, NIC CRDs and feature CRDs | `newNamespacedInformer()` in `internal/k8s/controller.go` | Each watched namespace | Informer errors, NIC never becomes ready |

## User Contract

### Install Modes

| `installMode` | Who installs it | Release namespace | Template output |
| --- | --- | --- | --- |
| `full` (default) | Cluster admin | Any | Today's output, unchanged |
| `platform` | Cluster admin, once per tenant | A platform namespace, not the tenant's | The tenant's IngressClass and the tenant reader ClusterRole and binding |
| `tenant` | Admin of every watched namespace | The tenant namespace | Namespaced resources only |

Each tenant needs its own `controller.ingressClass.name`. A second platform
release with the same name fails with a Helm ownership error.

For a tenant install, use `nginx-ingress` with **both** `installMode: tenant`
and `--skip-crds`. Pass the flag whenever Helm may create the release,
including with `helm upgrade --install`. GitOps tooling must use its equivalent
CRD-skip setting. `installMode: tenant` alone still lets Helm attempt to create
CRDs before it renders the tenant templates. A namespace admin gets a forbidden
error even if the platform already installed the CRDs.

The platform admin applies the CRDs once per cluster and also passes
`--skip-crds` when installing each `platform` release. The `full` install keeps
its current behaviour. One chart keeps the existing release process and avoids
a second artifact to publish and support; the tradeoff is that installers must
explicitly skip CRDs for the split installation.

### Helm Values

| Value | Type | Default | Mode | Effect |
| --- | --- | --- | --- | --- |
| `installMode` | `full`, `platform` or `tenant` | `full` | All | Selects which resources the templates render. Helm's `crds/` step is controlled separately by `--skip-crds`. |
| `platform.tenantNamespace` | string | — | `platform`, required | Namespace of the tenant ServiceAccount that the reader ClusterRole is bound to |
| `platform.tenantReader.create` | boolean | `true` | `platform` | Renders the tenant reader ClusterRole and its binding |
| `controller.serviceAccount.name` | string | Chart full name | `tenant`, required; `platform`, required when `platform.tenantReader.create` | Must be the same in the tenant release and its platform release |
| `controller.watchNamespace` | string | `""` | All | In `tenant` mode, an empty value means the release namespace only, never all namespaces. The chart always adds the release namespace and renders one Role and RoleBinding per watched namespace. It trims each entry and drops empty entries and duplicates before rendering `-watch-namespace`. The installer must be admin in every listed namespace, because Helm creates these Roles as the installing user. |
| `controller.ingressClass.validation` | `strict` or `skip` | `strict` | `full` and `tenant` | Sets `-ingress-class-validation` |

`controller.ingressClass.create` keeps its meaning in `platform` mode. Set it
to `false` to grant the reader role for an IngressClass the platform already
manages.

In `tenant` mode, `rbac.create` renders the tenant Roles in place of
`controller-role.yaml` and `controller-rolebinding.yaml`; the ServiceAccount is
still rendered.

Chart validation (`fail` in `_helpers.tpl`) rejects:

- `tenant` with `controller.watchNamespaceLabel` set;
- `tenant` with a `watchSecretNamespace` entry that isn't in `watchNamespace`
  or the release namespace;
- `platform` without `platform.tenantNamespace`;
- `tenant`, or `platform` with `platform.tenantReader.create`, without
  `controller.serviceAccount.name`.

### CLI Flags

| Flag | Values | Default | Behaviour |
| --- | --- | --- | --- |
| `-ingress-class-validation` | `strict`, `skip` | `strict` | `strict`: today's check. NIC exits if the IngressClass can't be read, doesn't exist, or has the wrong `spec.controller`. `skip`: no API call; NIC logs one warning and starts. |

Resource selection is the same in both modes. `HasCorrectIngressClass()` in
`internal/k8s/controller.go` compares the class name from the
`kubernetes.io/ingress.class` annotation or `spec.ingressClassName`, and never
reads the IngressClass object. `skip` only loses the startup check for a
mistyped class name or a class owned by another controller.

### Platform Prerequisites

Applied once per cluster by a cluster admin:

- **CRDs:** `deploy/crds.yaml`, plus `deploy/crds-nap-waf.yaml` and
  `deploy/crds-nap-dos.yaml` when App Protect is used. Feature CRDs from other
  projects (cert-manager, F5 CIS for IngressLink) come from those projects.
- **Aggregate-to-admin manifest:** `deployments/rbac/nic-tenant-aggregate.yaml`.
  See [Platform RBAC](#platform-rbac).

**Installs without Helm.** Static manifests in `deployments/rbac/` cover the
same two phases:

- The platform admin applies the CRDs, `nic-tenant-aggregate.yaml`,
  `common/ingress-class.yaml` with the tenant's class name, and
  `platform-tenant-reader.yaml` with the tenant namespace and ServiceAccount
  filled in.
- The tenant applies `tenant-role.yaml` in each watched namespace, then the
  ServiceAccount, ConfigMap, Deployment and Service manifests from
  `deployments/`, in their own namespace with `-watch-namespace` set. They
  don't apply the `Namespace` from `common/ns-and-sa.yaml` or
  `common/ingress-class.yaml`. `tenant-role.yaml` covers Ingress and NIC custom
  resources, with placeholder names `nginx-ingress` and `watched-namespace`.
  Tenants that use App Protect, cert-manager, ExternalDNS or IngressLink render
  their own with `helm template --show-only templates/tenant-role.yaml`.

#### Examples

```yaml
# Platform release for team-a, installed by a cluster admin.
# helm install nic-team-a-platform oci://ghcr.io/nginx/charts/nginx-ingress \
#   -n nic-platform --skip-crds -f platform-team-a.yaml
installMode: platform
platform:
  tenantNamespace: team-a
controller:
  serviceAccount:
    name: nic
  ingressClass:
    name: team-a
```

```yaml
# Tenant release, installed by an admin of team-a and team-a-apps.
# helm install nic oci://ghcr.io/nginx/charts/nginx-ingress \
#   -n team-a --skip-crds -f tenant-team-a.yaml
installMode: tenant
controller:
  serviceAccount:
    name: nic
  ingressClass:
    name: team-a
  watchNamespace: team-a,team-a-apps
```

A tenant that watches several namespaces must be admin in all of them. Check
before installing:

```shell
for ns in team-a team-a-apps; do kubectl auth can-i create roles -n "$ns"; done
```

## Architecture

```mermaid
flowchart LR
    subgraph Cluster["Platform phase (cluster admin)"]
        CRD["CRDs<br/>deploy/crds*.yaml"]
        AG["nic-tenant-aggregate.yaml<br/>(once per cluster)"]
        PR["installMode: platform<br/>IngressClass + reader<br/>(once per tenant)"]
    end
    subgraph Tenant["Tenant phase (admin of watched namespaces)"]
        TR["nginx-ingress chart<br/>installMode: tenant + --skip-crds"]
        RB["Role + RoleBinding<br/>per watched namespace"]
        NIC["NIC Deployment, Service,<br/>ConfigMaps, Lease"]
    end
    AG -. "lets tenant admin create" .-> RB
    TR --> RB
    TR --> NIC
```

The controller already supports namespace scoping: `newNamespacedInformer()`
sets up informers for each namespace in `-watch-namespace`. The custom
list/watch callbacks and the informer factories use the same namespace.
This design adds no informers. It changes:

1. **Startup** (`cmd/nginx-ingress/main.go`): the `-ingress-class-validation`
   flag, a CRD discovery check, and clearer messages for "forbidden" errors on
   startup reads.
2. **Informers** (`internal/k8s/`): a watch error handler and list/watch wrappers
   for the informers created by `newNamespacedInformer()` and for IngressLink.
   See [Startup Behaviour](#startup-behaviour) for when reporting resets.
3. **Chart**: `installMode`, the tenant Roles, the platform templates, and
   validation. The tenant Role and the reader ClusterRole are built from rule
   fragments in `_helpers.tpl`. The `full` ClusterRole and Role are unchanged,
   so `full` output doesn't change; a Helm test checks that each tenant Role
   is a subset of them.
4. **Static manifests**: `make update-rbac-manifests` generates
   `deployments/rbac/tenant-role.yaml` and
   `deployments/rbac/platform-tenant-reader.yaml` from the chart, and a Helm
   test fails when they're out of date.
   `deployments/rbac/nic-tenant-aggregate.yaml` is written by hand.

### Tenant RBAC

The tenant release renders a Role and RoleBinding in each watched namespace.
The release namespace is always watched, and its Role also holds the rules of
today's `controller-role.yaml`. Rules follow the conditions in today's
`clusterrole.yaml`, limited to namespaced resources:

| API group | Resources | Verbs | Where |
| --- | --- | --- | --- |
| `""` | `namespaces` (its own object) | `get` | Every watched namespace |
| `""` | `services`, `pods`, `configmaps` | `get`, `list`, `watch` | Every watched namespace |
| `""` | `secrets` | `get`, `list`, `watch` | Every watched namespace where Secrets are watched (`watchSecretNamespace`, which can only narrow the watched set) |
| `""` | `events` | `create`, `patch`, `list` | Every watched namespace |
| `discovery.k8s.io` | `endpointslices` | `get`, `list`, `watch` | Every watched namespace |
| `networking.k8s.io` | `ingresses`; `ingresses/status` | `get`, `list`, `watch`; `update` | Every watched namespace; `ingresses/status` if `reportIngressStatus.enable` |
| `k8s.nginx.org` | `virtualservers`, `virtualserverroutes`, `transportservers`, `policies`, `globalconfigurations`; their `/status` subresources (GlobalConfiguration has none) | `get`, `list`, `watch`; `update` on status | Every watched namespace, if custom resources are enabled |
| `appprotect.f5.com`, `appprotectdos.f5.com`, `cert-manager.io`, ExternalDNS's configured group (`externaldns.nginx.org/v1` or `externaldns.k8s.io/v1alpha1`) | As in `clusterrole.yaml` | As in `clusterrole.yaml` | Every watched namespace, if the feature is enabled (cert-manager and ExternalDNS also need custom resources) |
| `cis.f5.com` | `ingresslinks` | `get`, `list`, `watch` | Release namespace, if IngressLink is set |
| `""` | `secrets` | `get` | Release namespace, always (license, management, default-server and wildcard Secrets) |
| `""` | `services` | `create`, `update`, `patch`, `delete` | Release namespace |
| `""` | `pods` | `update` | Release namespace |
| `apps` | `replicasets`, `daemonsets`, `statefulsets` | `get` | Release namespace |
| `coordination.k8s.io` | `leases` | `get`, `update` on the lock; `create` | Release namespace |

The controller only reads NIC's own resources and updates their status. For
cert-manager Certificates and ExternalDNS DNSEndpoints, which the controller
creates itself, the Role keeps the write verbs from `clusterrole.yaml`.

### Platform RBAC

**Tenant reader ClusterRole**, rendered by the `platform` release and bound to
`<tenantNamespace>/<serviceAccount.name>`:

| API group | Resources | Verbs | Used by |
| --- | --- | --- | --- |
| `networking.k8s.io` | `ingressclasses` | `get`, `list` | `strict` validation, telemetry |
| `""` | `namespaces`, `resourceNames: [kube-system]` | `get` | Cluster ID for license reporting, Agent v3, telemetry |
| `""` | `nodes` | `list` | Topology-aware routing, license node count, telemetry |

**Aggregate-to-admin manifest.** `deployments/rbac/nic-tenant-aggregate.yaml`
holds one ClusterRole, `nginx-ingress-tenant-aggregate`, labelled
`rbac.authorization.k8s.io/aggregate-to-admin: "true"`. It contains every rule
the tenant Role can contain, for every feature, plus `create`, `update`,
`patch`, `delete` and `deletecollection` on NIC's CRDs and the feature CRDs.
Namespace admins then hold the tenant Role's permissions, so they can create
it, and can manage VirtualServers, Policies and the other NIC resources.

The manifest is static and unconditional, like `deploy/crds.yaml`, so it
belongs to no Helm release and is shared by every tenant. It is written by
hand, and a Helm unit test checks that it still covers every rule the tenant
Role can render, for every feature combination. Rules that the tenant
Role limits with `resourceNames`, such as the leader-election Lease, are
written without `resourceNames` in the aggregate, so they cover every
release's lock name. The aggregate also grants `list`, `patch` and `delete` on
Leases, because Helm creates and owns the tenant release's Lease and the
built-in `admin` role doesn't cover Leases. Rules for resources whose CRDs
aren't installed are harmless.

### Startup Behaviour

- **IngressClass:** controlled by `-ingress-class-validation`, as in
  [CLI Flags](#cli-flags).
- **CRD check:** after App Protect setup, NIC uses API discovery to check the
  group, version and resource that each enabled informer uses. It runs after
  App Protect setup so that the App Protect CRDs are checked at the version NIC
  watches (`v1` with PLM, `v1beta1` otherwise). A missing CRD is logged as an
  error that names it and where it comes from, for example
  `CRD virtualservers.k8s.nginx.org is not installed (version v1 is required); the platform admin must apply deploy/crds.yaml`.
  If discovery itself fails for a group, NIC logs a warning and skips that
  group. The check logs in every mode and doesn't change whether NIC starts.
- **Forbidden errors:** the direct startup reads in
  [What NIC Reads Today](#what-nic-reads-today) (IngressClass, own Pod,
  startup ConfigMaps, startup Secrets, `kube-system`, Nodes) keep their
  current behaviour. When one fails with "forbidden", the message names the
  missing permission and namespace, for example
  `missing permission: get configmaps "nic-nginx-ingress" in namespace team-a; grant it to the NIC ServiceAccount in a Role or ClusterRole`.
  The original error is wrapped, so it is still a "forbidden" error.
- **Watch errors:** each informer created by `newNamespacedInformer()`, and the
  IngressLink informer, gets a watch error handler, set in its `add*Handler()`
  before the informer starts. On a "forbidden" list or watch, NIC logs one
  error per resource and namespace, for example
  `missing permission: list and watch ingresses.networking.k8s.io in namespace team-a-apps; check the Role or ClusterRole bound to the NIC ServiceAccount`.
  Further failures for the same resource and namespace are suppressed until a
  list completes, even if its resource version is unchanged. Other errors go
  to client-go's default handler.

  These informers use list/watch wrappers in every install mode, including
  `full`, to detect list completion. For a paginated list, completion means
  receiving the final page. When client-go uses WatchList (enabled by default
  in v0.37.2), NIC detects completion from the initial-events-end bookmark.
  One additional goroutine per WatchList stream forwards every event to the
  reflector for the lifetime of that stream, including events after the
  bookmark. Ordinary watches are passed through directly.

  The following informers keep client-go's default logging:
  - The `-nginx-configmaps`, `-mgmt-configmap` and `-global-configuration`
    informers: they are built with `cache.NewInformerWithOptions`, which has no
    watch error handler option, and the ConfigMaps are already read once at
    startup with the message above.
  - The ExternalDNS and cert-manager controllers' per-namespace informers
    (`internal/externaldns`'s VirtualServer and DNSEndpoint informers,
    `internal/certmanager`'s VirtualServer and Certificate informers): each
    controller builds its own informer factories in its own package, so
    sharing the watch error tracker would mean moving it out of `internal/k8s`
    into a package both sides can import. Out of scope here; a possible
    follow-up.
  - The PLM credentials Secret informer (`internal/k8s/controller.go`): it is
    built directly with `informers.NewSharedInformerFactoryWithOptions`
    instead of through `newNamespacedInformer()`.
  - The Namespace watcher for `-watch-namespace-label`
    (`internal/k8s/namespace.go`): it is cluster-scoped, and that flag isn't
    available in tenant mode.

Failures during `helm install`, such as a forbidden Role create, happen before
NIC runs. `NOTES.txt` for platform and tenant releases explains when to pass
`--skip-crds` and lists the platform prerequisites.

### Rendered Examples

Objects rendered for the examples above:

```text
# installMode: platform, tenantNamespace: team-a
# (release: nic-team-a-platform, fullname: nic-team-a-platform-nginx-ingress)
IngressClass        team-a
ClusterRole         nic-team-a-platform-nginx-ingress-tenant-reader
ClusterRoleBinding  nic-team-a-platform-nginx-ingress-tenant-reader  -> team-a/nic

# installMode: tenant, watchNamespace: team-a,team-a-apps
# (release: nic, fullname: nic-nginx-ingress)
ServiceAccount      team-a/nic
Role                team-a/nic-nginx-ingress
RoleBinding         team-a/nic-nginx-ingress
Role                team-a-apps/nic-nginx-ingress
RoleBinding         team-a-apps/nic-nginx-ingress
ConfigMap           team-a/nic-nginx-ingress
ConfigMap           team-a/nic-nginx-ingress-leader-election
Lease               team-a/nic-nginx-ingress-leader-election
Deployment          team-a/nic-nginx-ingress-controller
Service             team-a/nic-nginx-ingress-controller
```

Controller arguments in tenant mode:

```text
-ingress-class=team-a
-watch-namespace=team-a,team-a-apps
-nginx-configmaps=$(POD_NAMESPACE)/nic-nginx-ingress
```

`-ingress-class-validation` is rendered only when it isn't `strict`.

## Comparison with the Full Install

| | `full` | `platform` + `tenant` |
| --- | --- | --- |
| Installer rights | Cluster admin | Platform: cluster admin. Tenant: admin of every watched namespace. |
| Watch scope | All namespaces by default | Listed namespaces, plus the release namespace |
| Label-based namespace watch | Supported | Not supported |
| Controller RBAC | One ClusterRole | One Role per watched namespace, plus a read-only ClusterRole |
| CRDs | Helm `crds/` | Applied once by the platform admin; pass `--skip-crds` when creating either release |
| Several controllers in one cluster | Possible, with manual RBAC | One platform release per tenant |

## Interactions with Other Features

| Feature | Interaction | Guidance |
| --- | --- | --- |
| VirtualServer, VSR, TS and Policy without `ingressClassName` | Every NIC that watches the namespace accepts them | Give each tenant its own namespaces and its own IngressClass name, or set `ingressClassName` |
| Cross-namespace references (VSR, Policy, Secret) | Resolved only in watched namespaces | Add the namespace to `watchNamespace`. For Secrets, it must also be in `watchSecretNamespace` when that is set. |
| GlobalConfiguration | Read from its namespace | Keep it in a watched namespace |
| App Protect, cert-manager, ExternalDNS, IngressLink | Their CRDs are platform prerequisites | See [Platform Prerequisites](#platform-prerequisites) |
| Startup Secret flags (`-default-server-tls-secret`, `-wildcard-tls-secret`, PLM Secrets) | Read in the namespace the flag points to | Keep them in the release namespace or a Secret-watched namespace. PLM credentials need a Secret-watched namespace, because they're read through an informer. |
| `prometheus.serviceMonitor.create` | Creates a `monitoring.coreos.com/v1` ServiceMonitor | The installer needs those rights in `admin`. That's a platform prerequisite if the Prometheus Operator doesn't aggregate them. |
| Telemetry, license reporting, Agent v3, topology-aware routing | Need cluster-scoped reads. Without them, telemetry and the license report have empty fields, zone routing is off, and Agent v3 exits if it cannot read `kube-system`. Telemetry Service counts are 0 in tenant mode, because tenants can't list Services cluster-wide. | Keep `platform.tenantReader.create: true`. Agent v3 requires this reader or an equivalent grant to get the `kube-system` Namespace. |

## Security Model

- **No new privileges in `full` mode.** Its output is unchanged.
- **Tenants get less, not more.** In tenant mode, the controller has no
  cluster-wide Secret, Service or Ingress access. It gains only the reader
  ClusterRole.
- **Reader exposure.** `nodes list` reveals node names, labels, addresses and
  capacity. `ingressclasses list` reveals class names. `kube-system` `get`
  reveals the namespace's UID and labels. Platforms that don't accept this can
  set `platform.tenantReader.create: false`, with the existing behaviour above.
- **Aggregation scope.** The aggregate manifest is merged into `admin` in every
  namespace, so every namespace admin in the cluster gains read, status update
  and authoring rights on NIC's CRDs and the feature CRDs in their own
  namespaces. Users with only the `edit` role don't. Platforms that want a
  narrower grant can bind their own role instead of applying the manifest.
- **The platform release stays out of reach.** Install it outside the tenant
  namespace, so a tenant can't delete the Helm release Secret that owns its
  prerequisites.
- **IngressClass in `skip` mode.** A tenant can name any class, but still sees
  only its watched namespaces. Tenants that watch separate namespaces can't
  take over each other's traffic.

## Observability

- **CRD check:** one error log per missing CRD, naming the CRD and its source.
- **Startup errors:** "forbidden" errors name the missing permission and
  namespace.
- **Watch errors:** one error log per resource and namespace when an informer's
  list or watch is forbidden.
- **`skip` mode:** one warning log at startup.
- **`NOTES.txt`:** prerequisites and next steps for each install mode.

## Compatibility and Upgrade

`installMode: full` renders the same output as today, and
`-ingress-class-validation` defaults to `strict`, so existing installs don't
change.

**Migrating from `full`:** uninstall the `full` release first. Helm refuses to
create resources that another release owns (`invalid ownership metadata` on the
IngressClass), so an in-place switch isn't possible. Then apply the platform
prerequisites, install the platform release, and install the tenant release.
Expect brief downtime.

**Upgrading:** Helm doesn't upgrade CRDs in `crds/`. Upgrade in this order:
CRDs and the aggregate manifest, then platform releases, then tenant releases.
A newer tenant Role can contain rules that an older aggregate manifest
doesn't, and its `helm upgrade` then fails with a forbidden error. Keep
`--skip-crds` in automation that uses `helm upgrade --install` so it also works
when the release doesn't exist yet.

### Helm Operator Compatibility

The Helm operator continues to sync the main `nginx-ingress` chart and
supports `full` mode only. Its chart sync removes the chart's ClusterRole,
Role and RoleBinding templates and changes the remaining ClusterRoleBinding
to reference the operator-provided `nginx-ingress-operator-nginx-ingress-admin`
ClusterRole. This RBAC model stays in place. Use direct Helm installs for the
platform and tenant phases.

The operator release that bundles this chart will pin `installMode: full`
in [`watches.yaml`](https://github.com/nginx/nginx-ingress-helm-operator/blob/main/watches.yaml)
using `overrideValues`. The `NginxIngress` CRD will allow `spec.installMode` to
be omitted or set to `full` and reject `tenant` and `platform`. This preserves
existing resources that omit the value and gives users a validation error
instead of silently converting their request into a `full` install.

Update the operator's
[`sync-chart.yml`](https://github.com/nginx/nginx-ingress-helm-operator/blob/main/.github/workflows/sync-chart.yml)
to rewrite `roleRef.name` in `clusterrolebinding.yaml` without relying on a
line number. The new `full` mode guard shifts that field off line 14, so the
existing substitution succeeds without changing the binding. Sync will
render the chart with RBAC enabled and fail unless the binding references
`nginx-ingress-operator-nginx-ingress-admin`.

## Delivery Plan

| Order | Pull request | Contents |
| --- | --- | --- |
| 1 | IngressClass validation (#10783) | `-ingress-class-validation` flag, error-returning refactor of `mustValidateIngressClass()`, chart value `controller.ingressClass.validation`, unit and Helm tests |
| 2 | Startup errors | CRD discovery check that logs missing CRDs, clearer "forbidden" messages on startup reads (including `internal/common_cluster_info`), watch error handler on namespaced informers and the IngressLink informer, unit tests |
| 3 | Install modes | `installMode`, tenant and platform templates, chart validation, `NOTES.txt`, schema, `make update-rbac-manifests` and the generated `deployments/rbac/tenant-role.yaml` and `platform-tenant-reader.yaml`, hand-written `nic-tenant-aggregate.yaml`, Helm tests, `examples/shared-examples/multi-tenant/` |
| 4 | Integration tests | Tenant install fixtures in `tests/suite/`, Helm in the test image, marker `tenant_install`, one OSS smoke entry, the scenarios in [Integration Tests](#integration-tests) |

Once pull request 1 merges, #10783 is resolved. Pull request 2 adds read-only
API discovery and log output, and doesn't change whether NIC starts. Pull
request 3 depends on pull requests 1 and 2. Until it merges, tenant installs
need manual RBAC. Pull request 4 depends on pull request 3 and adds no
production code.

The Helm operator changes go in a companion PR in
`nginx/nginx-ingress-helm-operator`. Land the sync fix on the operator's `main`
branch before the first sync of a chart with the new guard: NIC's release
workflow dispatches `sync-chart.yml` from `main`. Ship the `full` override and
CRD validation with the operator release that bundles the new chart.

### Requirements Traceability

| Requirement | Addressed by |
| --- | --- |
| #10640: tenant mode renders only namespace-scoped resources | `installMode: tenant` in the `nginx-ingress` chart |
| #10640: platform mode renders cluster-scoped prerequisites | `installMode: platform`, [Platform Prerequisites](#platform-prerequisites) |
| #10640: tenant mode does not attempt to create IngressClass, ClusterRole, ClusterRoleBinding, CRD or webhook resources unless explicitly enabled | [Install Modes](#install-modes): the tenant templates render no cluster-scoped resources. The supported install also requires `--skip-crds`; `installMode: tenant` alone does not suppress Helm's CRD writes. |
| #10640: Role and RoleBinding for namespaced permissions | [Tenant RBAC](#tenant-rbac) |
| #10640: watch a specific namespace | Existing `-watch-namespace`, [Helm Values](#helm-values) |
| #10640: tenant references a platform-provisioned IngressClass | `controller.ingressClass.name`, [Platform RBAC](#platform-rbac) |
| #10640: clear errors when prerequisites are missing | [Startup Behaviour](#startup-behaviour) |
| #10640: several teams deploy independent installs | One platform release per tenant, [Integration Tests](#integration-tests) |
| #10640: Helm values and manifests for the platform-admin and tenant phases | [Helm Values](#helm-values), and static manifests in `deployments/rbac/` ([Platform Prerequisites](#platform-prerequisites)) |
| #10640: platform and tenant documentation and examples | Pull request 3 examples; user docs in `nginx/documentation` |
| #10640: ownership conflicts | [Compatibility and Upgrade](#compatibility-and-upgrade) |
| #10783: operate without IngressClass access | `-ingress-class-validation=skip` |

## Verification

- Unit tests in `cmd/nginx-ingress` with a fake clientset:
  - `strict`: forbidden, missing and wrong-controller IngressClass return an
    error; a valid one doesn't;
  - `skip`: no IngressClass API call;
  - CRD check: a missing CRD for each enabled feature is logged with its
    source, App Protect CRDs are checked at the PLM-dependent version, and a
    discovery failure logs a warning without a missing-CRD error;
  - a "forbidden" startup read names the permission and namespace, and still
    satisfies `IsForbidden`; other errors are unchanged.
- Unit tests in `internal/common_cluster_info`: a forbidden `kube-system` get
  or Node list names the permission.
- Unit tests in `internal/k8s`: a forbidden list on an informer logs one named
  error per resource and namespace, is logged again only after a successful
  list, and other errors reach client-go's default handler. One test runs a
  real namespaced informer against a fake clientset that forbids listing
  Ingresses.
- Helm unit tests:
  - `full` output is unchanged (existing snapshots don't change);
  - `tenant` with one and several watched namespaces; the release namespace is
    always watched and never duplicated;
  - `tenant` with an empty `watchNamespace` renders
    `-watch-namespace=<release namespace>`, never an empty value;
  - `tenant` with `watchNamespace: "team-a,,team-b, "` renders each namespace
    once, with no empty entry;
  - `tenant` with a `watchSecretNamespace` entry outside `watchNamespace` and
    the release namespace fails;
  - `tenant` rendered templates contain no cluster-scoped kind;
  - `platform` renders only the IngressClass and the reader role and binding,
    and only the reader with `controller.ingressClass.create: false`;
  - each `fail` rule;
  - each tenant Role is a subset of the `full` ClusterRole and Role together,
    for the same settings (the named Lease rules come from today's
    `controller-role.yaml`);
  - the two generated manifests in `deployments/rbac/` match a fresh render,
    and `nic-tenant-aggregate.yaml` covers every tenant Role rule; an unscoped
    rule covers a `resourceNames`-scoped one.
- Helm operator: verify sync against charts with and without the mode guard,
  regenerate and validate the operator bundle, and verify that an existing
  `NginxIngress` without `installMode` continues to reconcile. An explicit
  `full` also reconciles; the API rejects `tenant` and `platform`.
- Gates: `make test`, `make lint`, and `make test-update-snaps` with snapshot
  changes only for the new cases.

### Integration Tests

Pull request 4 runs these in kind, in a new OSS smoke entry with the marker
`tenant_install`. Tenant installs run as a namespace admin through
impersonation (`helm --kube-as-user`), bound to the built-in `admin` role in
the tenant's namespaces; platform steps run as cluster admin.

- two tenants with their own IngressClasses each serve only their own
  namespaces;
- a namespace admin installs `nginx-ingress` with `installMode: tenant` and
  `--skip-crds`. Omitting `--skip-crds` fails with a forbidden CRD error even
  when the CRDs already exist;
- with `--skip-crds` set, an install that watches a namespace where the
  installer isn't admin fails on namespaced RBAC;
- a namespace admin upgrades the tenant release and verifies the ConfigMap
  update, then uninstalls it. The tenant Service is removed, and the platform
  IngressClass and reader binding remain.

The other cases (the reader role removed with `validation: skip`, a missing
CRD, a missing namespace Role) are covered by the unit tests from pull
requests 1 and 2.
