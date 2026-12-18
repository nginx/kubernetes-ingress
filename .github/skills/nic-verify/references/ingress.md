# Ingress and Annotations

## Covers

Ingress resources handled through the `nginx` IngressClass, `nginx.org/*` and `nginx.com/*` annotations, mergeable Ingresses (one master and its minions), and snippet annotations.

## Setup

- The default install from the skill is enough. Snippet annotations need `--set controller.enableSnippets=true`.
- Examples under `examples/ingress-resources/`: `complete-example`, `mergeable-ingress-types`, `custom-annotations`, and one directory per feature, such as `rewrites` or `rate-limit`.
- e2e: `tests/suite/test_annotations.py`, `tests/suite/test_ingress_*.py` and `tests/suite/test_*_ingress.py`, markers `ingresses` and `annotations`.

## Checks

- An Ingress has no `status.state`. Read its events with `kubectl describe ingress <name>`: `AddedOrUpdated`, `AddedOrUpdatedWithWarning` or `Rejected`.
- The file is `/etc/nginx/conf.d/<namespace>-<name>.conf`. A mergeable Ingress renders into one file named after the master.
- Check the directive the annotation produces in that file. An `AddedOrUpdated` event alone doesn't prove the annotation took effect.
- For the rejection row, use a value the annotation's validator in `internal/k8s/validation.go` refuses. The `Rejected` event names the annotation and the reason.

## Gotchas

- NIC ignores unknown annotations without a warning, so a misspelled annotation looks like success. Only the rendered config tells you.
- With snippets disabled, an Ingress that sets a snippet annotation is rejected with `snippet specified but snippets feature is not enabled`.
- Annotations in `masterDenylist` are dropped from a master, and those in `minionDenylist` from a minion (`internal/configs/annotations.go`). Set them on the other half of the pair.
- `nginx.org/policies` doesn't take WAF or native OIDC policies; they go in `nginx.com/policies`. The wrong annotation gives a warning such as `WAF policy <namespace>/<name> is not supported in annotation nginx.org/policies; use nginx.com/policies`.
- Annotations override global ConfigMap keys for their own Ingress only.
