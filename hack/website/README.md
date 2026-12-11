# Docs website

`website/` is a read-only copy of the NGINX Ingress Controller docs published at
<https://docs.f5.com/nginx-ingress-controller/>, which stays the source of truth. This directory holds the tooling that
copies, guards and renders it.

## What the mirror holds

- The upstream Hugo source of every published NGINX Ingress Controller page, at the upstream paths
  (`website/content/nic/**`), plus the includes, images and version shortcodes those pages use. The LTS section is
  left out because LTS only ships with NGINX Plus, and so is installation with manifests, to keep the install docs on
  Helm. Links to pages that are left out go to docs.f5.com.
- The files are copied byte for byte. The only change is the `**[available in Enterprise only]**` label, added where the
  docs say that a feature needs NGINX Plus. The mirror tool refuses to write a file unless removing the labels gives
  back the upstream bytes.
- `website/mirror.json` holds the SHA-256 of every file. It names the published docs only: never commits or pull
  requests of the docs repository, which is internal.
- The site shows nothing but the synced docs: no banner and no text of its own, apart from the label and a link to
  the same page on docs.f5.com.

## Enterprise label rules

`mirror.yaml` decides where the label goes. Every entry quotes the docs wording it relies on.

| Entry | Labels |
| --- | --- |
| `pages` | A whole page, once at the top |
| `headings` | A section of one page. The label goes on its own line under the heading and covers the whole section |
| `rows` | A table row of one page whose first cell matches, after that cell |
| `rules` | Wording such as "Supported in NGINX Plus only" on every page, or on one page with `page`. In tables, a cell that matches as a whole labels its row |

The sync fails when an `exclude`, `pages` entry or rule for one page no longer matches anything, for example because
a page moved or its wording changed. An entry that names several headings or rows sets `count`, and the sync also
fails when it labels a different number of places. Update or remove the entry, so that a left-out page never comes back
and no label silently disappears.

## How it is kept read-only

| Layer | What it does |
| --- | --- |
| `Docs website` job in `.github/workflows/ci.yml` | Part of `Final CI Results`. Fails any pull request that changes `website/` unless `nic-create-pr[bot]` opened it from the `docs/website-sync` branch or its author has write access to this repository, then runs `make website-verify` |
| `website-read-only` pre-commit hook | Refuses local commits that stage changes to `website/`, unless the staged `website/` matches `website/mirror.json` as it does right after `make website-sync` |
| `.pre-commit-config.yaml`, `.markdownlint-cli2.yaml` | Keep formatters and linters away from `website/` |
| `.gitattributes` | No line-ending conversion, and collapsed diffs in pull requests |
| Agent instructions | `AGENTS.md`/`CLAUDE.md`, the `nic-website` skill and `.github/instructions/website.instructions.md` |

## Files

| Path | Purpose |
| --- | --- |
| `mirror.yaml` | What to copy, what to leave out, and the Enterprise label rules. Every rule quotes the docs wording it relies on |
| `mirror/` | Go tool that copies, labels and verifies the mirror |
| `sync.sh` | Sparse, shallow clone of the docs repository, then the mirror tool |
| `check-read-only.sh` | The read-only check used by CI and the pre-commit hook, with tests in `check-read-only_test.sh` |
| `hugo.toml`, `layouts/`, `assets/`, `static/` | Hugo site in the style of nginx.org: one small stylesheet, no JavaScript, no text of its own. Local templates replace the docs theme shortcodes, so the copied files need no changes |

## Commands

| Command | Purpose |
| --- | --- |
| `make website-serve` | Preview the site on <http://localhost:1313/kubernetes-ingress/>. Set `WEBSITE_PORT` to use another port. A new preview replaces one that an interrupted run left running on the same port |
| `make website-build` | Build the site into `hack/website/public` |
| `make website-verify` | Check that `website/` matches `website/mirror.json` |
| `go test ./hack/website/...` | Test the mirror tool |
| `make website-sync` | Regenerate `website/`. Needs `DOCS_REPOSITORY=<owner/name>` and read access with `gh`, or `WEBSITE_UPSTREAM=<checkout>`. Only the sync bot and maintainers commit the result |

The Hugo targets run the pinned `ghcr.io/gohugoio/hugo` image. Set `HUGO=hugo` to use a local Hugo instead.

## Syncing by hand

Maintainers, meaning anyone with write access to this repository, can sync without the bot, for example before the
bot can read the docs repository:

1. Create a branch such as `docs/website-sync-<date>` from `main`. Don't use `docs/website-sync`: the bot
   force-pushes it.
2. Run `make website-sync DOCS_REPOSITORY=<owner/name>`, or `make website-sync WEBSITE_UPSTREAM=<checkout>` with a
   checkout of the `main` branch of the docs repository.
3. Commit `website/` as it is, and nothing else. The pre-commit hook accepts it because it matches
   `website/mirror.json`, and CI accepts the pull request because its author has write access.
4. If the bot has a sync pull request open, close it. Its next sync opens a new one when the docs change.

## Rollout

1. Merge the tooling without `website/`. CI passes because there is no mirror to check yet.
2. Add `website/` with a [sync by hand](#syncing-by-hand).
3. To let the bot keep it up to date, set the `DOCS_REPOSITORY` repository variable, and add the
   `nginx-bot-docs-read-app` GitHub App (client ID and private key) to the common vault, installed with read access to
   the docs repository. `website-sync.yml` then opens or updates the `docs/website-sync` pull request on every weekday.
   Until then, maintainers sync by hand.
4. To publish the site, set the Pages source to GitHub Actions and the `WEBSITE_PUBLISH` repository variable to `true`.
   `website-publish.yml` then deploys every change to `website/` or `hack/website/` on `main`.
