---
name: nic-website
description: 'The read-only docs mirror in website/ and the tooling in hack/website/ that syncs, checks and renders it. Use for any task that mentions the NIC docs, docs.f5.com or the docs website, touches website/ or hack/website/, or would otherwise update documentation.'
---

# NIC Docs Website

`website/` is a copy of the NGINX Ingress Controller docs published at <https://docs.f5.com/nginx-ingress-controller/>, which is the source of truth. It holds the upstream Hugo source at the upstream paths: the pages in `website/content/nic/`, and the includes, images and version shortcodes that those pages use. The only change to the copied files is the `**[available in Enterprise only]**` label, which the mirror adds where the docs say that a feature needs NGINX Plus. NGINX Ingress Controller LTS only ships with NGINX Plus, so its section is left out, and so is installation with manifests, to keep the install docs on Helm. The rendered site shows nothing but the synced docs.

## Rules for agents

- Never create, edit, rename, delete, reformat or stage files under `website/`. That includes typo fixes, broken links, version bumps and formatter runs. Every sync overwrites the directory, `make website-verify` fails, and CI rejects the pull request.
- Never run `make website-sync` or `hack/website/sync.sh` as part of a change, and never commit their output. Only the docs sync bot (`website-sync.yml`) and maintainers do that, by hand, following "Syncing by hand" in `hack/website/README.md`.
- Read `website/content/nic/` freely as the reference for user-facing behavior. Version shortcodes such as `{{< nic-version >}}` resolve from `website/layouts/shortcodes/`.
- The docs team owns the content at docs.f5.com. When a change needs a docs update, say so in the pull request description instead of editing docs here.
- The docs repository behind docs.f5.com is internal. Never link or mention its commits or pull requests in this repository, in pull requests or in commit messages. Link pages on docs.f5.com instead.
- If a user asks to change `website/`, explain that it is read-only and offer the options above.

## Layout

| Path | Purpose |
| --- | --- |
| `website/content/nic/` | Docs pages |
| `website/content/includes/` | Shared snippets that the pages include |
| `website/layouts/shortcodes/` | Upstream version shortcodes, such as `nic-version.html` |
| `website/static/nic/` | Images |
| `website/mirror.json` | SHA-256 of every file, checked by `make website-verify` |
| `hack/website/mirror.yaml` | What to copy, what to leave out (LTS, installation with manifests), and where the Enterprise label goes |
| `hack/website/mirror/` | Go tool that copies, labels and verifies the mirror |
| `hack/website/sync.sh` | Sparse, shallow clone of the docs repository, then the mirror tool |
| `hack/website/check-read-only.sh` | Pre-commit hook and CI check that reject changes to `website/` other than unchanged sync output from the bot or a maintainer |
| `hack/website/hugo.toml`, `layouts/`, `assets/`, `static/` | Hugo site in the style of nginx.org that renders `website/`, with local templates for the docs theme shortcodes |

## Changing the tooling

Changes under `hack/website/` are normal code changes. `website/` stays untouched and picks them up at the next sync.

- **Enterprise label**: edit `hack/website/mirror.yaml`: `pages` for whole pages, `headings` for sections, `rows` for table rows, and `rules` for wording, optionally limited to one `page`. Every entry needs a comment that quotes the docs wording it relies on, and an entry that names several headings or rows needs a `count`. Never mark a feature as Enterprise only because the controller code treats it that way; report the gap to the docs team instead. Add a case to `TestMarkPage` in `hack/website/mirror/mirror_test.go`.
- **Docs changed**: the sync fails when an `exclude`, `pages` entry or rule for one page matches nothing, or labels a different number of places than its `count`. Find the new path or wording in the docs and update the entry, or remove it.
- **New upstream shortcode**: the sync fails with `shortcode "x" is neither in layouts/shortcodes upstream nor in the mirror site`. Add `hack/website/layouts/_shortcodes/x.html`.
- **Rendering**: edit `hack/website/layouts/` or `hack/website/assets/style.css`. Keep the nginx.org look: one small stylesheet, no JavaScript, no web fonts. All text on the site must come from the synced docs: add no banners, notes or text of your own.
- **Copied content**: the mirror tool fails unless removing the labels gives back the upstream bytes, so it can never rewrite the docs.

## Commands

| Command | Purpose |
| --- | --- |
| `make website-verify` | Check that `website/` matches `website/mirror.json` |
| `make website-build` | Build the site into `hack/website/public` with the pinned Hugo image |
| `make website-serve` | Preview the site on <http://localhost:1313/kubernetes-ingress/>. `WEBSITE_PORT` changes the port |
| `go test ./hack/website/...` | Test the mirror tool |
| `hack/website/check-read-only_test.sh` | Test the read-only check |
| `make website-sync` | Docs sync bot and maintainers only, never agents. Needs `DOCS_REPOSITORY` and read access to the docs repository, or a checkout of it in `WEBSITE_UPSTREAM` |

## CI

- The `Docs website` job in `ci.yml` is part of `Final CI Results`. It rejects pull requests that change `website/` unless `nic-create-pr[bot]` opened them from the `docs/website-sync` branch (or an `embargo/work-sync-` branch in the internal repository) or their author has write access to the repository, then verifies the manifest, tests the tooling and builds the site. The manifest check fails hand edits whoever makes them.
- `website-sync.yml` runs on weekdays and opens or updates the `docs/website-sync` pull request.
- `website-publish.yml` publishes the site to GitHub Pages once the `WEBSITE_PUBLISH` repository variable is `true`.
- Pull requests that only touch `website/` or `hack/website/` count as `non_code_only`, so they skip image builds and e2e tests.
