---
applyTo: "website/**"
---

# website/ is read-only

`website/` is a copy of the NGINX Ingress Controller docs published at <https://docs.f5.com/nginx-ingress-controller/>. Only the docs sync bot and maintainers change it, with the unchanged output of `make website-sync`.

- Do not create, edit, rename, delete or reformat any file here, not even to fix a typo or a link. Read the files as a reference only.
- In code review, expect changes here only in sync pull requests, which change nothing but `website/`: from `nic-create-pr[bot]` on the `docs/website-sync` branch, or from a maintainer who ran `make website-sync`. Flag any other change to `website/` as Blocking, including `website/` changes mixed with other changes, and ask the author to revert it. CI checks the author and the manifest. Do not review the copied docs in a sync pull request.
- For anything else, load the `nic-website` skill.
