package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const label = "**[L]**"

// testConfig loads mirror.yaml with a short label.
func testConfig(t *testing.T) *config {
	t.Helper()
	cfg, err := loadConfig("../mirror.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Enterprise.Label = label
	return cfg
}

func testMarker(t *testing.T, cfg *config) *marker {
	t.Helper()
	mk, err := newMarker(cfg.Enterprise)
	if err != nil {
		t.Fatal(err)
	}
	return mk
}

func TestMarkPage(t *testing.T) {
	t.Parallel()
	mk := testMarker(t, testConfig(t))
	const (
		annotations = "configuration/ingress-resources/advanced-configuration-with-annotations.md"
		configMap   = "configuration/global-configuration/configmap-resource.md"
		design      = "overview/design.md"
		policies    = "configuration/policy-resource/policy-reference.md"
		policyTypes = "configuration/policy-resource/policy-specification.md"
	)
	tests := []struct {
		name, src, in, want string
		enterprise          bool
	}{
		{name: "qualifier labels the row after its name", in: "|*key* | Does X. Supported in NGINX Plus only. | *1* |", want: "|*key* " + label + " | Does X. Supported in NGINX Plus only. | *1* |"},
		{name: "qualifier in an inline call-out", in: "|*key* | {{< call-out \"note\" >}}Supported in NGINX Plus only.{{< /call-out >}} | *1* |", want: "|*key* " + label + " | {{< call-out \"note\" >}}Supported in NGINX Plus only.{{< /call-out >}} | *1* |"},
		{name: "zone-sync style qualifier", in: "|*k*| Port. NGINX Plus & `zone-sync` Required. |", want: "|*k* " + label + "| Port. NGINX Plus & `zone-sync` Required. |"},
		{name: "sub-feature labels its sentence", in: "Name. For NGINX Plus only, ExternalName works.", want: "Name. " + label + " For NGINX Plus only, ExternalName works."},
		{name: "every parenthetical", in: "`$a` (NGINX Plus only) and `$b` (NGINX Plus only).", want: "`$a` (NGINX Plus only) " + label + " and `$b` (NGINX Plus only) " + label + "."},
		{name: "call-out on its own lines", in: "{{< call-out \"note\" >}}\nThis feature is only available with NGINX Plus.\n{{< /call-out >}}", want: "{{< call-out \"note\" >}}\n" + label + " This feature is only available with NGINX Plus.\n{{< /call-out >}}"},
		{name: "inline call-out keeps the label inside", in: `{{< call-out class="note" >}} This feature is only supported with NGINX Plus. {{< /call-out >}}`, want: `{{< call-out class="note" >}} ` + label + ` This feature is only supported with NGINX Plus. {{< /call-out >}}`},
		{name: "shortcode inside the sentence", in: `Only available with NGINX Plus, see [x]({{< ref "/nic/a.md#b. c" >}}).`, want: label + ` Only available with NGINX Plus, see [x]({{< ref "/nic/a.md#b. c" >}}).`},
		{name: "flag requirement", in: "Requires [-nginx-plus](#cmdoption-nginx-plus).", want: label + " Requires [-nginx-plus](#cmdoption-nginx-plus)."},
		{name: "heading gets its own line", in: "## Enable it (requires NGINX Plus)\n\nText", want: "## Enable it (requires NGINX Plus)\n" + label + "\n\n\nText"},
		{name: "row rule on its page", src: annotations, in: "| *nginx.com/jwt-key* | N/A | Secret. |", want: "| *nginx.com/jwt-key* " + label + " | N/A | Secret. |"},
		{name: "heading rule on its page", src: policies, in: "## OIDC\n\nText", want: "## OIDC\n" + label + "\n\n\nText"},
		{name: "heading rule matches whole headings", src: policies, in: "## OIDCNative\n\nText", want: "## OIDCNative\n\nText"},
		{
			name: "heading label covers its section", src: configMap,
			in:   "### Zone Sync\n\n|*zone-sync* | On. NGINX Plus Required. |\n\n#### TLS\n\nSupported in NGINX Plus only.\n\n### Logging\n\n|*k* | Supported in NGINX Plus only. |\n",
			want: "### Zone Sync\n" + label + "\n\n\n|*zone-sync* | On. NGINX Plus Required. |\n\n#### TLS\n\nSupported in NGINX Plus only.\n\n### Logging\n\n|*k* " + label + " | Supported in NGINX Plus only. |\n",
		},
		{name: "rule for a single page", src: design, in: "- *NGINX Plus*. When it uses NGINX Plus, it skips reloads.", want: "- " + label + " *NGINX Plus*. When it uses NGINX Plus, it skips reloads."},
		{name: "rule for a single page on other pages", src: "other.md", in: "- *NGINX Plus*. When it uses NGINX Plus, it skips reloads.", want: "- *NGINX Plus*. When it uses NGINX Plus, it skips reloads."},
		{name: "step for NGINX Plus", in: "Install it. If you're using [NGINX Plus](/p), create a Secret.", want: "Install it. " + label + " If you're using [NGINX Plus](/p), create a Secret."},
		{name: "steps must start a sentence", in: "- `nginx-plus.tmpl` if using NGINX Plus", want: "- `nginx-plus.tmpl` if using NGINX Plus"},
		{name: "policy table row", src: policyTypes, in: "| [`waf`]({{< ref \"/nic/a.md#waf\" >}}) | WAF. | Yes |", want: "| [`waf`]({{< ref \"/nic/a.md#waf\" >}}) " + label + " | WAF. | Yes |"},
		{name: "row rule on other pages", src: "other.md", in: "| *nginx.com/jwt-key* | N/A | Secret. |", want: "| *nginx.com/jwt-key* | N/A | Secret. |"},
		{name: "Plus behavior is not Plus only", in: "For NGINX Plus, shared memory zones are required and cannot be disabled.", want: "For NGINX Plus, shared memory zones are required and cannot be disabled."},
		{name: "both editions", in: "The policy works with both NGINX and NGINX Plus.", want: "The policy works with both NGINX and NGINX Plus."},
		{name: "code blocks are never labeled", in: "```text\nSupported in NGINX Plus only.\n```\n", want: "```text\nSupported in NGINX Plus only.\n```\n"},
		{name: "already labeled", in: label + " Supported in NGINX Plus only.", want: label + " Supported in NGINX Plus only."},
		{name: "enterprise page", in: "\n- First item\n", want: "\n" + label + "\n\n- First item\n", enterprise: true},
		{name: "enterprise section page without text", in: "", want: label + "\n\n", enterprise: true},
		{name: "enterprise page with a blank body", in: " ", want: label + "\n\n ", enterprise: true},
	}
	for _, tc := range tests {
		got := mk.markPage(tc.src, tc.in, tc.enterprise)
		if got != tc.want {
			t.Errorf("%s:\ngot:  %q\nwant: %q", tc.name, got, tc.want)
		}
		if mk.strip(got) != mk.strip(tc.in) {
			t.Errorf("%s: strip does not restore the original:\n%q", tc.name, mk.strip(got))
		}
	}
}

// writeTree creates files below a temporary directory and opens it as a root.
func writeTree(t *testing.T, files map[string]string) (string, *os.Root) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return dir, root
}

// collectFixture runs collect on files with cfg, or with mirror.yaml if cfg is nil.
func collectFixture(t *testing.T, cfg *config, files map[string]string) (*mirror, error) {
	t.Helper()
	if cfg == nil {
		cfg = testConfig(t)
	}
	dir, up := writeTree(t, files)
	m := &mirror{
		ctx: t.Context(), cfg: cfg, up: up, upDir: dir, marker: testMarker(t, cfg), files: map[string][]byte{},
		local: map[string]bool{"include": true, "img": true, "call-out": true, "ref": true},
	}
	return m, m.collect()
}

func TestCollect(t *testing.T) {
	t.Parallel()
	page := "---\ntitle: Page\n---\nv{{< nic-version >}} {{< include \"nic/steps.md\" >}}\n{{<img src=\"/nic/a.png\">}} {{<img src=\"/nic/gone.png\">}}\n"
	m, err := collectFixture(t, nil, map[string]string{
		"content/nic/page.md":                     page,
		"content/nic/overview/nginx-plus.md":      "---\ntitle: Plus\n---\nAll about Plus.\n",
		"content/nic/old.md":                      "---\nheadless: true\n---\nOld\n",
		"content/nic/draft.md":                    "---\ndraft: true\n---\nDraft\n",
		"content/nic/hidden/_index.md":            "---\ncascade:\n  build:\n    render: never\n---\n",
		"content/nic/hidden/page.md":              "---\ntitle: Hidden\n---\n",
		"content/includes/_index.md":              "---\nbuild:\n  render: never\n---\n",
		"content/includes/nic/steps.md":           "---\nf5-product: NIC\n---\nRun. {{< include \"/nic/nested\" >}}\n",
		"content/includes/nic/nested.md":          "Supported in NGINX Plus only.\n",
		"content/includes/nic/unused.md":          "Unused\n",
		"layouts/shortcodes/nic-version.html":     `{{- "5.8.2" -}}`,
		"layouts/shortcodes/unused-version.html":  `{{- "1" -}}`,
		"static/nic/a.png":                        "png",
		"static/nic/unused.png":                   "png",
		"content/nic/install/helm/plus.md":        "---\ntitle: Plus\n---\n",
		"content/nic/integrations/waf/_index.md":  "---\ntitle: WAF\n---\n",
		"content/nic/integrations/waf/install.md": "---\ntitle: WAF install\n---\n## Steps\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"content/includes/_index.md",
		"content/includes/nic/nested.md",
		"content/includes/nic/steps.md",
		// Hugo applies a cascade to descendants only, so the section page itself is published.
		"content/nic/hidden/_index.md",
		"content/nic/install/helm/plus.md",
		"content/nic/integrations/waf/_index.md",
		"content/nic/integrations/waf/install.md",
		"content/nic/overview/nginx-plus.md",
		"content/nic/page.md",
		"layouts/shortcodes/nic-version.html",
		"static/nic/a.png",
	}
	if got := sortedKeys(m.files); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("copied files:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got := string(m.files["content/nic/page.md"]); got != page {
		t.Errorf("page was changed:\n%s", got)
	}
	if got := string(m.files["content/includes/nic/nested.md"]); got != label+" Supported in NGINX Plus only.\n" {
		t.Errorf("include was not labeled: %q", got)
	}
	if got := string(m.files["content/nic/integrations/waf/install.md"]); got != "---\ntitle: WAF install\n---\n"+label+"\n\n## Steps\n" {
		t.Errorf("enterprise page was not labeled once at the top: %q", got)
	}
	if len(m.warnings) != 1 || !strings.Contains(m.warnings[0], "gone.png") {
		t.Errorf("warnings = %q, want one about gone.png", m.warnings)
	}
}

func TestCollectErrors(t *testing.T) {
	t.Parallel()
	pages := map[string]string{
		"unknown shortcode":         "---\ntitle: P\n---\n{{< tabs-v2 >}}",
		"missing include":           "---\ntitle: P\n---\n{{< include \"nic/missing.md\" >}}",
		"include outside includes":  "---\ntitle: P\n---\n{{< include \"../../../etc/passwd\" >}}",
		"unterminated front matter": "---\ntitle: P\n",
	}
	for name, page := range pages {
		if _, err := collectFixture(t, nil, map[string]string{"content/nic/page.md": page}); err == nil {
			t.Errorf("%s: collect succeeded, want an error", name)
		}
	}
}

func TestUnused(t *testing.T) {
	t.Parallel()
	cfg := &config{
		Upstream: upstreamConfig{Product: "nic", Site: "https://docs.example/", Exclude: []string{"old/**", "gone.md"}},
		Enterprise: enterpriseConfig{
			Label: label,
			Pages: []string{"plus.md", "moved.md"},
			Headings: []pageRuleConfig{
				{Page: "page.md", Match: "^## Plus$"},
				{Page: "page.md", Match: "^## Renamed$"},
				{Page: "page.md", Match: "^## (Extra|Moved)$", Count: 2},
			},
			Rules: []ruleConfig{
				{Placement: placeSentence, Match: "only here", Page: "other.md"},
				{Placement: placeUnit, Match: "matches no page"},
			},
		},
	}
	m, err := collectFixture(t, cfg, map[string]string{
		"content/nic/page.md":  "---\ntitle: Page\n---\n## Plus\n\nText.\n\n## Extra\n\nMore.\n",
		"content/nic/plus.md":  "---\ntitle: Plus\n---\nText.\n",
		"content/nic/old/a.md": "---\ntitle: Old\n---\nText.\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Rules for all pages may match nothing, the others name a page and must label it.
	want := []string{
		`upstream.exclude "gone.md": matches nothing`,
		`enterprise.pages "moved.md": matches nothing`,
		`enterprise.headings "^## (Extra|Moved)$" on page.md: labels 1, want 2`,
		`enterprise.headings "^## Renamed$" on page.md: labels nothing`,
		`enterprise.rules "only here" on other.md: labels nothing`,
	}
	if got := m.unused(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("unused:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestWriteAndVerifyMirror(t *testing.T) {
	t.Parallel()
	out := filepath.Join(t.TempDir(), "website")
	if err := verifyMirror(out, io.Discard); err != nil {
		t.Errorf("missing mirror: %v", err)
	}
	files := map[string][]byte{"content/a.md": []byte("a\n"), "static/b.png": []byte("b")}
	var err error
	if files[manifestName], err = encodeManifest("https://docs.example/", files, nil); err != nil {
		t.Fatal(err)
	}
	if err := writeMirror(out, files); err != nil {
		t.Fatal(err)
	}
	if err := verifyMirror(out, io.Discard); err != nil {
		t.Fatalf("fresh mirror: %v", err)
	}
	edits := []func() error{
		func() error { return os.WriteFile(filepath.Join(out, "content", "a.md"), []byte("edited\n"), 0o600) },
		func() error { return os.WriteFile(filepath.Join(out, "new.md"), []byte("x"), 0o600) },
		func() error { return os.Remove(filepath.Join(out, "static", "b.png")) },
	}
	for i, edit := range edits {
		if err := edit(); err != nil {
			t.Fatal(err)
		}
		err := verifyMirror(out, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "read-only mirror") {
			t.Errorf("edit %d: verifyMirror() = %v, want a read-only mirror error", i, err)
		}
	}

	unrelated, _ := writeTree(t, map[string]string{"keep.txt": "x"})
	if err := writeMirror(unrelated, files); err == nil {
		t.Error("writeMirror overwrote a directory without a manifest")
	}
	if _, err := os.Stat(filepath.Join(unrelated, "keep.txt")); err != nil {
		t.Errorf("unrelated file was removed: %v", err)
	}
}
