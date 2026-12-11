// Command mirror copies the NGINX Ingress Controller docs from a checkout of
// the docs repository behind docs.f5.com into the read-only mirror in
// website/, and verifies that nobody changed the mirror by hand.
//
// Files are copied byte for byte. The only change is the Enterprise label,
// added where the docs say that a feature needs NGINX Plus.
//
// Usage:
//
//	go run ./hack/website/mirror -upstream /path/to/docs-checkout
//	go run ./hack/website/mirror -verify
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"

	"sigs.k8s.io/yaml"
)

type options struct {
	upstream string
	out      string
	config   string
	site     string
	verify   bool
}

type config struct {
	Upstream   upstreamConfig   `json:"upstream"`
	Enterprise enterpriseConfig `json:"enterprise"`
}

type upstreamConfig struct {
	Product string `json:"product"`
	// Site is where docs.f5.com publishes the product docs.
	Site string `json:"site"`
	// Exclude lists paths, relative to the product directory, that the mirror leaves out.
	Exclude []string `json:"exclude"`
}

type enterpriseConfig struct {
	Label    string           `json:"label"`
	Pages    []string         `json:"pages"`
	Rows     []pageRuleConfig `json:"rows"`
	Headings []pageRuleConfig `json:"headings"`
	Rules    []ruleConfig     `json:"rules"`
}

// pageRuleConfig labels the table rows or headings of one page that match.
type pageRuleConfig struct {
	Page  string `json:"page"`
	Match string `json:"match"`
	// Count is the exact number of places the entry must label. Without it,
	// the entry must label at least one.
	Count int `json:"count"`
}

type ruleConfig struct {
	Placement string `json:"placement"`
	Match     string `json:"match"`
	// Page limits the rule to one page, relative to the product directory.
	Page  string `json:"page"`
	Count int    `json:"count"`
}

func main() {
	var o options
	flag.StringVar(&o.upstream, "upstream", "", "path to a checkout of the docs repository behind docs.f5.com")
	flag.StringVar(&o.out, "out", "website", "mirror directory to write or verify")
	flag.StringVar(&o.config, "config", "hack/website/mirror.yaml", "mirror configuration file")
	flag.StringVar(&o.site, "site", "hack/website", "Hugo project that renders the mirror; its layouts/_shortcodes implement the docs theme shortcodes")
	flag.BoolVar(&o.verify, "verify", false, "check that the mirror matches its manifest, then exit")
	flag.Parse()

	if err := run(context.Background(), o); err != nil {
		fmt.Fprintln(os.Stderr, "mirror:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, o options) error {
	if o.verify {
		return verifyMirror(o.out, os.Stdout)
	}
	if o.upstream == "" {
		return fmt.Errorf("-upstream is required")
	}
	cfg, err := loadConfig(o.config)
	if err != nil {
		return err
	}
	mk, err := newMarker(cfg.Enterprise)
	if err != nil {
		return err
	}
	local, err := localShortcodes(o.site)
	if err != nil {
		return err
	}
	up, err := os.OpenRoot(o.upstream)
	if err != nil {
		return err
	}
	defer func() { _ = up.Close() }()

	m := &mirror{ctx: ctx, cfg: cfg, up: up, upDir: o.upstream, marker: mk, local: local, files: map[string][]byte{}}
	if err := m.collect(); err != nil {
		return err
	}
	if unused := m.unused(); len(unused) > 0 {
		return fmt.Errorf("%s: these entries no longer fit the docs, so the docs changed. Update or remove them:\n  %s",
			o.config, strings.Join(unused, "\n  "))
	}
	for _, w := range m.warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	if m.files[manifestName], err = encodeManifest(cfg.Upstream.Site, m.files, m.warnings); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "mirror: copied %d files (%d pages) to %s\n", len(m.files)-1, m.pages, o.out)
	return writeMirror(o.out, m.files)
}

func loadConfig(name string) (*config, error) {
	data, err := os.ReadFile(name) //nolint:gosec // The config path is a trusted CLI flag.
	if err != nil {
		return nil, err
	}
	var cfg config
	if err := yaml.UnmarshalStrict(data, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if cfg.Upstream.Product == "" || cfg.Upstream.Site == "" || cfg.Enterprise.Label == "" {
		return nil, fmt.Errorf("%s: upstream.product, upstream.site and enterprise.label are required", name)
	}
	return &cfg, nil
}

// compileRules turns the configured enterprise rules into matchers. Unit rules
// are anchored because they must match a whole sentence.
func compileRules(rules []ruleConfig) ([]*rule, error) {
	compiled := make([]*rule, 0, len(rules))
	for _, r := range rules {
		expr := "(?i)" + r.Match
		switch r.Placement {
		case placeUnit:
			expr = "(?i)^(?:" + r.Match + ")$"
		case placeAfter, placeSentence:
		default:
			return nil, fmt.Errorf("enterprise rule %q: unknown placement %q", r.Match, r.Placement)
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("enterprise rule %q: %w", r.Match, err)
		}
		compiled = append(compiled, &rule{match: r.Match, re: re, placement: r.Placement, page: r.Page, count: r.Count})
	}
	return compiled, nil
}
