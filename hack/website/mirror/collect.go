package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"
)

const (
	contentDir      = "content"
	includesDir     = "content/includes"
	staticDir       = "static"
	shortcodesDir   = "layouts/shortcodes"
	maxIncludeDepth = 8
)

// hugoShortcodes are built into Hugo, so the mirror site renders them without
// a template of its own.
var hugoShortcodes = map[string]bool{"figure": true, "highlight": true, "param": true, "qr": true}

// tagRe matches one Hugo shortcode tag, {{< name args >}} or {{% name args %}},
// including closing tags. Escaped tags such as {{</* name */>}} do not match.
var tagRe = regexp.MustCompile(`\{\{[<%]\s*(/?)\s*([A-Za-z0-9_-]+)(.*?)\s*[>%]\}\}`)

type frontMatter struct {
	Draft       bool           `json:"draft"`
	Headless    bool           `json:"headless"`
	Build       map[string]any `json:"build"`
	LegacyBuild map[string]any `json:"_build"`
	Cascade     any            `json:"cascade"`
}

// unpublished reports whether Hugo skips rendering the page on docs.f5.com.
func (fm frontMatter) unpublished() bool {
	return fm.Draft || fm.Headless || neverRendered(fm.Build) || neverRendered(fm.LegacyBuild)
}

// hidesDescendants reports whether the cascade of a section stops Hugo from
// rendering the pages below it.
func (fm frontMatter) hidesDescendants() bool {
	entries, ok := fm.Cascade.([]any)
	if !ok {
		entries = []any{fm.Cascade}
	}
	for _, e := range entries {
		c, _ := e.(map[string]any)
		build, _ := c["build"].(map[string]any)
		legacy, _ := c["_build"].(map[string]any)
		if c["draft"] == true || neverRendered(build) || neverRendered(legacy) {
			return true
		}
	}
	return false
}

func neverRendered(build map[string]any) bool {
	r, ok := build["render"]
	return ok && (r == "never" || r == false)
}

// mirror copies the published pages of one product and everything they need.
// Paths are the same in the upstream checkout and in the mirror.
type mirror struct {
	ctx      context.Context
	cfg      *config
	up       *os.Root
	upDir    string
	marker   *marker
	local    map[string]bool
	files    map[string][]byte
	pages    int
	warnings []string
	// excluded and enterprise count the files that each upstream.exclude and
	// enterprise.pages pattern matched.
	excluded   []int
	enterprise []int
}

func (m *mirror) warnf(format string, args ...any) {
	m.warnings = append(m.warnings, fmt.Sprintf(format, args...))
}

func (m *mirror) collect() error {
	root := path.Join(contentDir, m.cfg.Upstream.Product)
	hidden, err := m.hiddenSections(root)
	if err != nil {
		return err
	}
	m.excluded = make([]int, len(m.cfg.Upstream.Exclude))
	m.enterprise = make([]int, len(m.cfg.Enterprise.Pages))
	err = fs.WalkDir(m.up.FS(), root, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || underHidden(hidden, name) {
			return err
		}
		if i := matchIndex(m.cfg.Upstream.Exclude, strings.TrimPrefix(name, root+"/")); i >= 0 {
			m.excluded[i]++
			return nil
		}
		if path.Ext(name) != ".md" {
			return m.copyFile(name)
		}
		return m.addPage(root, name)
	})
	if err != nil {
		return err
	}
	if m.pages == 0 {
		return fmt.Errorf("no published pages in %s", root)
	}
	sort.Strings(m.warnings)
	return nil
}

// unused lists the configuration entries that no longer fit the docs, such as
// an excluded page that moved or a heading that was renamed.
func (m *mirror) unused() []string {
	var out []string
	for i, n := range m.excluded {
		if n == 0 {
			out = append(out, fmt.Sprintf("upstream.exclude %q: matches nothing", m.cfg.Upstream.Exclude[i]))
		}
	}
	for i, n := range m.enterprise {
		if n == 0 {
			out = append(out, fmt.Sprintf("enterprise.pages %q: matches nothing", m.cfg.Enterprise.Pages[i]))
		}
	}
	return append(out, m.marker.unused()...)
}

// hiddenSections returns the directories whose _index.md cascade stops Hugo
// from rendering the pages below them.
func (m *mirror) hiddenSections(root string) (map[string]bool, error) {
	hidden := map[string]bool{}
	err := fs.WalkDir(m.up.FS(), root, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path.Base(name) != "_index.md" {
			return err
		}
		fm, _, _, err := m.readPage(name)
		if err == nil && fm.hidesDescendants() {
			hidden[path.Dir(name)] = true
		}
		return err
	})
	return hidden, err
}

// underHidden reports whether a hidden section's cascade covers name. A
// section's own _index.md is covered only by the sections above it.
func underHidden(hidden map[string]bool, name string) bool {
	dir := path.Dir(name)
	if path.Base(name) == "_index.md" {
		dir = path.Dir(dir)
	}
	for ; dir != "." && dir != "/"; dir = path.Dir(dir) {
		if hidden[dir] {
			return true
		}
	}
	return false
}

func (m *mirror) addPage(root, name string) error {
	fm, text, bodyStart, err := m.readPage(name)
	if err != nil || fm.unpublished() {
		return err
	}
	src := strings.TrimPrefix(name, root+"/")
	body := text[bodyStart:]
	if err := m.scan(name, body, 0); err != nil {
		return err
	}
	i := matchIndex(m.cfg.Enterprise.Pages, src)
	if i >= 0 {
		m.enterprise[i]++
	}
	marked := m.marker.markPage(src, body, i >= 0)
	m.pages++
	return m.add(name, text, text[:bodyStart]+marked)
}

// add stores a copied file after checking that the only change to it is the
// Enterprise label.
func (m *mirror) add(name, original, marked string) error {
	if m.marker.strip(marked) != m.marker.strip(original) {
		return fmt.Errorf("%s: labeling changed more than the Enterprise label", name)
	}
	m.files[name] = []byte(marked)
	return nil
}

func (m *mirror) readPage(name string) (frontMatter, string, int, error) {
	var fm frontMatter
	data, err := m.up.ReadFile(name)
	if err != nil {
		return fm, "", 0, err
	}
	text := string(data)
	yamlText, bodyStart, err := splitFrontMatter(text)
	if err != nil {
		return fm, "", 0, fmt.Errorf("%s: %w", name, err)
	}
	if err := yaml.Unmarshal([]byte(yamlText), &fm); err != nil {
		return fm, "", 0, fmt.Errorf("%s: front matter: %w", name, err)
	}
	return fm, text, bodyStart, nil
}

// scan copies the includes, images and upstream shortcodes that text uses,
// and fails on shortcodes that the mirror site cannot render.
func (m *mirror) scan(name, text string, depth int) error {
	for _, tag := range tagRe.FindAllStringSubmatch(text, -1) {
		if tag[1] == "/" {
			continue
		}
		var err error
		switch sc, args := tag[2], tag[3]; sc {
		case "include":
			err = m.addInclude(firstArg(args), depth+1)
		case "img":
			err = m.addImage(name, namedArg(args, "src"))
		default:
			err = m.addShortcode(sc)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

func (m *mirror) addInclude(arg string, depth int) error {
	if depth > maxIncludeDepth {
		return fmt.Errorf("includes are nested deeper than %d", maxIncludeDepth)
	}
	name := path.Join(includesDir, path.Clean("/"+arg))
	if path.Ext(name) != ".md" {
		name += ".md"
	}
	if _, ok := m.files[name]; ok {
		return nil
	}
	// The section page keeps Hugo from publishing the includes as pages.
	if err := m.copyFile(path.Join(includesDir, "_index.md")); err != nil {
		return err
	}
	_, text, bodyStart, err := m.readPage(name)
	if err != nil {
		return fmt.Errorf("include %q: %w", arg, err)
	}
	body := text[bodyStart:]
	if err := m.add(name, text, text[:bodyStart]+m.marker.markInclude(body)); err != nil {
		return err
	}
	return m.scan(name, body, depth)
}

func (m *mirror) addImage(page, src string) error {
	if src == "" || strings.Contains(src, "://") {
		return nil
	}
	name := path.Join(staticDir, path.Clean("/"+src))
	if _, err := m.up.Stat(name); err == nil {
		return m.copyFile(name)
	}
	if m.inUpstreamRepo(name) {
		return fmt.Errorf("image %s is not checked out: add its directory to the sparse checkout in hack/website/sync.sh", name)
	}
	// docs.f5.com shows the same broken image, so the mirror keeps the reference.
	m.warnf("%s: image %q does not exist upstream", page, src)
	return nil
}

func (m *mirror) addShortcode(name string) error {
	file := path.Join(shortcodesDir, name+".html")
	if _, err := m.up.Stat(file); err == nil {
		return m.copyFile(file)
	}
	if m.local[name] || hugoShortcodes[name] {
		return nil
	}
	return fmt.Errorf("shortcode %q is neither in %s upstream nor in the mirror site; add hack/website/layouts/_shortcodes/%s.html", name, shortcodesDir, name)
}

func (m *mirror) copyFile(name string) error {
	if _, ok := m.files[name]; ok {
		return nil
	}
	data, err := m.up.ReadFile(name)
	if err != nil {
		return err
	}
	m.files[name] = data
	return nil
}

// inUpstreamRepo reports whether a file that is missing from the checkout
// exists in the upstream repository, outside the sparse checkout.
func (m *mirror) inUpstreamRepo(name string) bool {
	cmd := exec.CommandContext(m.ctx, "git", "-C", m.upDir, "cat-file", "-e", "HEAD:"+name) //nolint:gosec // Paths come from the upstream docs and are passed as one argument.
	return cmd.Run() == nil
}

// localShortcodes lists the shortcode templates of the mirror site.
func localShortcodes(site string) (map[string]bool, error) {
	entries, err := os.ReadDir(filepath.Join(site, "layouts", "_shortcodes"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	local := map[string]bool{}
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".html"); ok {
			local[name] = true
		}
	}
	return local, nil
}

// matchIndex returns the index of the first pattern that src matches, or -1. A
// pattern that ends in /** matches everything below that directory.
func matchIndex(patterns []string, src string) int {
	for i, pattern := range patterns {
		if dir, ok := strings.CutSuffix(pattern, "/**"); ok {
			if strings.HasPrefix(src, dir+"/") {
				return i
			}
			continue
		}
		if ok, _ := path.Match(pattern, src); ok {
			return i
		}
	}
	return -1
}

var frontMatterEnd = regexp.MustCompile(`(?m)^---[ \t]*\r?$\n?`)

// splitFrontMatter returns the YAML front matter of a Hugo page and the offset
// where its body starts.
func splitFrontMatter(text string) (string, int, error) {
	start := 0
	if strings.HasPrefix(text, "\ufeff") {
		start = len("\ufeff")
	}
	rest := text[start:]
	if !strings.HasPrefix(rest, "---\n") && !strings.HasPrefix(rest, "---\r\n") {
		return "", 0, nil
	}
	open := strings.IndexByte(rest, '\n') + 1
	end := frontMatterEnd.FindStringIndex(rest[open:])
	if end == nil {
		return "", 0, fmt.Errorf("unterminated front matter")
	}
	return rest[open : open+end[0]], start + open + end[1], nil
}

// firstArg returns the first positional shortcode argument.
func firstArg(args string) string {
	pos, _ := parseArgs(args)
	if len(pos) == 0 {
		return ""
	}
	return pos[0]
}

func namedArg(args, key string) string {
	_, named := parseArgs(args)
	return named[key]
}

// parseArgs parses shortcode arguments: "quoted", `raw`, bare words and
// key="value" pairs.
func parseArgs(s string) ([]string, map[string]string) {
	var pos []string
	named := map[string]string{}
	for s = strings.TrimSpace(s); s != ""; s = strings.TrimSpace(s) {
		key := ""
		if i := strings.IndexAny(s, "= \t\"`"); i > 0 && s[i] == '=' {
			key, s = s[:i], s[i+1:]
		}
		var value string
		value, s = nextArg(s)
		if key == "" {
			pos = append(pos, value)
		} else {
			named[key] = value
		}
	}
	return pos, named
}

func nextArg(s string) (string, string) {
	if s != "" && (s[0] == '"' || s[0] == '`') {
		if end := strings.IndexByte(s[1:], s[0]); end >= 0 {
			return s[1 : end+1], s[end+2:]
		}
		return s[1:], ""
	}
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i], s[i:]
	}
	return s, ""
}
