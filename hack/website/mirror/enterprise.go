package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const (
	placeUnit     = "unit"
	placeAfter    = "after"
	placeSentence = "sentence"
)

// rule labels text that matches a phrase. A rule with a page only applies to
// that page. hits counts the labels that the rule added, and count is how many
// it must add, if set.
type rule struct {
	match     string
	re        *regexp.Regexp
	placement string
	page      string
	count     int
	hits      int
}

// pageRule labels the table rows or the headings of one page.
type pageRule struct {
	match string
	re    *regexp.Regexp
	page  string
	count int
	hits  int
}

// marker adds the Enterprise label to Hugo Markdown. Every insertion has one of
// three forms, so that strip can undo them exactly: the label and a blank line
// at the start of a line, the label and a space, or a space and the label.
type marker struct {
	label    string
	rules    []*rule
	rows     []*pageRule
	headings []*pageRule
	ownLine  *regexp.Regexp
}

var (
	headingRe    = regexp.MustCompile(`^ {0,3}#{1,6}[ \t]`)
	tableRowRe   = regexp.MustCompile(`^[ \t]*\|`)
	linePrefixRe = regexp.MustCompile(`^[ \t]*(?:>[ \t]?)*[ \t]*(?:(?:[-*+]|\d+[.)])[ \t]+)?`)
	// blockTagRe matches the opening and closing tags of shortcodes that wrap
	// other content. Text on either side of them is labeled separately.
	blockTagRe = regexp.MustCompile(`\{\{[<%]\s*/?\s*(?:call-out|card|card-section|details|tab|table|tabs)\b.*?[>%]\}\}`)
	// placeholderRe matches the stand-ins that protect other shortcodes while a
	// line is labeled.
	placeholderRe = regexp.MustCompile("\uE000[0-9]+\uE001")
)

func newMarker(cfg enterpriseConfig) (*marker, error) {
	rules, err := compileRules(cfg.Rules)
	if err != nil {
		return nil, err
	}
	mk := &marker{
		label:   cfg.Label,
		rules:   rules,
		ownLine: regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(cfg.Label) + `\n\n`),
	}
	if mk.rows, err = compilePageRules("rows", cfg.Rows); err != nil {
		return nil, err
	}
	if mk.headings, err = compilePageRules("headings", cfg.Headings); err != nil {
		return nil, err
	}
	return mk, nil
}

func compilePageRules(kind string, cfgs []pageRuleConfig) ([]*pageRule, error) {
	rules := make([]*pageRule, 0, len(cfgs))
	for _, c := range cfgs {
		if c.Page == "" {
			return nil, fmt.Errorf("enterprise %s %q: page is required", kind, c.Match)
		}
		re, err := regexp.Compile(c.Match)
		if err != nil {
			return nil, fmt.Errorf("enterprise %s %q for %s: %w", kind, c.Match, c.Page, err)
		}
		rules = append(rules, &pageRule{match: c.Match, re: re, page: c.Page, count: c.Count})
	}
	return rules, nil
}

// unused lists the entries that label nothing, or not as many places as their
// count. Rules for all pages without a count may label nothing.
func (mk *marker) unused() []string {
	var out []string
	check := func(kind, match, page string, hits, count int) {
		where := fmt.Sprintf("enterprise.%s %q", kind, match)
		if page != "" {
			where += " on " + page
		}
		switch {
		case count == 0 && hits == 0:
			out = append(out, where+": labels nothing")
		case count > 0 && hits != count:
			out = append(out, fmt.Sprintf("%s: labels %d, want %d", where, hits, count))
		}
	}
	for _, r := range mk.rules {
		if r.page != "" || r.count > 0 {
			check("rules", r.match, r.page, r.hits, r.count)
		}
	}
	for _, r := range mk.rows {
		check("rows", r.match, r.page, r.hits, r.count)
	}
	for _, r := range mk.headings {
		check("headings", r.match, r.page, r.hits, r.count)
	}
	slices.Sort(out)
	return out
}

// pageMarker labels one page or include with the rules that apply to it.
type pageMarker struct {
	label    string
	rules    []*rule
	rows     []*pageRule
	headings []*pageRule
	// section is the level of the labeled heading whose section the marker is
	// in, or 0. The label of a heading covers its whole section.
	section int
}

func (mk *marker) forPage(src string) *pageMarker {
	p := &pageMarker{label: mk.label}
	for _, r := range mk.rules {
		if r.page == "" || r.page == src {
			p.rules = append(p.rules, r)
		}
	}
	for _, r := range mk.rows {
		if r.page == src {
			p.rows = append(p.rows, r)
		}
	}
	for _, r := range mk.headings {
		if r.page == src {
			p.headings = append(p.headings, r)
		}
	}
	return p
}

// markPage labels the body of a page. A page that is Enterprise only as a whole
// gets one label at the top, other pages get a label at each feature.
func (mk *marker) markPage(src, body string, enterprise bool) string {
	if enterprise {
		i := firstContentLine(body)
		return body[:i] + mk.label + "\n\n" + body[i:]
	}
	return mapProse(body, mk.forPage(src).markLines)
}

// markInclude labels a file that pages include. Only the rules for all pages
// apply to it.
func (mk *marker) markInclude(body string) string {
	return mapProse(body, mk.forPage("").markLines)
}

// strip removes every label that marker could have added.
func (mk *marker) strip(s string) string {
	s = mk.ownLine.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, mk.label+" ", "")
	return strings.ReplaceAll(s, " "+mk.label, "")
}

// firstContentLine returns the offset of the first non-blank line, or 0 if
// body is blank. Either way the offset starts a line.
func firstContentLine(body string) int {
	for i := 0; i < len(body); {
		end := strings.IndexByte(body[i:], '\n')
		if end < 0 {
			if strings.TrimSpace(body[i:]) == "" {
				return 0
			}
			return i
		}
		if strings.TrimSpace(body[i:i+end]) != "" {
			return i
		}
		i += end + 1
	}
	return 0
}

func (p *pageMarker) markLines(s string) string {
	lines := strings.Split(s, "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if h := headingRe.FindString(line); h != "" {
			level := strings.Count(h, "#")
			if p.section > 0 && level <= p.section {
				p.section = 0
			}
			if p.section == 0 && i+1 < len(lines) && !strings.Contains(line, p.label) && p.labelsHeading(line) {
				// The label gets its own line under the heading, so that the
				// heading text and its anchor stay unchanged.
				lines = slices.Insert(lines, i+1, p.label, "")
				p.section = level
				i += 2
			}
			continue
		}
		if p.section > 0 || strings.Contains(line, p.label) {
			continue
		}
		if tableRowRe.MatchString(line) {
			lines[i] = p.markRow(line)
			continue
		}
		prefix := linePrefixRe.FindString(line)
		lines[i] = prefix + p.markText(line[len(prefix):])
	}
	return strings.Join(lines, "\n")
}

func (p *pageMarker) labelsHeading(line string) bool {
	for _, h := range p.headings {
		if h.re.MatchString(line) {
			h.hits++
			return true
		}
	}
	for _, r := range p.rules {
		if r.placement != placeUnit && r.re.MatchString(line) {
			r.hits++
			return true
		}
	}
	return p.unitMatch(strings.TrimLeft(line, "# \t"))
}

// markRow labels a table row. When a row rule matches the first cell, or a
// whole cell needs NGINX Plus, the label goes after the first cell, which
// names the feature. Other placements label the matching part of a cell.
func (p *pageMarker) markRow(line string) string {
	cells := splitCells(line)
	if len(cells) > 1 && (p.matchesRow(strings.TrimSpace(cells[1])) || slices.ContainsFunc(cells[1:], p.unitMatch)) {
		trimmed := strings.TrimRight(cells[1], " \t")
		cells[1] = trimmed + " " + p.label + cells[1][len(trimmed):]
		return strings.Join(cells, "|")
	}
	for j := range cells {
		cells[j] = p.markText(cells[j])
	}
	return strings.Join(cells, "|")
}

func (p *pageMarker) matchesRow(cell string) bool {
	for _, r := range p.rows {
		if r.re.MatchString(cell) {
			r.hits++
			return true
		}
	}
	return false
}

// markText labels a table cell or the text of a line. Wrapping shortcode tags,
// such as an inline call-out, split it into separate units.
func (p *pageMarker) markText(s string) string {
	var b strings.Builder
	last := 0
	for _, loc := range blockTagRe.FindAllStringIndex(s, -1) {
		b.WriteString(p.markUnit(s[last:loc[0]]))
		b.WriteString(s[loc[0]:loc[1]])
		last = loc[1]
	}
	b.WriteString(p.markUnit(s[last:]))
	return b.String()
}

// markUnit labels one unit of text. Unit rules label the whole unit, the other
// placements label the matching part. Shortcodes inside the unit are replaced
// by placeholders while it is labeled.
func (p *pageMarker) markUnit(u string) string {
	var tags []string
	u = tagRe.ReplaceAllStringFunc(u, func(tag string) string {
		tags = append(tags, tag)
		return fmt.Sprintf("\uE000%d\uE001", len(tags)-1)
	})
	out := p.labelUnit(u)
	return placeholderRe.ReplaceAllStringFunc(out, func(ph string) string {
		var i int
		_, _ = fmt.Sscanf(strings.Trim(ph, "\uE000\uE001"), "%d", &i) // Placeholders always hold a number.
		return tags[i]
	})
}

func (p *pageMarker) labelUnit(u string) string {
	body := strings.TrimLeft(u, " \t")
	lead := u[:len(u)-len(body)]
	if strings.TrimSpace(body) == "" {
		return u
	}
	if p.unitMatch(body) {
		return lead + p.label + " " + body
	}
	for _, placement := range []string{placeAfter, placeSentence} {
		for _, r := range p.rules {
			if r.placement != placement {
				continue
			}
			loc := r.re.FindStringIndex(body)
			if loc == nil {
				continue
			}
			if placement == placeAfter {
				return lead + r.re.ReplaceAllStringFunc(body, func(m string) string {
					r.hits++
					return m + " " + p.label
				})
			}
			r.hits++
			start := sentenceStart(body, loc[0])
			return lead + body[:start] + p.label + " " + body[start:]
		}
	}
	return u
}

// unitMatch reports whether a unit rule matches a whole sentence of text.
// Wrapping shortcodes, such as an inline call-out, separate units, and other
// shortcodes never end a sentence.
func (p *pageMarker) unitMatch(text string) bool {
	for _, part := range blockTagRe.Split(text, -1) {
		part = tagRe.ReplaceAllString(part, "\uE000\uE001")
		for _, sentence := range sentences(strings.TrimSpace(part)) {
			sentence = strings.TrimRight(strings.TrimSpace(sentence), ".!? ")
			for _, r := range p.rules {
				if r.placement == placeUnit && r.re.MatchString(sentence) {
					r.hits++
					return true
				}
			}
		}
	}
	return false
}

// sentences splits text after ".", "!" or "?" followed by a space.
func sentences(s string) []string {
	var out []string
	start := 0
	for i := 0; i+1 < len(s); i++ {
		if strings.IndexByte(".!?", s[i]) >= 0 && s[i+1] == ' ' {
			out = append(out, s[start:i+1])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// sentenceStart returns where the sentence that contains index pos begins.
func sentenceStart(s string, pos int) int {
	for i := pos - 1; i > 0; i-- {
		if s[i] == ' ' && strings.IndexByte(".!?", s[i-1]) >= 0 {
			return i + 1
		}
	}
	return 0
}

// splitCells splits a table row on the pipes that are not escaped or inside
// inline code.
func splitCells(line string) []string {
	var cells []string
	start, inCode := 0, false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '`':
			inCode = !inCode
		case '|':
			if !inCode {
				cells = append(cells, line[start:i])
				start = i + 1
			}
		}
	}
	return append(cells, line[start:])
}

var fenceRe = regexp.MustCompile("^[ \t]*(?:>[ \t]?)*[ \t]*(`{3,}|~{3,})")

// mapProse applies fn to everything outside fenced code blocks.
func mapProse(text string, fn func(string) string) string {
	var b, cur strings.Builder
	fence := ""
	flush := func(code bool) {
		if code {
			b.WriteString(cur.String())
		} else {
			b.WriteString(fn(cur.String()))
		}
		cur.Reset()
	}
	for _, line := range strings.SplitAfter(text, "\n") {
		m := fenceRe.FindStringSubmatch(line)
		switch {
		case fence == "" && m != nil:
			flush(false)
			fence = m[1]
			cur.WriteString(line)
		case fence != "" && m != nil && m[1][0] == fence[0] && len(m[1]) >= len(fence) &&
			strings.TrimSpace(line[len(m[0]):]) == "":
			cur.WriteString(line)
			flush(true)
			fence = ""
		default:
			cur.WriteString(line)
		}
	}
	flush(fence != "")
	return b.String()
}
