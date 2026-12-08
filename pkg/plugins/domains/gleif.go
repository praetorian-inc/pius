package domains

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/praetorian-inc/pius/pkg/client"
	"github.com/praetorian-inc/pius/pkg/lib/strutil"
	"github.com/praetorian-inc/pius/pkg/plugins"
	whoisdata "github.com/praetorian-inc/pius/pkg/whois/data"
)

func init() {
	plugins.Register("gleif", func() plugins.Plugin { return NewGLEIFPlugin(client.New()) })
}

func NewGLEIFPlugin(c *client.Client) *GLEIFPlugin {
	return &GLEIFPlugin{client: c}
}

// GLEIFPlugin discovers corporate parents, subsidiaries, and siblings via the
// GLEIF LEI registry.
//
// Strategy:
//  1. Resolve OrgName to an LEI via fuzzycompletions
//  2. Fetch direct and ultimate parent entities
//  3. Fetch all direct subsidiaries (paginated)
//  4. Fetch indirect ultimate subsidiaries of the primary entity (link-gated, paginated)
//  5. Fetch siblings — children of each parent that aren't the primary entity
//  6. Fetch international branches of each emitted entity whose record exposes branches
//  7. Search for residual active LEIs whose legal name starts with the brand
//     and that have no parent, head-office, or fund-manager relationship
//  8. Emit previous and trading names of the primary and its direct subsidiaries
//
// All enrichment steps are best-effort: HTTP errors log a warning and continue.
// Phase 0 (independent): requires only OrgName.
type GLEIFPlugin struct {
	client  *client.Client
	baseURL string // override for testing; default "https://api.gleif.org/api/v1"

	// Per-run enrichment state, set in Run().
	orgName       string
	primaryName   string
	candidateRank int
}

var gleifHeaders = map[string]string{
	"Accept": "application/json",
}

const (
	// maxUnlinkedMatches is the contains-filter total from
	// filter[entity.legalName], not a prefix count. A brand whose contains
	// search exceeds this never enters name expansion.
	maxUnlinkedMatches = 50
	maxGLEIFPages      = 100
	minBrandLen        = 4

	// unlinkedBrandScore is one independent signal: a legal-name prefix match
	// with no filed relationship. It is below the sibling relationship signal
	// (30), so the same resolution rank stays strictly below a sibling:
	// top candidate 15+20=35, later candidate 10+20=30 (sibling totals 45 and 40).
	// 35 is ConfidenceLow, so a top-candidate residual is not under the
	// documented noise floor. Both totals are below ConfidenceHigh, so
	// NeedsReview is true. Organization-name preseeds are not discarded below
	// ConfidenceLow; the comparison that matters is the sibling band.
	unlinkedBrandScore = 20

	// otherNameScore keeps a previous or trading name reviewable at either
	// resolution rank: 15+35=50 and 10+35=45, both below ConfidenceHigh.
	otherNameScore = 35
)

var preseedOtherNameTypes = map[string]bool{
	"PREVIOUS_LEGAL_NAME":       true,
	"TRADING_OR_OPERATING_NAME": true,
}

func (p *GLEIFPlugin) Name() string { return "gleif" }
func (p *GLEIFPlugin) Description() string {
	return "GLEIF: discovers corporate parents and subsidiaries via LEI corporate hierarchy"
}
func (p *GLEIFPlugin) Category() string { return "domain" }
func (p *GLEIFPlugin) Phase() int       { return 0 }
func (p *GLEIFPlugin) Mode() string     { return plugins.ModePassive }

func (p *GLEIFPlugin) Accepts(input plugins.Input) bool {
	return input.OrgName != ""
}

func (p *GLEIFPlugin) gleifBase() string {
	if p.baseURL != "" {
		return p.baseURL
	}
	return "https://api.gleif.org/api/v1"
}

// ── Run ───────────────────────────────────────────────────────────────────────

func (p *GLEIFPlugin) Run(ctx context.Context, input plugins.Input) ([]plugins.Finding, error) {
	if input.OrgName == "" {
		return nil, nil
	}

	primary, candidateRank, subsidiary, err := p.resolveEntity(ctx, input.OrgName)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		log.Printf("[gleif] resolve failed for %q: %v", input.OrgName, err)
		return nil, nil
	}
	if primary == nil {
		return nil, nil
	}

	p.orgName = input.OrgName
	p.primaryName = primary.Attributes.Entity.LegalName.Name
	p.candidateRank = candidateRank

	var out gleifResults
	out.addHierarchy(p.recordToPreseed(*primary, "primary", ""), *primary, "primary")

	parents, directParentName := p.enrichParents(ctx, primary, &out)
	if directParentName != "" {
		out.findings[0].Data["corporate_parent"] = directParentName
	}

	directComplete, err := p.enrichChildren(ctx, primary.ID, "", "subsidiary", p.primaryName, &out)
	if err != nil {
		return uniqueFindings(out.findings), err
	}
	if err := p.enrichUltimateChildren(ctx, primary, directComplete, &out); err != nil {
		return uniqueFindings(out.findings), err
	}
	parents = append(parents, p.inheritUltimateParent(ctx, primary, subsidiary, &out)...)
	for _, parent := range parents {
		if _, err := p.enrichChildren(ctx, parent.lei, primary.ID, "sibling", parent.name, &out); err != nil {
			return uniqueFindings(out.findings), err
		}
	}
	if err := p.enrichBranches(ctx, &out); err != nil {
		return uniqueFindings(out.findings), err
	}
	if err := p.expandUnlinked(ctx, primary, &out); err != nil {
		return uniqueFindings(out.findings), err
	}
	out.findings = append(out.findings, p.otherNamePreseeds(&out)...)

	return uniqueFindings(out.findings), nil
}

type gleifParent struct {
	lei  string
	name string
}

type gleifBranchHost struct {
	lei      string
	name     string
	relation string
}

type gleifResults struct {
	findings        []plugins.Finding
	branchHosts     []gleifBranchHost
	seenBranchHosts map[string]struct{}
	otherNameHosts  []leiRecord
}

func (r *gleifResults) addHierarchy(finding plugins.Finding, record leiRecord, relation string) {
	r.findings = append(r.findings, finding)
	if relation == "primary" || relation == "subsidiary" {
		r.otherNameHosts = append(r.otherNameHosts, record)
	}
	if record.ID == "" || record.Attributes.Entity.LegalName.Name == "" || !hasBranches(record) {
		return
	}
	if r.seenBranchHosts == nil {
		r.seenBranchHosts = make(map[string]struct{})
	}
	if _, ok := r.seenBranchHosts[record.ID]; ok {
		return
	}
	r.seenBranchHosts[record.ID] = struct{}{}
	r.branchHosts = append(r.branchHosts, gleifBranchHost{
		lei:      record.ID,
		name:     record.Attributes.Entity.LegalName.Name,
		relation: relation,
	})
}

func hasBranches(record leiRecord) bool {
	return record.Relationships.Branches.Links["related"] != ""
}

func hasDirectChildren(record *leiRecord) bool {
	return record != nil && record.Relationships.DirectChildren.Links["related"] != ""
}

func hasUltimateChildren(record *leiRecord) bool {
	return record != nil && record.Relationships.UltimateChildren.Links["related"] != ""
}

// enrichParents fetches direct and ultimate parent entities, emits findings for
// each, and returns their confirmed GLEIF names for primary and sibling metadata.
// Best-effort: errors log and continue.
func (p *GLEIFPlugin) enrichParents(ctx context.Context, primary *leiRecord, out *gleifResults) ([]gleifParent, string) {
	var parents []gleifParent
	var directLEI, directParentName string

	// A broken chain (direct-parent reporting exception) still has an ultimate parent; the direct lookup would 404.
	if hasRelationshipRecord(primary.Relationships.DirectParent) {
		lei, err := p.getDirectParent(ctx, primary.ID)
		if err != nil {
			log.Printf("[gleif] direct parent failed for %s: %v", primary.ID, err)
		}
		if lei != "" {
			directLEI = lei
			directParentName = p.emitRelated(ctx, lei, "direct-parent", out)
			parents = append(parents, gleifParent{lei: lei, name: directParentName})
		}
	}

	if hasParent(primary) {
		lei, err := p.getUltimateParent(ctx, primary.ID)
		if err != nil {
			log.Printf("[gleif] ultimate parent failed for %s: %v", primary.ID, err)
		}
		if lei != "" && lei != directLEI {
			parents = append(parents, gleifParent{lei: lei, name: p.emitRelated(ctx, lei, "ultimate-parent", out)})
		}
	}

	return parents, directParentName
}

// inheritUltimateParent emits an acquirer recorded only on a subsidiary GLEIF lists under primary (STERICYCLE, ULC -> WASTE MANAGEMENT).
func (p *GLEIFPlugin) inheritUltimateParent(ctx context.Context, primary, subsidiary *leiRecord, out *gleifResults) []gleifParent {
	if subsidiary == nil || hasParent(primary) {
		return nil
	}
	if _, listed := leiSet(out.findings)[subsidiary.ID]; !listed {
		return nil
	}

	lei, err := p.getUltimateParent(ctx, subsidiary.ID)
	if err != nil {
		log.Printf("[gleif] ultimate parent failed for %s: %v", subsidiary.ID, err)
		return nil
	}
	if lei == "" || lei == primary.ID {
		return nil
	}

	name := p.emitRelated(ctx, lei, "subsidiary-ultimate-parent", out)
	if name == "" {
		return nil
	}

	return []gleifParent{{lei: lei, name: name}}
}

// emitRelated fetches a single LEI record, emits a preseed finding, and returns
// the legal name GLEIF supplied for that record.
func (p *GLEIFPlugin) emitRelated(ctx context.Context, lei, relation string, out *gleifResults) string {
	record, err := p.getRecord(ctx, lei)
	if err != nil {
		log.Printf("[gleif] %s record failed for %s: %v", relation, lei, err)
		return ""
	}
	finding := p.recordToPreseed(*record, relation, "")
	if finding.Value == "" {
		return ""
	}
	out.addHierarchy(finding, *record, relation)
	return record.Attributes.Entity.LegalName.Name
}

// enrichChildren fetches children of lei, emits findings for each (skipping
// excludeLEI), reports whether the fetch completed without error, and returns
// a context error if the context is cancelled.
func (p *GLEIFPlugin) enrichChildren(ctx context.Context, lei, excludeLEI, relation, corporateParent string, out *gleifResults) (bool, error) {
	children, err := p.getChildren(ctx, lei)
	complete := true
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		complete = false
		log.Printf("[gleif] %s failed for %s: %v", relation, lei, err)
	}
	for _, child := range children {
		if child.ID == excludeLEI || child.Attributes.Entity.LegalName.Name == "" {
			continue
		}
		out.addHierarchy(p.recordToPreseed(child, relation, corporateParent), child, relation)
	}
	return complete, nil
}

// enrichUltimateChildren fetches subsidiaries of primary via /ultimate-children
// when the primary record advertises the relationship link. Entities already
// emitted (primary, parents, direct subsidiaries) are skipped by LEI so
// direct-subsidiary provenance is preserved, and inactive, branch, and fund
// records are filtered in Go. When directComplete is false, emitted records
// use "ultimate-subsidiary-incomplete" so their justification does not claim
// they are confirmed indirect subsidiaries.
func (p *GLEIFPlugin) enrichUltimateChildren(ctx context.Context, primary *leiRecord, directComplete bool, out *gleifResults) error {
	if !hasUltimateChildren(primary) {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	children, err := p.getRelationRecords(ctx, primary.ID, "ultimate-children")
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Printf("[gleif] ultimate children failed for %s: %v", primary.ID, err)
	}
	relation := "ultimate-subsidiary"
	if !directComplete {
		relation = "ultimate-subsidiary-incomplete"
	}
	seen := leiSet(out.findings)
	for _, child := range children {
		if child.ID == primary.ID || !isEligibleUltimateChild(child) {
			continue
		}
		if _, ok := seen[child.ID]; ok {
			continue
		}
		out.addHierarchy(p.recordToPreseed(child, relation, ""), child, relation)
		seen[child.ID] = struct{}{}
	}
	return nil
}

func isEligibleUltimateChild(child leiRecord) bool {
	entity := child.Attributes.Entity
	if child.ID == "" || entity.LegalName.Name == "" || entity.Status != "ACTIVE" {
		return false
	}
	if entity.Category == "BRANCH" || len(child.Relationships.HeadOffice.Links) > 0 {
		return false
	}
	if entity.Category == "FUND" || len(child.Relationships.FundManager.Links) > 0 {
		return false
	}
	return true
}

func uniqueFindings(findings []plugins.Finding) []plugins.Finding {
	return strutil.UniqueFunc(findings, func(f plugins.Finding) [2]string {
		return [2]string{string(f.Type), f.Value}
	})
}

// enrichBranches fetches international branches of emitted hierarchy entities
// whose records expose a branches relation. One hop: branches discovered here
// are not themselves expanded. A missing branches relation is normal and is not
// logged.
func (p *GLEIFPlugin) enrichBranches(ctx context.Context, out *gleifResults) error {
	seen := leiSet(out.findings)
	for _, host := range out.branchHosts {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if host.lei == "" || host.lei == "." || host.lei == ".." {
			continue
		}
		branches, err := p.getRelationRecords(ctx, host.lei, "branches")
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !isNotFound(err) {
				log.Printf("[gleif] branches failed for %s: %v", host.lei, err)
			}
			continue
		}
		branchRelation := "branch"
		switch host.relation {
		case "sibling":
			branchRelation = "sibling-branch"
		case "ultimate-subsidiary", "ultimate-subsidiary-incomplete":
			branchRelation = "ultimate-subsidiary-branch"
		}
		for _, branch := range branches {
			name := branch.Attributes.Entity.LegalName.Name
			if branch.ID == "" || name == "" || branch.Attributes.Entity.Status != "ACTIVE" {
				continue
			}
			if _, ok := seen[branch.ID]; ok {
				continue
			}
			out.findings = append(out.findings, p.recordToPreseed(branch, branchRelation, host.name))
			seen[branch.ID] = struct{}{}
		}
	}
	return nil
}

// expandUnlinked searches GLEIF for active legal names containing the brand
// and emits only residual matches: leading brand prefix, no parent
// relationship-record, no head-office, no fund-manager. The 50 cap is the
// contains-filter total. HTTP failures leave hierarchy findings in place.
func (p *GLEIFPlugin) expandUnlinked(ctx context.Context, primary *leiRecord, out *gleifResults) error {
	brand := gleifBrandTokens(p.primaryName)
	query := strings.Join(brand, " ")
	if utf8.RuneCountInString(query) < minBrandLen {
		return nil
	}
	records, capped, err := p.searchActiveByLegalName(ctx, query)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Printf("[gleif] unlinked search failed for %q: %v", query, err)
		return nil
	}
	if capped {
		log.Printf("[gleif] unlinked search for %q exceeded %d active matches; skipping", query, maxUnlinkedMatches)
		return nil
	}
	seen := leiSet(out.findings)
	for _, record := range records {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		name := record.Attributes.Entity.LegalName.Name
		if record.ID == "" || record.ID == primary.ID || name == "" || record.Attributes.Entity.Status != "ACTIVE" {
			continue
		}
		if _, ok := seen[record.ID]; ok || !legalNameHasBrandPrefix(name, brand) || !isResidualUnlinked(record) {
			continue
		}
		reason, err := p.reportingExceptionReason(ctx, record)
		if err != nil {
			return err
		}
		finding := p.recordToPreseed(record, "brand-match", "")
		plugins.AddConfidence(&finding, unlinkedBrandScore, unlinkedJustification(name, query, reason))
		out.findings = append(out.findings, finding)
		seen[record.ID] = struct{}{}
	}
	return nil
}

func unlinkedJustification(name, brand, reason string) string {
	justification := fmt.Sprintf("Matched %q by GLEIF legal-name search for %q with no filed parent, head-office, or fund-manager relationship", name, brand)
	if reason != "" {
		justification += fmt.Sprintf("; reporting exception %s", reason)
	}
	return justification
}

// otherNamePreseeds emits previous and trading names of the active primary and
// its direct subsidiaries. It runs after every legal-name pass, so a legal name
// wins a collision and leiSet in earlier passes never sees these findings.
func (p *GLEIFPlugin) otherNamePreseeds(out *gleifResults) []plugins.Finding {
	seen := map[string]struct{}{normalizeGLEIFName(p.orgName): {}}
	for _, finding := range out.findings {
		seen[normalizeGLEIFName(finding.Value)] = struct{}{}
	}

	var findings []plugins.Finding
	for _, host := range out.otherNameHosts {
		if host.Attributes.Entity.Status != "ACTIVE" {
			continue
		}

		for _, other := range host.Attributes.Entity.OtherNames {
			key := normalizeGLEIFName(other.Name)
			if key == "" || !preseedOtherNameTypes[other.Type] {
				continue
			}
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}

			findings = append(findings, p.otherNameToPreseed(host, other))
		}
	}

	return findings
}

func (p *GLEIFPlugin) otherNameToPreseed(host leiRecord, other leiLegalName) plugins.Finding {
	owner := host.Attributes.Entity.LegalName.Name
	name := strings.Join(strings.Fields(other.Name), " ")

	finding := p.recordToPreseed(host, "other-name", owner)
	finding.Value = name
	finding.Data["preseed_title"] = name
	finding.Data["alternate_name_type"] = other.Type
	plugins.AddConfidence(&finding, otherNameScore,
		fmt.Sprintf("GLEIF lists %q as %s of %q", name, other.Type, owner))

	return finding
}

func normalizeGLEIFName(name string) string {
	return strings.ToLower(strings.Join(strings.Fields(name), " "))
}

func (p *GLEIFPlugin) searchActiveByLegalName(ctx context.Context, brand string) ([]leiRecord, bool, error) {
	var all []leiRecord
	for page := 1; ; page++ {
		u := fmt.Sprintf("%s/lei-records?filter[entity.legalName]=%s&filter[entity.status]=ACTIVE&page[size]=%d&page[number]=%d",
			p.gleifBase(), url.QueryEscape(brand), maxUnlinkedMatches, page)
		body, err := p.client.GetWithHeaders(ctx, u, gleifHeaders)
		if err != nil {
			return nil, false, err
		}
		var resp leiChildrenResponse
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, false, fmt.Errorf("gleif: legal name search parse: %w", err)
		}
		if resp.Meta.Pagination.Total > maxUnlinkedMatches {
			return nil, true, nil
		}
		all = append(all, resp.Data...)
		if len(all) > maxUnlinkedMatches {
			return nil, true, nil
		}
		if len(resp.Data) == 0 ||
			resp.Meta.Pagination.LastPage == 0 ||
			resp.Meta.Pagination.CurrentPage >= resp.Meta.Pagination.LastPage ||
			page >= resp.Meta.Pagination.LastPage ||
			page >= maxGLEIFPages {
			break
		}
		select {
		case <-ctx.Done():
			return all, false, ctx.Err()
		default:
		}
	}
	return all, false, nil
}

func (p *GLEIFPlugin) reportingExceptionReason(ctx context.Context, record leiRecord) (string, error) {
	if record.ID == "" || record.ID == "." || record.ID == ".." {
		return "", nil
	}
	checks := []struct {
		entry    leiRelationshipEntry
		endpoint string
	}{
		{record.Relationships.DirectParent, "direct-parent-reporting-exception"},
		{record.Relationships.UltimateParent, "ultimate-parent-reporting-exception"},
	}
	for _, check := range checks {
		if check.entry.Links["reporting-exception"] == "" {
			continue
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		u := fmt.Sprintf("%s/lei-records/%s/%s", p.gleifBase(), url.PathEscape(record.ID), check.endpoint)
		body, err := p.client.GetWithHeaders(ctx, u, gleifHeaders)
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			log.Printf("[gleif] reporting exception failed for %s (%s): %v", record.ID, check.endpoint, err)
			continue
		}
		var resp struct {
			Data struct {
				Attributes struct {
					Reason string `json:"reason"`
				} `json:"attributes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			log.Printf("[gleif] reporting exception parse: %v", err)
			continue
		}
		if resp.Data.Attributes.Reason != "" {
			return resp.Data.Attributes.Reason, nil
		}
	}
	return "", nil
}

func leiSet(findings []plugins.Finding) map[string]struct{} {
	seen := make(map[string]struct{})
	for _, finding := range findings {
		if lei, _ := finding.Data["lei"].(string); lei != "" {
			seen[lei] = struct{}{}
		}
	}
	return seen
}

func isGLEIFWordStart(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

func isGLEIFIntraWordPunct(r rune) bool {
	return r == '.' || r == '\'' || r == '’' || r == '&'
}

// gleifTokens splits a GLEIF legal name into lowercased Unicode tokens.
// Letters and digits from all scripts stay intact so non-Latin prefixes are
// preserved and accented Latin words are not split. Intra-word ".", "'",
// and "&" stay inside tokens (e.g. "booking.com", "u.s.a", "j.p", "l'oréal",
// "at&t") while outer punctuation and hyphens split.
func gleifTokens(s string) []string {
	runes := []rune(strings.ToLower(s))
	var tokens []string
	var buf strings.Builder
	flush := func() {
		if buf.Len() > 0 {
			tokens = append(tokens, buf.String())
			buf.Reset()
		}
	}
	for i, r := range runes {
		switch {
		case isGLEIFWordStart(r):
			buf.WriteRune(r)
		case unicode.Is(unicode.Mn, r) && buf.Len() > 0:
			buf.WriteRune(r)
		case isGLEIFIntraWordPunct(r) && buf.Len() > 0 && i+1 < len(runes) && isGLEIFWordStart(runes[i+1]):
			if r == '’' {
				r = '\''
			}
			buf.WriteRune(r)
		default:
			flush()
		}
	}
	flush()
	return tokens
}

// gleifBrandTokens strips only trailing legal-suffix tokens (including dotted
// forms such as "N.V." or "B.V."). Leading and interior tokens that coincide
// with legal suffixes (e.g. "SL" in "SL Green Realty Corp." or "Company" in
// "Zurich Holding Company Of America, Inc.") are preserved.
func gleifBrandTokens(name string) []string {
	tokens := gleifTokens(name)
	end := len(tokens)
	for end > 0 {
		key := strings.ReplaceAll(tokens[end-1], ".", "")
		if !whoisdata.LegalSuffixes[key] {
			break
		}
		end--
	}
	return tokens[:end]
}

func legalNameHasBrandPrefix(legalName string, brand []string) bool {
	if len(brand) == 0 {
		return false
	}
	tokens := gleifTokens(legalName)
	if len(tokens) < len(brand) {
		return false
	}
	for i, token := range brand {
		if tokens[i] != token {
			return false
		}
	}
	return true
}

func isResidualUnlinked(record leiRecord) bool {
	if hasRelationshipRecord(record.Relationships.DirectParent) || hasRelationshipRecord(record.Relationships.UltimateParent) {
		return false
	}
	if len(record.Relationships.HeadOffice.Links) > 0 || len(record.Relationships.FundManager.Links) > 0 {
		return false
	}
	return true
}

func hasRelationshipRecord(entry leiRelationshipEntry) bool {
	return entry.Links["relationship-record"] != ""
}

func isNotFound(err error) bool {
	return err != nil && strings.Contains(err.Error(), fmt.Sprintf("status %d", http.StatusNotFound))
}

// resolveEntity picks the root (exact legal-name match > ultimate holding > intermediate holding > first linked candidate) and a branded subsidiary for inheritUltimateParent.
func (p *GLEIFPlugin) resolveEntity(ctx context.Context, name string) (*leiRecord, int, *leiRecord, error) {
	leis, err := p.fuzzyResolve(ctx, name)
	if err != nil {
		return nil, 0, nil, err
	}

	brand := gleifBrandTokens(name)
	namesLegalEntity := hasLegalSuffix(name)
	var intermediate, fallback, subsidiary *leiRecord
	var intermediateRank, fallbackRank int
	topActive := true

	for i, lei := range leis {
		if ctx.Err() != nil {
			return nil, 0, nil, ctx.Err()
		}

		record, err := p.getRecord(ctx, lei)
		if err != nil {
			if ctx.Err() != nil {
				return nil, 0, nil, ctx.Err()
			}
			log.Printf("[gleif] candidate %s failed: %v", lei, err)
			continue
		}
		if record.Attributes.Entity.Status != "ACTIVE" {
			continue
		}
		isTop := topActive
		topActive = false

		parent := hasParent(record)
		children := hasDirectChildren(record) || hasUltimateChildren(record)
		if !parent && !children {
			// Records without relationship links (legacy fixtures) fall back to the probe.
			children = p.hasChildren(ctx, record)
		}
		if ctx.Err() != nil {
			return nil, 0, nil, ctx.Err()
		}
		if !parent && !children {
			continue
		}

		legalName := record.Attributes.Entity.LegalName.Name
		if isTop && namesLegalEntity && sameLegalName(name, legalName) {
			return record, i, subsidiary, nil
		}

		branded := legalNameHasBrandPrefix(legalName, brand)
		if subsidiary == nil && branded && hasRelationshipRecord(record.Relationships.UltimateParent) {
			subsidiary = record
		}

		holding := children && branded
		switch {
		case holding && !parent:
			return record, i, subsidiary, nil
		case holding && intermediate == nil:
			intermediate, intermediateRank = record, i
		case !holding && fallback == nil:
			fallback, fallbackRank = record, i
		}
	}

	if intermediate != nil {
		return intermediate, intermediateRank, subsidiary, nil
	}

	return fallback, fallbackRank, subsidiary, nil
}

// hasLegalSuffix reports whether name ends in a legal form ("AG", "A/S", "N.V."), i.e. names one entity, not a brand.
func hasLegalSuffix(name string) bool {
	fields := strings.Fields(strings.ToLower(name))
	if len(fields) < 2 {
		return false
	}

	suffix := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return -1
	}, fields[len(fields)-1])

	return whoisdata.LegalSuffixes[suffix]
}

func sameLegalName(a, b string) bool {
	return strings.EqualFold(strings.Join(strings.Fields(a), " "), strings.Join(strings.Fields(b), " "))
}

// ── API methods ───────────────────────────────────────────────────────────────

// hasChildren reports whether the entity has any direct or ultimate children in GLEIF.
// Checks relationship links on the record first to avoid extra HTTP calls, falling
// back to /direct-children?page[size]=1 when neither link is populated.
func (p *GLEIFPlugin) hasChildren(ctx context.Context, record *leiRecord) bool {
	if record == nil || record.ID == "" || record.ID == "." || record.ID == ".." {
		return false
	}
	if hasDirectChildren(record) || hasUltimateChildren(record) {
		return true
	}
	u := fmt.Sprintf("%s/lei-records/%s/direct-children?page[size]=1",
		p.gleifBase(), url.PathEscape(record.ID))
	body, err := p.client.GetWithHeaders(ctx, u, gleifHeaders)
	if err != nil {
		return false
	}
	var resp leiChildrenResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return false
	}
	return resp.Meta.Pagination.Total > 0
}

// fuzzyResolve uses GLEIF's fuzzycompletions endpoint to resolve a company name
// to candidate LEIs, ordered by match quality.
func (p *GLEIFPlugin) fuzzyResolve(ctx context.Context, name string) ([]string, error) {
	u := fmt.Sprintf("%s/fuzzycompletions?field=entity.legalName&q=%s",
		p.gleifBase(), url.QueryEscape(name))
	body, err := p.client.GetWithHeaders(ctx, u, gleifHeaders)
	if err != nil {
		return nil, fmt.Errorf("gleif: fuzzy resolve: %w", err)
	}
	var resp fuzzyCompletionResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("gleif: fuzzy resolve parse: %w", err)
	}
	var leis []string
	for _, d := range resp.Data {
		if lei := d.Relationships.LEIRecords.Data.ID; lei != "" {
			leis = append(leis, lei)
		}
	}
	return strutil.Unique(leis), nil
}

func (p *GLEIFPlugin) getRecord(ctx context.Context, lei string) (*leiRecord, error) {
	u := fmt.Sprintf("%s/lei-records/%s", p.gleifBase(), url.PathEscape(lei))
	body, err := p.client.GetWithHeaders(ctx, u, gleifHeaders)
	if err != nil {
		return nil, fmt.Errorf("gleif: get record %s: %w", lei, err)
	}
	var resp struct {
		Data leiRecord `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("gleif: get record parse: %w", err)
	}
	return &resp.Data, nil
}

func (p *GLEIFPlugin) getDirectParent(ctx context.Context, lei string) (string, error) {
	u := fmt.Sprintf("%s/lei-records/%s/direct-parent-relationship", p.gleifBase(), url.PathEscape(lei))
	body, err := p.client.GetWithHeaders(ctx, u, gleifHeaders)
	if err != nil {
		return "", fmt.Errorf("gleif: direct parent of %s: %w", lei, err)
	}
	var resp leiRelationshipResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("gleif: direct parent parse: %w", err)
	}
	return resp.Data.Attributes.Relationship.EndNode.ID, nil
}

func (p *GLEIFPlugin) getUltimateParent(ctx context.Context, lei string) (string, error) {
	u := fmt.Sprintf("%s/lei-records/%s/ultimate-parent-relationship", p.gleifBase(), url.PathEscape(lei))
	body, err := p.client.GetWithHeaders(ctx, u, gleifHeaders)
	if err != nil {
		return "", fmt.Errorf("gleif: ultimate parent of %s: %w", lei, err)
	}
	var resp leiRelationshipResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("gleif: ultimate parent parse: %w", err)
	}
	return resp.Data.Attributes.Relationship.EndNode.ID, nil
}

func (p *GLEIFPlugin) getChildren(ctx context.Context, lei string) ([]leiRecord, error) {
	records, err := p.getRelationRecords(ctx, lei, "direct-children")
	if err != nil {
		return records, fmt.Errorf("gleif: children of %s: %w", lei, err)
	}
	return records, nil
}

func (p *GLEIFPlugin) getRelationRecords(ctx context.Context, lei, relation string) ([]leiRecord, error) {
	if lei == "" || lei == "." || lei == ".." {
		return nil, nil
	}
	var all []leiRecord
	for page := 1; ; page++ {
		u := fmt.Sprintf("%s/lei-records/%s/%s?page[size]=200&page[number]=%d",
			p.gleifBase(), url.PathEscape(lei), relation, page)
		body, err := p.client.GetWithHeaders(ctx, u, gleifHeaders)
		if err != nil {
			return all, fmt.Errorf("gleif: %s page %d of %s: %w", relation, page, lei, err)
		}
		var resp leiChildrenResponse
		if err := json.Unmarshal(body, &resp); err != nil {
			return all, fmt.Errorf("gleif: %s parse: %w", relation, err)
		}
		all = append(all, resp.Data...)
		if len(resp.Data) == 0 ||
			resp.Meta.Pagination.LastPage == 0 ||
			resp.Meta.Pagination.CurrentPage >= resp.Meta.Pagination.LastPage ||
			page >= resp.Meta.Pagination.LastPage {
			break
		}
		if page >= maxGLEIFPages {
			log.Printf("[gleif] %s for %s truncated at page cap %d (lastPage=%d, total=%d)",
				relation, lei, maxGLEIFPages, resp.Meta.Pagination.LastPage, resp.Meta.Pagination.Total)
			break
		}
		select {
		case <-ctx.Done():
			return all, ctx.Err()
		default:
		}
	}
	return all, nil
}

// ── Helpers ───────────────────────────────────────────────────────────────────

// hasParent reports whether the record has a registered direct or ultimate parent LEI.
func hasParent(record *leiRecord) bool {
	return hasRelationshipRecord(record.Relationships.DirectParent) ||
		hasRelationshipRecord(record.Relationships.UltimateParent)
}

// recordToPreseed converts a GLEIF LEI record to a FindingPreseed with
// decomposed confidence signals. Reads enrichment state from p.
func (p *GLEIFPlugin) recordToPreseed(record leiRecord, relation, corporateParent string) plugins.Finding {
	entity := record.Attributes.Entity
	name := entity.LegalName.Name
	data := map[string]any{
		"preseed_type":       "organization-name",
		"preseed_title":      name,
		"lei":                record.ID,
		"source":             "gleif",
		"external_reference": fmt.Sprintf("https://search.gleif.org/#/record/%s", url.PathEscape(record.ID)),
	}
	if corporateParent != "" {
		data["corporate_parent"] = corporateParent
	}

	f := plugins.Finding{
		Type:   plugins.FindingPreseed,
		Value:  name,
		Source: "gleif",
		Data:   data,
	}
	addEntityData(f.Data, entity)

	// Signal 1: Name resolution quality — how well fuzzycompletions matched.
	if p.candidateRank == 0 {
		plugins.AddConfidence(&f, 15,
			fmt.Sprintf("Resolved %q to GLEIF entity %q (top candidate)", p.orgName, p.primaryName))
	} else {
		plugins.AddConfidence(&f, 10,
			fmt.Sprintf("Resolved %q to GLEIF entity %q (candidate #%d; skipped %d earlier candidates)",
				p.orgName, p.primaryName, p.candidateRank+1, p.candidateRank))
	}

	// Signal 2: Relationship provenance. A top-ranked resolution plus a
	// registered direct relationship reaches the high-confidence threshold;
	// indirect subsidiaries, siblings, and later resolution candidates remain reviewable.
	switch relation {
	case "direct-parent":
		plugins.AddConfidence(&f, 50,
			fmt.Sprintf("LEI registry lists %q as direct parent of %q", name, p.primaryName))
	case "ultimate-parent":
		plugins.AddConfidence(&f, 50,
			fmt.Sprintf("LEI registry lists %q as ultimate parent of %q", name, p.primaryName))
	case "subsidiary-ultimate-parent":
		plugins.AddConfidence(&f, 40,
			fmt.Sprintf("LEI registry lists %q as ultimate parent of a subsidiary of %q (not recorded on %q itself)", name, p.primaryName, p.primaryName))
	case "subsidiary":
		plugins.AddConfidence(&f, 50,
			fmt.Sprintf("LEI registry lists %q as direct subsidiary of %q", name, p.primaryName))
	case "ultimate-subsidiary":
		plugins.AddConfidence(&f, 40,
			fmt.Sprintf("LEI registry lists %q as ultimate (indirect) subsidiary of %q", name, p.primaryName))
	case "ultimate-subsidiary-incomplete":
		plugins.AddConfidence(&f, 40,
			fmt.Sprintf("LEI registry lists %q as ultimate subsidiary of %q (direct-children lookup incomplete)", name, p.primaryName))
	case "sibling":
		plugins.AddConfidence(&f, 30,
			fmt.Sprintf("Shares corporate parent with %q (discovered via LEI hierarchy)", p.primaryName))
	case "branch":
		plugins.AddConfidence(&f, 50,
			fmt.Sprintf("LEI registry lists %q as international branch of %q", name, corporateParent))
	case "ultimate-subsidiary-branch":
		plugins.AddConfidence(&f, 40,
			fmt.Sprintf("LEI registry lists %q as international branch of ultimate subsidiary %q", name, corporateParent))
	case "sibling-branch":
		plugins.AddConfidence(&f, 30,
			fmt.Sprintf("LEI registry lists %q as international branch of sibling %q", name, corporateParent))
	}

	return f
}

func addEntityData(data map[string]any, entity leiEntity) {
	if alternateNames := collectAlternateNames(entity); len(alternateNames) > 0 {
		data["alternate_names"] = alternateNames
	}
	if entity.Industry != "" {
		data["industry"] = entity.Industry
	}
	if len(entity.KnownWebsites) > 0 {
		data["known_websites"] = entity.KnownWebsites
	}

	address := preferredAddress(entity)
	addIfPresent(data, "country", address.Country)
	addIfPresent(data, "province", address.Region)
	addIfPresent(data, "city", address.City)
	addIfPresent(data, "street_address", strings.Join(address.AddressLines, ", "))
	addIfPresent(data, "postal_code", address.PostalCode)
}

func collectAlternateNames(entity leiEntity) []string {
	names := make([]string, 0, len(entity.OtherNames)+len(entity.TransliteratedOtherNames))
	for _, alternateName := range append(entity.OtherNames, entity.TransliteratedOtherNames...) {
		if alternateName.Name != "" {
			names = append(names, alternateName.Name)
		}
	}
	return strutil.Unique(names)
}

func preferredAddress(entity leiEntity) leiAddress {
	if entity.HeadquartersAddress.hasData() {
		return entity.HeadquartersAddress
	}
	return entity.LegalAddress
}

func (a leiAddress) hasData() bool {
	return len(a.AddressLines) > 0 || a.City != "" || a.Region != "" || a.Country != "" || a.PostalCode != ""
}

func addIfPresent(data map[string]any, key, value string) {
	if value != "" {
		data[key] = value
	}
}

// ── API response types ─────────────────────────────────────────────────────────

type leiRecord struct {
	ID            string           `json:"id"`
	Attributes    leiAttributes    `json:"attributes"`
	Relationships leiRelationships `json:"relationships"`
}

type leiAttributes struct {
	Entity leiEntity `json:"entity"`
}

type leiEntity struct {
	LegalName                leiLegalName   `json:"legalName"`
	OtherNames               []leiLegalName `json:"otherNames"`
	TransliteratedOtherNames []leiLegalName `json:"transliteratedOtherNames"`
	LegalAddress             leiAddress     `json:"legalAddress"`
	HeadquartersAddress      leiAddress     `json:"headquartersAddress"`
	Jurisdiction             string         `json:"jurisdiction"`
	Category                 string         `json:"category"`
	Industry                 string         `json:"industry"`
	KnownWebsites            []string       `json:"knownWebsites"`
	Status                   string         `json:"status"`
}

type leiLegalName struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

type leiAddress struct {
	AddressLines []string `json:"addressLines"`
	City         string   `json:"city"`
	Region       string   `json:"region"`
	Country      string   `json:"country"`
	PostalCode   string   `json:"postalCode"`
}

type leiRelationships struct {
	DirectParent     leiRelationshipEntry `json:"direct-parent"`
	UltimateParent   leiRelationshipEntry `json:"ultimate-parent"`
	DirectChildren   leiRelationshipEntry `json:"direct-children"`
	UltimateChildren leiRelationshipEntry `json:"ultimate-children"`
	HeadOffice       leiRelationshipEntry `json:"head-office"`
	FundManager      leiRelationshipEntry `json:"fund-manager"`
	Branches         leiRelationshipEntry `json:"branches"`
}

type leiRelationshipEntry struct {
	Links map[string]string `json:"links"`
}

type leiMeta struct {
	Pagination leiPagination `json:"pagination"`
}

type leiPagination struct {
	CurrentPage int `json:"currentPage"`
	PerPage     int `json:"perPage"`
	From        int `json:"from"`
	To          int `json:"to"`
	Total       int `json:"total"`
	LastPage    int `json:"lastPage"`
}

type leiRelationshipResponse struct {
	Data leiRelationshipData `json:"data"`
}

type leiRelationshipData struct {
	Attributes leiRelationshipAttributes `json:"attributes"`
}

type leiRelationshipAttributes struct {
	Relationship leiRelationshipNodes `json:"relationship"`
}

type leiRelationshipNodes struct {
	StartNode leiNode `json:"startNode"`
	EndNode   leiNode `json:"endNode"`
}

type leiNode struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

type leiChildrenResponse struct {
	Data []leiRecord `json:"data"`
	Meta leiMeta     `json:"meta"`
}

type fuzzyCompletionResponse struct {
	Data []struct {
		Relationships struct {
			LEIRecords struct {
				Data struct {
					ID string `json:"id"`
				} `json:"data"`
			} `json:"lei-records"`
		} `json:"relationships"`
	} `json:"data"`
}
