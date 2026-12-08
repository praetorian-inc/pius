package domains

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/praetorian-inc/pius/pkg/cache"
	"github.com/praetorian-inc/pius/pkg/client"
	"github.com/praetorian-inc/pius/pkg/plugins"
	whoisdata "github.com/praetorian-inc/pius/pkg/whois/data"
	"golang.org/x/net/publicsuffix"
)

const (
	apolloDefaultBaseURL       = "https://api.apollo.io"
	apolloCacheVersion         = "v3"
	apolloSearchPerPage        = 100
	confApolloDomainEnrich     = 85
	confApolloOrgSearchDirect  = 55
	confApolloOrgSearchEmail   = 45
	confApolloSuborg           = 45
	minApolloDomainLabelLen    = 3
	apolloMaxErrorMessageBytes = 256
)

func init() {
	plugins.Register("apollo", func() plugins.Plugin {
		return &ApolloPlugin{client: client.New()}
	})
}

// ApolloPlugin discovers domains associated with an organization via the
// Apollo.io organization enrichment and company search APIs.
//
// Phase 0 (independent): runs concurrently, requires only OrgName.
// Requires APOLLO_API_KEY environment variable.
// Results are cached in ~/.pius/cache/ with a 24-hour TTL to conserve API credits.
type ApolloPlugin struct {
	client   *client.Client
	baseURL  string          // override for testing; empty means use real Apollo API
	apiCache *cache.APICache // injected in tests; nil = lazy init on first Run
	apiKey   string          // set by NewApolloPlugin; falls back to APOLLO_API_KEY when empty
	noCache  bool            // set by NewApolloPlugin; skips the on-disk cache entirely
}

// NewApolloPlugin builds the plugin around a caller-supplied client and API key,
// so embedders can route its egress through their own transport and resolve the
// key from their own secret store instead of the environment. The on-disk cache
// is disabled: embedders run in ephemeral containers where it never warms, and a
// stale entry would silently bypass the caller's transport.
func NewApolloPlugin(c *client.Client, apiKey string) *ApolloPlugin {
	return &ApolloPlugin{client: c, apiKey: apiKey, noCache: true}
}

func (p *ApolloPlugin) Name() string { return "apollo" }
func (p *ApolloPlugin) Description() string {
	return "Apollo.io: discovers org domains via organization enrichment and company search APIs (requires APOLLO_API_KEY)"
}
func (p *ApolloPlugin) Category() string { return "domain" }
func (p *ApolloPlugin) Phase() int       { return 0 }
func (p *ApolloPlugin) Mode() string     { return plugins.ModePassive }

func (p *ApolloPlugin) Accepts(input plugins.Input) bool {
	return input.OrgName != "" && p.key() != ""
}

func (p *ApolloPlugin) Run(ctx context.Context, input plugins.Input) ([]plugins.Finding, error) {
	apiKey := p.key()
	orgName := strings.TrimSpace(input.OrgName)
	domain := strings.TrimSpace(input.Domain)

	if domain == "" && (orgName == "" || len(apolloBrandTokens(orgName)) == 0) {
		return nil, nil
	}

	cacheKey := strings.ToLower(apolloCacheVersion + "|" + orgName + "|" + domain)
	c := p.getCache()
	if c != nil {
		var cached []plugins.Finding
		if c.Get(cacheKey, &cached) {
			return cached, nil
		}
	}

	if domain != "" {
		return p.runDomainEnrich(ctx, c, cacheKey, apiKey, orgName, domain)
	}
	return p.runOrgNameSearch(ctx, c, cacheKey, apiKey, orgName)
}

// ── Main execution paths ──────────────────────────────────────────────────────

func (p *ApolloPlugin) runDomainEnrich(
	ctx context.Context, c *cache.APICache, cacheKey, apiKey, orgName, domain string,
) ([]plugins.Finding, error) {
	org, err := p.enrichByDomain(ctx, apiKey, domain)
	if err != nil {
		return nil, err
	}

	directJust := fmt.Sprintf("Apollo resolved the organization through the known domain %q", domain)
	findings := buildApolloFindings(orgName, nil, org, apolloScoring{
		directScore: confApolloDomainEnrich,
		emailScore:  confApolloDomainEnrich,
		suborgScore: confApolloSuborg,
		directJust:  directJust,
		emailJust:   directJust,
		suborgJust: func(sub string) string {
			return fmt.Sprintf("Apollo enrichment for known domain %q returned %s website; subsidiary domains require review", domain, sub)
		},
	})
	if c != nil {
		c.Set(cacheKey, findings)
	}
	return findings, nil
}

func (p *ApolloPlugin) runOrgNameSearch(
	ctx context.Context, c *cache.APICache, cacheKey, apiKey, orgName string,
) ([]plugins.Finding, error) {
	searchResp, err := p.searchByOrgName(ctx, apiKey, orgName)
	if err != nil {
		return nil, err
	}

	match, ok := selectUniqueApolloOrg(orgName, searchResp)
	if !ok {
		if c != nil {
			c.Set(cacheKey, ([]plugins.Finding)(nil))
		}
		return nil, nil
	}

	enrichedOrg, enrichDegraded, err := p.followUpEnrich(ctx, apiKey, orgName, match.primaryDomain)
	if err != nil {
		return nil, err
	}

	findings := buildOrgSearchFindings(orgName, match, enrichedOrg)
	if c != nil && !enrichDegraded {
		c.Set(cacheKey, findings)
	}
	return findings, nil
}

func (p *ApolloPlugin) followUpEnrich(
	ctx context.Context, apiKey, orgName, primaryDomain string,
) (*apolloOrg, bool, error) {
	if primaryDomain == "" {
		return nil, false, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}

	enrichedOrg, err := p.enrichByDomain(ctx, apiKey, primaryDomain)
	if err == nil {
		return enrichedOrg, false, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, false, ctxErr
	}

	slog.Warn("apollo: follow-up domain enrichment failed; falling back to search findings",
		"org", orgName, "domain", primaryDomain, "error", err)
	return nil, true, nil
}

// ── Apollo API types and HTTP calls ───────────────────────────────────────────

type apolloResponse struct {
	Organization apolloOrg `json:"organization"`
}

type apolloOrg struct {
	PrimaryDomain    *string        `json:"primary_domain,omitempty"`
	PersonnelDomains []string       `json:"personnel_domains,omitempty"`
	WebsiteURL       *string        `json:"website_url,omitempty"`
	BlogURL          *string        `json:"blog_url,omitempty"`
	Suborganizations []apolloSuborg `json:"suborganizations,omitempty"`
}

type apolloSuborg struct {
	Name       string  `json:"name,omitempty"`
	WebsiteURL *string `json:"website_url,omitempty"`
}

type apolloSearchResponse struct {
	Organizations []apolloSearchOrg `json:"organizations"`
	Accounts      []apolloSearchOrg `json:"accounts"`
}

type apolloSearchOrg struct {
	ID             string  `json:"id,omitempty"`
	OrganizationID string  `json:"organization_id,omitempty"`
	Name           string  `json:"name,omitempty"`
	PrimaryDomain  *string `json:"primary_domain,omitempty"`
	Domain         *string `json:"domain,omitempty"`
	WebsiteURL     *string `json:"website_url,omitempty"`
	BlogURL        *string `json:"blog_url,omitempty"`
}

type apolloErrorEnvelope struct {
	Error     json.RawMessage `json:"error,omitempty"`
	ErrorCode string          `json:"error_code,omitempty"`
	Message   string          `json:"message,omitempty"`
	Detail    string          `json:"detail,omitempty"`
}

type apolloMatchedOrg struct {
	orgID         string
	name          string
	primaryDomain string
	websiteURLs   []string
	blogURLs      []string
}

func (p *ApolloPlugin) key() string { return cmp.Or(p.apiKey, os.Getenv("APOLLO_API_KEY")) }

func (p *ApolloPlugin) apolloBaseURL() string {
	return strings.TrimRight(cmp.Or(p.baseURL, apolloDefaultBaseURL), "/")
}

func (p *ApolloPlugin) getCache() *cache.APICache {
	if p.noCache {
		return nil
	}
	if p.apiCache != nil {
		return p.apiCache
	}
	c, err := cache.NewAPI("", "apollo")
	if err != nil {
		slog.Warn("apollo: cache init failed", "error", err)
		return nil
	}
	p.apiCache = c
	return c
}

func apolloHeaders(apiKey string) map[string]string {
	return map[string]string{
		"X-Api-Key":     apiKey,
		"Accept":        "application/json",
		"Content-Type":  "application/json",
		"Cache-Control": "no-cache",
	}
}

func (p *ApolloPlugin) enrichByDomain(ctx context.Context, apiKey, domain string) (*apolloOrg, error) {
	enrichURL := fmt.Sprintf("%s/api/v1/organizations/enrich?domain=%s", p.apolloBaseURL(), url.QueryEscape(domain))
	body, err := p.client.GetWithHeaders(ctx, enrichURL, apolloHeaders(apiKey))
	if err != nil {
		return nil, fmt.Errorf("apollo: enrich domain %q: %w", domain, err)
	}

	var resp apolloResponse
	if err := decodeApolloObject(body, apiKey, &resp); err != nil {
		return nil, err
	}
	return &resp.Organization, nil
}

func (p *ApolloPlugin) searchByOrgName(ctx context.Context, apiKey, orgName string) (*apolloSearchResponse, error) {
	reqBytes, err := json.Marshal(struct {
		OrganizationName string `json:"q_organization_name"`
		Page             int    `json:"page"`
		PerPage          int    `json:"per_page"`
	}{
		OrganizationName: apolloSearchQuery(orgName),
		Page:             1,
		PerPage:          apolloSearchPerPage,
	})
	if err != nil {
		return nil, fmt.Errorf("apollo: marshal search request for %q: %w", orgName, err)
	}

	searchURL := p.apolloBaseURL() + "/api/v1/mixed_companies/search"
	body, err := p.client.PostWithHeaders(ctx, searchURL, reqBytes, apolloHeaders(apiKey))
	if err != nil {
		return nil, fmt.Errorf("apollo: search org %q: %w", orgName, err)
	}

	var resp apolloSearchResponse
	if err := decodeApolloObject(body, apiKey, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ── Findings extraction ───────────────────────────────────────────────────────

type apolloScoring struct {
	directScore, emailScore, suborgScore int
	directJust, emailJust                string
	suborgJust                           func(subLabel string) string
}

type apolloFindingBuilder struct {
	orgName string
	seen    map[string]bool
	out     []plugins.Finding
}

func (b *apolloFindingBuilder) add(raw, field string, score int, justification, suborg string) {
	domain := normalizeApolloDomain(raw)
	if domain == "" || b.seen[domain] {
		return
	}
	b.seen[domain] = true
	data := map[string]any{"org": b.orgName, "field": field}
	if suborg != "" {
		data["suborg"] = suborg
	}
	f := plugins.Finding{Type: plugins.FindingDomain, Value: domain, Source: "apollo", Data: data}
	if justification != "" {
		plugins.AddConfidence(&f, score, justification)
	}
	b.out = append(b.out, f)
}

func (b *apolloFindingBuilder) addPtr(raw *string, field string, score int, justification string) {
	if raw != nil {
		b.add(*raw, field, score, justification, "")
	}
}

func (b *apolloFindingBuilder) addAll(raws []string, field string, score int, justification string) {
	for _, raw := range raws {
		b.add(raw, field, score, justification, "")
	}
}

func formatSuborgJust(fn func(string) string, subName string) string {
	if fn == nil {
		return ""
	}
	if subName != "" {
		return fn(fmt.Sprintf("suborganization %q", subName))
	}
	return fn("suborganization")
}

func buildApolloFindings(orgName string, match *apolloMatchedOrg, org *apolloOrg, s apolloScoring) []plugins.Finding {
	b := apolloFindingBuilder{orgName: orgName, seen: make(map[string]bool)}
	var m apolloMatchedOrg
	if match != nil {
		m = *match
	}
	var extra apolloOrg
	if org != nil {
		extra = *org
	}

	b.add(m.primaryDomain, "primary_domain", s.directScore, s.directJust, "")
	b.addPtr(extra.PrimaryDomain, "primary_domain", s.directScore, s.directJust)
	b.addAll(m.websiteURLs, "website_url", s.directScore, s.directJust)
	b.addPtr(extra.WebsiteURL, "website_url", s.directScore, s.directJust)
	b.addAll(m.blogURLs, "blog_url", s.directScore, s.directJust)
	b.addPtr(extra.BlogURL, "blog_url", s.directScore, s.directJust)
	b.addAll(extra.PersonnelDomains, "personnel_domain", s.emailScore, s.emailJust)
	for _, sub := range extra.Suborganizations {
		if sub.WebsiteURL != nil {
			subName := strings.TrimSpace(sub.Name)
			b.add(*sub.WebsiteURL, "suborganization", s.suborgScore, formatSuborgJust(s.suborgJust, subName), subName)
		}
	}
	return b.out
}

func (p *ApolloPlugin) extractFindings(orgName string, org *apolloOrg) []plugins.Finding {
	return buildApolloFindings(orgName, nil, org, apolloScoring{})
}

func buildOrgSearchFindings(orgName string, match *apolloMatchedOrg, enriched *apolloOrg) []plugins.Finding {
	return buildApolloFindings(orgName, match, enriched, apolloScoring{
		directScore: confApolloOrgSearchDirect,
		emailScore:  confApolloOrgSearchEmail,
		suborgScore: confApolloSuborg,
		directJust: fmt.Sprintf(
			"Apollo organization-name search matched %q for query %q without a known domain; organization-name matches require review",
			cmp.Or(match.name, match.primaryDomain), orgName,
		),
		emailJust: fmt.Sprintf(
			"Apollo follow-up domain enrichment for %q (matched via organization-name search for %q) returned personnel email domain; requires review",
			match.primaryDomain, orgName,
		),
		suborgJust: func(sub string) string {
			return fmt.Sprintf(
				"Apollo follow-up domain enrichment for %q (matched via organization-name search for %q) returned %s website; requires review",
				match.primaryDomain, orgName, sub,
			)
		},
	})
}

// ── Org-name matching and deduplication ───────────────────────────────────────

func isApolloSuffixWord(word string) bool {
	cleaned := strings.ReplaceAll(strings.TrimRight(word, ".,;"), ".", "")
	cleaned = strings.ReplaceAll(cleaned, "/", "")
	return whoisdata.LegalSuffixes[strings.ToLower(cleaned)]
}

// stripApolloTrailingSuffixes trims trailing corporate legal suffixes (including
// slash-separated forms like "A/S" or "N/V" and any dangling "&" left behind,
// e.g. "Tiffany & Co." or "Acme GmbH & Co. KG") while preserving hyphens,
// casing, apostrophes, and interior punctuation. Returns "" when all words are
// suffixes.
func stripApolloTrailingSuffixes(orgName string) string {
	words := strings.Fields(orgName)
	end := len(words)
	for end > 0 {
		if isApolloSuffixWord(words[end-1]) {
			end--
			continue
		}
		if words[end-1] == "&" && end < len(words) {
			end--
			continue
		}
		break
	}
	return strings.TrimRight(strings.Join(words[:end], " "), ",; ")
}

func apolloSearchQuery(orgName string) string {
	return cmp.Or(stripApolloTrailingSuffixes(orgName), strings.TrimSpace(orgName))
}

func apolloBrandTokens(name string) []string {
	return gleifBrandTokens(stripApolloTrailingSuffixes(name))
}

func apolloOrgNameMatches(queryTokens []string, candidateName string) bool {
	return len(queryTokens) > 0 && slices.Equal(queryTokens, apolloBrandTokens(candidateName))
}

// apolloDomainLabelMatches rescues post-acquisition rebrands (e.g. query
// "Genoox" returning name "Franklin by QIAGEN" with primary_domain
// "genoox.com") by matching the registrable domain's left-most label against
// queryTokens. Rejects ultra-short queries (< 3 joined chars, including
// single-char or "a-b" hyphen-inflated labels) and Punycode "xn--" labels to
// avoid acronym collisions and IDN homoglyph mismatches.
func apolloDomainLabelMatches(queryTokens []string, primaryDomain string) bool {
	if len(queryTokens) == 0 || primaryDomain == "" {
		return false
	}
	joined := strings.Join(queryTokens, "")
	if len(joined) < minApolloDomainLabelLen {
		return false
	}
	etld1, err := publicsuffix.EffectiveTLDPlusOne(primaryDomain)
	if err != nil {
		return false
	}
	label, _, ok := strings.Cut(etld1, ".")
	if !ok || strings.HasPrefix(label, "xn--") {
		return false
	}
	return label == joined || slices.Equal(gleifTokens(label), queryTokens)
}

func collectApolloCandidates(resp *apolloSearchResponse, match func(*apolloMatchedOrg) bool) []*apolloMatchedOrg {
	var candidates []*apolloMatchedOrg
	for _, group := range []struct {
		records   []apolloSearchOrg
		isAccount bool
	}{
		{resp.Organizations, false},
		{resp.Accounts, true},
	} {
		for _, rec := range group.records {
			incoming := parseApolloSearchOrg(rec, group.isAccount)
			if match(incoming) {
				candidates = mergeApolloCandidate(candidates, incoming)
			}
		}
	}
	return slices.DeleteFunc(candidates, func(c *apolloMatchedOrg) bool {
		return !c.hasDomains()
	})
}

func selectUniqueApolloOrg(orgName string, resp *apolloSearchResponse) (*apolloMatchedOrg, bool) {
	if resp == nil {
		return nil, false
	}
	queryTokens := apolloBrandTokens(orgName)
	if len(queryTokens) == 0 {
		return nil, false
	}

	candidates := collectApolloCandidates(resp, func(c *apolloMatchedOrg) bool {
		return apolloOrgNameMatches(queryTokens, c.name)
	})
	if len(candidates) == 0 {
		candidates = collectApolloCandidates(resp, func(c *apolloMatchedOrg) bool {
			return apolloDomainLabelMatches(queryTokens, c.primaryDomain)
		})
	}
	if len(candidates) != 1 {
		return nil, false
	}
	return candidates[0], true
}

// canMergeApolloOrg reports whether a and b represent the same organization:
// non-empty primary domains must match (conflicting domains never merge even
// under the same orgID); otherwise they must share a non-empty orgID.
func canMergeApolloOrg(a, b *apolloMatchedOrg) bool {
	if a.primaryDomain != "" && b.primaryDomain != "" {
		return a.primaryDomain == b.primaryDomain
	}
	return a.orgID != "" && a.orgID == b.orgID
}

// mergeApolloCandidate folds incoming into matching candidates in place,
// collapsing transitive bridges (e.g. an orgID-only stub linked to a
// domain-only account by a third record) while keeping conflicting primary
// domains distinct so callers fail closed.
func mergeApolloCandidate(candidates []*apolloMatchedOrg, incoming *apolloMatchedOrg) []*apolloMatchedOrg {
	var target *apolloMatchedOrg
	out := candidates[:0]
	for _, existing := range candidates {
		if !canMergeApolloOrg(existing, incoming) {
			out = append(out, existing)
			continue
		}
		if target == nil {
			existing.mergeFrom(incoming)
			target = existing
			out = append(out, existing)
			continue
		}
		if canMergeApolloOrg(target, existing) {
			target.mergeFrom(existing)
			continue
		}
		out = append(out, existing)
	}
	if target == nil {
		out = append(out, incoming)
	}
	return out
}

func normalizeApolloDomainPtr(raw *string) string {
	if raw == nil {
		return ""
	}
	return normalizeApolloDomain(*raw)
}

func parseApolloSearchOrg(rec apolloSearchOrg, isAccount bool) *apolloMatchedOrg {
	orgID := strings.TrimSpace(rec.OrganizationID)
	if !isAccount {
		orgID = cmp.Or(orgID, strings.TrimSpace(rec.ID))
	}
	m := &apolloMatchedOrg{
		orgID:         orgID,
		name:          strings.TrimSpace(rec.Name),
		primaryDomain: cmp.Or(normalizeApolloDomainPtr(rec.PrimaryDomain), normalizeApolloDomainPtr(rec.Domain)),
	}
	if website := normalizeApolloDomainPtr(rec.WebsiteURL); website != "" {
		m.websiteURLs = []string{website}
	}
	if blog := normalizeApolloDomainPtr(rec.BlogURL); blog != "" {
		m.blogURLs = []string{blog}
	}
	return m
}

func (c *apolloMatchedOrg) hasDomains() bool {
	return c.primaryDomain != "" || len(c.websiteURLs) > 0 || len(c.blogURLs) > 0
}

func (c *apolloMatchedOrg) mergeFrom(other *apolloMatchedOrg) {
	c.orgID = cmp.Or(c.orgID, other.orgID)
	c.name = cmp.Or(c.name, other.name)
	c.primaryDomain = cmp.Or(c.primaryDomain, other.primaryDomain)
	c.websiteURLs = append(c.websiteURLs, other.websiteURLs...)
	c.blogURLs = append(c.blogURLs, other.blogURLs...)
}

// ── Error envelope decoding and secret redaction ──────────────────────────────

func decodeApolloObject(body []byte, apiKey string, dst any) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("apollo: malformed JSON response: expected JSON object")
	}

	var envelope apolloErrorEnvelope
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return fmt.Errorf("apollo: malformed JSON response: %w", err)
	}
	if err := checkApolloErrorEnvelope(envelope, apiKey); err != nil {
		return err
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return fmt.Errorf("apollo: decode response: %w", err)
	}
	return nil
}

var apolloErrorHints = []string{"invalid access credentials", "insufficient credits", "invalid api key"}

func checkApolloErrorEnvelope(env apolloErrorEnvelope, apiKey string) error {
	msg := parseApolloErrorField(env.Error)
	code := client.SanitizeErrorText(env.ErrorCode, apolloMaxErrorMessageBytes, apiKey)
	if msg == "" {
		if code != "" {
			msg = cmp.Or(strings.TrimSpace(env.Message), strings.TrimSpace(env.Detail))
		} else if msg = matchApolloErrorHint(env.Message, env.Detail); msg == "" {
			return nil
		}
	}
	safeMsg := client.SanitizeErrorText(msg, apolloMaxErrorMessageBytes, apiKey)
	if code != "" {
		if safeMsg != "" {
			return fmt.Errorf("apollo: API error (%s): %s", code, safeMsg)
		}
		return fmt.Errorf("apollo: API error (%s)", code)
	}
	return fmt.Errorf("apollo: API error: %s", safeMsg)
}

func matchApolloErrorHint(fields ...string) string {
	for _, f := range fields {
		lower := strings.ToLower(f)
		if slices.ContainsFunc(apolloErrorHints, func(h string) bool { return strings.Contains(lower, h) }) {
			return f
		}
	}
	return ""
}

func parseApolloErrorField(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("false")) {
		return ""
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			return strings.TrimSpace(s)
		}
	}
	return string(trimmed)
}

// ── Hostname extraction and normalization ─────────────────────────────────────

// normalizeApolloDomain extracts a canonical ASCII (Punycode) multi-label,
// non-IP hostname from an Apollo URL or domain field, stripping a leading
// "www." prefix when the remainder is still a registrable domain.
// "https://www.acme.com/about" → "acme.com", "https://www.com" → "www.com".
func normalizeApolloDomain(raw string) string {
	rawHost, ok := parseApolloHost(raw)
	if !ok {
		return ""
	}
	host, err := canonicalizeDomain(rawHost)
	if err != nil || !isPlausibleApolloHost(host) {
		return ""
	}
	if trimmed, ok := strings.CutPrefix(host, "www."); ok {
		if _, err := publicsuffix.EffectiveTLDPlusOne(trimmed); err == nil {
			return trimmed
		}
	}
	return host
}

func parseApolloHost(raw string) (string, bool) {
	u, _, err := parseHostURL(raw)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return "", false
	}
	return u.Hostname(), true
}

// isPlausibleApolloHost rejects IPs, single-label names, trailing empty labels,
// all-numeric TLDs, and bare public suffixes (e.g. "co.uk") on an already
// IDNA-validated ASCII hostname.
func isPlausibleApolloHost(host string) bool {
	if !isDomainName(host) {
		return false
	}
	idx := strings.LastIndexByte(host, '.')
	if idx <= 0 {
		return false
	}
	if !strings.ContainsFunc(host[idx+1:], func(r rune) bool {
		return r >= 'a' && r <= 'z'
	}) {
		return false
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil
}
