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

	if domain == "" && (orgName == "" || len(gleifBrandTokens(orgName)) == 0) {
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
	ctx context.Context,
	c *cache.APICache,
	cacheKey, apiKey, orgName, domain string,
) ([]plugins.Finding, error) {
	org, err := p.enrichByDomain(ctx, apiKey, domain)
	if err != nil {
		return nil, err
	}

	findings := p.extractFindings(orgName, org)
	directJust := fmt.Sprintf("Apollo resolved the organization through the known domain %q", domain)
	for i := range findings {
		if findings[i].Data["field"] == "suborganization" {
			subName, _ := findings[i].Data["suborg"].(string)
			plugins.AddConfidence(&findings[i], confApolloSuborg, apolloSuborgJustification(domain, orgName, subName, false))
			continue
		}
		plugins.AddConfidence(&findings[i], confApolloDomainEnrich, directJust)
	}

	if c != nil {
		c.Set(cacheKey, findings)
	}
	return findings, nil
}

func (p *ApolloPlugin) runOrgNameSearch(
	ctx context.Context,
	c *cache.APICache,
	cacheKey, apiKey, orgName string,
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
	ctx context.Context,
	apiKey, orgName, primaryDomain string,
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

	slog.Warn(
		"apollo: follow-up domain enrichment failed; falling back to search findings",
		"org", orgName,
		"domain", primaryDomain,
		"error", err,
	)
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

type apolloSearchRequest struct {
	OrganizationName string `json:"q_organization_name"`
	Page             int    `json:"page"`
	PerPage          int    `json:"per_page"`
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

func (p *ApolloPlugin) key() string {
	if p.apiKey != "" {
		return p.apiKey
	}
	return os.Getenv("APOLLO_API_KEY")
}

func (p *ApolloPlugin) apolloBaseURL() string {
	if p.baseURL != "" {
		return strings.TrimRight(p.baseURL, "/")
	}
	return apolloDefaultBaseURL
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
	reqBytes, err := json.Marshal(apolloSearchRequest{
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

func appendApolloFinding(
	findings []plugins.Finding,
	seen map[string]bool,
	orgName, raw, field string,
	score int,
	justification string,
) []plugins.Finding {
	domain := normalizeApolloDomain(raw)
	if domain == "" || seen[domain] {
		return findings
	}
	seen[domain] = true
	f := plugins.Finding{
		Type:   plugins.FindingDomain,
		Value:  domain,
		Source: "apollo",
		Data:   map[string]any{"org": orgName, "field": field},
	}
	if justification != "" {
		plugins.AddConfidence(&f, score, justification)
	}
	return append(findings, f)
}

func (p *ApolloPlugin) extractFindings(orgName string, org *apolloOrg) []plugins.Finding {
	if org == nil {
		return nil
	}
	seen := make(map[string]bool)
	var findings []plugins.Finding

	if org.PrimaryDomain != nil {
		findings = appendApolloFinding(findings, seen, orgName, *org.PrimaryDomain, "primary_domain", 0, "")
	}
	if org.WebsiteURL != nil {
		findings = appendApolloFinding(findings, seen, orgName, *org.WebsiteURL, "website_url", 0, "")
	}
	if org.BlogURL != nil {
		findings = appendApolloFinding(findings, seen, orgName, *org.BlogURL, "blog_url", 0, "")
	}
	for _, d := range org.PersonnelDomains {
		findings = appendApolloFinding(findings, seen, orgName, d, "personnel_domain", 0, "")
	}
	return appendApolloSuborgFindings(findings, seen, orgName, org.Suborganizations, 0, nil)
}

func appendApolloSuborgFindings(
	findings []plugins.Finding,
	seen map[string]bool,
	orgName string,
	suborgs []apolloSuborg,
	score int,
	justify func(subName string) string,
) []plugins.Finding {
	for _, sub := range suborgs {
		if sub.WebsiteURL == nil {
			continue
		}
		subName := strings.TrimSpace(sub.Name)
		var just string
		if justify != nil {
			just = justify(subName)
		}
		prevLen := len(findings)
		findings = appendApolloFinding(findings, seen, orgName, *sub.WebsiteURL, "suborganization", score, just)
		if len(findings) > prevLen && subName != "" {
			findings[len(findings)-1].Data["suborg"] = subName
		}
	}
	return findings
}

func apolloSuborgJustification(domain, orgName, subName string, fromOrgSearch bool) string {
	subLabel := "suborganization"
	if subName != "" {
		subLabel = fmt.Sprintf("suborganization %q", subName)
	}
	if fromOrgSearch {
		return fmt.Sprintf(
			"Apollo follow-up domain enrichment for %q (matched via organization-name search for %q) returned %s website; requires review",
			domain, orgName, subLabel,
		)
	}
	return fmt.Sprintf(
		"Apollo enrichment for known domain %q returned %s website; subsidiary domains require review",
		domain, subLabel,
	)
}

func buildOrgSearchFindings(orgName string, match *apolloMatchedOrg, enriched *apolloOrg) []plugins.Finding {
	seen := make(map[string]bool)
	var findings []plugins.Finding

	directJust := fmt.Sprintf(
		"Apollo organization-name search matched %q for query %q without a known domain; organization-name matches require review",
		cmp.Or(match.name, match.primaryDomain), orgName,
	)
	personnelJust := fmt.Sprintf(
		"Apollo follow-up domain enrichment for %q (matched via organization-name search for %q) returned personnel email domain; requires review",
		match.primaryDomain, orgName,
	)

	addDirect := func(raw, field string) {
		findings = appendApolloFinding(findings, seen, orgName, raw, field, confApolloOrgSearchDirect, directJust)
	}
	addDirectPtr := func(raw *string, field string) {
		if raw != nil {
			addDirect(*raw, field)
		}
	}

	var extra apolloOrg
	if enriched != nil {
		extra = *enriched
	}

	addDirect(match.primaryDomain, "primary_domain")
	addDirectPtr(extra.PrimaryDomain, "primary_domain")
	for _, raw := range match.websiteURLs {
		addDirect(raw, "website_url")
	}
	addDirectPtr(extra.WebsiteURL, "website_url")
	for _, raw := range match.blogURLs {
		addDirect(raw, "blog_url")
	}
	addDirectPtr(extra.BlogURL, "blog_url")
	for _, raw := range extra.PersonnelDomains {
		findings = appendApolloFinding(findings, seen, orgName, raw, "personnel_domain", confApolloOrgSearchEmail, personnelJust)
	}
	return appendApolloSuborgFindings(
		findings, seen, orgName, extra.Suborganizations, confApolloSuborg,
		func(subName string) string {
			return apolloSuborgJustification(match.primaryDomain, orgName, subName, true)
		},
	)
}

// ── Org-name matching and deduplication ───────────────────────────────────────

func isApolloSuffixWord(word string) bool {
	cleaned := strings.ReplaceAll(strings.TrimRight(word, ".,;"), ".", "")
	return whoisdata.LegalSuffixes[strings.ToLower(cleaned)]
}

// apolloSearchQuery trims trailing corporate legal suffixes (and any dangling
// "&" left behind, e.g. "Tiffany & Co." or "Acme GmbH & Co. KG") for Apollo's
// q_organization_name filter while preserving hyphens, casing, apostrophes,
// and interior punctuation. Falls back to the trimmed input if stripping would
// empty the string.
func apolloSearchQuery(orgName string) string {
	trimmed := strings.TrimSpace(orgName)
	words := strings.Fields(trimmed)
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
	q := strings.TrimRight(strings.Join(words[:end], " "), ",; ")
	return cmp.Or(q, trimmed)
}

func apolloOrgNameMatches(queryTokens []string, candidateName string) bool {
	if len(queryTokens) == 0 {
		return false
	}
	candTokens := gleifBrandTokens(candidateName)
	return len(candTokens) > 0 && slices.Equal(queryTokens, candTokens)
}

func apolloCandidateMatches(queryTokens []string, candidateName, primaryDomain string) bool {
	return apolloOrgNameMatches(queryTokens, candidateName) ||
		apolloDomainLabelMatches(queryTokens, primaryDomain)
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

func selectUniqueApolloOrg(orgName string, resp *apolloSearchResponse) (*apolloMatchedOrg, bool) {
	if resp == nil {
		return nil, false
	}
	queryTokens := gleifBrandTokens(orgName)
	if len(queryTokens) == 0 {
		return nil, false
	}

	dedup := apolloCandidateSet{
		byOrgID:  make(map[string]*apolloMatchedOrg),
		byDomain: make(map[string]*apolloMatchedOrg),
	}
	dedup.addMatching(queryTokens, resp.Organizations, false)
	dedup.addMatching(queryTokens, resp.Accounts, true)

	candidates := slices.DeleteFunc(dedup.candidates, func(c *apolloMatchedOrg) bool {
		return !c.hasDomains()
	})
	if len(candidates) != 1 {
		return nil, false
	}
	return candidates[0], true
}

type apolloCandidateSet struct {
	candidates []*apolloMatchedOrg
	byOrgID    map[string]*apolloMatchedOrg
	byDomain   map[string]*apolloMatchedOrg
}

func (s *apolloCandidateSet) addMatching(queryTokens []string, records []apolloSearchOrg, isAccount bool) {
	for _, rec := range records {
		incoming := parseApolloSearchOrg(rec, isAccount)
		if apolloCandidateMatches(queryTokens, incoming.name, incoming.primaryDomain) {
			s.add(incoming)
		}
	}
}

func (s *apolloCandidateSet) add(incoming *apolloMatchedOrg) {
	orgID := incoming.orgID
	primaryDomain := incoming.primaryDomain

	if orgID != "" {
		if existing, ok := s.byOrgID[orgID]; ok {
			s.mergeByOrgID(existing, incoming)
			return
		}
	}
	if primaryDomain != "" {
		if existing, ok := s.byDomain[primaryDomain]; ok {
			existing.mergeFrom(incoming)
			if orgID != "" {
				existing.orgID = cmp.Or(existing.orgID, orgID)
				if _, exists := s.byOrgID[orgID]; !exists {
					s.byOrgID[orgID] = existing
				}
			}
			return
		}
	}

	s.candidates = append(s.candidates, incoming)
	if orgID != "" {
		s.byOrgID[orgID] = incoming
	}
	if primaryDomain != "" {
		s.byDomain[primaryDomain] = incoming
	}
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

func (s *apolloCandidateSet) mergeByOrgID(existing, incoming *apolloMatchedOrg) {
	if existing.primaryDomain != "" && incoming.primaryDomain != "" && existing.primaryDomain != incoming.primaryDomain {
		// Conflicting primary domains under the same ID: keep distinct so caller fails closed.
		s.candidates = append(s.candidates, incoming)
		return
	}

	existing.mergeFrom(incoming)
	if existing.primaryDomain != "" || incoming.primaryDomain == "" {
		return
	}

	existing.primaryDomain = incoming.primaryDomain
	other, exists := s.byDomain[incoming.primaryDomain]
	if !exists || other == existing {
		s.byDomain[incoming.primaryDomain] = existing
		return
	}

	existing.mergeFrom(other)
	s.byDomain[incoming.primaryDomain] = existing
	for id, ptr := range s.byOrgID {
		if ptr == other {
			s.byOrgID[id] = existing
		}
	}
	s.candidates = slices.DeleteFunc(s.candidates, func(c *apolloMatchedOrg) bool { return c == other })
}

func (c *apolloMatchedOrg) mergeFrom(other *apolloMatchedOrg) {
	c.name = cmp.Or(c.name, other.name)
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

func checkApolloErrorEnvelope(env apolloErrorEnvelope, apiKey string) error {
	sanitize := func(s string) string {
		return client.SanitizeErrorText(s, apolloMaxErrorMessageBytes, apiKey)
	}
	errMsg := parseApolloErrorField(env.Error)
	code := sanitize(env.ErrorCode)

	if errMsg != "" {
		safeMsg := sanitize(errMsg)
		if code != "" {
			return fmt.Errorf("apollo: API error (%s): %s", code, safeMsg)
		}
		return fmt.Errorf("apollo: API error: %s", safeMsg)
	}

	if code != "" {
		detail := sanitize(cmp.Or(strings.TrimSpace(env.Message), strings.TrimSpace(env.Detail)))
		if detail != "" {
			return fmt.Errorf("apollo: API error (%s): %s", code, detail)
		}
		return fmt.Errorf("apollo: API error (%s)", code)
	}

	for _, field := range []string{env.Message, env.Detail} {
		lower := strings.ToLower(field)
		if strings.Contains(lower, "invalid access credentials") ||
			strings.Contains(lower, "insufficient credits") ||
			strings.Contains(lower, "invalid api key") {
			return fmt.Errorf("apollo: API error: %s", sanitize(field))
		}
	}
	return nil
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
