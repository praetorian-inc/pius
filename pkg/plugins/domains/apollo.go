package domains

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"unicode"

	"github.com/praetorian-inc/pius/pkg/cache"
	"github.com/praetorian-inc/pius/pkg/client"
	"github.com/praetorian-inc/pius/pkg/plugins"
	"github.com/praetorian-inc/pius/pkg/whois"
	"golang.org/x/net/publicsuffix"
)

const (
	apolloDefaultBaseURL       = "https://api.apollo.io"
	apolloSearchPerPage        = 10
	confApolloDomainEnrich     = 85
	confApolloOrgSearchDirect  = 55
	confApolloOrgSearchEmail   = 45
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
	return "Apollo.io: discovers org domains via organization enrichment API (requires APOLLO_API_KEY)"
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

	cacheKey := strings.ToLower(orgName + "|" + domain)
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
	justification := fmt.Sprintf("Apollo resolved the organization through the known domain %q", domain)
	for i := range findings {
		plugins.AddConfidence(&findings[i], confApolloDomainEnrich, justification)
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
	PrimaryDomain    *string  `json:"primary_domain,omitempty"`
	PersonnelDomains []string `json:"personnel_domains,omitempty"`
	WebsiteURL       *string  `json:"website_url,omitempty"`
	BlogURL          *string  `json:"blog_url,omitempty"`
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
		OrganizationName: orgName,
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
	domain := stripScheme(raw)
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
	return findings
}

func buildOrgSearchFindings(orgName string, match *apolloMatchedOrg, enriched *apolloOrg) []plugins.Finding {
	seen := make(map[string]bool)
	var findings []plugins.Finding

	directJust := fmt.Sprintf(
		"Apollo organization-name search matched %q for query %q without a known domain; organization-name matches require review",
		match.name, orgName,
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
	return findings
}

// ── Org-name matching and deduplication ───────────────────────────────────────

func apolloOrgNameMatches(queryTokens []string, candidateName string) bool {
	if len(queryTokens) == 0 {
		return false
	}
	candTokens := gleifBrandTokens(candidateName)
	return len(candTokens) > 0 && slices.Equal(queryTokens, candTokens)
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
	for _, rec := range resp.Organizations {
		if apolloOrgNameMatches(queryTokens, rec.Name) {
			dedup.add(rec, false)
		}
	}
	for _, rec := range resp.Accounts {
		if apolloOrgNameMatches(queryTokens, rec.Name) {
			dedup.add(rec, true)
		}
	}

	if len(dedup.candidates) != 1 {
		return nil, false
	}
	return dedup.candidates[0], true
}

type apolloCandidateSet struct {
	candidates []*apolloMatchedOrg
	byOrgID    map[string]*apolloMatchedOrg
	byDomain   map[string]*apolloMatchedOrg
}

func (s *apolloCandidateSet) add(rec apolloSearchOrg, isAccount bool) {
	incoming := parseApolloSearchOrg(rec, isAccount)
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

func parseApolloSearchOrg(rec apolloSearchOrg, isAccount bool) *apolloMatchedOrg {
	orgID := strings.TrimSpace(rec.OrganizationID)
	if !isAccount {
		orgID = cmp.Or(orgID, strings.TrimSpace(rec.ID))
	}

	var primaryDomain string
	if rec.PrimaryDomain != nil {
		primaryDomain = stripScheme(*rec.PrimaryDomain)
	}
	if primaryDomain == "" && rec.Domain != nil {
		primaryDomain = stripScheme(*rec.Domain)
	}

	m := &apolloMatchedOrg{
		orgID:         orgID,
		name:          strings.TrimSpace(rec.Name),
		primaryDomain: primaryDomain,
	}
	if rec.WebsiteURL != nil && strings.TrimSpace(*rec.WebsiteURL) != "" {
		m.websiteURLs = []string{strings.TrimSpace(*rec.WebsiteURL)}
	}
	if rec.BlogURL != nil && strings.TrimSpace(*rec.BlogURL) != "" {
		m.blogURLs = []string{strings.TrimSpace(*rec.BlogURL)}
	}
	return m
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

// stripScheme extracts a normalized, plausible non-IP hostname and strips a
// leading "www." prefix when the remainder is still a registrable domain.
// "https://www.acme.com/about" → "acme.com", "https://www.com" → "www.com".
func stripScheme(raw string) string {
	host := extractPlausibleHost(raw)
	if host == "" {
		return ""
	}
	if trimmed, ok := strings.CutPrefix(host, "www."); ok {
		if _, err := publicsuffix.EffectiveTLDPlusOne(trimmed); err == nil {
			return trimmed
		}
	}
	return host
}

// extractPlausibleHost parses raw as an HTTP(S) URL or bare host, rejecting IPs,
// non-HTTP(S) schemes, userinfo, and implausible hostnames while preserving
// host-exact prefixes such as "www.".
func extractPlausibleHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if _, err := netip.ParseAddr(strings.Trim(raw, "[]")); err == nil {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !isPlausibleHostname(host) {
		return ""
	}
	return host
}

func isPlausibleHostname(host string) bool {
	if !whois.IsPlausibleDomain(host) {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !isPlausibleDNSLabel(label) {
			return false
		}
	}
	return strings.ContainsFunc(labels[len(labels)-1], isHostnameLetter)
}

func isPlausibleDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, r := range label {
		if !isDNSLabelRune(r) {
			return false
		}
	}
	return true
}

func isDNSLabelRune(r rune) bool {
	if r == '-' || (r >= '0' && r <= '9') {
		return true
	}
	if isHostnameLetter(r) {
		return true
	}
	return r >= 0x80 && unicode.IsDigit(r)
}

func isHostnameLetter(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 0x80 && unicode.IsLetter(r))
}
