package domains

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	piuscache "github.com/praetorian-inc/pius/pkg/cache"
	"github.com/praetorian-inc/pius/pkg/client"
	"github.com/praetorian-inc/pius/pkg/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ── Shared test helpers ───────────────────────────────────────────────────────

type apolloSearchReq struct {
	QOrgName string `json:"q_organization_name"`
	Page     int    `json:"page"`
	PerPage  int    `json:"per_page"`
}

type apolloMock struct {
	mu             sync.Mutex
	searchCalls    atomic.Int32
	enrichCalls    atomic.Int32
	searchMethod   string
	searchKey      string
	searchReq      apolloSearchReq
	searchDecodeOK bool
	enrichMethod   string
	enrichKey      string
	enrichDomain   string
	unexpected     []string
}

type wantApolloFinding struct {
	field, suborg string
	score         int
	needsReview   bool
}

func newApolloMock(t *testing.T, apiKey string, searchFn, enrichFn http.HandlerFunc) (*ApolloPlugin, *apolloMock) {
	t.Helper()
	t.Setenv("APOLLO_API_KEY", apiKey)
	m := &apolloMock{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/mixed_companies/search":
			m.searchCalls.Add(1)
			var req apolloSearchReq
			decErr := json.NewDecoder(r.Body).Decode(&req)
			m.mu.Lock()
			m.searchMethod, m.searchKey, m.searchReq, m.searchDecodeOK = r.Method, r.Header.Get("X-Api-Key"), req, decErr == nil
			m.mu.Unlock()
			if searchFn == nil {
				http.Error(w, "unexpected search call", http.StatusInternalServerError)
				return
			}
			searchFn(w, r)
		case "/api/v1/organizations/enrich":
			m.enrichCalls.Add(1)
			m.mu.Lock()
			m.enrichMethod, m.enrichKey, m.enrichDomain = r.Method, r.Header.Get("X-Api-Key"), r.URL.Query().Get("domain")
			m.mu.Unlock()
			if enrichFn == nil {
				http.Error(w, "unexpected enrich call", http.StatusInternalServerError)
				return
			}
			enrichFn(w, r)
		default:
			m.mu.Lock()
			m.unexpected = append(m.unexpected, r.Method+" "+r.URL.Path)
			m.mu.Unlock()
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := piuscache.NewAPI(t.TempDir(), "apollo")
	require.NoError(t, err)
	return &ApolloPlugin{client: client.NewNoRetry(), baseURL: srv.URL, apiCache: c}, m
}

func staticJSON(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func assertApolloFindings(t *testing.T, findings []plugins.Finding, orgName string, want map[string]wantApolloFinding) map[string]plugins.Finding {
	t.Helper()
	byVal := make(map[string]plugins.Finding, len(findings))
	for _, f := range findings {
		require.NotContains(t, byVal, f.Value, "duplicate finding for domain %q", f.Value)
		byVal[f.Value] = f
	}
	require.Len(t, byVal, len(want))
	for domain, w := range want {
		f, ok := byVal[domain]
		require.True(t, ok, "expected finding %q", domain)
		assert.Equal(t, plugins.FindingDomain, f.Type)
		assert.Equal(t, "apollo", f.Source)
		assert.Equal(t, orgName, f.Data["org"])
		if w.field != "" {
			assert.Equal(t, w.field, f.Data["field"])
		}
		if w.suborg != "" {
			assert.Equal(t, w.suborg, f.Data["suborg"])
		} else {
			assert.NotContains(t, f.Data, "suborg")
		}
		if w.score > 0 {
			require.Len(t, f.Confidences, 1)
			assert.Equal(t, w.score, f.Confidences[0].Score, "score for %q", domain)
			assert.Equal(t, w.needsReview, plugins.NeedsReview(f), "NeedsReview for %q", domain)
		}
	}
	return byVal
}

func apolloStrPtr(s string) *string { return &s }

func assertApolloErrorNotCached(t *testing.T, input plugins.Input, status int, body, apiKey string) error {
	t.Helper()
	h := staticJSON(status, body)
	p, m := newApolloMock(t, apiKey, h, h)

	f1, err1 := p.Run(context.Background(), input)
	require.Error(t, err1)
	assert.Empty(t, f1)
	f2, err2 := p.Run(context.Background(), input)
	require.Error(t, err2)
	assert.Empty(t, f2)

	assert.Equal(t, int32(2), m.searchCalls.Load()+m.enrichCalls.Load(), "error response must not be cached")
	if input.Domain == "" {
		assert.Equal(t, int32(0), m.enrichCalls.Load(), "search error must not trigger follow-up enrich")
	}
	return err1
}

// ── 1. Metadata, registry & Accepts ───────────────────────────────────────────

func TestApolloPlugin_MetadataAndAccepts(t *testing.T) {
	reg, ok := plugins.Get("apollo")
	require.True(t, ok, "apollo plugin must be registered")
	assert.Contains(t, plugins.List(), "apollo")
	assert.Equal(t, "apollo", reg.Name())
	assert.Equal(t, 0, reg.Phase())
	assert.Equal(t, "domain", reg.Category())
	assert.Equal(t, plugins.ModePassive, reg.Mode())
	assert.Contains(t, reg.Description(), "Apollo.io")
	assert.Contains(t, reg.Description(), "company search")
	assert.Contains(t, reg.Description(), "APOLLO_API_KEY")

	p := &ApolloPlugin{client: client.NewNoRetry()}
	t.Setenv("APOLLO_API_KEY", "test-key")
	assert.True(t, p.Accepts(plugins.Input{OrgName: "Acme Corp"}))
	assert.True(t, p.Accepts(plugins.Input{OrgName: "Acme Corp", Domain: "acme.com"}))
	assert.False(t, p.Accepts(plugins.Input{}))
	assert.False(t, p.Accepts(plugins.Input{Domain: "acme.com"}))

	t.Setenv("APOLLO_API_KEY", "")
	assert.False(t, p.Accepts(plugins.Input{OrgName: "Acme Corp"}))
}

// ── 2. Finding extraction, precedence & suborganizations ──────────────────────

func TestApolloPlugin_ExtractFindings(t *testing.T) {
	p := &ApolloPlugin{}

	t.Run("nil_and_empty_org", func(t *testing.T) {
		assert.Empty(t, p.extractFindings("Acme", nil))
		assert.Empty(t, p.extractFindings("Acme", &apolloOrg{}))
	})

	t.Run("fields_dedup_precedence_and_suborganizations", func(t *testing.T) {
		org := &apolloOrg{
			PrimaryDomain:    apolloStrPtr("www.verogen.com"),
			WebsiteURL:       apolloStrPtr("https://www.verogen-web.com/about"),
			BlogURL:          apolloStrPtr("https://blog.verogen.com/posts"),
			PersonnelDomains: []string{"verogen.com", "verogen-web.com", "blog.verogen.com", "verogen-mail.com", "verogen-mail.com"},
			Suborganizations: []apolloSuborg{
				{Name: "GED Match"},
				{Name: "Bad IP", WebsiteURL: apolloStrPtr("http://192.168.1.1")},
				{Name: "Bad Host", WebsiteURL: apolloStrPtr("localhost")},
				{Name: "  Match DNA  ", WebsiteURL: apolloStrPtr("http://www.matchdna.com/home")},
				{Name: "Duplicate Match DNA", WebsiteURL: apolloStrPtr("https://matchdna.com/other")},
				{Name: "   ", WebsiteURL: apolloStrPtr("https://unnamed-suborg.com")},
				{Name: "Primary Shadow", WebsiteURL: apolloStrPtr("https://www.verogen.com")},
				{Name: "Website Shadow", WebsiteURL: apolloStrPtr("https://verogen-web.com")},
				{Name: "Blog Shadow", WebsiteURL: apolloStrPtr("https://blog.verogen.com")},
				{Name: "Personnel Shadow", WebsiteURL: apolloStrPtr("https://verogen-mail.com")},
			},
		}

		assertApolloFindings(t, p.extractFindings("Verogen, Inc.", org), "Verogen, Inc.", map[string]wantApolloFinding{
			"verogen.com":        {field: "primary_domain"},
			"verogen-web.com":    {field: "website_url"},
			"blog.verogen.com":   {field: "blog_url"},
			"verogen-mail.com":   {field: "personnel_domain"},
			"matchdna.com":       {field: "suborganization", suborg: "Match DNA"},
			"unnamed-suborg.com": {field: "suborganization"},
		})

		// WebsiteURL beats BlogURL and PersonnelDomains on a shared host.
		assertApolloFindings(t, p.extractFindings("Acme", &apolloOrg{
			PrimaryDomain:    apolloStrPtr("acme.com"),
			WebsiteURL:       apolloStrPtr("https://shared.acme.com"),
			BlogURL:          apolloStrPtr("https://shared.acme.com/blog"),
			PersonnelDomains: []string{"shared.acme.com"},
		}), "Acme", map[string]wantApolloFinding{
			"acme.com":        {field: "primary_domain"},
			"shared.acme.com": {field: "website_url"},
		})
	})

	t.Run("build_org_search_distinct_enriched_primary_domain", func(t *testing.T) {
		match := &apolloMatchedOrg{orgID: "org_1", name: "Acme, Inc.", primaryDomain: "acme-legacy.com"}
		enriched := &apolloOrg{
			PrimaryDomain:    apolloStrPtr("www.acme.com"),
			PersonnelDomains: []string{"acme.com", "acme-mail.com"},
		}
		assertApolloFindings(t, buildOrgSearchFindings("Acme Corp", match, enriched), "Acme Corp", map[string]wantApolloFinding{
			"acme-legacy.com": {field: "primary_domain", score: confApolloOrgSearchDirect, needsReview: true},
			"acme.com":        {field: "primary_domain", score: confApolloOrgSearchDirect, needsReview: true},
			"acme-mail.com":   {field: "personnel_domain", score: confApolloOrgSearchEmail, needsReview: true},
		})
	})
}

// ── 3. Run: domain-anchored enrichment ────────────────────────────────────────

func TestApolloPlugin_Run_DomainEnrich(t *testing.T) {
	t.Run("qiagen_enrichment_and_suborganizations", func(t *testing.T) {
		body := `{"organization":{"primary_domain":"www.qiagen.com","website_url":"https://www.qiagen-web.com","personnel_domains":["qiagen-mail.com"],"suborganizations":[{"name":"QIAGEN Duplicate","website_url":"https://www.qiagen.com"},{"name":"Genoox","website_url":"http://www.genoox.com"},{"name":"Parse Biosciences","website_url":"https://www.parsebiosciences.com"},{"name":"Verogen, Inc.","website_url":"https://verogen.com"}]}}`
		p, m := newApolloMock(t, "test-key", nil, staticJSON(http.StatusOK, body))

		findings, err := p.Run(context.Background(), plugins.Input{OrgName: "QIAGEN", Domain: "qiagen.com"})
		require.NoError(t, err)
		assert.Equal(t, int32(0), m.searchCalls.Load())
		assert.Equal(t, int32(1), m.enrichCalls.Load())
		m.mu.Lock()
		assert.Equal(t, http.MethodGet, m.enrichMethod)
		assert.Equal(t, "qiagen.com", m.enrichDomain)
		assert.Equal(t, "test-key", m.enrichKey)
		assert.Empty(t, m.unexpected)
		m.mu.Unlock()

		byVal := assertApolloFindings(t, findings, "QIAGEN", map[string]wantApolloFinding{
			"qiagen.com":           {field: "primary_domain", score: 85, needsReview: false},
			"qiagen-web.com":       {field: "website_url", score: 85, needsReview: false},
			"qiagen-mail.com":      {field: "personnel_domain", score: 85, needsReview: false},
			"genoox.com":           {field: "suborganization", suborg: "Genoox", score: 45, needsReview: true},
			"parsebiosciences.com": {field: "suborganization", suborg: "Parse Biosciences", score: 45, needsReview: true},
			"verogen.com":          {field: "suborganization", suborg: "Verogen, Inc.", score: 45, needsReview: true},
		})
		assert.Contains(t, byVal["qiagen.com"].Confidences[0].Justification, "known domain")
		assert.Contains(t, byVal["qiagen.com"].Confidences[0].Justification, "qiagen.com")
		assert.Contains(t, strings.ToLower(byVal["genoox.com"].Confidences[0].Justification), "review")
	})

	t.Run("personnel_domains_null", func(t *testing.T) {
		p, _ := newApolloMock(t, "test-key", nil, staticJSON(http.StatusOK, `{"organization":{"primary_domain":"acme.com","personnel_domains":null}}`))
		findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme", Domain: "acme.com"})
		require.NoError(t, err)
		assertApolloFindings(t, findings, "Acme", map[string]wantApolloFinding{
			"acme.com": {field: "primary_domain", score: 85, needsReview: false},
		})
	})

	t.Run("empty_org_no_findings", func(t *testing.T) {
		p, m := newApolloMock(t, "test-key", nil, staticJSON(http.StatusOK, `{"organization":{}}`))
		findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Unknown Corp", Domain: "unknown.example"})
		require.NoError(t, err)
		assert.Nil(t, findings)
		assert.Equal(t, int32(1), m.enrichCalls.Load())
	})
}

// ── 4. Run: org-name search & live-probe fixtures ─────────────────────────────

func TestApolloPlugin_Run_OrgNameSearch(t *testing.T) {
	multiTieAcme := `{"organizations":[{"id":"o1","name":"Acme","primary_domain":"acme-1.com"},{"id":"o2","name":"Acme","primary_domain":"acme-2.com"},{"id":"o3","name":"Acme","primary_domain":"acme-3.com"},{"id":"o4","name":"Acme","primary_domain":"acme-4.com"},{"id":"o5","name":"Acme","primary_domain":"acme-5.com"},{"id":"o6","name":"Acme","primary_domain":"acme-6.com"},{"id":"o7","name":"Acme","primary_domain":"acme-7.com"},{"id":"o8","name":"Acme","primary_domain":null}]}`

	cases := []struct {
		name, orgName, wantQuery, wantEnrichDom string
		searchBody, enrichBody                  string
		want                                    map[string]wantApolloFinding
	}{
		{
			name: "parse_biosciences_inc", orgName: "Parse Biosciences Inc.", wantQuery: "Parse Biosciences", wantEnrichDom: "parsebiosciences.com",
			searchBody: `{"organizations":[{"id":"5da6b70a","name":"Parse Biosciences","primary_domain":"parsebiosciences.com"},{"id":"6727f6a4","name":"Parse Biosciences","primary_domain":null,"website_url":null,"blog_url":null}]}`,
			enrichBody: `{"organization":{"primary_domain":"parsebiosciences.com"}}`,
			want:       map[string]wantApolloFinding{"parsebiosciences.com": {field: "primary_domain", score: 55, needsReview: true}},
		},
		{
			name: "verogen_inc_suborganizations", orgName: "Verogen, Inc.", wantQuery: "Verogen", wantEnrichDom: "verogen.com",
			searchBody: `{"organizations":[{"id":"org_v","name":"Verogen, Inc.","primary_domain":"verogen.com"}]}`,
			enrichBody: `{"organization":{"primary_domain":"verogen.com","personnel_domains":null,"suborganizations":[{"name":"GED Match","website_url":null},{"name":"Match DNA","website_url":"http://www.matchdna.com"},{"name":"GEDmatch, Inc.","website_url":"http://www.gedmatch.com"}]}}`,
			want: map[string]wantApolloFinding{
				"verogen.com":  {field: "primary_domain", score: 55, needsReview: true},
				"matchdna.com": {field: "suborganization", suborg: "Match DNA", score: 45, needsReview: true},
				"gedmatch.com": {field: "suborganization", suborg: "GEDmatch, Inc.", score: 45, needsReview: true},
			},
		},
		{
			name: "genoox_rebrand", orgName: "Genoox", wantQuery: "Genoox", wantEnrichDom: "genoox.com",
			searchBody: `{"organizations":[{"id":"org_g","name":"Franklin by QIAGEN","primary_domain":"genoox.com","website_url":"http://www.genoox.com"}]}`,
			enrichBody: `{"organization":{"primary_domain":"genoox.com"}}`,
			want:       map[string]wantApolloFinding{"genoox.com": {field: "primary_domain", score: 55, needsReview: true}},
		},
		{
			name: "stat_dx_life_sl_domainless_stub", orgName: "STAT-Dx Life S.L.", wantQuery: "STAT-Dx Life",
			searchBody: `{"organizations":[{"id":"org_s","name":"STAT-DX LIFE SL","primary_domain":null,"website_url":null,"blog_url":null}]}`,
		},
		{
			name: "acme_corp_broad_multi_tie", orgName: "Acme Corp", wantQuery: "Acme",
			searchBody: multiTieAcme,
		},
		{
			name: "full_field_mix_and_justification", orgName: "Acme Corp", wantQuery: "Acme", wantEnrichDom: "acme.com",
			searchBody: `{"organizations":[{"id":"org_1","name":"Acme, Inc.","primary_domain":"acme.com","website_url":"https://www.acme.com","blog_url":"https://blog.acme.io"}]}`,
			enrichBody: `{"organization":{"primary_domain":"acme.com","website_url":"https://www.acme-web.com","blog_url":"https://blog.acme.io","personnel_domains":["acme.com","blog.acme.io","acme-corp.com"]}}`,
			want: map[string]wantApolloFinding{
				"acme.com":      {field: "primary_domain", score: 55, needsReview: true},
				"acme-web.com":  {field: "website_url", score: 55, needsReview: true},
				"blog.acme.io":  {field: "blog_url", score: 55, needsReview: true},
				"acme-corp.com": {field: "personnel_domain", score: 45, needsReview: true},
			},
		},
		{
			name: "website_only_skips_enrich", orgName: "Acme Corp", wantQuery: "Acme",
			searchBody: `{"organizations":[{"id":"org_1","name":"Acme Corp","primary_domain":null,"website_url":"https://www.acme-web.com"}]}`,
			want:       map[string]wantApolloFinding{"acme-web.com": {field: "website_url", score: 55, needsReview: true}},
		},
		{
			name: "empty_response_no_findings", orgName: "Unknown Corp", wantQuery: "Unknown",
			searchBody: `{"organizations":[],"accounts":[]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var enrichFn http.HandlerFunc
			var wantEnrichCalls int32
			if tc.enrichBody != "" {
				enrichFn, wantEnrichCalls = staticJSON(http.StatusOK, tc.enrichBody), 1
			}
			p, m := newApolloMock(t, "test-key", staticJSON(http.StatusOK, tc.searchBody), enrichFn)

			findings, err := p.Run(context.Background(), plugins.Input{OrgName: tc.orgName})
			require.NoError(t, err)
			assert.Equal(t, int32(1), m.searchCalls.Load())
			assert.Equal(t, wantEnrichCalls, m.enrichCalls.Load())

			m.mu.Lock()
			assert.Equal(t, http.MethodPost, m.searchMethod)
			assert.Equal(t, "test-key", m.searchKey)
			assert.True(t, m.searchDecodeOK)
			assert.Equal(t, apolloSearchReq{QOrgName: tc.wantQuery, Page: 1, PerPage: 100}, m.searchReq)
			if wantEnrichCalls > 0 {
				assert.Equal(t, http.MethodGet, m.enrichMethod)
				assert.Equal(t, tc.wantEnrichDom, m.enrichDomain)
				assert.Equal(t, "test-key", m.enrichKey)
			}
			assert.Empty(t, m.unexpected)
			m.mu.Unlock()

			if tc.want == nil {
				assert.Nil(t, findings)
				return
			}
			byVal := assertApolloFindings(t, findings, tc.orgName, tc.want)
			for _, f := range byVal {
				assert.Contains(t, f.Confidences[0].Justification, tc.orgName)
				assert.Contains(t, strings.ToLower(f.Confidences[0].Justification), "review")
			}
		})
	}

	t.Run("follow_up_enrich_degrades_gracefully_and_does_not_cache", func(t *testing.T) {
		searchBody := `{"organizations":[{"id":"org_1","name":"Acme Corp","primary_domain":"acme.com","website_url":"https://www.acme-web.com"}]}`
		for _, tc := range []struct {
			name   string
			status int
			body   string
		}{
			{"http_500", http.StatusInternalServerError, `internal server error`},
			{"error_envelope", http.StatusOK, `{"error":"You have insufficient credits"}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p, m := newApolloMock(t, "test-key", staticJSON(http.StatusOK, searchBody), staticJSON(tc.status, tc.body))
				f1, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})
				require.NoError(t, err)
				assertApolloFindings(t, f1, "Acme Corp", map[string]wantApolloFinding{
					"acme.com":     {field: "primary_domain", score: 55, needsReview: true},
					"acme-web.com": {field: "website_url", score: 55, needsReview: true},
				})
				f2, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})
				require.NoError(t, err)
				assert.Len(t, f2, 2)
				assert.Equal(t, int32(2), m.searchCalls.Load(), "degraded response must not be cached")
				assert.Equal(t, int32(2), m.enrichCalls.Load())
			})
		}
	})

	t.Run("follow_up_enrich_propagates_cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		p, m := newApolloMock(t, "test-key",
			staticJSON(http.StatusOK, `{"organizations":[{"id":"org_1","name":"Acme Corp","primary_domain":"acme.com"}]}`),
			func(_ http.ResponseWriter, r *http.Request) {
				cancel()
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
			},
		)
		findings, err := p.Run(ctx, plugins.Input{OrgName: "Acme Corp"})
		require.ErrorIs(t, err, context.Canceled)
		assert.Empty(t, findings)
		assert.Equal(t, int32(1), m.searchCalls.Load())
		assert.Equal(t, int32(1), m.enrichCalls.Load())
	})

	t.Run("all_suffix_query_skips_api", func(t *testing.T) {
		for _, orgName := range []string{"Co., Ltd.", "A/S"} {
			p, m := newApolloMock(t, "test-key", nil, nil)
			findings, err := p.Run(context.Background(), plugins.Input{OrgName: orgName})
			require.NoError(t, err)
			assert.Nil(t, findings)
			assert.Equal(t, int32(0), m.searchCalls.Load()+m.enrichCalls.Load())
		}
	})
}

// ── 5. Run: errors, redaction & envelope decoding ─────────────────────────────

func TestApolloPlugin_Run_Errors(t *testing.T) {
	const secretKey = "secret-apollo-key-12345"
	modes := []struct {
		name  string
		input plugins.Input
	}{
		{"domain_anchored", plugins.Input{OrgName: "Acme", Domain: "acme.com"}},
		{"org_name", plugins.Input{OrgName: "Acme"}},
	}

	for _, tc := range []struct {
		name, body, wantSub string
		status              int
		checkRedact         bool
	}{
		{"http_401_redacts", `{"error":"Invalid key secret-apollo-key-12345"}`, "apollo:", http.StatusUnauthorized, true},
		{"http_403", `{"error":"forbidden"}`, "apollo:", http.StatusForbidden, false},
		{"http_422_redacts", `{"message":"Rejected key secret-apollo-key-12345"}`, "apollo:", http.StatusUnprocessableEntity, true},
		{"http_429", `{"error":"rate limited"}`, "apollo:", http.StatusTooManyRequests, false},
		{"http_500", `{"error":"upstream failure"}`, "apollo:", http.StatusInternalServerError, false},
		{"malformed_syntax", `{bad`, "malformed JSON", http.StatusOK, false},
		{"malformed_null", `null`, "malformed JSON", http.StatusOK, false},
		{"malformed_array", `[]`, "malformed JSON", http.StatusOK, false},
		{"malformed_empty", ``, "malformed JSON", http.StatusOK, false},
		{"envelope_error_string_redacts", `{"error":"Invalid access credentials for secret-apollo-key-12345"}`, "Invalid access credentials", http.StatusOK, true},
		{"envelope_error_bool_true", `{"error":true}`, "apollo: API error", http.StatusOK, false},
		{"envelope_error_object_redacts", `{"error":{"detail":"bad secret-apollo-key-12345"}}`, "apollo: API error", http.StatusOK, true},
		{"envelope_error_code", `{"error_code":"RATE_LIMIT"}`, "RATE_LIMIT", http.StatusOK, false},
		{"envelope_message_credits", `{"message":"You have insufficient credits"}`, "insufficient credits", http.StatusOK, false},
		{"envelope_detail_invalid_key", `{"detail":"Invalid API key"}`, "Invalid API key", http.StatusOK, false},
	} {
		for _, mode := range modes {
			t.Run(tc.name+"/"+mode.name, func(t *testing.T) {
				err := assertApolloErrorNotCached(t, mode.input, tc.status, tc.body, secretKey)
				assert.Contains(t, err.Error(), tc.wantSub)
				if tc.checkRedact {
					assert.NotContains(t, err.Error(), secretKey)
					assert.Contains(t, err.Error(), "REDACTED")
				}
			})
		}
	}

	t.Run("network_error", func(t *testing.T) {
		for _, mode := range modes {
			p, _ := newApolloMock(t, secretKey, nil, nil)
			p.baseURL = "http://127.0.0.1:1"
			findings, err := p.Run(context.Background(), mode.input)
			require.Error(t, err)
			assert.Empty(t, findings)
		}
	})

	t.Run("overlong_error_capped_to_max_bytes", func(t *testing.T) {
		body, err := json.Marshal(map[string]string{"error": strings.Repeat("a", apolloMaxErrorMessageBytes+32) + " " + secretKey})
		require.NoError(t, err)
		var dst apolloResponse
		decodeErr := decodeApolloObject(body, secretKey, &dst)
		require.Error(t, decodeErr)
		payload, ok := strings.CutPrefix(decodeErr.Error(), "apollo: API error: ")
		require.True(t, ok)
		assert.LessOrEqual(t, len(payload), apolloMaxErrorMessageBytes)
		assert.NotContains(t, decodeErr.Error(), secretKey)
	})

	t.Run("benign_error_fields_succeed", func(t *testing.T) {
		for _, body := range []string{
			`{"error":"","organization":{"primary_domain":"acme.com"}}`,
			`{"error":null,"organization":{"primary_domain":"acme.com","description":"Not about insufficient credits"}}`,
			`{"error":false,"organization":{"primary_domain":"acme.com"}}`,
		} {
			var dst apolloResponse
			require.NoError(t, decodeApolloObject([]byte(body), secretKey, &dst))
			require.NotNil(t, dst.Organization.PrimaryDomain)
			assert.Equal(t, "acme.com", *dst.Organization.PrimaryDomain)
		}
	})
}

// ── 6. Run: caching & legacy key versioning ───────────────────────────────────

func TestApolloPlugin_Run_Cache(t *testing.T) {
	searchBody := `{"organizations":[{"id":"org_1","name":"Acme Corp","primary_domain":"acme.com"}]}`
	enrichOK := staticJSON(http.StatusOK, `{"organization":{"primary_domain":"www.acme.com","personnel_domains":["acme-mail.com"]}}`)

	t.Run("positive_and_negative_cache_hits", func(t *testing.T) {
		for _, tc := range []struct {
			name, searchBody        string
			input                   plugins.Input
			searchCalls, enrichCall int32
			wantCount               int
		}{
			{"positive_org_name", searchBody, plugins.Input{OrgName: "Acme Corp"}, 1, 1, 2},
			{"positive_domain_anchored", "", plugins.Input{OrgName: "Acme Corp", Domain: "acme.com"}, 0, 1, 2},
			{"negative_empty_search", `{"organizations":[],"accounts":[]}`, plugins.Input{OrgName: "Acme Corp"}, 1, 0, 0},
			{"negative_ambiguous_tie", `{"organizations":[{"id":"o1","name":"Acme Corp","primary_domain":"acme.com"},{"id":"o2","name":"Acme, Inc.","primary_domain":"acme-other.com"}]}`, plugins.Input{OrgName: "Acme Corp"}, 1, 0, 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var sFn, eFn http.HandlerFunc
				if tc.searchBody != "" {
					sFn = staticJSON(http.StatusOK, tc.searchBody)
				}
				if tc.enrichCall > 0 {
					eFn = enrichOK
				}
				p, m := newApolloMock(t, "test-key", sFn, eFn)
				f1, err := p.Run(context.Background(), tc.input)
				require.NoError(t, err)
				require.Len(t, f1, tc.wantCount)
				f2, err := p.Run(context.Background(), tc.input)
				require.NoError(t, err)
				assert.Equal(t, f1, f2)
				assert.Equal(t, tc.searchCalls, m.searchCalls.Load())
				assert.Equal(t, tc.enrichCall, m.enrichCalls.Load())
			})
		}
	})

	t.Run("ignores_legacy_unversioned_and_v2_entries", func(t *testing.T) {
		legacy := func(val string, score int) []plugins.Finding {
			f := plugins.Finding{Type: plugins.FindingDomain, Value: val, Source: "apollo"}
			plugins.AddConfidence(&f, score, "legacy base-branch entry")
			return []plugins.Finding{f}
		}
		orgWant := map[string]wantApolloFinding{
			"acme.com":      {field: "primary_domain", score: 55, needsReview: true},
			"acme-mail.com": {field: "personnel_domain", score: 45, needsReview: true},
		}
		domWant := map[string]wantApolloFinding{
			"acme.com":      {field: "primary_domain", score: 85, needsReview: false},
			"acme-mail.com": {field: "personnel_domain", score: 85, needsReview: false},
		}

		for _, tc := range []struct {
			name, legacyKey string
			legacyFindings  []plugins.Finding
			input           plugins.Input
			wantSearchCalls int32
			want            map[string]wantApolloFinding
		}{
			{"unversioned_org_high_conf", "acme corp|", legacy("acme.com", 70), plugins.Input{OrgName: "Acme Corp"}, 1, orgWant},
			{"unversioned_org_nil", "acme corp|", nil, plugins.Input{OrgName: "Acme Corp"}, 1, orgWant},
			{"v2_org_nil", "v2|acme corp|", nil, plugins.Input{OrgName: "Acme Corp"}, 1, orgWant},
			{"unversioned_domain_www", "acme corp|acme.com", legacy("www.acme.com", 85), plugins.Input{OrgName: "Acme Corp", Domain: "acme.com"}, 0, domWant},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p, m := newApolloMock(t, "test-key", staticJSON(http.StatusOK, searchBody), enrichOK)
				p.apiCache.Set(tc.legacyKey, tc.legacyFindings)
				var seeded []plugins.Finding
				require.True(t, p.apiCache.Get(tc.legacyKey, &seeded))

				f1, err := p.Run(context.Background(), tc.input)
				require.NoError(t, err)
				assertApolloFindings(t, f1, tc.input.OrgName, tc.want)
				f2, err := p.Run(context.Background(), tc.input)
				require.NoError(t, err)
				assert.Equal(t, f1, f2)
				assert.Equal(t, tc.wantSearchCalls, m.searchCalls.Load(), "second call must hit v3 cache")
				assert.Equal(t, int32(1), m.enrichCalls.Load())
			})
		}
	})
}

// ── 7. Hostname normalization ─────────────────────────────────────────────────

func TestNormalizeApolloDomain(t *testing.T) {
	for _, tt := range []struct{ input, expected string }{
		{"https://blog.acme.io:8443/posts?x=1", "blog.acme.io"},
		{"  EXAMPLE.COM.  ", "example.com"},
		{"https://acme.com/foo@bar", "acme.com"},
		{"acme.github.io", "acme.github.io"},
		{"https://münchen.de", "xn--mnchen-3ya.de"},
		{"https://mu\u0308nchen.de", "xn--mnchen-3ya.de"},
		{"https://xn--mnchen-3ya.de", "xn--mnchen-3ya.de"},
		{"https://WWW.ACME.COM/about", "acme.com"},
		{"https://www.münchen.de/about", "xn--mnchen-3ya.de"},
		{"https://www.blog.acme.io", "blog.acme.io"},
		{"https://www.com", "www.com"},
		{"www.co.uk", "www.co.uk"},
		{"https://www.公司.cn", "www.xn--55qx5d.cn"},
		{"co.uk", ""},
		{"https://com.au/about", ""},
		{"https://公司.cn", ""},
		{"github.io", ""},
		{"https://xn--example-.com", ""},
		{"https://" + strings.Repeat("a", 64) + ".com", ""},
		{"https://" + strings.Repeat("a", 56) + "ü.de", ""}, // 58 UTF-8 bytes <= 63, 64 Punycode bytes > 63
		{"http://192.168.1.1:8080", ""},
		{"http://[::1]:8080", ""},
		{"999.999.999.999", ""},
		{"localhost", ""},
		{"*.acme.com", ""},
		{"acme..com", ""},
		{"https://acme.com..", ""},
		{"-acme.com", ""},
		{"foo_bar.com", ""},
		{"ftp://acme.com", ""},
		{"user@acme.com", ""},
		{"", ""},
	} {
		t.Run(tt.input, func(t *testing.T) {
			assert.Equal(t, tt.expected, normalizeApolloDomain(tt.input))
		})
	}
}

// ── 8–10. Search query, domain-label match & org-name match ───────────────────

func TestApolloSearchQuery(t *testing.T) {
	for _, tt := range []struct{ input, want string }{
		{"Parse Biosciences Inc.", "Parse Biosciences"},
		{"Verogen, Inc.", "Verogen"},
		{"STAT-Dx Life S.L.", "STAT-Dx Life"},
		{"QIAGEN AARHUS A/S", "QIAGEN AARHUS"},
		{"Acme N/V", "Acme"},
		{"Booking.com B.V.", "Booking.com"},
		{"Acme GmbH & Co. KG", "Acme"},
		{"Tiffany & Co.", "Tiffany"},
		{"Procter & Gamble Co.", "Procter & Gamble"},
		{"L'Oréal S.A.", "L'Oréal"},
		{"Skechers U.S.A., Inc.", "Skechers U.S.A."},
		{"SL Green Realty Corp.", "SL Green Realty"},
		{"Foo &", "Foo &"},
		{"Limited Co.", "Limited Co."},
	} {
		t.Run(tt.input, func(t *testing.T) {
			assert.Equal(t, tt.want, apolloSearchQuery(tt.input))
		})
	}
}

func TestApolloDomainLabelMatches(t *testing.T) {
	for _, tt := range []struct {
		name, query, domain string
		want                bool
	}{
		{"exact_brand", "Genoox", "genoox.com", true},
		{"subdomain_etld1", "Genoox", "app.genoox.com", true},
		{"hyphenated_domain", "STAT-Dx", "stat-dx.com", true},
		{"joined_domain", "STAT-Dx", "statdx.com", true},
		{"multiword_joined", "Parse Biosciences Inc.", "parsebiosciences.com", true},
		{"multi_label_psl", "Acme Corp", "acme.co.uk", true},
		{"prefix_collision", "Acme", "acmesmokedfish.com", false},
		{"suffix_appended", "Acme", "acme-corp.com", false},
		{"two_char_short", "HP Inc.", "hp.com", false},
		{"hyphen_inflated_short", "A B", "a-b.com", false},
		{"dotted_brand", "Booking.com B.V.", "booking.com", false},
		{"punycode_label", "XN Mnchen 3ya", "xn--mnchen-3ya.de", false},
		{"bare_psl", "Genoox", "co.uk", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, apolloDomainLabelMatches(apolloBrandTokens(tt.query), tt.domain))
		})
	}
}

func TestApolloOrgNameMatches(t *testing.T) {
	for _, tt := range []struct {
		name, query, candidate string
		want                   bool
	}{
		{"corp_vs_inc", "Acme Corp", "Acme, Inc.", true},
		{"slash_suffix_query", "QIAGEN AARHUS A/S", "QIAGEN Aarhus", true},
		{"slash_suffix_candidate", "Acme", "Acme A/S", true},
		{"interior_slash_preserved", "Acme/Beta", "Acme", false},
		{"unicode_apostrophe", "L'Oréal S.A.", "L’Oréal", true},
		{"dotted_brand", "Booking.com B.V.", "BOOKING.COM LIMITED", true},
		{"extra_word_rejected", "Acme", "Acme Consulting", false},
		{"all_suffix_rejected", "Co., Ltd.", "Co., Ltd.", false},
		{"empty_query", "", "Acme", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, apolloOrgNameMatches(apolloBrandTokens(tt.query), tt.candidate))
		})
	}
}

// ── 11. Unique organization selection & deduplication ─────────────────────────

func TestSelectUniqueApolloOrg(t *testing.T) {
	ptr := func(s string) *string {
		if s == "" {
			return nil
		}
		return apolloStrPtr(s)
	}
	org := func(id, name, primary, web, blog string) apolloSearchOrg {
		return apolloSearchOrg{ID: id, Name: name, PrimaryDomain: ptr(primary), WebsiteURL: ptr(web), BlogURL: ptr(blog)}
	}
	acct := func(id, orgID, name, dom, web, blog string) apolloSearchOrg {
		return apolloSearchOrg{ID: id, OrganizationID: orgID, Name: name, Domain: ptr(dom), WebsiteURL: ptr(web), BlogURL: ptr(blog)}
	}
	resp := func(orgs, accts []apolloSearchOrg) *apolloSearchResponse {
		return &apolloSearchResponse{Organizations: orgs, Accounts: accts}
	}

	for _, tc := range []struct {
		name, query, wantPrimary string
		resp                     *apolloSearchResponse
		wantOK                   bool
		wantWeb, wantBlog        []string
	}{
		{"merge_by_org_id_preserves_blog", "Acme Corp", "acme.com", resp(
			[]apolloSearchOrg{org("org_1", "Acme Corp", "acme.com", "", "")},
			[]apolloSearchOrg{acct("a9", "org_1", "Acme, Inc.", "acme.com", "", "https://blog.acme.io")},
		), true, nil, []string{"blog.acme.io"}},
		{"merge_by_normalized_www_and_idn", "Acme Corp", "xn--mnchen-3ya.de", resp(
			[]apolloSearchOrg{org("org_1", "Acme Corp", "xn--mnchen-3ya.de", "", "")},
			[]apolloSearchOrg{acct("a9", "", "Acme, Inc.", "https://www.münchen.de", "", "")},
		), true, nil, nil},
		{"transitive_merge_org_id_and_domain", "Acme Corp", "acme.com", resp(
			[]apolloSearchOrg{org("org_1", "Acme Corp", "", "", "")},
			[]apolloSearchOrg{acct("a1", "", "Acme, Inc.", "acme.com", "https://www.acme-web.com", ""), acct("a2", "org_1", "Acme Corp", "acme.com", "", "https://blog.acme.com")},
		), true, []string{"acme-web.com"}, []string{"blog.acme.com"}},
		{"conflicting_domains_same_org_id_fails_closed", "Acme Corp", "", resp(
			[]apolloSearchOrg{org("org_1", "Acme Corp", "acme.com", "", "")},
			[]apolloSearchOrg{acct("a9", "org_1", "Acme, Inc.", "acme-other.com", "", ""), acct("a10", "org_1", "Acme Corp", "", "", "")},
		), false, nil, nil},
		{"account_id_isolated_from_org_id", "Acme Corp", "", resp(
			[]apolloSearchOrg{org("shared_1", "Acme Corp", "acme.com", "", "")},
			[]apolloSearchOrg{acct("shared_1", "", "Acme Corp", "other-acme.com", "", "")},
		), false, nil, nil},
		{"tie_distinct_primary_domains", "Acme Corp", "", resp([]apolloSearchOrg{org("o1", "Acme Corp", "acme.com", "", ""), org("o2", "Acme, Inc.", "acme-widgets.com", "", "")}, nil), false, nil, nil},
		{"tie_primary_and_website_only", "Acme Corp", "", resp([]apolloSearchOrg{org("o1", "Acme Corp", "acme.com", "", ""), org("o2", "Acme, Inc.", "", "https://other-acme.com", "")}, nil), false, nil, nil},
		{"tie_two_website_only", "Acme Corp", "", resp([]apolloSearchOrg{org("o1", "Acme Corp", "", "https://acme-a.com", ""), org("o2", "Acme, Inc.", "", "https://acme-b.com", "")}, nil), false, nil, nil},
		{"ignores_domainless_and_invalid_url_stubs", "Parse Biosciences Inc.", "parsebiosciences.com", resp([]apolloSearchOrg{
			org("5da6b70a", "Parse Biosciences", "parsebiosciences.com", "", ""),
			org("6727f6a4", "Parse Biosciences", "", "", ""),
			org("stub_ip", "Parse Biosciences, Inc.", "", "http://192.168.1.1", ""),
		}, nil), true, nil, nil},
		{"single_website_only_candidate", "Acme Corp", "", resp([]apolloSearchOrg{org("o1", "Acme Corp", "", "https://www.acme-only.com", "")}, nil), true, []string{"acme-only.com"}, nil},
		{"rebrand_domain_label_fallback_ignores_tier1_stub", "Genoox", "genoox.com", resp(
			[]apolloSearchOrg{org("o1", "Franklin by QIAGEN", "genoox.com", "", ""), org("o2", "Genoox", "", "", "")},
			[]apolloSearchOrg{acct("a1", "", "Franklin by QIAGEN", "http://www.genoox.com", "", "https://blog.genoox.com")},
		), true, nil, []string{"blog.genoox.com"}},
		{"tier1_exact_name_wins_over_tier2_domain_label_subsidiary", "Stericycle, Inc.", "stericycle.com", resp([]apolloSearchOrg{org("o1", "Stericycle", "stericycle.com", "", ""), org("o2", "Stericycle UK", "stericycle.co.uk", "", "")}, nil), true, nil, nil},
		{"tier2_multiple_domain_label_matches_fail_closed", "Acme", "", resp([]apolloSearchOrg{org("o1", "Beta", "acme.com", "", ""), org("o2", "Gamma", "acme.co.uk", "", "")}, nil), false, nil, nil},
		{"slash_suffix_query_matches_bare_org", "QIAGEN AARHUS A/S", "qiagenaarhus.com", resp([]apolloSearchOrg{org("o1", "QIAGEN Aarhus", "qiagenaarhus.com", "", "")}, nil), true, nil, nil},
		{"slash_all_suffix_query_rejected", "A/S", "", resp([]apolloSearchOrg{org("o1", "A/S", "as-example.com", "", "")}, nil), false, nil, nil},
		{"domainless_single_match_rejected", "STAT-Dx Life S.L.", "", resp([]apolloSearchOrg{org("o1", "STAT-DX LIFE SL", "", "", "")}, nil), false, nil, nil},
		{"nil_response", "Acme Corp", "", nil, false, nil, nil},
		{"all_suffix_query", "Co., Ltd.", "", resp([]apolloSearchOrg{org("o1", "Co., Ltd.", "coltd.com", "", "")}, nil), false, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			match, ok := selectUniqueApolloOrg(tc.query, tc.resp)
			if !tc.wantOK {
				assert.False(t, ok)
				assert.Nil(t, match)
				return
			}
			require.True(t, ok)
			require.NotNil(t, match)
			assert.Equal(t, tc.wantPrimary, match.primaryDomain)
			for _, w := range tc.wantWeb {
				assert.Contains(t, match.websiteURLs, w)
			}
			for _, b := range tc.wantBlog {
				assert.Contains(t, match.blogURLs, b)
			}
		})
	}
}
