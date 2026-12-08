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

// newTestPlugin creates an ApolloPlugin with a temp-dir APICache for isolated testing.
func newTestPlugin(t *testing.T, baseURL string) *ApolloPlugin {
	t.Helper()
	c, err := piuscache.NewAPI(t.TempDir(), "apollo")
	require.NoError(t, err)
	return &ApolloPlugin{
		client:   client.New(),
		baseURL:  baseURL,
		apiCache: c,
	}
}

// newNoRetryTestPlugin creates an isolated ApolloPlugin whose HTTP client never retries,
// keeping 429/500/network error tests fast.
func newNoRetryTestPlugin(t *testing.T, baseURL string) *ApolloPlugin {
	t.Helper()
	p := newTestPlugin(t, baseURL)
	p.client = client.NewNoRetry()
	return p
}

func findingsByValue(t *testing.T, findings []plugins.Finding) map[string]plugins.Finding {
	t.Helper()
	out := make(map[string]plugins.Finding, len(findings))
	for _, f := range findings {
		require.NotContains(t, out, f.Value, "duplicate finding for domain %q", f.Value)
		out[f.Value] = f
	}
	return out
}

func assertApolloErrorNotCached(t *testing.T, input plugins.Input, status int, body, apiKey string) error {
	t.Helper()
	t.Setenv("APOLLO_API_KEY", apiKey)

	var totalCalls atomic.Int32
	var enrichCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalCalls.Add(1)
		if r.URL.Path == "/api/v1/organizations/enrich" {
			enrichCalls.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	p := newNoRetryTestPlugin(t, srv.URL)

	f1, err1 := p.Run(context.Background(), input)
	require.Error(t, err1)
	assert.Empty(t, f1)

	f2, err2 := p.Run(context.Background(), input)
	require.Error(t, err2)
	assert.Empty(t, f2)

	assert.Equal(t, int32(2), totalCalls.Load(), "error response must not be cached")
	if input.Domain == "" {
		assert.Equal(t, int32(0), enrichCalls.Load(), "org-name search error must not trigger follow-up enrich")
	}
	return err1
}

// ── Accepts ───────────────────────────────────────────────────────────────────

func TestApolloPlugin_Accepts_RequiresOrgNameAndAPIKey(t *testing.T) {
	t.Setenv("APOLLO_API_KEY", "test-key")
	p := &ApolloPlugin{client: client.New()}

	assert.True(t, p.Accepts(plugins.Input{OrgName: "Acme Corp"}))
	assert.True(t, p.Accepts(plugins.Input{OrgName: "Acme Corp", Domain: "acme.com"}))
}

func TestApolloPlugin_Accepts_RejectsWithoutOrgName(t *testing.T) {
	t.Setenv("APOLLO_API_KEY", "test-key")
	p := &ApolloPlugin{client: client.New()}

	assert.False(t, p.Accepts(plugins.Input{}))
	assert.False(t, p.Accepts(plugins.Input{Domain: "acme.com"}))
}

func TestApolloPlugin_Accepts_RejectsWithoutAPIKey(t *testing.T) {
	t.Setenv("APOLLO_API_KEY", "")
	p := &ApolloPlugin{client: client.New()}

	assert.False(t, p.Accepts(plugins.Input{OrgName: "Acme Corp"}))
}

// ── Metadata ──────────────────────────────────────────────────────────────────

func TestApolloPlugin_Metadata(t *testing.T) {
	p, ok := plugins.Get("apollo")
	require.True(t, ok, "apollo plugin must be registered")

	assert.Equal(t, "apollo", p.Name())
	assert.Equal(t, 0, p.Phase())
	assert.Equal(t, "domain", p.Category())
	assert.Contains(t, p.Description(), "Apollo.io")
	assert.Contains(t, p.Description(), "APOLLO_API_KEY")
}

// ── extractFindings ───────────────────────────────────────────────────────────

func TestApolloPlugin_ExtractFindings_AllFields(t *testing.T) {
	p := &ApolloPlugin{}
	primary := "www.acme.com"
	website := "https://www.acme-web.com"
	blog := "https://blog.acme.com/posts"

	org := &apolloOrg{
		PrimaryDomain:    &primary,
		PersonnelDomains: []string{"acme.com", "acme-corp.com", "acmeinc.com"},
		WebsiteURL:       &website,
		BlogURL:          &blog,
	}

	findings := p.extractFindings("Acme Corp", org)

	var values []string
	for _, f := range findings {
		assert.Equal(t, plugins.FindingDomain, f.Type)
		assert.Equal(t, "apollo", f.Source)
		assert.Equal(t, "Acme Corp", f.Data["org"])
		values = append(values, f.Value)
	}

	assert.ElementsMatch(t, []string{
		"acme.com",
		"acme-web.com",
		"blog.acme.com",
		"acme-corp.com",
		"acmeinc.com",
	}, values)
	assert.NotContains(t, values, "www.acme.com")
	assert.NotContains(t, values, "www.acme-web.com")
}

func TestApolloPlugin_ExtractFindings_PriorityOrder(t *testing.T) {
	p := &ApolloPlugin{}

	t.Run("website_and_blog_beat_personnel", func(t *testing.T) {
		primary := "www.acme.com"
		website := "https://www.acme-web.com/about"
		blog := "https://blog.acme.com/posts"

		org := &apolloOrg{
			PrimaryDomain:    &primary,
			WebsiteURL:       &website,
			BlogURL:          &blog,
			PersonnelDomains: []string{"acme.com", "acme-web.com", "blog.acme.com", "acme-mail.com"},
		}

		byVal := findingsByValue(t, p.extractFindings("Acme Corp", org))
		require.Len(t, byVal, 4)
		assert.Equal(t, "primary_domain", byVal["acme.com"].Data["field"])
		assert.Equal(t, "website_url", byVal["acme-web.com"].Data["field"])
		assert.Equal(t, "blog_url", byVal["blog.acme.com"].Data["field"])
		assert.Equal(t, "personnel_domain", byVal["acme-mail.com"].Data["field"])
	})

	t.Run("primary_beats_website_and_website_beats_blog", func(t *testing.T) {
		primary := "acme.com"
		website := "https://shared.acme.com"
		blog := "https://shared.acme.com/blog"

		org := &apolloOrg{
			PrimaryDomain:    &primary,
			WebsiteURL:       &website,
			BlogURL:          &blog,
			PersonnelDomains: []string{"shared.acme.com"},
		}

		byVal := findingsByValue(t, p.extractFindings("Acme Corp", org))
		require.Len(t, byVal, 2)
		assert.Equal(t, "primary_domain", byVal["acme.com"].Data["field"])
		assert.Equal(t, "website_url", byVal["shared.acme.com"].Data["field"])
	})
}

func TestApolloPlugin_ExtractFindings_DeduplicatesDomains(t *testing.T) {
	p := &ApolloPlugin{}
	primary := "acme.com"
	website := "https://acme.com"

	org := &apolloOrg{
		PrimaryDomain:    &primary,
		PersonnelDomains: []string{"acme.com", "acme.com"},
		WebsiteURL:       &website,
	}

	findings := p.extractFindings("Acme Corp", org)

	count := 0
	for _, f := range findings {
		if f.Value == "acme.com" {
			count++
		}
	}
	assert.Equal(t, 1, count, "acme.com should appear exactly once")
}

func TestApolloPlugin_ExtractFindings_EmptyOrg(t *testing.T) {
	p := &ApolloPlugin{}
	assert.Empty(t, p.extractFindings("Acme", &apolloOrg{}))
}

func TestApolloPlugin_ExtractFindings_FieldLabels(t *testing.T) {
	p := &ApolloPlugin{}
	primary := "acme.com"
	blog := "https://blog.acme.io"

	org := &apolloOrg{
		PrimaryDomain:    &primary,
		PersonnelDomains: []string{"acme-email.com"},
		BlogURL:          &blog,
	}

	findings := p.extractFindings("Acme", org)
	fieldMap := make(map[string]string)
	for _, f := range findings {
		fieldMap[f.Value] = f.Data["field"].(string)
	}

	assert.Equal(t, "primary_domain", fieldMap["acme.com"])
	assert.Equal(t, "personnel_domain", fieldMap["acme-email.com"])
	assert.Equal(t, "blog_url", fieldMap["blog.acme.io"])
}

// ── APICache integration ──────────────────────────────────────────────────────

func TestApolloPlugin_Cache_WriteAndRead(t *testing.T) {
	c, err := piuscache.NewAPI(t.TempDir(), "apollo")
	require.NoError(t, err)

	key := "acme corp|acme.com"
	findings := []plugins.Finding{
		{Type: plugins.FindingDomain, Value: "acme.com", Source: "apollo",
			Data: map[string]any{"org": "Acme Corp", "field": "primary_domain"}},
	}

	c.Set(key, findings)

	var cached []plugins.Finding
	ok := c.Get(key, &cached)
	require.True(t, ok, "cache should hit after Set")
	require.Len(t, cached, 1)
	assert.Equal(t, "acme.com", cached[0].Value)
}

func TestApolloPlugin_Cache_MissForUnknownKey(t *testing.T) {
	c, err := piuscache.NewAPI(t.TempDir(), "apollo")
	require.NoError(t, err)

	var v []plugins.Finding
	assert.False(t, c.Get("never-written-key", &v))
}

// ── Run with mock server ──────────────────────────────────────────────────────

func mockApolloResponse(primary, website, blog string, personnel []string) []byte {
	org := apolloOrg{
		PrimaryDomain:    &primary,
		PersonnelDomains: personnel,
		WebsiteURL:       &website,
		BlogURL:          &blog,
	}
	resp := apolloResponse{Organization: org}
	data, _ := json.Marshal(resp)
	return data
}

func TestApolloPlugin_Run_ExtractsDomains(t *testing.T) {
	t.Setenv("APOLLO_API_KEY", "test-key")

	type searchPayload struct {
		QOrgName string `json:"q_organization_name"`
		Page     int    `json:"page"`
		PerPage  int    `json:"per_page"`
	}

	var (
		mu             sync.Mutex
		searchMethod   string
		searchPath     string
		searchKey      string
		searchBody     searchPayload
		searchDecodeOK bool
		enrichMethod   string
		enrichDomain   string
		enrichKey      string
		unexpected     []string
		searchCalls    atomic.Int32
		enrichCalls    atomic.Int32
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/mixed_companies/search":
			searchCalls.Add(1)
			var payload searchPayload
			decodeErr := json.NewDecoder(r.Body).Decode(&payload)
			mu.Lock()
			searchMethod = r.Method
			searchPath = r.URL.Path
			searchKey = r.Header.Get("X-Api-Key")
			searchBody = payload
			searchDecodeOK = decodeErr == nil
			mu.Unlock()
			_, _ = w.Write([]byte(`{"organizations":[{"id":"org_1","name":"Acme, Inc.","primary_domain":"acme.com","website_url":"https://www.acme.com","blog_url":"https://blog.acme.io"}]}`))
		case "/api/v1/organizations/enrich":
			enrichCalls.Add(1)
			mu.Lock()
			enrichMethod = r.Method
			enrichDomain = r.URL.Query().Get("domain")
			enrichKey = r.Header.Get("X-Api-Key")
			mu.Unlock()
			_, _ = w.Write(mockApolloResponse(
				"acme.com", "https://www.acme-web.com", "https://blog.acme.io",
				[]string{"acme.com", "blog.acme.io", "acme-corp.com", "acmeinc.com"},
			))
		default:
			mu.Lock()
			unexpected = append(unexpected, r.Method+" "+r.URL.Path)
			mu.Unlock()
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newTestPlugin(t, srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})

	require.NoError(t, err)
	assert.Empty(t, unexpected)
	assert.Equal(t, int32(1), searchCalls.Load())
	assert.Equal(t, int32(1), enrichCalls.Load())

	mu.Lock()
	assert.Equal(t, http.MethodPost, searchMethod)
	assert.Equal(t, "/api/v1/mixed_companies/search", searchPath)
	assert.Equal(t, "test-key", searchKey)
	assert.True(t, searchDecodeOK)
	assert.Equal(t, "Acme Corp", searchBody.QOrgName)
	assert.Equal(t, 1, searchBody.Page)
	assert.Equal(t, 10, searchBody.PerPage)
	assert.Equal(t, http.MethodGet, enrichMethod)
	assert.Equal(t, "acme.com", enrichDomain)
	assert.Equal(t, "test-key", enrichKey)
	mu.Unlock()

	byVal := findingsByValue(t, findings)
	var values []string
	for _, f := range findings {
		assert.Equal(t, plugins.FindingDomain, f.Type)
		assert.Equal(t, "apollo", f.Source)
		assert.Equal(t, "Acme Corp", f.Data["org"])
		require.Len(t, f.Confidences, 1)
		assert.True(t, plugins.NeedsReview(f), "org-name finding %q must require review", f.Value)
		values = append(values, f.Value)
	}

	assert.NotContains(t, values, "www.acme.com")
	assert.NotContains(t, values, "www.acme-web.com")
	require.ElementsMatch(t, []string{
		"acme.com",
		"acme-web.com",
		"blog.acme.io",
		"acme-corp.com",
		"acmeinc.com",
	}, values)

	assert.Equal(t, "primary_domain", byVal["acme.com"].Data["field"])
	assert.Equal(t, 55, byVal["acme.com"].Confidences[0].Score)
	assert.Equal(t, "website_url", byVal["acme-web.com"].Data["field"])
	assert.Equal(t, 55, byVal["acme-web.com"].Confidences[0].Score)
	assert.Equal(t, "blog_url", byVal["blog.acme.io"].Data["field"])
	assert.Equal(t, 55, byVal["blog.acme.io"].Confidences[0].Score)
	assert.Equal(t, "personnel_domain", byVal["acme-corp.com"].Data["field"])
	assert.Equal(t, 45, byVal["acme-corp.com"].Confidences[0].Score)
	assert.Equal(t, "personnel_domain", byVal["acmeinc.com"].Data["field"])
	assert.Equal(t, 45, byVal["acmeinc.com"].Confidences[0].Score)
}

func TestApolloPlugin_Run_PrefersDomainOverOrgName(t *testing.T) {
	t.Setenv("APOLLO_API_KEY", "test-key")

	var (
		mu          sync.Mutex
		gotMethod   string
		gotPath     string
		gotDomain   string
		gotOrgQuery string
		gotKey      string
		searchCalls atomic.Int32
		enrichCalls atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/mixed_companies/search" {
			searchCalls.Add(1)
		}
		if r.URL.Path == "/api/v1/organizations/enrich" {
			enrichCalls.Add(1)
		}
		mu.Lock()
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotDomain = r.URL.Query().Get("domain")
		gotOrgQuery = r.URL.Query().Get("organization_name")
		gotKey = r.Header.Get("X-Api-Key")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		primary := "praetorian.com"
		resp := apolloResponse{Organization: apolloOrg{PrimaryDomain: &primary}}
		data, _ := json.Marshal(resp)
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	p := newTestPlugin(t, srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Praetorian", Domain: "praetorian.com"})

	require.NoError(t, err)
	assert.Equal(t, int32(0), searchCalls.Load())
	assert.Equal(t, int32(1), enrichCalls.Load())

	mu.Lock()
	assert.Equal(t, http.MethodGet, gotMethod)
	assert.Equal(t, "/api/v1/organizations/enrich", gotPath)
	assert.Equal(t, "praetorian.com", gotDomain)
	assert.Empty(t, gotOrgQuery)
	assert.Equal(t, "test-key", gotKey)
	mu.Unlock()

	require.Len(t, findings, 1)
	assert.Equal(t, "praetorian.com", findings[0].Value)
	require.Len(t, findings[0].Confidences, 1)
	assert.Equal(t, 85, findings[0].Confidences[0].Score)
	assert.False(t, plugins.NeedsReview(findings[0]))
}

func TestApolloPlugin_Run_ErrorsOnBadCredentials(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input plugins.Input
	}{
		{"org_name", plugins.Input{OrgName: "Acme"}},
		{"domain_anchored", plugins.Input{OrgName: "Acme", Domain: "acme.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := assertApolloErrorNotCached(t, tc.input, http.StatusOK, `{"error":"Invalid access credentials"}`, "bad-key-12345")
			assert.Contains(t, err.Error(), "Invalid access credentials")
			assert.NotContains(t, err.Error(), "bad-key-12345")
		})
	}
}

func TestApolloPlugin_Run_ErrorsOnInsufficientCredits(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input plugins.Input
	}{
		{"org_name", plugins.Input{OrgName: "Acme"}},
		{"domain_anchored", plugins.Input{OrgName: "Acme", Domain: "acme.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := assertApolloErrorNotCached(t, tc.input, http.StatusOK, `{"error":"You have insufficient credits"}`, "real-key-12345")
			assert.Contains(t, err.Error(), "insufficient credits")
		})
	}
}

func TestApolloPlugin_Run_ErrorsOnErrorEnvelopes(t *testing.T) {
	envelopes := []struct {
		name string
		body string
	}{
		{"error_code_rate_limit", `{"error_code":"RATE_LIMIT"}`},
		{"message_insufficient_credits", `{"message":"You have insufficient credits"}`},
		{"detail_invalid_api_key", `{"detail":"Invalid API key"}`},
	}
	modes := []struct {
		name  string
		input plugins.Input
	}{
		{"domain_anchored", plugins.Input{OrgName: "Acme", Domain: "acme.com"}},
		{"org_name", plugins.Input{OrgName: "Acme"}},
	}

	for _, env := range envelopes {
		for _, mode := range modes {
			t.Run(env.name+"/"+mode.name, func(t *testing.T) {
				err := assertApolloErrorNotCached(t, mode.input, http.StatusOK, env.body, "test-key-12345")
				assert.Contains(t, err.Error(), "apollo: API error")
			})
		}
	}

	t.Run("benign_domain_error_false", func(t *testing.T) {
		t.Setenv("APOLLO_API_KEY", "test-key-12345")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"error":false,"organization":{"primary_domain":"acme.com","error":false}}`))
		}))
		defer srv.Close()

		p := newNoRetryTestPlugin(t, srv.URL)
		findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme", Domain: "acme.com"})
		require.NoError(t, err)
		require.Len(t, findings, 1)
		assert.Equal(t, "acme.com", findings[0].Value)
	})

	t.Run("benign_org_search_valid_org", func(t *testing.T) {
		t.Setenv("APOLLO_API_KEY", "test-key-12345")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/v1/mixed_companies/search":
				_, _ = w.Write([]byte(`{"error":null,"organizations":[{"id":"org_1","name":"Acme Corp","primary_domain":"acme.com","description":"Not about insufficient credits"}]}`))
			case "/api/v1/organizations/enrich":
				_, _ = w.Write([]byte(`{"organization":{"primary_domain":"acme.com"}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		p := newNoRetryTestPlugin(t, srv.URL)
		findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})
		require.NoError(t, err)
		require.Len(t, findings, 1)
		assert.Equal(t, "acme.com", findings[0].Value)
	})
}

func TestApolloPlugin_Run_ErrorsOnMalformedJSON(t *testing.T) {
	payloads := []struct {
		name string
		body string
	}{
		{"invalid_syntax", `{bad`},
		{"json_null", `null`},
		{"json_array", `[]`},
		{"empty_body", ``},
	}
	modes := []struct {
		name  string
		input plugins.Input
	}{
		{"domain_anchored", plugins.Input{OrgName: "Acme", Domain: "acme.com"}},
		{"org_name", plugins.Input{OrgName: "Acme"}},
	}

	for _, payload := range payloads {
		for _, mode := range modes {
			t.Run(payload.name+"/"+mode.name, func(t *testing.T) {
				err := assertApolloErrorNotCached(t, mode.input, http.StatusOK, payload.body, "test-key-12345")
				assert.Contains(t, err.Error(), "malformed JSON")
			})
		}
	}
}

func TestApolloPlugin_Run_ErrorsOnHTTPError(t *testing.T) {
	statuses := []struct {
		name   string
		status int
	}{
		{"401_unauthorized", http.StatusUnauthorized},
		{"403_forbidden", http.StatusForbidden},
		{"422_unprocessable", http.StatusUnprocessableEntity},
		{"429_rate_limited", http.StatusTooManyRequests},
		{"500_server_error", http.StatusInternalServerError},
	}
	modes := []struct {
		name  string
		input plugins.Input
	}{
		{"domain_anchored", plugins.Input{OrgName: "Acme", Domain: "acme.com"}},
		{"org_name", plugins.Input{OrgName: "Acme"}},
	}

	for _, st := range statuses {
		for _, mode := range modes {
			t.Run(st.name+"/"+mode.name, func(t *testing.T) {
				err := assertApolloErrorNotCached(t, mode.input, st.status, `{"error":"upstream failure"}`, "test-key-12345")
				assert.Contains(t, err.Error(), "apollo:")
			})
		}
	}
}

func TestApolloPlugin_Run_ErrorsOnNetworkError(t *testing.T) {
	t.Setenv("APOLLO_API_KEY", "test-key-12345")

	for _, tc := range []struct {
		name  string
		input plugins.Input
	}{
		{"org_name", plugins.Input{OrgName: "Acme"}},
		{"domain_anchored", plugins.Input{OrgName: "Acme", Domain: "acme.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newNoRetryTestPlugin(t, "http://127.0.0.1:1")
			findings, err := p.Run(context.Background(), tc.input)
			require.Error(t, err)
			assert.Empty(t, findings)
		})
	}
}

func TestApolloPlugin_Run_RedactsAPIKeyInErrors(t *testing.T) {
	const secretKey = "secret-apollo-key-12345"

	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"http_401", http.StatusUnauthorized, `{"error":"Invalid key secret-apollo-key-12345"}`},
		{"http_422", http.StatusUnprocessableEntity, `{"message":"Rejected key secret-apollo-key-12345"}`},
		{"envelope_200", http.StatusOK, `{"error":"Invalid key secret-apollo-key-12345"}`},
	}
	modes := []struct {
		name  string
		input plugins.Input
	}{
		{"domain_anchored", plugins.Input{OrgName: "Acme", Domain: "acme.com"}},
		{"org_name", plugins.Input{OrgName: "Acme"}},
	}

	for _, tc := range cases {
		for _, mode := range modes {
			t.Run(tc.name+"/"+mode.name, func(t *testing.T) {
				err := assertApolloErrorNotCached(t, mode.input, tc.status, tc.body, secretKey)
				assert.NotContains(t, err.Error(), secretKey)
				assert.Contains(t, err.Error(), "REDACTED")
			})
		}
	}
}

func TestApolloPlugin_Run_UsesCacheOnSecondCall(t *testing.T) {
	t.Run("org_name", func(t *testing.T) {
		t.Setenv("APOLLO_API_KEY", "test-key")

		var totalCalls atomic.Int32
		var searchCalls atomic.Int32
		var enrichCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			totalCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/v1/mixed_companies/search":
				searchCalls.Add(1)
				_, _ = w.Write([]byte(`{"organizations":[{"id":"org_1","name":"Acme Corp","primary_domain":"acme.com"}]}`))
			case "/api/v1/organizations/enrich":
				enrichCalls.Add(1)
				_, _ = w.Write([]byte(`{"organization":{"primary_domain":"acme.com","personnel_domains":["acme-corp.com"]}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		p := newTestPlugin(t, srv.URL)
		input := plugins.Input{OrgName: "Acme Corp"}

		f1, err := p.Run(context.Background(), input)
		require.NoError(t, err)
		require.Len(t, f1, 2)
		assert.Equal(t, int32(2), totalCalls.Load())
		assert.Equal(t, int32(1), searchCalls.Load())
		assert.Equal(t, int32(1), enrichCalls.Load())

		f2, err := p.Run(context.Background(), input)
		require.NoError(t, err)
		assert.Equal(t, int32(2), totalCalls.Load(), "second call must use cache, not hit API")
		assert.Equal(t, f1, f2)
	})

	t.Run("domain_anchored", func(t *testing.T) {
		t.Setenv("APOLLO_API_KEY", "test-key")

		var totalCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			totalCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path != "/api/v1/organizations/enrich" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(`{"organization":{"primary_domain":"acme.com"}}`))
		}))
		defer srv.Close()

		p := newTestPlugin(t, srv.URL)
		input := plugins.Input{OrgName: "Acme Corp", Domain: "acme.com"}

		f1, err := p.Run(context.Background(), input)
		require.NoError(t, err)
		require.Len(t, f1, 1)
		assert.Equal(t, int32(1), totalCalls.Load())

		f2, err := p.Run(context.Background(), input)
		require.NoError(t, err)
		assert.Equal(t, int32(1), totalCalls.Load(), "second call must use cache, not hit API")
		assert.Equal(t, f1, f2)
	})
}

func TestApolloPlugin_Run_IgnoresLegacyUnversionedCacheEntry(t *testing.T) {
	legacyHighConf := plugins.Finding{
		Type:   plugins.FindingDomain,
		Value:  "acme.com",
		Source: "apollo",
		Data:   map[string]any{"org": "Acme Corp", "field": "primary_domain"},
	}
	plugins.AddConfidence(&legacyHighConf, 70, "legacy base-branch org-name enrichment")
	require.False(t, plugins.NeedsReview(legacyHighConf), "precondition: legacy score 70 bypasses review")

	legacyUnstrippedWWW := plugins.Finding{
		Type:   plugins.FindingDomain,
		Value:  "www.acme.com",
		Source: "apollo",
		Data:   map[string]any{"org": "Acme Corp", "field": "primary_domain"},
	}
	plugins.AddConfidence(&legacyUnstrippedWWW, 85, "legacy base-branch domain enrichment")

	cases := []struct {
		name            string
		legacyKey       string
		legacyFindings  []plugins.Finding
		input           plugins.Input
		wantSearchCalls int32
		wantEnrichCalls int32
		wantScores      map[string]int
		wantNeedsReview bool
		wantAbsent      []string
	}{
		{
			name:            "legacy_org_name_high_confidence_ignored",
			legacyKey:       strings.ToLower("Acme Corp|"),
			legacyFindings:  []plugins.Finding{legacyHighConf},
			input:           plugins.Input{OrgName: "Acme Corp"},
			wantSearchCalls: 1,
			wantEnrichCalls: 1,
			wantScores:      map[string]int{"acme.com": 55, "acme-mail.com": 45},
			wantNeedsReview: true,
		},
		{
			name:            "legacy_org_name_nil_ignored",
			legacyKey:       strings.ToLower("Acme Corp|"),
			legacyFindings:  nil,
			input:           plugins.Input{OrgName: "Acme Corp"},
			wantSearchCalls: 1,
			wantEnrichCalls: 1,
			wantScores:      map[string]int{"acme.com": 55, "acme-mail.com": 45},
			wantNeedsReview: true,
		},
		{
			name:            "legacy_domain_anchored_unstripped_www_ignored",
			legacyKey:       strings.ToLower("Acme Corp|acme.com"),
			legacyFindings:  []plugins.Finding{legacyUnstrippedWWW},
			input:           plugins.Input{OrgName: "Acme Corp", Domain: "acme.com"},
			wantSearchCalls: 0,
			wantEnrichCalls: 1,
			wantScores:      map[string]int{"acme.com": 85, "acme-mail.com": 85},
			wantNeedsReview: false,
			wantAbsent:      []string{"www.acme.com"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("APOLLO_API_KEY", "test-key")

			var searchCalls atomic.Int32
			var enrichCalls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/api/v1/mixed_companies/search":
					searchCalls.Add(1)
					_, _ = w.Write([]byte(`{"organizations":[{"id":"org_1","name":"Acme Corp","primary_domain":"acme.com"}]}`))
				case "/api/v1/organizations/enrich":
					enrichCalls.Add(1)
					_, _ = w.Write([]byte(`{"organization":{"primary_domain":"www.acme.com","personnel_domains":["acme-mail.com"]}}`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			p := newNoRetryTestPlugin(t, srv.URL)
			p.apiCache.Set(tc.legacyKey, tc.legacyFindings)
			var seeded []plugins.Finding
			require.True(t, p.apiCache.Get(tc.legacyKey, &seeded), "precondition: legacy cache entry must exist on disk")

			findings, err := p.Run(context.Background(), tc.input)
			require.NoError(t, err)
			assert.Equal(t, tc.wantSearchCalls, searchCalls.Load())
			assert.Equal(t, tc.wantEnrichCalls, enrichCalls.Load())

			byVal := findingsByValue(t, findings)
			require.Len(t, byVal, len(tc.wantScores))
			for domain, wantScore := range tc.wantScores {
				f, ok := byVal[domain]
				require.True(t, ok, "expected finding for %q", domain)
				require.Len(t, f.Confidences, 1)
				assert.Equal(t, wantScore, f.Confidences[0].Score, "score for %q", domain)
				assert.Equal(t, tc.wantNeedsReview, plugins.NeedsReview(f), "NeedsReview for %q", domain)
			}
			for _, absent := range tc.wantAbsent {
				assert.NotContains(t, byVal, absent)
			}

			findings2, err := p.Run(context.Background(), tc.input)
			require.NoError(t, err)
			assert.Equal(t, tc.wantSearchCalls, searchCalls.Load(), "second call must hit v2 cache")
			assert.Equal(t, tc.wantEnrichCalls, enrichCalls.Load(), "second call must hit v2 cache")
			assert.Equal(t, findings, findings2)
		})
	}
}

func TestApolloPlugin_Run_EmptyResponseNoFindings(t *testing.T) {
	t.Run("org_name", func(t *testing.T) {
		t.Setenv("APOLLO_API_KEY", "test-key")

		var searchCalls atomic.Int32
		var enrichCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/v1/mixed_companies/search":
				searchCalls.Add(1)
				_, _ = w.Write([]byte(`{"organizations":[],"accounts":[]}`))
			case "/api/v1/organizations/enrich":
				enrichCalls.Add(1)
				http.Error(w, "unexpected enrich call", http.StatusInternalServerError)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		p := newNoRetryTestPlugin(t, srv.URL)
		findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Unknown Corp"})
		require.NoError(t, err)
		assert.Nil(t, findings)
		assert.Equal(t, int32(1), searchCalls.Load())
		assert.Equal(t, int32(0), enrichCalls.Load())

		findings2, err := p.Run(context.Background(), plugins.Input{OrgName: "Unknown Corp"})
		require.NoError(t, err)
		assert.Nil(t, findings2)
		assert.Equal(t, int32(1), searchCalls.Load(), "second call must hit negative cache")
		assert.Equal(t, int32(0), enrichCalls.Load())
	})

	t.Run("domain_anchored", func(t *testing.T) {
		t.Setenv("APOLLO_API_KEY", "test-key")

		var enrichCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path != "/api/v1/organizations/enrich" {
				http.NotFound(w, r)
				return
			}
			enrichCalls.Add(1)
			_, _ = w.Write([]byte(`{"organization":{}}`))
		}))
		defer srv.Close()

		p := newNoRetryTestPlugin(t, srv.URL)
		findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Unknown Corp", Domain: "unknown.example"})
		require.NoError(t, err)
		assert.Nil(t, findings)
		assert.Equal(t, int32(1), enrichCalls.Load())
	})
}

func TestApolloPlugin_Run_PersonnelDomainsNull(t *testing.T) {
	t.Setenv("APOLLO_API_KEY", "test-key")

	var (
		mu        sync.Mutex
		gotPath   string
		gotDomain string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPath = r.URL.Path
		gotDomain = r.URL.Query().Get("domain")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"organization":{"primary_domain":"acme.com","personnel_domains":null}}`))
	}))
	defer srv.Close()

	p := newTestPlugin(t, srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme", Domain: "acme.com"})
	require.NoError(t, err)

	mu.Lock()
	assert.Equal(t, "/api/v1/organizations/enrich", gotPath)
	assert.Equal(t, "acme.com", gotDomain)
	mu.Unlock()

	require.Len(t, findings, 1)
	assert.Equal(t, "acme.com", findings[0].Value)
}

func TestApolloPlugin_Run_OrgNameWithoutPrimaryDomainSkipsEnrich(t *testing.T) {
	t.Setenv("APOLLO_API_KEY", "test-key")

	var searchCalls atomic.Int32
	var enrichCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/mixed_companies/search":
			searchCalls.Add(1)
			_, _ = w.Write([]byte(`{"organizations":[{"id":"org_1","name":"Acme Corp","primary_domain":null,"website_url":"https://www.acme-web.com"}]}`))
		case "/api/v1/organizations/enrich":
			enrichCalls.Add(1)
			http.Error(w, "enrich must not be called when primary_domain is null", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newNoRetryTestPlugin(t, srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})

	require.NoError(t, err)
	assert.Equal(t, int32(1), searchCalls.Load())
	assert.Equal(t, int32(0), enrichCalls.Load())
	require.Len(t, findings, 1)
	assert.Equal(t, "acme-web.com", findings[0].Value)
	assert.Equal(t, "website_url", findings[0].Data["field"])
	require.Len(t, findings[0].Confidences, 1)
	assert.Equal(t, 55, findings[0].Confidences[0].Score)
	assert.True(t, plugins.NeedsReview(findings[0]))
}

func TestApolloPlugin_Run_OrgNameFollowUpEnrichDegradesGracefully(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"http_500", http.StatusInternalServerError, `internal server error`},
		{"http_429", http.StatusTooManyRequests, `rate limited`},
		{"error_envelope", http.StatusOK, `{"error":"You have insufficient credits"}`},
		{"malformed_json", http.StatusOK, `{bad`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("APOLLO_API_KEY", "test-key-12345")

			var searchCalls atomic.Int32
			var enrichCalls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/api/v1/mixed_companies/search":
					searchCalls.Add(1)
					_, _ = w.Write([]byte(`{"organizations":[{"id":"org_1","name":"Acme Corp","primary_domain":"acme.com","website_url":"https://www.acme-web.com"}]}`))
				case "/api/v1/organizations/enrich":
					enrichCalls.Add(1)
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			p := newNoRetryTestPlugin(t, srv.URL)
			input := plugins.Input{OrgName: "Acme Corp"}

			f1, err := p.Run(context.Background(), input)
			require.NoError(t, err)
			assert.Equal(t, int32(1), searchCalls.Load())
			assert.Equal(t, int32(1), enrichCalls.Load())

			byVal := findingsByValue(t, f1)
			require.Len(t, byVal, 2)
			for _, domain := range []string{"acme.com", "acme-web.com"} {
				f, ok := byVal[domain]
				require.True(t, ok, "expected search finding %q", domain)
				require.Len(t, f.Confidences, 1)
				assert.Equal(t, 55, f.Confidences[0].Score)
				assert.True(t, plugins.NeedsReview(f))
			}

			f2, err := p.Run(context.Background(), input)
			require.NoError(t, err)
			assert.Equal(t, int32(2), searchCalls.Load(), "degraded response must not be cached")
			assert.Equal(t, int32(2), enrichCalls.Load(), "degraded response must not be cached")
			assert.Len(t, f2, 2)
		})
	}
}

func TestApolloPlugin_Run_OrgNameFollowUpEnrichPropagatesCancellation(t *testing.T) {
	t.Setenv("APOLLO_API_KEY", "test-key-12345")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var searchCalls atomic.Int32
	var enrichCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/mixed_companies/search":
			searchCalls.Add(1)
			_, _ = w.Write([]byte(`{"organizations":[{"id":"org_1","name":"Acme Corp","primary_domain":"acme.com"}]}`))
		case "/api/v1/organizations/enrich":
			enrichCalls.Add(1)
			cancel()
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newNoRetryTestPlugin(t, srv.URL)
	findings, err := p.Run(ctx, plugins.Input{OrgName: "Acme Corp"})

	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, findings)
	assert.Equal(t, int32(1), searchCalls.Load())
	assert.Equal(t, int32(1), enrichCalls.Load())
}

func TestApolloPlugin_Run_OrgNameAmbiguousTieReturnsNoFindings(t *testing.T) {
	t.Setenv("APOLLO_API_KEY", "test-key")

	var searchCalls atomic.Int32
	var enrichCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/mixed_companies/search":
			searchCalls.Add(1)
			_, _ = w.Write([]byte(`{"organizations":[` +
				`{"id":"org_1","name":"Acme Corp","primary_domain":"acme.com"},` +
				`{"id":"org_2","name":"Acme, Inc.","primary_domain":"acme-widgets.com"}` +
				`]}`))
		case "/api/v1/organizations/enrich":
			enrichCalls.Add(1)
			http.Error(w, "enrich must not be called on ambiguous tie", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newNoRetryTestPlugin(t, srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})

	require.NoError(t, err)
	assert.Nil(t, findings)
	assert.Equal(t, int32(1), searchCalls.Load())
	assert.Equal(t, int32(0), enrichCalls.Load())

	findings2, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})
	require.NoError(t, err)
	assert.Nil(t, findings2)
	assert.Equal(t, int32(1), searchCalls.Load(), "second call must hit negative cache")
	assert.Equal(t, int32(0), enrichCalls.Load())
}

func TestApolloPlugin_Run_OrgNameAllSuffixSkipsAPI(t *testing.T) {
	t.Setenv("APOLLO_API_KEY", "test-key")

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "API must not be called for all-suffix org name", http.StatusInternalServerError)
	}))
	defer srv.Close()

	p := newNoRetryTestPlugin(t, srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Co., Ltd."})

	require.NoError(t, err)
	assert.Nil(t, findings)
	assert.Equal(t, int32(0), calls.Load())
}

// ── Registry ──────────────────────────────────────────────────────────────────

func TestApolloPlugin_IsRegistered(t *testing.T) {
	_, ok := plugins.Get("apollo")
	assert.True(t, ok)
}

func TestApolloPlugin_AppearsinList(t *testing.T) {
	found := false
	for _, n := range plugins.List() {
		if n == "apollo" {
			found = true
			break
		}
	}
	assert.True(t, found)
}

// TestApolloPlugin_Run_DomainQueryJustification and its org-name counterpart pin
// which query actually resolved the organization — the one thing that separates
// a precise Apollo answer from an ambiguous one.
func TestApolloPlugin_Run_DomainQueryJustification(t *testing.T) {
	var (
		mu        sync.Mutex
		gotMethod string
		gotPath   string
		gotDomain string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotDomain = r.URL.Query().Get("domain")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"organization":{"primary_domain":"acme.com"}}`))
	}))
	defer srv.Close()

	t.Setenv("APOLLO_API_KEY", "test-key")
	p := newTestPlugin(t, srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp", Domain: "acme.com"})
	require.NoError(t, err)
	require.NotEmpty(t, findings)

	mu.Lock()
	assert.Equal(t, http.MethodGet, gotMethod)
	assert.Equal(t, "/api/v1/organizations/enrich", gotPath)
	assert.Equal(t, "acme.com", gotDomain)
	mu.Unlock()

	for _, f := range findings {
		require.Len(t, f.Confidences, 1, "one query, one piece of evidence")
		assert.Equal(t, 85, f.Confidences[0].Score)
		assert.Contains(t, f.Confidences[0].Justification, "known domain")
		assert.Contains(t, f.Confidences[0].Justification, "acme.com")
		assert.False(t, plugins.NeedsReview(f))
	}
}

func TestApolloPlugin_Run_OrgNameQueryJustification(t *testing.T) {
	var searchCalls atomic.Int32
	var enrichCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/mixed_companies/search":
			searchCalls.Add(1)
			_, _ = w.Write([]byte(`{"organizations":[{"id":"org_1","name":"Acme, Inc.","primary_domain":"acme.com","website_url":"https://www.acme-web.com","blog_url":"https://blog.acme.io"}]}`))
		case "/api/v1/organizations/enrich":
			enrichCalls.Add(1)
			_, _ = w.Write([]byte(`{"organization":{"primary_domain":"acme.com","personnel_domains":["acme-mail.com"]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("APOLLO_API_KEY", "test-key")
	p := newTestPlugin(t, srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})
	require.NoError(t, err)
	assert.Equal(t, int32(1), searchCalls.Load())
	assert.Equal(t, int32(1), enrichCalls.Load())

	byVal := findingsByValue(t, findings)
	require.Len(t, byVal, 4)

	expectedScores := map[string]int{
		"acme.com":      55,
		"acme-web.com":  55,
		"blog.acme.io":  55,
		"acme-mail.com": 45,
	}
	for domain, wantScore := range expectedScores {
		f, ok := byVal[domain]
		require.True(t, ok, "expected finding for %q", domain)
		require.Len(t, f.Confidences, 1)
		assert.Equal(t, wantScore, f.Confidences[0].Score, "score for %q", domain)
		assert.Contains(t, f.Confidences[0].Justification, "Acme Corp")
		assert.Contains(t, strings.ToLower(f.Confidences[0].Justification), "review")
		assert.True(t, plugins.NeedsReview(f), "org-name finding %q must require review", domain)
	}
}

// ── Host extraction, org-name matching, deduplication, and envelope decoding ──

func apolloStrPtr(s string) *string { return &s }

func TestNormalizeApolloDomain(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		// Valid domains & URLs
		{"https://blog.example.com/path", "blog.example.com"},
		{"http://example.com", "example.com"},
		{"example.com", "example.com"},
		{"https://example.com/", "example.com"},
		{"HTTPS://EXAMPLE.COM", "example.com"},
		{"example.com.", "example.com"},
		{"  example.com  ", "example.com"},
		{"https://blog.acme.com/posts/2025", "blog.acme.com"},
		{"acme-corp.com", "acme-corp.com"},
		{"https://blog.acme.io:8443/posts?x=1", "blog.acme.io"},
		{"https://acme.com/foo@bar", "acme.com"},
		{"https://münchen.de", "xn--mnchen-3ya.de"},
		{"https://mu\u0308nchen.de", "xn--mnchen-3ya.de"},
		{"https://xn--mnchen-3ya.de", "xn--mnchen-3ya.de"},
		{"acme.github.io", "acme.github.io"},
		// www. stripping and subdomain preservation
		{"https://www.acme.com/about", "acme.com"},
		{"www.acme.com", "acme.com"},
		{"WWW.ACME.COM/path", "acme.com"},
		{"www.acme.co.uk", "acme.co.uk"},
		{"https://www.münchen.de/about", "xn--mnchen-3ya.de"},
		{"https://www.blog.acme.io", "blog.acme.io"},
		{"https://blog.acme.io/posts", "blog.acme.io"},
		// Public-suffix www. preserved
		{"https://www.com", "www.com"},
		{"www.com", "www.com"},
		{"https://www.co.uk", "www.co.uk"},
		{"www.co.uk", "www.co.uk"},
		{"https://www.公司.cn", "www.xn--55qx5d.cn"},
		// Rejects bare public suffixes (ICANN, IDN, private PSL)
		{"co.uk", ""},
		{"https://com.au/about", ""},
		{"https://公司.cn", ""},
		{"github.io", ""},
		// Rejects IPs, malformed URLs, non-HTTP(S) schemes, userinfo, numeric TLDs, wildcards, invalid labels
		{"192.168.1.1", ""},
		{"http://192.168.1.1:8080", ""},
		{"2001:db8::1", ""},
		{"[::1]", ""},
		{"http://[::1]:8080", ""},
		{"999.999.999.999", ""},
		{"127.1", ""},
		{"localhost", ""},
		{"*.acme.com", ""},
		{"acme..com", ""},
		{".acme.com", ""},
		{"https://acme.com..", ""},
		{"-acme.com", ""},
		{"acme-.com", ""},
		{"foo_bar.com", ""},
		{"https://xn--example-.com", ""},
		{"https://" + strings.Repeat("a", 64) + ".com", ""},
		{"https://" + strings.Repeat("a", 56) + "ü.de", ""}, // 58 UTF-8 bytes <= 63, but 64 Punycode ASCII bytes > 63
		{"http://[::1", ""},
		{"ftp://acme.com", ""},
		{"mailto:a@acme.com", ""},
		{"user@acme.com", ""},
		{"www.", ""},
		{"", ""},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			assert.Equal(t, tt.expected, normalizeApolloDomain(tt.input))
		})
	}
}

func TestApolloOrgNameMatches(t *testing.T) {
	tests := []struct {
		name      string
		query     string
		candidate string
		want      bool
	}{
		// Legal-suffix equivalence
		{"corp_vs_inc", "Acme Corp", "Acme, Inc.", true},
		{"nv_vs_bare", "QIAGEN N.V.", "Qiagen", true},
		{"unicode_apostrophe_sa", "L'Oréal S.A.", "L’Oréal", true},
		{"dot_brand_bv_vs_limited", "Booking.com B.V.", "BOOKING.COM LIMITED", true},
		{"ampersand_inc_vs_bare", "AT&T Inc.", "AT&T", true},
		// Non-exact & all-suffix rejected
		{"extra_word_consulting", "Acme", "Acme Consulting", false},
		{"extra_word_global", "Acme", "Acme Global", false},
		{"all_suffix_rejected", "Co., Ltd.", "Co., Ltd.", false},
		{"empty_candidate", "Acme", "", false},
		{"empty_query", "", "Acme", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, apolloOrgNameMatches(gleifBrandTokens(tt.query), tt.candidate))
		})
	}
}

func TestSelectUniqueApolloOrg(t *testing.T) {
	t.Run("collapses_org_and_account_by_org_id_preserving_blog_url", func(t *testing.T) {
		resp := &apolloSearchResponse{
			Organizations: []apolloSearchOrg{
				{ID: "org_1", Name: "Acme Corp", PrimaryDomain: apolloStrPtr("acme.com")},
			},
			Accounts: []apolloSearchOrg{
				{
					ID:             "acct_9",
					OrganizationID: "org_1",
					Name:           "Acme, Inc.",
					Domain:         apolloStrPtr("acme.com"),
					BlogURL:        apolloStrPtr("https://blog.acme.io"),
				},
			},
		}

		match, ok := selectUniqueApolloOrg("Acme Corp", resp)
		require.True(t, ok)
		require.NotNil(t, match)
		assert.Equal(t, "acme.com", match.primaryDomain)
		assert.Contains(t, match.blogURLs, "https://blog.acme.io")
	})

	t.Run("collapses_org_and_account_by_normalized_primary_domain", func(t *testing.T) {
		resp := &apolloSearchResponse{
			Organizations: []apolloSearchOrg{
				{ID: "org_1", Name: "Acme Corp", PrimaryDomain: apolloStrPtr("acme.com")},
			},
			Accounts: []apolloSearchOrg{
				{ID: "acct_9", OrganizationID: "", Name: "Acme, Inc.", Domain: apolloStrPtr("www.acme.com")},
			},
		}

		match, ok := selectUniqueApolloOrg("Acme Corp", resp)
		require.True(t, ok)
		require.NotNil(t, match)
		assert.Equal(t, "acme.com", match.primaryDomain)
	})

	t.Run("collapses_punycode_and_unicode_same_domain", func(t *testing.T) {
		resp := &apolloSearchResponse{
			Organizations: []apolloSearchOrg{
				{ID: "org_1", Name: "Acme Corp", PrimaryDomain: apolloStrPtr("xn--mnchen-3ya.de")},
			},
			Accounts: []apolloSearchOrg{
				{ID: "acct_9", OrganizationID: "", Name: "Acme, Inc.", Domain: apolloStrPtr("https://münchen.de")},
			},
		}

		match, ok := selectUniqueApolloOrg("Acme Corp", resp)
		require.True(t, ok)
		require.NotNil(t, match)
		assert.Equal(t, "xn--mnchen-3ya.de", match.primaryDomain)
	})

	t.Run("collapses_same_org_id_with_missing_account_domain", func(t *testing.T) {
		resp := &apolloSearchResponse{
			Organizations: []apolloSearchOrg{
				{ID: "org_1", Name: "Acme Corp", PrimaryDomain: apolloStrPtr("acme.com")},
			},
			Accounts: []apolloSearchOrg{
				{
					ID:             "acct_9",
					OrganizationID: "org_1",
					Name:           "Acme, Inc.",
					WebsiteURL:     apolloStrPtr("https://www.acme-web.com"),
				},
			},
		}

		match, ok := selectUniqueApolloOrg("Acme Corp", resp)
		require.True(t, ok)
		require.NotNil(t, match)
		assert.Equal(t, "acme.com", match.primaryDomain)
		assert.Contains(t, match.websiteURLs, "https://www.acme-web.com")
	})

	t.Run("transitive_merge_across_org_id_and_domain", func(t *testing.T) {
		resp := &apolloSearchResponse{
			Organizations: []apolloSearchOrg{
				{ID: "org_1", Name: "Acme Corp"},
			},
			Accounts: []apolloSearchOrg{
				{
					ID:         "acct_1",
					Name:       "Acme, Inc.",
					Domain:     apolloStrPtr("acme.com"),
					WebsiteURL: apolloStrPtr("https://acme-web.com"),
				},
				{
					ID:             "acct_2",
					OrganizationID: "org_1",
					Name:           "Acme Corp",
					Domain:         apolloStrPtr("acme.com"),
					BlogURL:        apolloStrPtr("https://blog.acme.com"),
				},
			},
		}

		match, ok := selectUniqueApolloOrg("Acme Corp", resp)
		require.True(t, ok)
		require.NotNil(t, match)
		assert.Equal(t, "acme.com", match.primaryDomain)
		assert.Contains(t, match.websiteURLs, "https://acme-web.com")
		assert.Contains(t, match.blogURLs, "https://blog.acme.com")
	})

	t.Run("conflicting_primary_domains_under_same_org_id_fails_closed", func(t *testing.T) {
		resp := &apolloSearchResponse{
			Organizations: []apolloSearchOrg{
				{ID: "org_1", Name: "Acme Corp", PrimaryDomain: apolloStrPtr("acme.com")},
			},
			Accounts: []apolloSearchOrg{
				{ID: "acct_9", OrganizationID: "org_1", Name: "Acme, Inc.", Domain: apolloStrPtr("acme-other.com")},
			},
		}

		match, ok := selectUniqueApolloOrg("Acme Corp", resp)
		assert.False(t, ok)
		assert.Nil(t, match)
	})

	t.Run("account_id_namespace_isolated_from_org_id", func(t *testing.T) {
		resp := &apolloSearchResponse{
			Organizations: []apolloSearchOrg{
				{ID: "shared_1", Name: "Acme Corp", PrimaryDomain: apolloStrPtr("acme.com")},
			},
			Accounts: []apolloSearchOrg{
				{ID: "shared_1", OrganizationID: "", Name: "Acme Corp", Domain: apolloStrPtr("other-acme.com")},
			},
		}

		match, ok := selectUniqueApolloOrg("Acme Corp", resp)
		assert.False(t, ok)
		assert.Nil(t, match)
	})

	t.Run("multi_org_tie_distinct_primary_domains", func(t *testing.T) {
		resp := &apolloSearchResponse{
			Organizations: []apolloSearchOrg{
				{ID: "org_1", Name: "Acme Corp", PrimaryDomain: apolloStrPtr("acme.com")},
				{ID: "org_2", Name: "Acme, Inc.", PrimaryDomain: apolloStrPtr("acme-widgets.com")},
			},
		}

		match, ok := selectUniqueApolloOrg("Acme Corp", resp)
		assert.False(t, ok)
		assert.Nil(t, match)
	})

	t.Run("multi_org_tie_missing_primary_domains", func(t *testing.T) {
		resp := &apolloSearchResponse{
			Organizations: []apolloSearchOrg{
				{ID: "org_1", Name: "Acme Corp", PrimaryDomain: nil},
				{ID: "org_2", Name: "Acme, Inc.", PrimaryDomain: nil},
			},
		}

		match, ok := selectUniqueApolloOrg("Acme Corp", resp)
		assert.False(t, ok)
		assert.Nil(t, match)
	})

	t.Run("multi_org_tie_one_present_one_missing_primary_domain", func(t *testing.T) {
		resp := &apolloSearchResponse{
			Organizations: []apolloSearchOrg{
				{ID: "org_1", Name: "Acme Corp", PrimaryDomain: apolloStrPtr("acme.com")},
				{ID: "org_2", Name: "Acme, Inc.", PrimaryDomain: nil},
			},
		}

		match, ok := selectUniqueApolloOrg("Acme Corp", resp)
		assert.False(t, ok)
		assert.Nil(t, match)
	})

	t.Run("two_records_missing_both_id_and_primary_domain", func(t *testing.T) {
		resp := &apolloSearchResponse{
			Organizations: []apolloSearchOrg{
				{Name: "Acme Corp"},
				{Name: "Acme, Inc."},
			},
		}

		match, ok := selectUniqueApolloOrg("Acme Corp", resp)
		assert.False(t, ok)
		assert.Nil(t, match)
	})

	t.Run("account_only_single_match_with_empty_orgs", func(t *testing.T) {
		resp := &apolloSearchResponse{
			Accounts: []apolloSearchOrg{
				{ID: "acct_1", Name: "Acme, Inc.", Domain: apolloStrPtr("https://www.acme.com/home")},
			},
		}

		match, ok := selectUniqueApolloOrg("Acme Corp", resp)
		require.True(t, ok)
		require.NotNil(t, match)
		assert.Equal(t, "acme.com", match.primaryDomain)
	})

	t.Run("account_only_single_match_with_non_matching_orgs", func(t *testing.T) {
		resp := &apolloSearchResponse{
			Organizations: []apolloSearchOrg{
				{ID: "org_other", Name: "Acme Consulting", PrimaryDomain: apolloStrPtr("acme-consulting.com")},
			},
			Accounts: []apolloSearchOrg{
				{ID: "acct_1", Name: "Acme, Inc.", Domain: apolloStrPtr("www.acme.io")},
			},
		}

		match, ok := selectUniqueApolloOrg("Acme Corp", resp)
		require.True(t, ok)
		require.NotNil(t, match)
		assert.Equal(t, "acme.io", match.primaryDomain)
	})

	t.Run("nil_response", func(t *testing.T) {
		match, ok := selectUniqueApolloOrg("Acme Corp", nil)
		assert.False(t, ok)
		assert.Nil(t, match)
	})

	t.Run("all_suffix_query", func(t *testing.T) {
		resp := &apolloSearchResponse{
			Organizations: []apolloSearchOrg{
				{ID: "org_1", Name: "Co., Ltd.", PrimaryDomain: apolloStrPtr("coltd.com")},
			},
		}

		match, ok := selectUniqueApolloOrg("Co., Ltd.", resp)
		assert.False(t, ok)
		assert.Nil(t, match)
	})
}

func TestApolloDecodeObject_EdgeCases(t *testing.T) {
	t.Run("benign_error_fields_succeed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{"empty_string", `{"error":"","organization":{"primary_domain":"acme.com"}}`},
			{"null", `{"error":null,"organization":{"primary_domain":"acme.com"}}`},
			{"false", `{"error":false,"organization":{"primary_domain":"acme.com"}}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var dst apolloResponse
				err := decodeApolloObject([]byte(tc.body), "secret-key-99999", &dst)
				require.NoError(t, err)
				require.NotNil(t, dst.Organization.PrimaryDomain)
				assert.Equal(t, "acme.com", *dst.Organization.PrimaryDomain)
			})
		}
	})

	t.Run("error_bool_true_returns_error", func(t *testing.T) {
		var dst apolloResponse
		err := decodeApolloObject([]byte(`{"error":true}`), "secret-key-99999", &dst)
		require.Error(t, err)
	})

	t.Run("error_object_returns_error_and_redacts_secret", func(t *testing.T) {
		const secret = "secret-key-99999"
		var dst apolloResponse
		err := decodeApolloObject([]byte(`{"error":{"detail":"bad secret-key-99999"}}`), secret, &dst)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), secret)
		assert.Contains(t, err.Error(), "REDACTED")
	})

	t.Run("bounds_overlong_error_message_to_max_bytes", func(t *testing.T) {
		const secret = "secret-key-99999"
		body, err := json.Marshal(map[string]string{
			"error": strings.Repeat("a", apolloMaxErrorMessageBytes+32) + " " + secret,
		})
		require.NoError(t, err)

		var dst apolloResponse
		decodeErr := decodeApolloObject(body, secret, &dst)
		require.Error(t, decodeErr)

		payload, ok := strings.CutPrefix(decodeErr.Error(), "apollo: API error: ")
		require.True(t, ok, "expected apollo API error prefix in %q", decodeErr.Error())
		assert.LessOrEqual(t, len(payload), apolloMaxErrorMessageBytes)
		assert.NotContains(t, decodeErr.Error(), secret)
	})
}

func TestBuildOrgSearchFindings_EnrichedDistinctPrimaryDomain(t *testing.T) {
	match := &apolloMatchedOrg{
		orgID:         "org_1",
		name:          "Acme, Inc.",
		primaryDomain: "acme-legacy.com",
	}
	enriched := &apolloOrg{
		PrimaryDomain:    apolloStrPtr("www.acme.com"),
		PersonnelDomains: []string{"acme.com", "acme-mail.com"},
	}

	byVal := findingsByValue(t, buildOrgSearchFindings("Acme Corp", match, enriched))
	require.Len(t, byVal, 3)

	for _, domain := range []string{"acme-legacy.com", "acme.com"} {
		f, ok := byVal[domain]
		require.True(t, ok, "expected finding for %q", domain)
		assert.Equal(t, "primary_domain", f.Data["field"])
		require.Len(t, f.Confidences, 1)
		assert.Equal(t, confApolloOrgSearchDirect, f.Confidences[0].Score)
		assert.True(t, plugins.NeedsReview(f))
	}
	assert.Equal(t, "personnel_domain", byVal["acme-mail.com"].Data["field"])
	require.Len(t, byVal["acme-mail.com"].Confidences, 1)
	assert.Equal(t, confApolloOrgSearchEmail, byVal["acme-mail.com"].Confidences[0].Score)
	assert.True(t, plugins.NeedsReview(byVal["acme-mail.com"]))
}
