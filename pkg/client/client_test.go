package client_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/praetorian-inc/pius/pkg/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClient_Get_LimitsResponseSize(t *testing.T) {
	// Create a server that returns 11 MB of data (exceeds 10 MB limit)
	largeResponse := strings.Repeat("x", 11*1024*1024) // 11 MB
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(largeResponse))
	}))
	defer server.Close()

	c := client.New()
	body, err := c.Get(context.Background(), server.URL)

	// Should return explicit error for oversized response
	require.Error(t, err)
	assert.Contains(t, err.Error(), "response too large")
	assert.Nil(t, body)
}

func TestClient_Get_AllowsResponsesUnder10MB(t *testing.T) {
	// Create a server that returns 5 MB of data (under 10 MB limit)
	smallResponse := strings.Repeat("y", 5*1024*1024) // 5 MB
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(smallResponse))
	}))
	defer server.Close()

	c := client.New()
	body, err := c.Get(context.Background(), server.URL)

	require.NoError(t, err)
	assert.Equal(t, 5*1024*1024, len(body), "small response should be fully read")
}

func TestClient_PostWithHeaders_SendsHeadersAndBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		assert.Equal(t, "Bearer my-token", r.Header.Get("Authorization"))

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	c := client.New()
	body, err := c.PostWithHeaders(context.Background(), server.URL, []byte(`{"q":"test"}`), map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer my-token",
	})
	require.NoError(t, err)
	assert.Contains(t, string(body), `"ok":true`)
}

func TestClient_PostWithHeaders_LimitsResponseSize(t *testing.T) {
	largeResponse := strings.Repeat("x", 11*1024*1024)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(largeResponse))
	}))
	defer server.Close()

	c := client.New()
	body, err := c.PostWithHeaders(context.Background(), server.URL, []byte(`{}`), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "response too large")
	assert.Nil(t, body)
}

func TestClient_Get_SanitizesAPIKeyInErrorMessages(t *testing.T) {
	// Create a server that returns 403 to trigger an error with the URL
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	c := client.New()

	// URL with API key in query parameter (like Shodan)
	urlWithKey := server.URL + "/api?key=SECRET_API_KEY_12345&query=test"
	_, err := c.Get(context.Background(), urlWithKey)

	require.Error(t, err)
	// Error should contain REDACTED, not the actual key
	assert.Contains(t, err.Error(), "REDACTED", "error should contain REDACTED placeholder")
	assert.NotContains(t, err.Error(), "SECRET_API_KEY_12345", "error should NOT contain actual API key")
}

func TestClient_Get_SanitizesMultipleKeyFormats(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	tests := []struct {
		name        string
		queryParam  string
		secretValue string
	}{
		{"key param", "key", "SHODAN_KEY"},
		{"apikey param", "apikey", "VIEWDNS_KEY"},
		{"api_key param", "api_key", "SOME_API_KEY"},
		{"token param", "token", "AUTH_TOKEN"},
		{"access_token param", "access_token", "OAUTH_TOKEN"},
	}

	c := client.New()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			urlWithKey := server.URL + "/api?" + tt.queryParam + "=" + tt.secretValue
			_, err := c.Get(context.Background(), urlWithKey)

			require.Error(t, err)
			assert.NotContains(t, err.Error(), tt.secretValue,
				"error should NOT contain actual secret for %s", tt.queryParam)
			assert.Contains(t, err.Error(), "REDACTED",
				"error should contain REDACTED for %s", tt.queryParam)
		})
	}
}

func TestClient_Get_PreservesNonSensitiveURLs(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	c := client.New()

	// URL without sensitive params should be preserved
	urlWithoutKey := server.URL + "/api?query=test&page=1"
	_, err := c.Get(context.Background(), urlWithoutKey)

	require.Error(t, err)
	// Should contain the full URL since no sensitive params
	assert.Contains(t, err.Error(), "query=test", "non-sensitive params should be preserved")
	assert.Contains(t, err.Error(), "page=1", "non-sensitive params should be preserved")
	assert.NotContains(t, err.Error(), "REDACTED", "should not contain REDACTED when no sensitive params")
}

func TestClient_Get_IncludesCollapsedBodyOn422(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte("{\n  \"detail\":  \"unknown field\",\n  \"errors\": [{\"location\": \"body.query\"}]\n}"))
	}))
	defer server.Close()

	c := client.NewNoRetry()
	_, err := c.Get(context.Background(), server.URL+"/v3/global/search/query")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected status 422")
	assert.Contains(t, err.Error(), `{ "detail": "unknown field", "errors": [{"location": "body.query"}] }`)
	assert.NotContains(t, err.Error(), "\n")
}

func TestClient_Get_OmitsWhitespaceOnlyBodyOn422(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(" \n\t "))
	}))
	defer server.Close()

	c := client.NewNoRetry()
	_, err := c.Get(context.Background(), server.URL)

	require.Error(t, err)
	assert.Equal(t, "unexpected status 422 from "+server.URL, err.Error())
}

func TestClient_Get_Bounds422BodyAt512Bytes(t *testing.T) {
	body := strings.Repeat("a", 600)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	c := client.NewNoRetry()
	_, err := c.Get(context.Background(), server.URL)

	require.Error(t, err)
	assert.Contains(t, err.Error(), strings.Repeat("a", 512))
	assert.NotContains(t, err.Error(), strings.Repeat("a", 513))
}

func TestClient_Get_RedactsAuthorizationValueEchoedIn422Body(t *testing.T) {
	const token = "censys_pat_super_secret_value"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"detail":"bad token ` + r.Header.Get("Authorization") + `"}`))
	}))
	defer server.Close()

	c := client.NewNoRetry()
	_, err := c.GetWithHeaders(context.Background(), server.URL, map[string]string{
		"Authorization": "Bearer " + token,
	})

	require.Error(t, err)
	assert.NotContains(t, err.Error(), token)
	assert.Contains(t, err.Error(), "REDACTED")
	assert.NotContains(t, err.Error(), "Authorization:")
}

func TestClient_Get_RedactsBareBearerTokenEchoedIn422Body(t *testing.T) {
	const token = "censys_pat_super_secret_value"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"detail":"bad token ` + token + `"}`))
	}))
	defer server.Close()

	c := client.NewNoRetry()
	_, err := c.GetWithHeaders(context.Background(), server.URL, map[string]string{
		"Authorization": "Bearer " + token,
	})

	require.Error(t, err)
	assert.NotContains(t, err.Error(), token)
	assert.Contains(t, err.Error(), "REDACTED")
}

func TestClient_Get_RedactsSecretThatStraddlesSnippetLimit(t *testing.T) {
	const token = "censys_pat_boundary_secret_value_123456"
	padding := strings.Repeat("x", 500)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(padding + token))
	}))
	defer server.Close()

	c := client.NewNoRetry()
	_, err := c.GetWithHeaders(context.Background(), server.URL, map[string]string{
		"Authorization": "Bearer " + token,
	})

	require.Error(t, err)
	assert.NotContains(t, err.Error(), token)
	assert.NotContains(t, err.Error(), token[:12])
	assert.Contains(t, err.Error(), "REDACTED")
}

func TestClient_Get_RedactsPercentEncodedQuerySecretEchoedIn422Body(t *testing.T) {
	const secret = "abc+123=="
	const encoded = "abc%2B123%3D%3D"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("bad query " + r.URL.RawQuery))
	}))
	defer server.Close()

	c := client.NewNoRetry()
	_, err := c.Get(context.Background(), server.URL+"?key="+encoded+"&query=test")

	require.Error(t, err)
	assert.NotContains(t, err.Error(), secret)
	assert.NotContains(t, err.Error(), encoded)
	assert.Contains(t, err.Error(), "REDACTED")
	assert.Contains(t, err.Error(), "query=test")
}

func TestClient_Get_RedactsAPIKeyHeadersEchoedIn422Body(t *testing.T) {
	const apolloKey = "apollo_live_key_value"
	const trailsKey = "securitytrails_key_value"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("invalid " + r.Header.Get("X-Api-Key") + " " + r.Header.Get("APIKEY")))
	}))
	defer server.Close()

	c := client.NewNoRetry()
	_, err := c.GetWithHeaders(context.Background(), server.URL, map[string]string{
		"X-Api-Key": apolloKey,
		"APIKEY":    trailsKey,
	})

	require.Error(t, err)
	assert.NotContains(t, err.Error(), apolloKey)
	assert.NotContains(t, err.Error(), trailsKey)
	assert.Contains(t, err.Error(), "REDACTED")
}

func TestClient_Get_RateLimitErrorOmitsBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"detail":"slow down","secret":"SHOULD_NOT_APPEAR"}`))
	}))
	defer server.Close()

	c := client.NewNoRetry()
	_, err := c.Get(context.Background(), server.URL)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "rate limited")
	assert.NotContains(t, err.Error(), "SHOULD_NOT_APPEAR")
	assert.NotContains(t, err.Error(), "slow down")
}
