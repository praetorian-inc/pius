package client_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf8"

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

func do422Get(t *testing.T, query string, headers map[string]string, bodyFn func(r *http.Request) string) (string, string) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(bodyFn(r)))
	}))
	defer server.Close()

	c := client.NewNoRetry()
	targetURL := server.URL + query
	var err error
	if headers != nil {
		_, err = c.GetWithHeaders(context.Background(), targetURL, headers)
	} else {
		_, err = c.Get(context.Background(), targetURL)
	}
	require.Error(t, err)
	return err.Error(), server.URL
}

func TestClient_Get_RedactsBoundaryCutSecretAfterWhitespaceCollapse(t *testing.T) {
	const token = "censys_pat_boundary_secret_value_0123456" // 40 bytes
	authHeaders := map[string]string{"Authorization": "Bearer " + token}

	// 20 * 15 = 300 raw bytes of indented JSON, padded with spaces so token starts
	// 20 bytes before 4096 + len("Bearer "+token) and is cut mid-value at the read cap.
	indented4096 := strings.Repeat("    {\"a\":\"b\"},\n", 20)
	prefixLen4096 := 4096 + len("Bearer "+token) - 20
	spaces4096 := strings.Repeat(" ", prefixLen4096-len(indented4096)-len("err: "))

	t.Run("indented_json_at_512_plus_slack_boundary", func(t *testing.T) {
		// 36 * 15 = 540 raw bytes (395 collapsed); cut mid-token at 512 + 47 = 559.
		body := strings.Repeat("    {\"a\":\"b\"},\n", 36) + token + " tail"
		errMsg, _ := do422Get(t, "", authHeaders, func(_ *http.Request) string { return body })

		assert.NotContains(t, errMsg, token)
		assert.NotContains(t, errMsg, token[:8])
		assert.Contains(t, errMsg, "REDACTED")
	})

	t.Run("indented_json_and_spaces_at_4096_plus_slack_boundary", func(t *testing.T) {
		body := indented4096 + spaces4096 + "err: " + token + strings.Repeat("z", 100)
		errMsg, _ := do422Get(t, "", authHeaders, func(_ *http.Request) string { return body })

		assert.NotContains(t, errMsg, token)
		assert.NotContains(t, errMsg, token[:8])
	})

	t.Run("short_collapsed_buffer_under_truncation_fails_closed", func(t *testing.T) {
		body := strings.Repeat(" ", 4135) + token + strings.Repeat("z", 100)
		errMsg, serverURL := do422Get(t, "", authHeaders, func(_ *http.Request) string { return body })

		assert.Equal(t, "unexpected status 422 from "+serverURL, errMsg)
	})

	t.Run("short_non_truncated_body_preserved", func(t *testing.T) {
		errMsg, _ := do422Get(t, "", authHeaders, func(_ *http.Request) string { return "short err" })

		assert.Contains(t, errMsg, "short err")
		assert.NotContains(t, errMsg, token)
	})

	t.Run("secret_straddling_safe_end_under_truncation", func(t *testing.T) {
		const secret = "secret_straddling_safe_end_value" // 32 bytes
		nonSpace := "prefix_" + strings.Repeat("a", 50) + secret + "TAIL"
		leadingSpaces := strings.Repeat(" ", (4096+len(secret))-len(nonSpace))
		body := leadingSpaces + nonSpace + strings.Repeat("z", 100)

		errMsg, _ := do422Get(t, "", map[string]string{"X-Api-Key": secret}, func(_ *http.Request) string { return body })

		assert.Contains(t, errMsg, "prefix_")
		assert.NotContains(t, errMsg, secret)
		assert.NotContains(t, errMsg, secret[:8])
		assert.NotContains(t, errMsg, "TAIL")
	})
}

func TestClient_Get_RedactsBoundaryCutSecretAfterRepeatedEchoShrinkage(t *testing.T) {
	t.Run("512_plus_slack_boundary", func(t *testing.T) {
		const token = "censys_pat_boundary_secret_value_0123456" // 40 bytes
		// Two full echoes (40B -> 8B each) shrink by 64B, pulling the 3rd echo
		// (started at byte 540, cut at 512+47=559) inside the 512B snippet.
		body := token + " " + token + " " + strings.Repeat("x", 458) + token + " tail"
		headers := map[string]string{"Authorization": "Bearer " + token}
		errMsg, _ := do422Get(t, "", headers, func(_ *http.Request) string { return body })

		assert.NotContains(t, errMsg, token)
		assert.NotContains(t, errMsg, token[:8])
		assert.Contains(t, errMsg, "REDACTED")
	})

	t.Run("4096_plus_slack_boundary", func(t *testing.T) {
		// 100-byte token: 41 echoes (4141 raw bytes) shrink to 41*9 = 369 bytes (<512),
		// pulling the 42nd boundary-cut echo (offset 4156, cut at 4096+107=4203) inside 512B.
		const token = "censys_pat_shrinkage_boundary_secret_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde"
		body := strings.Repeat(token+" ", 41) + strings.Repeat("x", 15) + token + strings.Repeat("z", 100)
		headers := map[string]string{"Authorization": "Bearer " + token}
		errMsg, _ := do422Get(t, "", headers, func(_ *http.Request) string { return body })

		assert.NotContains(t, errMsg, token)
		assert.NotContains(t, errMsg, token[:8])
		assert.Contains(t, errMsg, "REDACTED")
	})
}

func TestClient_Get_RedactsPercent20EncodedQuerySecret(t *testing.T) {
	tests := []struct {
		name        string
		query       string
		bodyFn      func(r *http.Request) string
		excludes    []string
		snippetOnly bool // sanitizeURL leaves raw unparsed queries intact; verify body snippet redaction
	}{
		{
			name:     "plus_query_echoed_as_percent20",
			query:    "?key=my+secret+token",
			bodyFn:   func(_ *http.Request) string { return "bad my%20secret%20token" },
			excludes: []string{"my%20secret%20token", "my secret token", "my+secret+token"},
		},
		{
			name:     "percent20_query_echoed_verbatim",
			query:    "?key=my%20secret%20token",
			bodyFn:   func(r *http.Request) string { return "bad query " + r.URL.RawQuery },
			excludes: []string{"my%20secret%20token", "my secret token", "my+secret+token"},
		},
		{
			name:     "lowercase_percent_encoded_hex",
			query:    "?key=abc%2b123%3d%3d&query=test",
			bodyFn:   func(r *http.Request) string { return "bad query " + r.URL.RawQuery },
			excludes: []string{"abc%2b123%3d%3d", "abc+123=="},
		},
		{
			name:        "raw_unescaped_semicolon_and_invalid_percent",
			query:       "?apikey=secret;val%ZZ1234",
			bodyFn:      func(_ *http.Request) string { return "bad key: secret;val%ZZ1234" },
			excludes:    []string{"secret;val%ZZ1234"},
			snippetOnly: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			errMsg, serverURL := do422Get(t, tc.query, nil, tc.bodyFn)
			target := errMsg
			if tc.snippetOnly {
				var ok bool
				target, ok = strings.CutPrefix(errMsg, "unexpected status 422 from "+serverURL+tc.query+": ")
				require.True(t, ok, "expected body snippet after URL in %q", errMsg)
			}

			for _, leaked := range tc.excludes {
				assert.NotContains(t, target, leaked)
			}
			assert.Contains(t, target, "REDACTED")
		})
	}
}

func TestClient_Get_RedactsRepeatedSensitiveQueryKeys(t *testing.T) {
	tests := []struct {
		name        string
		query       string
		body        string
		excludes    []string
		snippetOnly bool // sanitizeURL is case-sensitive per sanitize_test.go; verify body snippet redaction
	}{
		{
			name:     "repeated_key_echoes_both",
			query:    "?key=FIRST_SECRET_VAL&key=SECOND_SECRET_VAL",
			body:     "bad keys: FIRST_SECRET_VAL and SECOND_SECRET_VAL",
			excludes: []string{"FIRST_SECRET_VAL", "SECOND_SECRET_VAL"},
		},
		{
			name:     "empty_first_key_with_non_empty_second",
			query:    "?key=&key=SECOND_SECRET_VAL",
			body:     "bad key: SECOND_SECRET_VAL",
			excludes: []string{"SECOND_SECRET_VAL"},
		},
		{
			name:        "uppercase_query_key",
			query:       "?KEY=UPPER_SECRET_VALUE",
			body:        "bad key: UPPER_SECRET_VALUE",
			excludes:    []string{"UPPER_SECRET_VALUE"},
			snippetOnly: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			errMsg, serverURL := do422Get(t, tc.query, nil, func(_ *http.Request) string { return tc.body })
			target := errMsg
			if tc.snippetOnly {
				var ok bool
				target, ok = strings.CutPrefix(errMsg, "unexpected status 422 from "+serverURL+tc.query+": ")
				require.True(t, ok, "expected body snippet after URL in %q", errMsg)
			}

			for _, leaked := range tc.excludes {
				assert.NotContains(t, target, leaked)
			}
			assert.Contains(t, target, "REDACTED")
		})
	}
}

func TestClient_Get_RedactsNestedAndWhitespaceSecrets(t *testing.T) {
	tests := []struct {
		name     string
		query    string
		headers  map[string]string
		body     string
		excludes []string
	}{
		{
			name: "nested_secret_substring_of_longer_secret",
			headers: map[string]string{
				"X-Api-Key-Id": "12345678",
				"X-Api-Key":    "12345678:SUPER_SECRET_PASSWORD",
			},
			body:     "bad creds: 12345678:SUPER_SECRET_PASSWORD",
			excludes: []string{"12345678", "SUPER_SECRET_PASSWORD"},
		},
		{
			name:     "whitespace_containing_secret_echoed_with_extra_whitespace",
			query:    "?key=my++secret++key",
			body:     "bad key: my  secret  key",
			excludes: []string{"my secret key", "my  secret  key", "my++secret++key"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			errMsg, _ := do422Get(t, tc.query, tc.headers, func(_ *http.Request) string { return tc.body })

			for _, leaked := range tc.excludes {
				assert.NotContains(t, errMsg, leaked)
			}
			assert.Contains(t, errMsg, "REDACTED")
		})
	}
}

func TestClient_Get_RedactsCaseInsensitiveAuthSchemes(t *testing.T) {
	tests := []struct {
		name       string
		authHeader string
		bareSecret string
	}{
		{
			name:       "lowercase_bearer",
			authHeader: "bearer secret_token_value_1",
			bareSecret: "secret_token_value_1",
		},
		{
			name:       "uppercase_bearer",
			authHeader: "BEARER secret_token_value_2",
			bareSecret: "secret_token_value_2",
		},
		{
			name:       "bearer_multiple_spaces",
			authHeader: "Bearer   secret_token_value_3",
			bareSecret: "secret_token_value_3",
		},
		{
			name:       "token_scheme",
			authHeader: "Token ghp_secret_token_value_4",
			bareSecret: "ghp_secret_token_value_4",
		},
		{
			name:       "basic_scheme",
			authHeader: "Basic dXNlcjpzZWNyZXRwYXNz",
			bareSecret: "dXNlcjpzZWNyZXRwYXNz",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string]string{"Authorization": tc.authHeader}
			errMsg, _ := do422Get(t, "", headers, func(_ *http.Request) string {
				return "bad credential: " + tc.bareSecret
			})

			assert.NotContains(t, errMsg, tc.bareSecret)
			assert.Contains(t, errMsg, "REDACTED")
		})
	}
}

func TestClient_Get_TruncatesAtUTF8RuneBoundary(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		contains   string
		notContain string
	}{
		{
			name:       "2_byte_rune_straddling_512",
			body:       strings.Repeat("a", 511) + "é" + "tail",
			notContain: "tail",
		},
		{
			name:       "4_byte_rune_straddling_512",
			body:       strings.Repeat("a", 510) + "🔑" + "tail",
			notContain: "tail",
		},
		{
			name:     "3_byte_rune_straddling_4096_read_limit",
			body:     strings.Repeat(" ", 4090) + "okaaa—" + strings.Repeat("z", 100),
			contains: "okaaa",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			errMsg, _ := do422Get(t, "", nil, func(_ *http.Request) string { return tc.body })

			assert.True(t, utf8.ValidString(errMsg), "error message must be valid UTF-8")
			if tc.contains != "" {
				assert.Contains(t, errMsg, tc.contains)
			}
			if tc.notContain != "" {
				assert.NotContains(t, errMsg, tc.notContain)
			}
		})
	}
}

func TestClient_Get_FailsClosedOnOversizedSecretExceedingReadCap(t *testing.T) {
	bigToken := "oversized_secret_" + strings.Repeat("a", 70*1024)
	headers := map[string]string{"Authorization": "Bearer " + bigToken}

	t.Run("truncated_body_with_oversized_secret_fails_closed", func(t *testing.T) {
		body := strings.Repeat("x", 100) + bigToken[:1024] + strings.Repeat("y", 128*1024)
		errMsg, serverURL := do422Get(t, "", headers, func(_ *http.Request) string { return body })

		assert.Equal(t, "unexpected status 422 from "+serverURL, errMsg)
		assert.NotContains(t, errMsg, bigToken[:32])
	})

	t.Run("short_non_truncated_body_with_oversized_secret_preserved", func(t *testing.T) {
		errMsg, _ := do422Get(t, "", headers, func(_ *http.Request) string { return "short err" })

		assert.Contains(t, errMsg, "short err")
		assert.NotContains(t, errMsg, bigToken[:32])
	})
}

func TestClient_Get_RedactsBoundaryCutPercent20QuerySecret(t *testing.T) {
	const percent20Secret = "my%20secret%20token%20value" // 27 bytes (6 bytes longer than + form)
	indented := strings.Repeat("    {\"a\":\"b\"},\n", 20)
	// Start 24 bytes before 4096 + 27 so 24 bytes of the %20 form lie inside readLimit
	// (more than the 21-byte '+' form) and 3 bytes are cut off.
	prefixLen := 4096 + len(percent20Secret) - 24
	spaces := strings.Repeat(" ", prefixLen-len(indented)-len("err: "))
	body := indented + spaces + "err: " + percent20Secret + strings.Repeat("z", 100)

	errMsg, _ := do422Get(t, "?key=my+secret+token+value", nil, func(_ *http.Request) string { return body })

	assert.NotContains(t, errMsg, "my%20secret")
	assert.NotContains(t, errMsg, "my%20")
	assert.NotContains(t, errMsg, "my secret")
	assert.NotContains(t, errMsg, "my+secret")
}

func TestClient_PostWithHeaders_RedactsAuthorizationValueEchoedIn422Body(t *testing.T) {
	const token = "censys_pat_post_secret_value_12345"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"detail":"invalid query syntax for token ` + token + `","errors":[{"location":"body.query"}]}`))
	}))
	defer server.Close()

	c := client.NewNoRetry()
	_, err := c.PostWithHeaders(context.Background(), server.URL, []byte(`{"query":"host.services.port=443"}`), map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + token,
	})

	require.Error(t, err)
	assert.NotContains(t, err.Error(), token)
	assert.Contains(t, err.Error(), "REDACTED")
	assert.Contains(t, err.Error(), "invalid query syntax")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestClient_Get_BodyReadErrorFallsBackToStatusOnly(t *testing.T) {
	const targetURL = "https://api.example.com/v3/search"
	hc := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusUnprocessableEntity,
				Header:     make(http.Header),
				Body:       io.NopCloser(iotest.ErrReader(errors.New("boom"))),
			}, nil
		}),
	}

	c := client.NewWithHTTPClient(hc)
	_, err := c.Get(context.Background(), targetURL)

	require.Error(t, err)
	assert.Equal(t, "unexpected status 422 from "+targetURL, err.Error())
}

func TestClient_Get_StripsControlCharactersAndInvalidUTF8(t *testing.T) {
	body := "bad \x1b[31m\x00\x07\x08\x7f \xff\xfe detail"
	errMsg, _ := do422Get(t, "", nil, func(_ *http.Request) string { return body })

	assert.True(t, utf8.ValidString(errMsg), "error message must be valid UTF-8")
	for _, ctrl := range []string{"\x1b", "\x00", "\x07", "\x08", "\x7f"} {
		assert.NotContains(t, errMsg, ctrl)
	}
	assert.Contains(t, errMsg, "detail")
}

func TestSanitizeErrorText(t *testing.T) {
	const (
		specialSecret = "my secret+key/123=abc"
		spaceSecret   = "my secret token"
		straddleKey   = "secret-apollo-99999"
	)
	longASCII := strings.Repeat("a", 400)

	tests := []struct {
		name       string
		input      string
		maxBytes   int
		secrets    []string
		want       string
		contains   []string
		notContain []string
	}{
		{
			name:       "collapses_whitespace_control_chars_and_invalid_utf8",
			input:      "bad\t\n  \x1b[31m\x00\x07\x08\x7f \xff\xfe  detail\r\n",
			maxBytes:   256,
			want:       "bad [31m detail",
			notContain: []string{"\x1b", "\x00", "\x07", "\x08", "\x7f", "\n", "\t", "\r"},
		},
		{
			name:       "redacts_raw_secret",
			input:      "rejected key " + specialSecret + " here",
			maxBytes:   256,
			secrets:    []string{specialSecret},
			want:       "rejected key REDACTED here",
			contains:   []string{"REDACTED"},
			notContain: []string{specialSecret},
		},
		{
			name:       "redacts_whitespace_collapsed_secret",
			input:      "rejected my\n  secret   token now",
			maxBytes:   256,
			secrets:    []string{"my   secret\ttoken"},
			want:       "rejected REDACTED now",
			contains:   []string{"REDACTED"},
			notContain: []string{"my secret token"},
		},
		{
			name:       "redacts_url_escaped_plus_secret",
			input:      "err: " + url.QueryEscape(specialSecret) + " end",
			maxBytes:   256,
			secrets:    []string{specialSecret},
			want:       "err: REDACTED end",
			contains:   []string{"REDACTED"},
			notContain: []string{specialSecret, url.QueryEscape(specialSecret)},
		},
		{
			name:       "redacts_percent20_escaped_secret",
			input:      "err: " + strings.ReplaceAll(url.QueryEscape(spaceSecret), "+", "%20") + " end",
			maxBytes:   256,
			secrets:    []string{spaceSecret},
			want:       "err: REDACTED end",
			contains:   []string{"REDACTED"},
			notContain: []string{spaceSecret, "my%20secret%20token"},
		},
		{
			name:       "redacts_short_secret_under_min_secret_len",
			input:      "invalid key abc123 rejected",
			maxBytes:   256,
			secrets:    []string{"abc123"},
			want:       "invalid key REDACTED rejected",
			contains:   []string{"REDACTED"},
			notContain: []string{"abc123"},
		},
		{
			name:       "redacts_nested_overlapping_secrets_longest_first",
			input:      "auth failed for 12345678:SUPER_SECRET and 12345678",
			maxBytes:   256,
			secrets:    []string{"12345678", "12345678:SUPER_SECRET"},
			want:       "auth failed for REDACTED and REDACTED",
			contains:   []string{"REDACTED"},
			notContain: []string{"SUPER_SECRET", ":SUPER_SECRET", "12345678"},
		},
		{
			name:       "truncates_utf8_safely_at_2_byte_rune_boundary",
			input:      strings.Repeat("a", 15) + "é" + "tail",
			maxBytes:   16,
			want:       strings.Repeat("a", 15),
			notContain: []string{"tail"},
		},
		{
			name:       "truncates_utf8_safely_at_3_byte_rune_boundary",
			input:      strings.Repeat("a", 15) + "€" + "tail",
			maxBytes:   16,
			want:       strings.Repeat("a", 15),
			notContain: []string{"tail"},
		},
		{
			name:       "truncates_utf8_safely_at_4_byte_rune_boundary",
			input:      strings.Repeat("a", 14) + "🔑" + "tail",
			maxBytes:   16,
			want:       strings.Repeat("a", 14),
			notContain: []string{"tail"},
		},
		{
			name:       "redacts_secret_straddling_max_bytes_before_truncation",
			input:      strings.Repeat("x", 20) + straddleKey + " tail",
			maxBytes:   24,
			secrets:    []string{straddleKey},
			want:       strings.Repeat("x", 20) + "REDA",
			notContain: []string{straddleKey, "secret", "tail"},
		},
		{
			name:     "max_bytes_zero_disables_truncation",
			input:    longASCII,
			maxBytes: 0,
			want:     longASCII,
		},
		{
			name:     "max_bytes_negative_disables_truncation",
			input:    longASCII,
			maxBytes: -1,
			want:     longASCII,
		},
		{
			name:     "empty_input_returns_empty",
			input:    "",
			maxBytes: 256,
			secrets:  []string{"some-secret"},
			want:     "",
		},
		{
			name:     "whitespace_and_control_only_input_returns_empty",
			input:    " \t\n\r\x00\x1b ",
			maxBytes: 256,
			secrets:  []string{"some-secret"},
			want:     "",
		},
		{
			name:       "ignores_empty_and_whitespace_secrets",
			input:      "C+++ error %20%20%20 %09%0A + %20 %00%1B",
			maxBytes:   256,
			secrets:    []string{"", " ", "   ", "\t\n", "\x00\x1b", "\xff\xfe"},
			want:       "C+++ error %20%20%20 %09%0A + %20 %00%1B",
			notContain: []string{"REDACTED"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := client.SanitizeErrorText(tc.input, tc.maxBytes, tc.secrets...)

			assert.True(t, utf8.ValidString(got), "sanitized error text must be valid UTF-8")
			if tc.maxBytes > 0 {
				assert.LessOrEqual(t, len(got), tc.maxBytes)
			}
			assert.Equal(t, tc.want, got)
			for _, sub := range tc.contains {
				assert.Contains(t, got, sub)
			}
			for _, sub := range tc.notContain {
				assert.NotContains(t, got, sub)
			}
		})
	}
}

func TestClient_Get_IgnoresWhitespaceOnlyQuerySecret(t *testing.T) {
	// ?key=+++ decodes to "   " (raw len 3 < minSecretLen, so extractRawQuerySecrets skips it),
	// while url.QueryEscape("   ") replaced with %20 is "%20%20%20" (len 9 >= minSecretLen).
	// Whitespace-only secrets must not inject %20%20%20 into the redaction list.
	errMsg, serverURL := do422Get(t, "?key=+++", nil, func(_ *http.Request) string {
		return "validation failed: literal %20%20%20 token"
	})

	snippet, ok := strings.CutPrefix(errMsg, "unexpected status 422 from "+serverURL+"?key=REDACTED: ")
	require.True(t, ok, "expected body snippet after sanitized URL in %q", errMsg)
	assert.Contains(t, snippet, "literal %20%20%20 token")
	assert.NotContains(t, snippet, "REDACTED")
}
