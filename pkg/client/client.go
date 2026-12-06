package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultTimeout  = 30 * time.Second
	defaultRetries  = 3
	maxResponseSize = 10 << 20 // 10 MB
	userAgent       = "pius/1.0 (github.com/praetorian-inc/pius)"
)

// sensitiveQueryKeys are query parameters whose values are credentials.
// URL sanitization and 4xx body redaction must use the same set.
var sensitiveQueryKeys = []string{"key", "apikey", "api_key", "token", "access_token"}

// Client is a shared HTTP client with retry logic.
type Client struct {
	http    *http.Client
	retries int
}

// New creates a Client with default timeout and retry settings.
func New() *Client {
	return NewWithHTTPClient(&http.Client{Timeout: defaultTimeout})
}

func NewWithHTTPClient(hc *http.Client) *Client {
	return &Client{
		http:    hc,
		retries: defaultRetries,
	}
}

// NewNoRetry creates a Client that never retries. Use in tests where retry
// backoff would make the test slow.
func NewNoRetry() *Client {
	return &Client{
		http:    &http.Client{Timeout: 5 * time.Second},
		retries: 1,
	}
}

// sanitizeURL redacts sensitive query parameters (API keys, tokens) from URLs
// to prevent accidental credential exposure in error messages and logs.
func sanitizeURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "[invalid URL]"
	}
	q := parsed.Query()
	redacted := false
	for _, key := range sensitiveQueryKeys {
		if q.Has(key) {
			q.Set(key, "REDACTED")
			redacted = true
		}
	}
	if !redacted {
		return rawURL // Return original if nothing to redact
	}
	parsed.RawQuery = q.Encode()
	return parsed.String()
}

// Get performs an HTTP GET request with retry on transient failures.
// The Accept header defaults to "application/json".
func (c *Client) Get(ctx context.Context, url string) ([]byte, error) {
	return c.GetWithHeaders(ctx, url, map[string]string{
		"Accept": "application/json",
	})
}

// GetWithHeaders performs an HTTP GET with custom headers, retrying on 429/5xx.
// On failure, all retry errors are aggregated for better debugging of intermittent issues.
func (c *Client) GetWithHeaders(ctx context.Context, url string, headers map[string]string) ([]byte, error) {
	return c.do(ctx, http.MethodGet, url, nil, headers)
}

// PostWithHeaders performs an HTTP POST with custom headers, retrying on 429/5xx.
func (c *Client) PostWithHeaders(ctx context.Context, url string, body []byte, headers map[string]string) ([]byte, error) {
	return c.do(ctx, http.MethodPost, url, body, headers)
}

// do is the shared retry loop for GET and POST requests.
func (c *Client) do(ctx context.Context, method, url string, body []byte, headers map[string]string) ([]byte, error) {
	var retryErrs []error
	for attempt := 0; attempt < c.retries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(math.Pow(2, float64(attempt))) * time.Second
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
		}

		var bodyReader io.Reader
		if body != nil {
			bodyReader = bytes.NewReader(body)
		}

		req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
		if err != nil {
			return nil, fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("User-Agent", userAgent)
		for k, v := range headers {
			req.Header.Set(k, v)
		}

		resp, err := c.http.Do(req)
		if err != nil {
			retryErrs = append(retryErrs, fmt.Errorf("attempt %d: %w", attempt+1, err))
			continue
		}

		if resp.StatusCode == http.StatusTooManyRequests {
			_ = resp.Body.Close()
			retryErrs = append(retryErrs, fmt.Errorf("attempt %d: rate limited by %s", attempt+1, sanitizeURL(url)))
			continue
		}
		if resp.StatusCode >= 500 {
			_ = resp.Body.Close()
			retryErrs = append(retryErrs, fmt.Errorf("attempt %d: server error %d from %s", attempt+1, resp.StatusCode, sanitizeURL(url)))
			continue
		}
		if resp.StatusCode != http.StatusOK {
			snippet := readErrorSnippet(resp.Body, url, req.Header)
			_ = resp.Body.Close()
			if snippet == "" {
				return nil, fmt.Errorf("unexpected status %d from %s", resp.StatusCode, sanitizeURL(url))
			}
			return nil, fmt.Errorf("unexpected status %d from %s: %s", resp.StatusCode, sanitizeURL(url), snippet)
		}

		respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
		_ = resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("read response: %w", err)
		}
		if int64(len(respBody)) > maxResponseSize {
			return nil, fmt.Errorf("response too large (>%d bytes) from %s", maxResponseSize, sanitizeURL(url))
		}
		return respBody, nil
	}
	return nil, fmt.Errorf("after %d attempts: %w", c.retries, errors.Join(retryErrs...))
}

const errorSnippetLimit = 512

// readErrorSnippet returns a bounded, whitespace-collapsed piece of a non-200
// body, or "" when the body is empty or whitespace. Request headers are never
// copied into the result; header and query secret values are stripped if the
// server echoes them.
func readErrorSnippet(body io.Reader, rawURL string, headers http.Header) string {
	// Read past the logged limit so a secret that starts inside the window is
	// whole when redaction runs. Truncate only after replacement.
	raw, err := io.ReadAll(io.LimitReader(body, int64(errorSnippetLimit+secretSlack(rawURL, headers))))
	if err != nil {
		return ""
	}
	snippet := strings.Join(strings.Fields(string(raw)), " ")
	if snippet == "" {
		return ""
	}
	snippet = redactSnippet(snippet, rawURL, headers)
	if len(snippet) > errorSnippetLimit {
		snippet = snippet[:errorSnippetLimit]
	}
	return strings.TrimSpace(snippet)
}

func secretSlack(rawURL string, headers http.Header) int {
	max := 0
	consider := func(value string) {
		if len(value) > max {
			max = len(value)
		}
	}
	if parsed, err := url.Parse(rawURL); err == nil {
		q := parsed.Query()
		for _, key := range sensitiveQueryKeys {
			value := q.Get(key)
			consider(value)
			consider(url.QueryEscape(value))
		}
	}
	for name, values := range headers {
		if !credentialHeader(name) {
			continue
		}
		for _, value := range values {
			consider(value)
			if rest, ok := strings.CutPrefix(value, "Bearer "); ok {
				consider(rest)
			}
		}
	}
	return max
}

func redactSnippet(snippet, rawURL string, headers http.Header) string {
	if parsed, err := url.Parse(rawURL); err == nil {
		q := parsed.Query()
		for _, key := range sensitiveQueryKeys {
			snippet = replaceQuerySecret(snippet, q.Get(key))
		}
	}
	for name, values := range headers {
		if !credentialHeader(name) {
			continue
		}
		for _, value := range values {
			snippet = replaceSecret(snippet, value)
			if rest, ok := strings.CutPrefix(value, "Bearer "); ok {
				snippet = replaceSecret(snippet, rest)
			}
		}
	}
	return snippet
}

func credentialHeader(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "key") || strings.Contains(lower, "token") || strings.Contains(lower, "auth")
}

func replaceQuerySecret(snippet, value string) string {
	snippet = replaceSecret(snippet, value)
	escaped := url.QueryEscape(value)
	snippet = replaceSecret(snippet, escaped)
	// url.Values.Encode uses '+' for spaces; QueryEscape uses %20.
	return replaceSecret(snippet, strings.ReplaceAll(escaped, "%20", "+"))
}

func replaceSecret(snippet, secret string) string {
	if len(secret) < 8 {
		return snippet
	}
	return strings.ReplaceAll(snippet, secret, "REDACTED")
}
