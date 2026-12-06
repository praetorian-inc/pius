package client

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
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

const (
	errorSnippetLimit     = 512
	errorSnippetReadLimit = 4096
	maxErrorSnippetRead   = 64 << 10 // 64 KiB cap on 4xx body reads
	minSecretLen          = 8
)

var credentialHeaderSubstrings = []string{"key", "token", "auth", "secret", "cookie", "pass"}

type span struct {
	start int
	end   int
}

// readErrorSnippet returns a bounded, whitespace-collapsed piece of a non-200
// body, or "" when the body is empty, whitespace, or cannot be safely bounded
// without risking a truncated-secret leak. Request headers are never copied
// into the result; header and query secret values are stripped if the server
// echoes them.
func readErrorSnippet(body io.Reader, rawURL string, headers http.Header) string {
	secrets := extractSecrets(rawURL, headers)
	maxSecret := maxSecretLen(secrets)

	readLimit := maxErrorSnippetRead
	if maxSecret < maxErrorSnippetRead-errorSnippetReadLimit {
		readLimit = errorSnippetReadLimit + maxSecret
	}

	raw, err := io.ReadAll(io.LimitReader(body, int64(readLimit)+1))
	if err != nil {
		return ""
	}
	truncated := len(raw) > readLimit
	if truncated {
		raw = trimIncompleteTrailingUTF8(raw[:readLimit])
	}

	collapsed := collapseWhitespace(string(raw))
	if collapsed == "" {
		return ""
	}
	snippet := redactAndBoundTail(collapsed, secrets, maxSecret, truncated)
	if snippet == "" {
		return ""
	}
	return strings.TrimSpace(truncateUTF8(snippet, errorSnippetLimit))
}

func extractSecrets(rawURL string, headers http.Header) []string {
	seen := make(map[string]struct{})
	var secrets []string
	add := func(raw string) {
		s := collapseWhitespace(raw)
		if len(s) < minSecretLen {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		secrets = append(secrets, s)
	}

	extractQuerySecrets(rawURL, add)
	extractHeaderSecrets(headers, add)
	return secrets
}

func extractQuerySecrets(rawURL string, add func(string)) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	extractParsedQuerySecrets(parsed.Query(), add)
	extractRawQuerySecrets(parsed.RawQuery, add)
}

func extractParsedQuerySecrets(q url.Values, add func(string)) {
	for k, values := range q {
		if !isSensitiveQueryKey(k) {
			continue
		}
		for _, value := range values {
			add(value)
			escaped := url.QueryEscape(value)
			add(escaped)
			add(strings.ReplaceAll(escaped, "+", "%20"))
		}
	}
}

func extractRawQuerySecrets(rawQuery string, add func(string)) {
	if rawQuery == "" {
		return
	}
	for _, pair := range strings.Split(rawQuery, "&") {
		rawK, rawV, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		if isRawSensitiveQueryKey(rawK) {
			add(rawV)
		}
	}
}

func extractHeaderSecrets(headers http.Header, add func(string)) {
	for name, values := range headers {
		if !credentialHeader(name) {
			continue
		}
		isCookie := strings.EqualFold(name, "Cookie")
		for _, value := range values {
			if isCookie {
				extractCookieSecrets(value, add)
				continue
			}
			collapsed := collapseWhitespace(value)
			add(collapsed)
			if _, rest, ok := strings.Cut(collapsed, " "); ok {
				add(rest)
			}
		}
	}
}

func extractCookieSecrets(value string, add func(string)) {
	add(value)
	for _, rawPart := range strings.Split(value, ";") {
		part := strings.TrimSpace(rawPart)
		_, cookieVal, ok := strings.Cut(part, "=")
		if !ok {
			add(part)
			continue
		}
		v := strings.TrimSpace(cookieVal)
		unquoted := strings.Trim(v, "\"")
		if len(collapseWhitespace(unquoted)) >= minSecretLen {
			add(part)
			add(v)
			add(unquoted)
		}
	}
}

func isSensitiveQueryKey(key string) bool {
	for _, k := range sensitiveQueryKeys {
		if strings.EqualFold(key, k) {
			return true
		}
	}
	return false
}

func isRawSensitiveQueryKey(rawK string) bool {
	if isSensitiveQueryKey(rawK) {
		return true
	}
	unescaped, err := url.QueryUnescape(rawK)
	return err == nil && isSensitiveQueryKey(unescaped)
}

func credentialHeader(name string) bool {
	lower := strings.ToLower(name)
	for _, sub := range credentialHeaderSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func maxSecretLen(secrets []string) int {
	maxLen := 0
	for _, s := range secrets {
		if len(s) > maxLen {
			maxLen = len(s)
		}
	}
	return maxLen
}

func redactAndBoundTail(s string, secrets []string, maxSecret int, truncated bool) string {
	safeEnd := computeSafeEnd(s, maxSecret, truncated)
	if safeEnd <= 0 {
		return ""
	}
	if len(secrets) == 0 {
		return s[:safeEnd]
	}
	spans := findSecretSpans(s, secrets)
	if len(spans) == 0 {
		return s[:safeEnd]
	}
	return applyRedactions(s, mergeSpans(spans), safeEnd)
}

func computeSafeEnd(s string, maxSecret int, truncated bool) int {
	if !truncated || maxSecret <= 0 {
		return len(s)
	}
	safeEnd := len(s) - maxSecret
	if safeEnd <= 0 {
		return 0
	}
	return len(truncateUTF8(s, safeEnd))
}

func findSecretSpans(s string, secrets []string) []span {
	var spans []span
	for _, secret := range secrets {
		for offset := 0; offset < len(s); {
			idx := strings.Index(s[offset:], secret)
			if idx < 0 {
				break
			}
			start := offset + idx
			spans = append(spans, span{start: start, end: start + len(secret)})
			offset = start + 1
		}
	}
	return spans
}

func mergeSpans(spans []span) []span {
	if len(spans) <= 1 {
		return spans
	}
	slices.SortFunc(spans, func(a, b span) int {
		if c := cmp.Compare(a.start, b.start); c != 0 {
			return c
		}
		return cmp.Compare(b.end, a.end)
	})
	merged := spans[:1]
	for _, sp := range spans[1:] {
		last := &merged[len(merged)-1]
		if sp.start < last.end {
			if sp.end > last.end {
				last.end = sp.end
			}
			continue
		}
		merged = append(merged, sp)
	}
	return merged
}

func applyRedactions(s string, merged []span, safeEnd int) string {
	var b strings.Builder
	pos := 0
	for _, sp := range merged {
		if sp.start >= safeEnd {
			break
		}
		b.WriteString(s[pos:sp.start])
		b.WriteString("REDACTED")
		pos = sp.end
		if pos >= safeEnd {
			break
		}
	}
	if pos < safeEnd {
		b.WriteString(s[pos:safeEnd])
	}
	return b.String()
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func trimIncompleteTrailingUTF8(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	start := len(b) - 1
	minStart := max(0, len(b)-utf8.UTFMax+1)
	for start > minStart && !utf8.RuneStart(b[start]) {
		start--
	}
	if utf8.RuneStart(b[start]) && !utf8.FullRune(b[start:]) {
		return b[:start]
	}
	return b
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cut = i
	}
	return s[:cut]
}
