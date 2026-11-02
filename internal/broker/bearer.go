package broker

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
)

var bearerPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

// RFC 6750 header token grammar, with local storage bounds. This is a bearer
// credential adapter, not OAuth authorization/refresh or arbitrary header access.
func ValidBearer(value string) bool {
	return len(value) >= 16 && len(value) <= 4096 && bearerPattern.MatchString(value)
}

func ScrubBearer(text, secret string) string {
	if secret == "" {
		return text
	}
	for _, value := range []string{secret, url.QueryEscape(secret), base64.StdEncoding.EncodeToString([]byte(secret)), base64.RawURLEncoding.EncodeToString([]byte(secret))} {
		text = strings.ReplaceAll(text, value, "[REDACTED]")
	}
	return text
}

// VerifyBearer uses the same pinned-peer transport policy as workflow requests.
// Errors never include response text, credentials, or upstream error strings.
func VerifyBearer(ctx context.Context, rule Rule, secret string) (string, error) {
	return VerifyBearerAt(ctx, rule, secret, []string{"identity"})
}

// VerifyBearerAt reads only the declared object-key path. There is no fallback,
// key search, array indexing or conversion of numbers to account identifiers.
func VerifyBearerAt(ctx context.Context, rule Rule, secret string, claim []string) (string, error) {
	if Validate(rule) != nil || rule.Method != "GET" || rule.Write != nil || len(rule.Query) != 0 || !ValidBearer(secret) || !ValidIdentityClaim(claim) {
		return "", errors.New("invalid bearer identity contract")
	}
	return verifyIdentityHeaderAt(ctx, rule, "Authorization", "Bearer "+secret, secret, "bearer", claim)
}

// Cookie handoff remains restricted to controlled loopback providers. Its
// independent identity check uses the same selected route as saved requests.
func VerifyCookie(ctx context.Context, rule Rule, cookie string) (string, error) {
	if Validate(rule) != nil || rule.Network != "loopback" || rule.Method != "GET" || rule.Write != nil || len(rule.Query) != 0 || cookie == "" || len(cookie) > 65536 || strings.ContainsAny(cookie, "\r\n") {
		return "", errors.New("invalid cookie identity contract")
	}
	return verifyIdentityHeader(ctx, rule, "Cookie", cookie, cookie, "cookie")
}
func verifyIdentityHeader(ctx context.Context, rule Rule, header, value, secret, label string) (string, error) {
	return verifyIdentityHeaderAt(ctx, rule, header, value, secret, label, []string{"identity"})
}

// VerifyScopedCookie permits an explicitly configured public HTTPS identity
// endpoint while retaining cookie applicability and a bounded credential lease.
// claim is an exact object-key path to a nonempty string, not a search expression.
func VerifyScopedCookie(ctx context.Context, rule Rule, origin string, cookies []Cookie, expires time.Time, claim []string) (string, error) {
	if Validate(rule) != nil || rule.Method != "GET" || !rule.Auth || rule.Write != nil || len(rule.Query) != 0 || !ValidIdentityClaim(claim) || !expires.After(time.Now()) {
		return "", errors.New("invalid scoped cookie identity contract")
	}
	header, cookieExpiry, err := scopedCookieHeader(origin, rule.URL, cookies, time.Now())
	if err != nil {
		return "", err
	}
	if !cookieExpiry.IsZero() && cookieExpiry.Before(expires) {
		expires = cookieExpiry
	}
	ctx, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	identity, err := verifyIdentityHeaderAt(ctx, rule, "Cookie", header, header, "cookie", claim)
	if err != nil {
		return "", err
	}
	if ctx.Err() != nil || !expires.After(time.Now()) || ScrubCookies(identity, cookies) != identity {
		return "", errors.New("needs-sign-in: scoped cookie identity response invalid or expired")
	}
	return identity, nil
}

// ValidIdentityClaim accepts a bounded sequence of literal JSON object keys.
func ValidIdentityClaim(path []string) bool {
	if len(path) < 1 || len(path) > 8 {
		return false
	}
	for _, key := range path {
		if key == "" || len(key) > 128 || strings.ContainsAny(key, "\x00\r\n") {
			return false
		}
	}
	return true
}

func verifyIdentityHeaderAt(ctx context.Context, rule Rule, header, value, secret, label string, claim []string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", rule.URL, nil)
	if err != nil {
		return "", errors.New("invalid " + label + " identity URL")
	}
	req.Header.Set(header, value)
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Transport: transport(rule), Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("needs-sign-in: " + label + " identity request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", errors.New("needs-sign-in: " + label + " identity endpoint refused verification")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(raw) > 65536 {
		return "", errors.New("needs-sign-in: " + label + " identity response unavailable or too large")
	}
	result, err := jsonvalue.Decode(raw)
	if err != nil {
		return "", errors.New("needs-sign-in: " + label + " identity response invalid")
	}
	for _, key := range claim {
		object, ok := result.(map[string]any)
		if !ok {
			return "", errors.New("needs-sign-in: " + label + " identity response invalid")
		}
		result = object[key]
	}
	identity, ok := result.(string)
	if !ok || identity == "" || len(identity) > 256 || strings.Contains(identity, secret) {
		return "", errors.New("needs-sign-in: " + label + " identity response invalid")
	}
	return identity, nil
}
