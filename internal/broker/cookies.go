package broker

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Cookie retains browser applicability metadata. Values belong only in protected
// handoff storage and coordinator memory, never workflow source or tool results.
// Partitioned cookies require browser context and are deliberately not modeled.
type Cookie struct {
	Name    string    `json:"name"`
	Value   string    `json:"value"`
	Domain  string    `json:"domain"`
	Path    string    `json:"path"`
	Secure  bool      `json:"secure"`
	Expires time.Time `json:"expires,omitempty"`
}

// ValidateCookies confines all cookies to one explicit credential origin even
// when a browser cookie's Domain attribute would also match other hosts.
func ValidateCookies(origin string, cookies []Cookie) error {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || Origin(origin) != origin || (u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "127.0.0.1")) || len(cookies) < 1 || len(cookies) > 32 {
		return errors.New("invalid scoped cookie origin or count")
	}
	seen := map[string]bool{}
	size := 0
	for _, cookie := range cookies {
		domain := strings.TrimPrefix(strings.ToLower(cookie.Domain), ".")
		host := strings.ToLower(u.Hostname())
		matched := host == domain
		if strings.HasPrefix(cookie.Domain, ".") && net.ParseIP(host) == nil {
			matched = matched || strings.HasSuffix(host, "."+domain)
		}
		key := cookie.Name + "\x00" + domain + "\x00" + cookie.Path
		valid := (&http.Cookie{Name: cookie.Name, Value: cookie.Value, Path: cookie.Path}).Valid() == nil
		if !valid || cookie.Name == "" || cookie.Value == "" || len(cookie.Name) > 256 || len(cookie.Value) > 4096 || domain == "" || !matched || cookie.Domain != strings.ToLower(cookie.Domain) || strings.ContainsAny(cookie.Domain, "\x00\r\n /;") || strings.Contains(cookie.Domain, ":") && net.ParseIP(cookie.Domain) == nil || !strings.HasPrefix(cookie.Path, "/") || len(cookie.Path) > 2048 || strings.ContainsAny(cookie.Path, "\x00\r\n;?") || seen[key] {
			return errors.New("invalid scoped cookie metadata")
		}
		seen[key] = true
		size += len(cookie.Name) + len(cookie.Value) + 2
	}
	if size > 32768 {
		return errors.New("scoped cookies exceed header budget")
	}
	return nil
}

func cookiePathMatches(request, cookie string) bool {
	return request == cookie || strings.HasPrefix(request, cookie) && (strings.HasSuffix(cookie, "/") || len(request) > len(cookie) && request[len(cookie)] == '/')
}

// CookieHeader never broadens origin, path, secure or expiry scope. A stable
// longest-path-first order preserves browser-style duplicate-name precedence.
func CookieHeader(origin, endpoint string, cookies []Cookie, now time.Time) (string, error) {
	header, _, err := scopedCookieHeader(origin, endpoint, cookies, now)
	return header, err
}

func scopedCookieHeader(origin, endpoint string, cookies []Cookie, now time.Time) (string, time.Time, error) {
	if err := ValidateCookies(origin, cookies); err != nil {
		return "", time.Time{}, err
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.User != nil || Origin(endpoint) != origin {
		return "", time.Time{}, errors.New("cookie destination differs from verified origin")
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	selected := []Cookie{}
	for _, cookie := range cookies {
		if cookie.Secure && u.Scheme != "https" || !cookie.Expires.IsZero() && !cookie.Expires.After(now) || !cookiePathMatches(path, cookie.Path) {
			continue
		}
		selected = append(selected, cookie)
	}
	sort.SliceStable(selected, func(i, j int) bool { return len(selected[i].Path) > len(selected[j].Path) })
	pairs := make([]string, 0, len(selected))
	var expires time.Time
	for _, cookie := range selected {
		pairs = append(pairs, (&http.Cookie{Name: cookie.Name, Value: cookie.Value}).String())
		if !cookie.Expires.IsZero() && (expires.IsZero() || cookie.Expires.Before(expires)) {
			expires = cookie.Expires
		}
	}
	if len(pairs) == 0 {
		return "", time.Time{}, errors.New("needs-sign-in: no applicable scoped cookies")
	}
	header := strings.Join(pairs, "; ")
	if len(header) > 32768 {
		return "", time.Time{}, errors.New("scoped cookies exceed header budget")
	}
	return header, expires, nil
}

func ScrubCookies(text string, cookies []Cookie) string {
	for _, cookie := range cookies {
		if cookie.Value == "" {
			continue
		}
		quoted, _ := json.Marshal(cookie.Value)
		text = strings.ReplaceAll(text, string(quoted[1:len(quoted)-1]), "[REDACTED]")
		text = ScrubBearer(text, cookie.Value)
	}
	return text
}
