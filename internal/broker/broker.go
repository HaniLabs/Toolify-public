// Package broker enforces owner-declared HTTP operations outside untrusted Go
// processes. It is not an HTTP proxy: callers select a fixed operation and bounded
// query values or exactly approved write fields, never a destination, method,
// arbitrary request body or forwarded headers.
package broker

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/brokerlisten"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/language"
)

type Parameter struct {
	Required bool   `json:"required"`
	MaxBytes int    `json:"max_bytes"`
	Pattern  string `json:"pattern,omitempty"`
}
type Rule struct {
	Proxy            *Proxy               `json:"proxy,omitempty"`
	Languages        []string             `json:"languages,omitempty"`
	Write            *WritePolicy         `json:"write,omitempty"`
	ID               string               `json:"id"`
	URL              string               `json:"url"`
	Method           string               `json:"method"`
	Network          string               `json:"network"` // public HTTPS, or explicit test/local loopback
	ReadOnly         bool                 `json:"read_only"`
	Auth             bool                 `json:"auth"`
	Query            map[string]Parameter `json:"query,omitempty"`
	MaxCalls         int                  `json:"max_calls"`
	MaxResponseBytes int                  `json:"max_response_bytes"`
}
type Request struct {
	Body      map[string]string `json:"body,omitempty"`
	Operation string            `json:"operation"`
	Query     map[string]string `json:"query,omitempty"`
}
type Response struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        string `json:"body_base64"`
}
type Audit struct {
	Network    string      `json:"network,omitempty"`
	Connection *Connection `json:"connection,omitempty"`
	Operation  string      `json:"operation"`
	Method     string      `json:"method,omitempty"`
	URL        string      `json:"url,omitempty"`
	Status     int         `json:"status,omitempty"`
	Bytes      int         `json:"bytes,omitempty"`
	Error      string      `json:"error,omitempty"`
	At         time.Time   `json:"at"`
}
type Report struct {
	NeedsSignIn bool           `json:"needs_sign_in"`
	Calls       map[string]int `json:"calls"`
	Denied      int            `json:"denied"`
	Events      []Audit        `json:"events"`
	Omitted     int            `json:"omitted_events"`
}
type Options struct {
	UnixSocket               bool // private, exclusively owned socket instead of loopback TCP
	Cookies                  []Cookie
	CredentialExpires        time.Time
	Bearer                   string
	Grant                    *Grant
	Rules                    []Rule
	Cookie, CredentialOrigin string
}
type Server struct {
	cookies                  []Cookie
	credentialExpires        time.Time
	bearer                   string
	grant                    *Grant
	URL, Token               string
	Socket                   string
	endpoint                 *brokerlisten.Endpoint
	ctx                      context.Context
	cancel                   context.CancelFunc
	server                   *http.Server
	listener                 net.Listener
	mu                       sync.Mutex
	rules                    map[string]Rule
	clients                  map[string]*http.Client
	cookie, credentialOrigin string
	report                   Report
	slots                    chan struct{}
	closeOnce                sync.Once
	closing                  bool
	handlers                 sync.WaitGroup
}

var idPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

func ValidOperationID(id string) bool { return idPattern.MatchString(id) }

func Validate(r Rule) error {
	if err := r.Proxy.Validate(); err != nil {
		return err
	}
	if r.Proxy != nil && r.Write != nil {
		return errors.New("proxy routing is not supported for consequential operations")
	}
	if err := language.Validate(r.Languages); err != nil {
		return err
	}
	if !ValidOperationID(r.ID) {
		return errors.New("invalid HTTP operation id")
	}
	if r.Write != nil {
		return ValidateWrite(r)
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		return errors.New("only declared read-only GET/HEAD operations are supported")
	}
	if !r.ReadOnly {
		return errors.New("owner must explicitly attest read-only operation semantics")
	}
	if r.MaxCalls < 1 || r.MaxCalls > 32 || r.MaxResponseBytes < 1 || r.MaxResponseBytes > 1<<20 {
		return errors.New("HTTP rule limits: max_calls 1..32 and max_response_bytes 1..1048576")
	}
	u, e := url.Parse(r.URL)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" || u.Path == "" || strings.ContainsAny(r.URL, "\r\n\\") {
		return errors.New("HTTP rule URL requires an exact unescaped path, no credentials/query/fragment")
	}
	if r.Network == "loopback" {
		if u.Hostname() != "127.0.0.1" || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("loopback rule requires literal 127.0.0.1")
		}
	} else if r.Network == "public" {
		if u.Scheme != "https" {
			return errors.New("public rule requires HTTPS")
		}
		if ip, e := netip.ParseAddr(u.Hostname()); e == nil && !publicIP(ip) {
			return errors.New("public rule cannot target reserved/private address")
		}
	} else {
		return errors.New("HTTP rule network must be public or loopback")
	}
	if len(r.Query) > 16 {
		return errors.New("too many declared query parameters")
	}
	for k, p := range r.Query {
		if !idPattern.MatchString(k) || p.MaxBytes < 1 || p.MaxBytes > 4096 {
			return errors.New("query names/limits invalid")
		}
		if len(p.Pattern) > 1024 {
			return errors.New("query pattern too long")
		}
		if p.Pattern != "" {
			if _, e := regexp.Compile("^(?:" + p.Pattern + ")$"); e != nil {
				return e
			}
		}
	}
	return nil
}
func Origin(value string) string {
	u, e := url.Parse(value)
	if e != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// Conservative special-use exclusions checked against IANA registries (2026-10-22).
// Public IPv6 additionally stays within 2000::/3; new allocations fail closed.
var publicV6 = netip.MustParsePrefix("2000::/3")
var excluded = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"), netip.MustParsePrefix("3ffe::/16"),
}

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Is6() && !publicV6.Contains(ip) {
		return false
	}
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range excluded {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
func transport(rule Rule) *http.Transport {
	target, _ := url.Parse(rule.URL)
	return &http.Transport{Proxy: nil, DisableCompression: true, DisableKeepAlives: true, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || host != target.Hostname() {
			return nil, errors.New("destination authority mismatch")
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("destination resolution failed")
		}
		for _, ip := range ips {
			ip = ip.Unmap()
			if rule.Network == "public" && !publicIP(ip) || rule.Network == "loopback" && ip.String() != "127.0.0.1" {
				return nil, errors.New("resolved destination is outside network policy")
			}
		}
		for _, ip := range ips {
			conn, e := dialRoute(ctx, net.JoinHostPort(ip.Unmap().String(), port), rule.Proxy)
			if e == nil {
				return conn, nil
			}
			err = e
		}
		return nil, err
	}}
}
func Start(ctx context.Context, options Options) (*Server, error) {
	if len(options.Cookies) > 0 {
		if options.Cookie != "" || options.Bearer != "" || ValidateCookies(options.CredentialOrigin, options.Cookies) != nil || !options.CredentialExpires.After(time.Now()) {
			return nil, errors.New("invalid, expired or mixed scoped cookie credential")
		}
	}
	if options.Bearer != "" && (!ValidBearer(options.Bearer) || options.Cookie != "") {
		return nil, errors.New("invalid or mixed bearer credential")
	}
	if options.Bearer != "" && !options.CredentialExpires.After(time.Now()) {
		return nil, errors.New("needs-sign-in: bearer credential absent expiry or expired")
	}
	if len(options.Rules) < 1 || len(options.Rules) > 32 {
		return nil, errors.New("broker requires 1..32 operations")
	}
	child, cancel := context.WithCancel(ctx)
	s := &Server{credentialExpires: options.CredentialExpires, bearer: options.Bearer, grant: options.Grant, ctx: child, cancel: cancel, rules: map[string]Rule{}, clients: map[string]*http.Client{}, cookie: options.Cookie, credentialOrigin: options.CredentialOrigin, report: Report{Calls: map[string]int{}, Events: []Audit{}}, slots: make(chan struct{}, 4)}
	s.cookies = append([]Cookie(nil), options.Cookies...)
	for _, r := range options.Rules {
		if e := Validate(r); e != nil {
			cancel()
			return nil, e
		}
		if _, ok := s.rules[r.ID]; ok {
			cancel()
			return nil, errors.New("duplicate operation")
		}
		if r.Auth && (options.Cookie == "" && options.Bearer == "" && len(options.Cookies) == 0 || Origin(r.URL) != options.CredentialOrigin) {
			cancel()
			return nil, errors.New("authenticated rule has no matching verified credential origin")
		}
		if r.Auth && len(s.cookies) > 0 {
			if _, err := CookieHeader(s.credentialOrigin, r.URL, s.cookies, time.Now()); err != nil {
				cancel()
				return nil, err
			}
		}
		if r.Write != nil && len(s.cookies) > 0 {
			cancel()
			return nil, errors.New("scoped cookie write and receipt contracts are not implemented")
		}
		if r.Write != nil && options.Bearer != "" {
			cancel()
			return nil, errors.New("bearer write contracts are not implemented")
		}
		if r.Write != nil && (len(options.Rules) != 1 || options.Grant == nil || options.Grant.Operation != r.ID || options.Grant.Key == "" || options.Grant.Identity == "" || options.Grant.BeforeSend == nil || options.Grant.Record == nil) {
			cancel()
			return nil, errors.New("write operation requires a coordinator approval grant")
		}
		s.rules[r.ID] = r
		s.clients[r.ID] = &http.Client{Transport: transport(r), Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	token := make([]byte, 32)
	if _, e := rand.Read(token); e != nil {
		cancel()
		return nil, e
	}
	s.Token = base64.RawURLEncoding.EncodeToString(token)
	endpoint, e := brokerlisten.Open(options.UnixSocket)
	if e != nil {
		cancel()
		return nil, e
	}
	listener := endpoint.Listener
	s.listener = listener
	s.endpoint = endpoint
	s.URL, s.Socket = endpoint.URL, endpoint.Socket
	s.server = &http.Server{Handler: http.HandlerFunc(s.handle), ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 2 * time.Second, BaseContext: func(net.Listener) context.Context { return child }}
	go func() { s.server.Serve(listener) }()
	go func() { <-child.Done(); s.Close() }()
	return s, nil
}
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closing = true
		s.mu.Unlock()
		s.cancel()
		s.server.Close()
		s.handlers.Wait()
		s.endpoint.Remove()
		for _, client := range s.clients {
			client.CloseIdleConnections()
		}
	})
}
func (s *Server) Report() Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _ := json.Marshal(s.report)
	var out Report
	json.Unmarshal(b, &out)
	return out
}
func (s *Server) record(event Audit) {
	s.mu.Lock()
	defer s.mu.Unlock()
	event.At = time.Now().UTC()
	if event.Status == 401 && s.rules[event.Operation].Auth {
		s.report.NeedsSignIn = true
	}
	if len(s.report.Events) < 100 {
		s.report.Events = append(s.report.Events, event)
	} else {
		s.report.Omitted++
	}
	if event.Error != "" {
		s.report.Denied++
	}
}
func (s *Server) fail(w http.ResponseWriter, event Audit, status int, message string) {
	event.Error = message
	s.record(event)
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"error": message})
}
func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		http.Error(w, "execution closed", http.StatusServiceUnavailable)
		return
	}
	s.handlers.Add(1)
	s.mu.Unlock()
	defer s.handlers.Done()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	event := Audit{}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.Token)) != 1 {
		s.fail(w, event, 401, "invalid execution capability")
		return
	}
	if r.Method != "POST" || r.URL.Path != "/v1/request" || r.URL.RawQuery != "" || r.URL.IsAbs() {
		s.fail(w, event, 400, "broker accepts operation requests only")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	requestBody, err := io.ReadAll(r.Body)
	if err != nil || jsonvalue.ValidateStringEncoding(requestBody) != nil {
		s.fail(w, event, 400, "invalid operation request")
		return
	}
	dec := json.NewDecoder(bytes.NewReader(requestBody))
	dec.DisallowUnknownFields()
	var input Request
	if e := dec.Decode(&input); e != nil {
		s.fail(w, event, 400, "invalid operation request")
		return
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		s.fail(w, event, 400, "trailing request data")
		return
	}
	rule, ok := s.rules[input.Operation]
	if !ok {
		s.fail(w, event, 403, "operation not granted")
		return
	}
	event.Operation = rule.ID
	event.Method = rule.Method
	event.URL = rule.URL
	event.Network = rule.Network
	if rule.Write != nil {
		s.handleWrite(w, r, rule, input, event)
		return
	}
	if input.Body != nil {
		s.fail(w, event, 403, "read operation cannot carry a body")
		return
	}
	target, _ := url.Parse(rule.URL)
	query := url.Values{}
	for key, value := range input.Query {
		parameter, ok := rule.Query[key]
		if !ok || len(value) > parameter.MaxBytes {
			s.fail(w, event, 403, "query parameter outside authority")
			return
		}
		if parameter.Pattern != "" && !regexp.MustCompile("^(?:"+parameter.Pattern+")$").MatchString(value) {
			s.fail(w, event, 403, "query value outside authority")
			return
		}
		query.Set(key, value)
	}
	for key, parameter := range rule.Query {
		if _, ok := input.Query[key]; parameter.Required && !ok {
			s.fail(w, event, 403, "required query parameter missing")
			return
		}
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		s.fail(w, event, 429, "concurrent request limit reached")
		return
	}
	s.mu.Lock()
	total := 0
	for _, n := range s.report.Calls {
		total += n
	}
	if s.report.Calls[rule.ID] >= rule.MaxCalls || total >= 32 {
		s.mu.Unlock()
		s.fail(w, event, 429, "execution request budget exhausted")
		return
	}
	s.report.Calls[rule.ID]++
	s.mu.Unlock()
	target.RawQuery = query.Encode()
	req, e := http.NewRequestWithContext(r.Context(), rule.Method, target.String(), nil)
	if e != nil {
		s.fail(w, event, 400, "request construction failed")
		return
	}
	req.Header.Set("Accept", "application/json, text/plain;q=0.9, */*;q=0.1")
	if len(rule.Languages) > 0 {
		req.Header.Set("Accept-Language", language.Header(rule.Languages))
	}
	credentialDeadline := s.credentialExpires
	if rule.Auth {
		if len(s.cookies) > 0 {
			if !s.credentialExpires.After(time.Now()) {
				event.Status = 401
				s.fail(w, event, 401, "cookie credential expired")
				return
			}
			header, cookieExpiry, err := scopedCookieHeader(s.credentialOrigin, req.URL.String(), s.cookies, time.Now())
			if err != nil {
				event.Status = 401
				s.fail(w, event, 401, "applicable cookie credential expired or unavailable")
				return
			}
			if !cookieExpiry.IsZero() && cookieExpiry.Before(credentialDeadline) {
				credentialDeadline = cookieExpiry
			}
			bounded, cancel := context.WithDeadline(req.Context(), credentialDeadline)
			defer cancel()
			req = req.WithContext(bounded)
			req.Header.Set("Cookie", header)
		} else {
			if s.bearer != "" {
				if !s.credentialExpires.After(time.Now()) {
					event.Status = 401
					s.fail(w, event, 401, "bearer credential expired")
					return
				}
				bounded, cancel := context.WithDeadline(req.Context(), s.credentialExpires)
				defer cancel()
				req = req.WithContext(bounded)
				req.Header.Set("Authorization", "Bearer "+s.bearer)
			} else {
				req.Header.Set("Cookie", s.cookie)
			}
		}
	}
	req, connection := observeConnection(req)
	resp, e := s.clients[rule.ID].Do(req)
	event.Connection = connection.snapshot()
	if e != nil {
		if rule.Auth && (s.bearer != "" || len(s.cookies) > 0) && !credentialDeadline.After(time.Now()) {
			event.Status = 401
			s.fail(w, event, 401, "credential expired during request")
			return
		}
		s.fail(w, event, 502, "upstream transport failed")
		return
	}
	defer resp.Body.Close()
	event.Status = resp.StatusCode
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		s.fail(w, event, 502, "upstream redirect refused")
		return
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, int64(rule.MaxResponseBytes)+1))
	if rule.Auth && (s.bearer != "" || len(s.cookies) > 0) && !credentialDeadline.After(time.Now()) {
		event.Status = 401
		s.fail(w, event, 401, "credential expired during response")
		return
	}
	if e != nil || len(raw) > rule.MaxResponseBytes {
		s.fail(w, event, 502, "upstream response unavailable or over byte budget")
		return
	}
	// Headers (including Set-Cookie) are not forwarded. Exact known cookie values
	// are also removed if the permitted server accidentally echoes them.
	body := string(raw)
	contentType := resp.Header.Get("Content-Type")
	if rule.Auth {
		body = Scrub(body, s.cookie)
		contentType = Scrub(contentType, s.cookie)
		body = ScrubBearer(body, s.bearer)
		contentType = ScrubBearer(contentType, s.bearer)
	}
	body = ScrubCookies(body, s.cookies)
	contentType = ScrubCookies(contentType, s.cookies)
	event.Bytes = len(body)
	s.record(event)
	json.NewEncoder(w).Encode(Response{Status: resp.StatusCode, ContentType: contentType, Body: base64.StdEncoding.EncodeToString([]byte(body))})
}
func Scrub(text, cookie string) string {
	for _, pair := range strings.Split(cookie, ";") {
		_, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if ok && value != "" {
			text = strings.ReplaceAll(text, value, "[REDACTED]")
		}
	}
	return text
}
