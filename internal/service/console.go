package service

import (
	"embed"
	"net"
	"net/http"
	"net/url"
	"strings"
)

//go:embed console/*
var consoleFiles embed.FS

func localRequest(r *http.Request) bool {
	host := r.Host
	if strings.Contains(host, ":") {
		var err error
		host, _, err = net.SplitHostPort(host)
		if err != nil {
			return false
		}
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "http" || u.Host != r.Host || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return false
		}
	}
	return true
}
func serveConsole(w http.ResponseWriter, r *http.Request) bool {
	paths := map[string]string{"/": "index.html", "/console.js": "console.js", "/console.css": "console.css"}
	name, ok := paths[r.URL.Path]
	if !ok {
		return false
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		http.Error(w, "method not allowed", 405)
		return true
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "query parameters are not supported", 400)
		return true
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	mime := map[string]string{"index.html": "text/html; charset=utf-8", "console.js": "text/javascript; charset=utf-8", "console.css": "text/css; charset=utf-8"}
	w.Header().Set("Content-Type", mime[name])
	b, err := consoleFiles.ReadFile("console/" + name)
	if err != nil {
		http.Error(w, "console unavailable", 500)
		return true
	}
	if r.Method != "HEAD" {
		w.Write(b)
	}
	return true
}
