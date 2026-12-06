package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Gateway struct {
	AuthURL, LimiterURL, ServiceToken string
	Backends                          []string
	Timeout                           time.Duration
	client                            *http.Client
	proxies                           []*httputil.ReverseProxy
	next                              atomic.Uint64
	Registry                          *prometheus.Registry
	requests                          *prometheus.CounterVec
	duration                          *prometheus.HistogramVec
}

func checkURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("upstream must be a fixed http(s) origin")
	}
	return u, nil
}

func (g *Gateway) Handler() (http.Handler, error) {
	if len(g.ServiceToken) < 32 || len(g.Backends) < 1 || g.Timeout <= 0 || g.Timeout > 10*time.Second {
		return nil, errors.New("invalid gateway configuration")
	}
	for _, raw := range append([]string{g.AuthURL, g.LimiterURL}, g.Backends...) {
		if _, err := checkURL(raw); err != nil {
			return nil, err
		}
	}
	transport := &http.Transport{Proxy: nil, MaxIdleConns: 128, MaxIdleConnsPerHost: 64,
		IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: g.Timeout, ForceAttemptHTTP2: true}
	g.client = &http.Client{Timeout: g.Timeout, Transport: transport,
		CheckRedirect: func(r *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	for _, raw := range g.Backends {
		target, _ := checkURL(raw)
		p := &httputil.ReverseProxy{Transport: transport, Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = "/echo"
			pr.Out.URL.RawPath = ""
			pr.Out.URL.RawQuery = ""
			for _, key := range []string{"Authorization", "Cookie", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-User", "X-Service-Token"} {
				pr.Out.Header.Del(key)
			}
		}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			JSON(w, 502, map[string]string{"error": "backend unavailable"})
		}}
		g.proxies = append(g.proxies, p)
	}
	g.Registry = prometheus.NewRegistry()
	g.requests = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gateway_requests_total", Help: "Requests by bounded route and status."}, []string{"route", "status"})
	g.duration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "gateway_request_duration_seconds", Help: "Request latency.", Buckets: prometheus.DefBuckets}, []string{"route"})
	g.Registry.MustRegister(g.requests, g.duration)
	m := http.NewServeMux()
	m.Handle("/metrics", promhttp.HandlerFor(g.Registry, promhttp.HandlerOpts{}))
	m.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { JSON(w, 200, map[string]bool{"ok": true}) })
	m.HandleFunc("/readyz", g.ready)
	m.HandleFunc("/auth/login", g.login)
	m.HandleFunc("/api/echo", g.echo)
	return m, nil
}

func (g *Gateway) call(ctx context.Context, origin, path string, body any, out any) int {
	b, err := json.Marshal(body)
	if err != nil {
		return 503
	}
	req, err := http.NewRequestWithContext(ctx, "POST", origin+path, bytes.NewReader(b))
	if err != nil {
		return 503
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Service-Token", g.ServiceToken)
	resp, err := g.client.Do(req)
	if err != nil {
		return 503
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 && out != nil {
		if err = json.NewDecoder(io.LimitReader(resp.Body, MaxBody)).Decode(out); err != nil {
			return 503
		}
	}
	return resp.StatusCode
}

func (g *Gateway) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), g.Timeout)
	defer cancel()
	for _, origin := range []string{g.AuthURL, g.LimiterURL} {
		req, _ := http.NewRequestWithContext(ctx, "GET", origin+"/healthz", nil)
		resp, err := g.client.Do(req)
		if err != nil {
			JSON(w, 503, map[string]bool{"ready": false})
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			JSON(w, 503, map[string]bool{"ready": false})
			return
		}
	}
	JSON(w, 200, map[string]bool{"ready": true})
}

func (g *Gateway) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), g.Timeout)
	defer cancel()
	// A fixed shared bucket bounds anonymous login attempts without trusting client headers.
	status := g.call(ctx, g.LimiterURL, "/check", Principal{Subject: "login:anonymous"}, nil)
	if status != 200 {
		if status == 429 {
			w.Header().Set("Retry-After", "1")
		} else {
			status = 503
		}
		JSON(w, status, map[string]string{"error": "login limited or unavailable"})
		return
	}
	var result map[string]any
	status = g.call(ctx, g.AuthURL, "/login", body, &result)
	if status != 200 {
		if status != 401 {
			status = 503
		}
		JSON(w, status, map[string]string{"error": "login denied"})
		return
	}
	JSON(w, 200, result)
}

func (g *Gateway) authorize(ctx context.Context, header string) (Principal, int) {
	var p Principal
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || len(parts[1]) > 8192 {
		return p, 401
	}
	status := g.call(ctx, g.AuthURL, "/verify", map[string]string{"token": parts[1]}, &p)
	if status != 200 {
		if status != 401 {
			status = 503
		}
		return p, status
	}
	if p.Subject == "" {
		return p, 503
	}
	status = g.call(ctx, g.LimiterURL, "/check", Principal{Subject: "api:" + p.Subject}, nil)
	if status != 200 && status != 429 {
		status = 503
	}
	return p, status
}

func (g *Gateway) echo(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		w.Header().Set("Allow", "GET")
		JSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	started := time.Now()
	defer func() { g.duration.WithLabelValues("echo").Observe(time.Since(started).Seconds()) }()
	ctx, cancel := context.WithTimeout(r.Context(), g.Timeout)
	defer cancel()
	p, status := g.authorize(ctx, r.Header.Get("Authorization"))
	if status != 200 {
		g.requests.WithLabelValues("echo", http.StatusText(status)).Inc()
		if status == 429 {
			w.Header().Set("Retry-After", "1")
		}
		JSON(w, status, map[string]string{"error": "access denied"})
		return
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		JSON(w, 503, map[string]string{"error": "request id unavailable"})
		return
	}
	clone := r.Clone(ctx)
	clone.Header = r.Header.Clone()
	clone.Header.Set("X-Authenticated-Subject", p.Subject)
	clone.Header.Set("X-Request-ID", hex.EncodeToString(id[:]))
	index := (g.next.Add(1) - 1) % uint64(len(g.proxies))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Count actual proxy status, including upstream errors.
	tracked := &statusWriter{ResponseWriter: w, status: 200}
	g.proxies[index].ServeHTTP(tracked, clone)
	g.requests.WithLabelValues("echo", http.StatusText(tracked.status)).Inc()
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
