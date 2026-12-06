package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/time/rate"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Test-only fixtures. Production credentials must be generated outside source control.
var testKey = []byte(strings.Repeat("test-key-", 8))
var testServiceToken = strings.Repeat("internal-test-", 4)

func signed(t *testing.T, claims jwt.RegisteredClaims, method jwt.SigningMethod) string {
	t.Helper()
	s, err := jwt.NewWithClaims(method, claims).SignedString(testKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func validClaims() jwt.RegisteredClaims {
	return jwt.RegisteredClaims{Issuer: Issuer, Subject: "student", Audience: jwt.ClaimStrings{Audience},
		IssuedAt: jwt.NewNumericDate(time.Now().Add(-time.Second)), ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute))}
}
func authFixture(t *testing.T) *httptest.Server {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	a := &Auth{Username: "student", PasswordHash: hash, SigningKey: testKey, ServiceToken: testServiceToken, TTL: time.Minute}
	h, err := a.Handler()
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}
func post(t *testing.T, url string, body any, serviceToken string) (*http.Response, []byte) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("POST", url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if serviceToken != "" {
		req.Header.Set("X-Service-Token", serviceToken)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return resp, raw
}
func TestAuthLoginAndVerification(t *testing.T) {
	a := authFixture(t)
	for _, tc := range []struct {
		name, user, password string
		want                 int
	}{
		{"valid", "student", "test-password", 200}, {"wrong password", "student", "bad", 401}, {"unknown user", "other", "test-password", 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := map[string]string{"username": tc.user, "password": tc.password}
			resp, b := post(t, a.URL+"/login", raw, testServiceToken)
			if resp.StatusCode != tc.want {
				t.Fatalf("status=%d want=%d", resp.StatusCode, tc.want)
			}
			if tc.want == 200 {
				var result map[string]any
				if err := json.Unmarshal(b, &result); err != nil {
					t.Fatal(err)
				}
				resp, _ = post(t, a.URL+"/verify", map[string]any{"token": result["access_token"]}, testServiceToken)
				if resp.StatusCode != 200 {
					t.Fatal("issued token not accepted")
				}
			}
		})
	}
	resp, _ := post(t, a.URL+"/login", map[string]string{}, "")
	if resp.StatusCode != 403 {
		t.Fatal("internal auth bypass")
	}
}
func TestJWTValidation(t *testing.T) {
	a := authFixture(t)
	for _, name := range []string{"valid", "expired", "missing expiry", "wrong issuer", "wrong audience", "empty subject", "future nbf", "wrong algorithm", "bad signature"} {
		t.Run(name, func(t *testing.T) {
			c := validClaims()
			method := jwt.SigningMethodHS256
			want := 401
			switch name {
			case "valid":
				want = 200
			case "expired":
				c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Minute))
			case "missing expiry":
				c.ExpiresAt = nil
			case "wrong issuer":
				c.Issuer = "other"
			case "wrong audience":
				c.Audience = jwt.ClaimStrings{"other"}
			case "empty subject":
				c.Subject = ""
			case "future nbf":
				c.NotBefore = jwt.NewNumericDate(time.Now().Add(time.Hour))
			case "wrong algorithm":
				method = jwt.SigningMethodHS384
			}
			token := signed(t, c, method)
			if name == "bad signature" {
				token += "tampered"
			}
			resp, _ := post(t, a.URL+"/verify", map[string]string{"token": token}, testServiceToken)
			if resp.StatusCode != want {
				t.Fatalf("status=%d want=%d", resp.StatusCode, want)
			}
		})
	}
}

func TestRequestParsing(t *testing.T) {
	a := authFixture(t)
	for _, tc := range []struct {
		name, method, ct, body string
		want                   int
	}{
		{"method", "GET", "application/json", "{}", 405},
		{"type", "POST", "text/plain", "{}", 415},
		{"unknown field", "POST", "application/json", `{"x":1}`, 400},
		{"multiple values", "POST", "application/json", `{} {}`, 400},
		{"oversized", "POST", "application/json", `{"password":"` + strings.Repeat("a", MaxBody) + `"}`, 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := http.NewRequest(tc.method, a.URL+"/login", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", tc.ct)
			r.Header.Set("X-Service-Token", testServiceToken)
			resp, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("status=%d want=%d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestLimiterConcurrencyTTLAndBound(t *testing.T) {
	now := time.Now()
	l := &Limiter{Rate: 1, Burst: 3, MaxEntries: 2, TTL: time.Minute, ServiceToken: testServiceToken, now: func() time.Time { return now }}
	if _, err := l.Handler(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	allowed := make(chan bool, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); allowed <- l.allow("same") }()
	}
	wg.Wait()
	close(allowed)
	n := 0
	for ok := range allowed {
		if ok {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("burst allows %d want 3", n)
	}
	if !l.allow("second") || l.allow("third") {
		t.Fatal("entry bound not enforced")
	}
	now = now.Add(2 * time.Minute)
	if !l.allow("third") || len(l.entries) != 1 {
		t.Fatal("TTL cleanup failed")
	}
}

type fixture struct {
	g       *Gateway
	s       *httptest.Server
	auth    *httptest.Server
	limiter *httptest.Server
	token   string
}

func gatewayFixture(t *testing.T, burst int) fixture {
	t.Helper()
	a := authFixture(t)
	l := &Limiter{Rate: rate.Limit(0.001), Burst: burst, MaxEntries: 100, TTL: time.Minute, ServiceToken: testServiceToken}
	h, err := l.Handler()
	if err != nil {
		t.Fatal(err)
	}
	ls := httptest.NewServer(h)
	t.Cleanup(ls.Close)
	b1 := httptest.NewServer(Backend("one"))
	t.Cleanup(b1.Close)
	b2 := httptest.NewServer(Backend("two"))
	t.Cleanup(b2.Close)
	g := &Gateway{AuthURL: a.URL, LimiterURL: ls.URL, ServiceToken: testServiceToken, Backends: []string{b1.URL, b2.URL}, Timeout: 300 * time.Millisecond}
	gh, err := g.Handler()
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(gh)
	t.Cleanup(s.Close)
	return fixture{g, s, a, ls, signed(t, validClaims(), jwt.SigningMethodHS256)}
}
func get(t *testing.T, client *http.Client, endpoint, token string, extra map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest("GET", endpoint, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return resp, b
}
func TestGatewayBalancesAndStripsCredentials(t *testing.T) {
	f := gatewayFixture(t, 100)
	seen := map[string]int{}
	for i := 0; i < 10; i++ {
		resp, b := get(t, http.DefaultClient, f.s.URL+"/api/echo?url=http://attacker.invalid", f.token, map[string]string{
			"Cookie": "private=test", "X-Authenticated-Subject": "attacker", "Forwarded": "for=attacker", "X-User": "admin"})
		if resp.StatusCode != 200 {
			t.Fatalf("status=%d", resp.StatusCode)
		}
		var result map[string]string
		if err := json.Unmarshal(b, &result); err != nil {
			t.Fatal(err)
		}
		seen[result["replica"]]++
		if result["subject"] != "student" || result["authorization"] != "" || result["cookie"] != "" || result["forwarded"] != "" || len(result["request_id"]) != 32 {
			t.Fatal("unsafe forwarded request")
		}
	}
	if seen["one"] != 5 || seen["two"] != 5 {
		t.Fatalf("distribution=%v", seen)
	}
	resp, _ := get(t, http.DefaultClient, f.s.URL+"/api/echo", "", map[string]string{"X-Authenticated-Subject": "admin"})
	if resp.StatusCode != 401 {
		t.Fatal("forged identity accepted")
	}
	resp, _ = get(t, http.DefaultClient, f.s.URL+"/other", f.token, nil)
	if resp.StatusCode != 404 {
		t.Fatal("unexpected route")
	}
}
func TestGatewayRateLimit(t *testing.T) {
	f := gatewayFixture(t, 2)
	for i, want := range []int{200, 200, 429} {
		resp, _ := get(t, http.DefaultClient, f.s.URL+"/api/echo", f.token, nil)
		if resp.StatusCode != want {
			t.Fatalf("request %d got %d want %d", i, resp.StatusCode, want)
		}
	}
}
func TestGatewayDependenciesFailClosed(t *testing.T) {
	for _, dependency := range []string{"auth", "limiter"} {
		t.Run(dependency, func(t *testing.T) {
			f := gatewayFixture(t, 10)
			if dependency == "auth" {
				f.auth.Close()
			} else {
				f.limiter.Close()
			}
			resp, _ := get(t, http.DefaultClient, f.s.URL+"/api/echo", f.token, nil)
			if resp.StatusCode != 503 {
				t.Fatalf("status=%d", resp.StatusCode)
			}
			resp, _ = get(t, http.DefaultClient, f.s.URL+"/readyz", "", nil)
			if resp.StatusCode != 503 {
				t.Fatal("readiness ignored unavailable dependency")
			}
		})
	}
}
func TestGatewayTimeoutAndMetrics(t *testing.T) {
	f := gatewayFixture(t, 100)
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer slow.Close()
	defer close(release)
	f.g.AuthURL = slow.URL
	started := time.Now()
	resp, _ := get(t, http.DefaultClient, f.s.URL+"/api/echo", f.token, nil)
	if resp.StatusCode != 503 || time.Since(started) > 2*time.Second {
		t.Fatal("dependency timeout not enforced")
	}
	_, raw := get(t, http.DefaultClient, f.s.URL+"/metrics", "", nil)
	if !bytes.Contains(raw, []byte("gateway_requests_total")) || !bytes.Contains(raw, []byte("gateway_request_duration_seconds")) {
		t.Fatal("metrics absent")
	}
	if bytes.Contains(raw, []byte(f.token)) {
		t.Fatal("token in metrics")
	}
}
func TestActualHTTP2(t *testing.T) {
	f := gatewayFixture(t, 20)
	s := httptest.NewUnstartedServer(f.s.Config.Handler)
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	resp, _ := get(t, s.Client(), s.URL+"/api/echo", f.token, nil)
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 {
		t.Fatalf("status=%d protocol=%s", resp.StatusCode, resp.Proto)
	}
	t.Logf("TLS request protocol=%s status=%d", resp.Proto, resp.StatusCode)
}

type observedHealth struct {
	grpc_health_v1.UnimplementedHealthServer
	t *testing.T
}

func (s *observedHealth) Check(ctx context.Context, r *grpc_health_v1.HealthCheckRequest) (*grpc_health_v1.HealthCheckResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	if len(md.Get("authorization")) != 0 {
		s.t.Error("bearer token forwarded to gRPC backend")
	}
	return &grpc_health_v1.HealthCheckResponse{Status: grpc_health_v1.HealthCheckResponse_SERVING}, nil
}
func TestActualGRPCOverTLS(t *testing.T) {
	f := gatewayFixture(t, 20)
	backend := grpc.NewServer()
	grpc_health_v1.RegisterHealthServer(backend, &observedHealth{t: t})
	bl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go backend.Serve(bl)
	defer backend.Stop()
	clients, cleanup, err := RPCClients([]string{bl.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	certSource := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer certSource.Close()
	tlsCfg := &tls.Config{Certificates: certSource.TLS.Certificates, MinVersion: tls.VersionTLS13}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsCfg)))
	grpc_health_v1.RegisterHealthServer(server, &RPCGateway{Gateway: f.g, Backends: clients})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(l)
	defer server.Stop()
	roots := x509.NewCertPool()
	roots.AddCert(certSource.Certificate())
	conn, err := grpc.NewClient(l.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13})))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := grpc_health_v1.NewHealthClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = client.Check(ctx, &grpc_health_v1.HealthCheckRequest{})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("anonymous RPC=%v", err)
	}
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+f.token))
	result, err := client.Check(ctx, &grpc_health_v1.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != grpc_health_v1.HealthCheckResponse_SERVING {
		t.Fatal("upstream not serving")
	}
	t.Log("gRPC over verified TLS: anonymous rejected; authenticated Check=SERVING")
}

func TestConcurrentGateway(t *testing.T) {
	f := gatewayFixture(t, 200)
	var wg sync.WaitGroup
	failures := make(chan string, 40)
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest("GET", f.s.URL+"/api/echo", nil)
			req.Header.Set("Authorization", "Bearer "+f.token)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				failures <- err.Error()
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != 200 {
				failures <- fmt.Sprint(resp.StatusCode)
			}
		}()
	}
	wg.Wait()
	close(failures)
	for f := range failures {
		t.Error(f)
	}
}
func TestInvalidUpstreamConfiguration(t *testing.T) {
	for _, raw := range []string{"file:///etc/passwd", "http://user:pass@host", "http://host/path", "http://host?url=x", "//host", "http://host#fragment"} {
		if _, err := checkURL(raw); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}
