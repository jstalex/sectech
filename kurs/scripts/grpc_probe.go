// Run from kurs/app: go run ../scripts/grpc_probe.go -credentials ../.private/stage04-credentials
// This client never prints passwords or bearer tokens.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func main() {
	path := flag.String("credentials", "", "private credentials directory")
	https := flag.String("https", "https://localhost:18447", "forwarded HTTPS origin")
	rpc := flag.String("grpc", "localhost:19092", "forwarded gRPC address")
	flag.Parse()
	if *path == "" {
		panic("credentials directory required")
	}
	ca, err := os.ReadFile(filepath.Join(*path, "ca.crt"))
	must(err)
	password, err := os.ReadFile(filepath.Join(*path, "password"))
	must(err)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		panic("invalid CA")
	}
	tlsConfig := &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConfig, ForceAttemptHTTP2: true}}
	body, err := json.Marshal(map[string]string{"username": "student", "password": strings.TrimSpace(string(password))})
	must(err)
	resp, err := client.Post(*https+"/auth/login", "application/json", bytes.NewReader(body))
	must(err)
	if resp.StatusCode != 200 {
		panic("login rejected")
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	must(json.NewDecoder(resp.Body).Decode(&token))
	_ = resp.Body.Close()
	if token.AccessToken == "" {
		panic("missing token")
	}
	req, err := http.NewRequest("GET", *https+"/api/echo", nil)
	must(err)
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	resp, err = client.Do(req)
	must(err)
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 {
		panic(fmt.Sprintf("verified HTTP/2 request failed: status=%d protocol=%s", resp.StatusCode, resp.Proto))
	}
	_ = resp.Body.Close()
	fmt.Printf("HTTP protocol=%s; status=%d; verified TLS=true\n", resp.Proto, resp.StatusCode)
	conn, err := grpc.NewClient(*rpc, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig.Clone())))
	must(err)
	defer conn.Close()
	c := grpc_health_v1.NewHealthClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = c.Check(ctx, &grpc_health_v1.HealthCheckRequest{})
	if status.Code(err) != codes.Unauthenticated {
		panic("anonymous gRPC was not rejected")
	}
	fmt.Println("anonymous gRPC=Unauthenticated")
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token.AccessToken)
	result, err := c.Check(ctx, &grpc_health_v1.HealthCheckRequest{})
	must(err)
	if result.Status != grpc_health_v1.HealthCheckResponse_SERVING {
		panic("gRPC upstream unavailable")
	}
	fmt.Println("authenticated gRPC=SERVING; verified TLS=true")
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
