package startup

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jstalex/sectech/kurs/app/internal/service"
	"golang.org/x/time/rate"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
)

func env(key, defaultValue string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultValue
}
func secret(key string) string {
	if path := os.Getenv(key + "_FILE"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			log.Fatalf("cannot read %s_FILE", key)
		}
		return strings.TrimSpace(string(b))
	}
	return os.Getenv(key)
}
func integer(key string, defaultValue int) int {
	x, err := strconv.Atoi(env(key, strconv.Itoa(defaultValue)))
	if err != nil {
		log.Fatalf("invalid integer %s", key)
	}
	return x
}

func Run(role string) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	serviceToken := secret("SERVICE_TOKEN")
	var handler http.Handler
	var err error
	var gateway *service.Gateway
	port := "8080"
	switch role {
	case "auth":
		port = "8081"
		a := &service.Auth{Username: env("AUTH_USERNAME", "student"), PasswordHash: []byte(secret("PASSWORD_HASH")),
			SigningKey: []byte(secret("JWT_KEY")), ServiceToken: serviceToken, TTL: 5 * time.Minute}
		handler, err = a.Handler()
	case "limiter":
		port = "8082"
		l := &service.Limiter{Rate: rate.Limit(integer("RATE_RPS", 100)), Burst: integer("RATE_BURST", 200),
			MaxEntries: 1000, TTL: 10 * time.Minute, ServiceToken: serviceToken}
		handler, err = l.Handler()
	case "backend":
		port = "8083"
		handler = service.Backend(env("REPLICA_ID", "backend"))
	case "gateway":
		gateway = &service.Gateway{AuthURL: env("AUTH_URL", "http://127.0.0.1:8081"),
			LimiterURL: env("LIMITER_URL", "http://127.0.0.1:8082"), ServiceToken: serviceToken,
			Backends: strings.Split(env("BACKENDS", "http://127.0.0.1:8083"), ","), Timeout: 2 * time.Second}
		handler, err = gateway.Handler()
	default:
		log.Fatal("unknown service role")
	}
	if err != nil {
		log.Fatal(err)
	}
	server := service.Server(env("HTTP_ADDR", ":"+port), handler)
	servers := []*http.Server{server}
	var rpc *grpc.Server
	failures := make(chan error, 4)
	go func() { failures <- server.ListenAndServe() }()
	if role == "gateway" || role == "backend" {
		var options []grpc.ServerOption
		if role == "gateway" {
			certPath, keyPath := os.Getenv("TLS_CERT_FILE"), os.Getenv("TLS_KEY_FILE")
			if certPath == "" || keyPath == "" {
				log.Fatal("gateway requires TLS_CERT_FILE and TLS_KEY_FILE")
			}
			cert, e := tls.LoadX509KeyPair(certPath, keyPath)
			if e != nil {
				log.Fatal("cannot load gateway TLS certificate")
			}
			options = append(options, grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})))
			tlsServer := service.Server(env("HTTPS_ADDR", ":8443"), handler)
			tlsServer.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
			servers = append(servers, tlsServer)
			go func() { failures <- tlsServer.ListenAndServeTLS(certPath, keyPath) }()
		}
		rpc = grpc.NewServer(options...)
		rpcPort := "9093"
		if role == "backend" {
			h := health.NewServer()
			h.SetServingStatus("", grpc_health_v1.HealthCheckResponse_SERVING)
			grpc_health_v1.RegisterHealthServer(rpc, h)
		} else {
			rpcPort = "9090"
			clients, cleanup, e := service.RPCClients(strings.Split(env("GRPC_BACKENDS", "127.0.0.1:9093"), ","))
			if e != nil {
				log.Fatal("cannot configure gRPC upstreams")
			}
			defer cleanup()
			grpc_health_v1.RegisterHealthServer(rpc, &service.RPCGateway{Gateway: gateway, Backends: clients})
		}
		listener, e := net.Listen("tcp", env("GRPC_ADDR", ":"+rpcPort))
		if e != nil {
			log.Fatal(e)
		}
		go func() { failures <- rpc.Serve(listener) }()
	}
	log.Printf("service=%s started", role)
	select {
	case <-ctx.Done():
	case e := <-failures:
		if !errors.Is(e, http.ErrServerClosed) {
			log.Printf("service stopped: %v", e)
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shutdown)
	}
	if rpc != nil {
		done := make(chan struct{})
		go func() { rpc.GracefulStop(); close(done) }()
		select {
		case <-done:
		case <-shutdown.Done():
			rpc.Stop()
		}
	}
}
