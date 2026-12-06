// loadtest runs a bounded closed-loop experiment and reports real request latency.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

type summary struct {
	URL          string      `json:"url"`
	Started      string      `json:"started"`
	Duration     float64     `json:"duration_seconds"`
	Concurrency  int         `json:"concurrency"`
	Requests     int         `json:"requests"`
	Success      int         `json:"success"`
	Errors       int         `json:"errors"`
	RPS          float64     `json:"rps"`
	P50          float64     `json:"p50_ms"`
	P95          float64     `json:"p95_ms"`
	P99          float64     `json:"p99_ms"`
	Statuses     map[int]int `json:"statuses"`
	Go           string      `json:"go"`
	Architecture string      `json:"architecture"`
	Sampling     string      `json:"latency_sampling"`
}

func main() {
	endpoint := flag.String("url", "", "HTTP(S) URL")
	tokenFile := flag.String("token-file", "", "Private bearer token file")
	caFile := flag.String("ca-file", "", "Local development CA")
	duration := flag.Duration("duration", 10*time.Second, "Experiment duration, <= 2 minutes")
	workers := flag.Int("concurrency", 8, "Concurrent clients, <= 256")
	flag.Parse()
	if *endpoint == "" || *duration <= 0 || *duration > 2*time.Minute || *workers < 1 || *workers > 256 {
		fmt.Fprintln(os.Stderr, "invalid bounded load configuration")
		os.Exit(2)
	}
	token := ""
	if *tokenFile != "" {
		b, e := os.ReadFile(*tokenFile)
		if e != nil {
			panic("cannot read token file")
		}
		token = strings.TrimSpace(string(b))
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if *caFile != "" {
		b, e := os.ReadFile(*caFile)
		if e != nil {
			panic(e)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			panic("invalid CA")
		}
		tlsCfg.RootCAs = pool
	}
	transport := &http.Transport{TLSClientConfig: tlsCfg, MaxIdleConns: *workers, MaxIdleConnsPerHost: *workers, Proxy: nil, ForceAttemptHTTP2: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), *duration)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	latencies := []float64{}
	statuses := map[int]int{}
	success, errors, total := 0, 0, 0
	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				r, e := http.NewRequestWithContext(ctx, "GET", *endpoint, nil)
				if e != nil {
					panic(e)
				}
				if token != "" {
					r.Header.Set("Authorization", "Bearer "+token)
				}
				begin := time.Now()
				resp, e := client.Do(r)
				if e != nil && ctx.Err() != nil {
					return
				}
				status := 0
				if e == nil {
					status = resp.StatusCode
					_, e = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
				elapsed := float64(time.Since(begin).Microseconds()) / 1000
				mu.Lock()
				total++
				statuses[status]++
				if e == nil && status >= 200 && status < 300 {
					success++
				} else {
					errors++
				}
				// Bounded deterministic sample, not an unbounded allocation.
				if len(latencies) < 200000 {
					latencies = append(latencies, elapsed)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(started).Seconds()
	sort.Float64s(latencies)
	quantile := func(p float64) float64 {
		if len(latencies) == 0 {
			return 0
		}
		return latencies[int(float64(len(latencies)-1)*p)]
	}
	result := summary{URL: *endpoint, Started: started.UTC().Format(time.RFC3339), Duration: elapsed, Concurrency: *workers,
		Requests: total, Success: success, Errors: errors, RPS: float64(total) / elapsed, P50: quantile(.5), P95: quantile(.95), P99: quantile(.99),
		Statuses: statuses, Go: runtime.Version(), Architecture: runtime.GOOS + "/" + runtime.GOARCH, Sampling: "first 200000 completed requests; deadline-cancelled requests excluded"}
	_ = json.NewEncoder(os.Stdout).Encode(result)
}
