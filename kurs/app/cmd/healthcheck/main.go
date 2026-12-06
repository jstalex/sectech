package main

import (
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	addr := os.Getenv("HTTP_ADDR")
	if strings.HasPrefix(addr, ":") { addr = "127.0.0.1" + addr }
	if addr == "" { addr = "127.0.0.1:8080" }
	client := &http.Client{Timeout: 2*time.Second, Transport:&http.Transport{Proxy:nil}}
	response, err := client.Get("http://" + addr + "/healthz")
	if err != nil { os.Exit(1) }
	_, _ = io.Copy(io.Discard,response.Body)
	_ = response.Body.Close()
	if response.StatusCode != 200 { os.Exit(1) }
}
