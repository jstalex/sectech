// Corrected counterpart of before/unsafe.go, kept separate from release code.
package fixture

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"net/http"
	"os/exec"
	"time"
)

func Safe(ctx context.Context) {
	_ = exec.CommandContext(ctx, "/usr/bin/true")
	_ = &tls.Config{MinVersion: tls.VersionTLS13}
	_ = sha256.Sum([]byte("non-password content digest"))
	client := &http.Client{Timeout: 2 * time.Second}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://example.com", nil)
	response, err := client.Do(req)
	if err == nil { _ = response.Body.Close() }
}
