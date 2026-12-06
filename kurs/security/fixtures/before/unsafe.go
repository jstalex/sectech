// Isolated SAST fixture. It is not part of the application module and is never executed.
package fixture

import (
	"crypto/md5"
	"crypto/tls"
	"net/http"
	"os/exec"
)

func Unsafe(input string) {
	_ = exec.Command("sh", "-c", input)
	_ = &tls.Config{InsecureSkipVerify: true}
	_ = md5.Sum([]byte(input))
	_, _ = http.Get(input)
}
