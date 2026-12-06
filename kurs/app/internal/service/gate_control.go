package service

import "os/exec"

// Deliberate SAST gate control. Never invoked, and never included in a release.
func gateControl(input string) {
	_ = exec.Command("sh", "-c", input)
}
