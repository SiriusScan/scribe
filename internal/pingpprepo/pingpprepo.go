// Package pingpprepo validates optional external SiriusScan/pingpp checkouts for
// opt-in emitter integration tests.
package pingpprepo

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	// PrototypeRevision is the exact SiriusScan/pingpp commit on the
	// scribe-v1.2.0-emitter branch that contains cmd/pingpp-scan.
	PrototypeRevision = "24ac3f261cfeee2576b95b82e81231671a730885"

	// EmitterMainPath is the expected relative path to the prototype emitter CLI.
	EmitterMainPath = "cmd/pingpp-scan/main.go"
)

// Require returns the validated PINGPP_REPO checkout path, skips with an
// explicit reason when opt-in is absent, and fails clearly when misconfigured.
func Require(t testing.TB) string {
	t.Helper()
	repo := strings.TrimSpace(os.Getenv("PINGPP_REPO"))
	if repo == "" {
		t.Skipf("skipping optional external ping++ emitter test: PINGPP_REPO is unset (set PINGPP_REPO to a SiriusScan/pingpp checkout at %s to opt in)", PrototypeRevision)
	}
	if err := Validate(repo, PrototypeRevision); err != nil {
		t.Fatal(err)
	}
	return repo
}

// Validate checks that repo is a Git checkout at expectedHEAD containing
// cmd/pingpp-scan/main.go.
func Validate(repo, expectedHEAD string) error {
	info, err := os.Stat(repo)
	if err != nil {
		return fmt.Errorf("PINGPP_REPO=%q is not accessible: %w (set PINGPP_REPO to a SiriusScan/pingpp checkout at %s)", repo, err, expectedHEAD)
	}
	if !info.IsDir() {
		return fmt.Errorf("PINGPP_REPO=%q is not a directory (set PINGPP_REPO to a SiriusScan/pingpp checkout at %s)", repo, expectedHEAD)
	}
	out, err := exec.Command("git", "-C", repo, "rev-parse", "--verify", "HEAD").CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("cannot verify Git HEAD at PINGPP_REPO=%q: %w (%s); set PINGPP_REPO to a SiriusScan/pingpp checkout at %s", repo, err, detail, expectedHEAD)
		}
		return fmt.Errorf("cannot verify Git HEAD at PINGPP_REPO=%q: %w; set PINGPP_REPO to a SiriusScan/pingpp checkout at %s", repo, err, expectedHEAD)
	}
	gotHEAD := strings.TrimSpace(string(out))
	if gotHEAD != expectedHEAD {
		return fmt.Errorf("PINGPP_REPO=%q is at revision %s, want pinned prototype emitter revision %s (cmd/pingpp-scan is absent on the Sirius engine pin, default branch, and PR #1)", repo, gotHEAD, expectedHEAD)
	}
	mainPath := filepath.Join(repo, filepath.FromSlash(EmitterMainPath))
	mainInfo, err := os.Stat(mainPath)
	if err != nil {
		return fmt.Errorf("PINGPP_REPO=%q is missing %s: %w", repo, EmitterMainPath, err)
	}
	if mainInfo.IsDir() {
		return fmt.Errorf("PINGPP_REPO=%q has directory at %s, want file", repo, EmitterMainPath)
	}
	statusOut, err := exec.Command("git", "-C", repo, "status", "--porcelain", "--", "cmd/pingpp-scan").CombinedOutput()
	if err != nil {
		return fmt.Errorf("cannot verify clean cmd/pingpp-scan tree at PINGPP_REPO=%q: %w (%s)", repo, err, strings.TrimSpace(string(statusOut)))
	}
	if dirty := strings.TrimSpace(string(statusOut)); dirty != "" {
		return fmt.Errorf("PINGPP_REPO=%q has uncommitted changes under cmd/pingpp-scan; use a clean checkout at %s", repo, expectedHEAD)
	}
	return nil
}
