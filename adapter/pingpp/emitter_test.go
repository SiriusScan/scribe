package pingpp

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRealEmitter(t *testing.T) {
	repo := os.Getenv("PINGPP_REPO")
	if repo == "" {
		t.Skip("set PINGPP_REPO to enable the external ping++ emitter integration")
	}
	const prototypeHEAD = "24ac3f261cfeee2576b95b82e81231671a730885"
	head, err := exec.Command("git", "-C", repo, "rev-parse", "--verify", "HEAD").CombinedOutput()
	if err != nil {
		t.Fatalf("cannot read HEAD at PINGPP_REPO=%q: %v (%s). Set PINGPP_REPO to a ping++ Git checkout at %s", repo, err, strings.TrimSpace(string(head)), prototypeHEAD)
	}
	if got := strings.TrimSpace(string(head)); got != prototypeHEAD {
		t.Fatalf("PINGPP_REPO=%q has HEAD %s. Check out %s or point PINGPP_REPO to a checkout at that revision", repo, got, prototypeHEAD)
	}
	if _, err := os.Stat(filepath.Join(repo, "cmd/pingpp-scan/main.go")); err != nil {
		t.Fatalf("PINGPP_REPO must point to a ping++ checkout: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cmd := exec.CommandContext(ctx, "go", "run", "./cmd/pingpp-scan", listener.Addr().String())
	cmd.Dir = repo
	wire, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	reader := NewReader(bytes.NewReader(wire))
	target, ok, err := reader.Next(ctx)
	if err != nil || !ok || target.State != "open" || target.Product != "" {
		t.Fatalf("%+v %v %v", target, ok, err)
	}
	if _, ok, err := reader.Next(ctx); ok || err != nil {
		t.Fatalf("incomplete stream: %v %v", ok, err)
	}
}
