package pingpp

import (
	"bytes"
	"context"
	"net"
	"os/exec"
	"testing"

	"github.com/SiriusScan/scribe/internal/pingpprepo"
)

func TestRealEmitter(t *testing.T) {
	repo := pingpprepo.Require(t)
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
