//go:build linux || darwin

package main

import (
	"net/http"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestServeScriptDirRefusesFIFO(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "ok.lua", okScript, 0o600)
	svc := startService(t, "--script-dir", dir)
	for _, args := range [][]string{
		{"--script", "pipe"},
		{"--list-modules", "--script", "pipe"},
		{"--script", "ok.lua", "--facts", "pipe"},
		{"--script", "ok.lua", "--facts-jsonl", "pipe"},
		{"--script", "ok.lua", "--pingpp-jsonl", "pipe"},
	} {
		if resp := svc.do(t, "POST", "/run", runBody(t, args...), nil); resp.status != http.StatusBadRequest {
			t.Fatalf("%v: %d %s", args, resp.status, resp.body)
		}
	}
}

func TestTokenFileRefusesFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readTokenDigest(path)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked on FIFO")
	}
}
