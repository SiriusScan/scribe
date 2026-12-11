package pingpprepo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	t.Run("missing path", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "does-not-exist")
		err := Validate(missing, PrototypeRevision)
		if err == nil || !strings.Contains(err.Error(), "PINGPP_REPO=") || !strings.Contains(err.Error(), PrototypeRevision) {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("not a directory", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file.txt")
		if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		err := Validate(file, PrototypeRevision)
		if err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("not a git checkout", func(t *testing.T) {
		dir := t.TempDir()
		err := Validate(dir, PrototypeRevision)
		if err == nil || !strings.Contains(err.Error(), "Git HEAD") || !strings.Contains(err.Error(), PrototypeRevision) {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("wrong revision", func(t *testing.T) {
		repo, head := initTempGitRepo(t, false)
		err := Validate(repo, PrototypeRevision)
		if err == nil || !strings.Contains(err.Error(), head) || !strings.Contains(err.Error(), PrototypeRevision) {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("missing emitter package at matching revision", func(t *testing.T) {
		repo, head := initTempGitRepo(t, false)
		err := Validate(repo, head)
		if err == nil || !strings.Contains(err.Error(), EmitterMainPath) {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("dirty emitter package", func(t *testing.T) {
		repo, head := initTempGitRepo(t, true)
		mainPath := filepath.Join(repo, filepath.FromSlash(EmitterMainPath))
		if err := os.WriteFile(mainPath, []byte("package main\nfunc main() { /* dirty */ }\n"), 0600); err != nil {
			t.Fatal(err)
		}
		err := Validate(repo, head)
		if err == nil || !strings.Contains(err.Error(), "uncommitted changes") || !strings.Contains(err.Error(), head) {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("valid checkout", func(t *testing.T) {
		repo, head := initTempGitRepo(t, true)
		if err := Validate(repo, head); err != nil {
			t.Fatalf("expected valid checkout, got error: %v", err)
		}
	})
}

func initTempGitRepo(t *testing.T, withEmitter bool) (string, string) {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "init")
	if withEmitter {
		mainPath := filepath.Join(dir, filepath.FromSlash(EmitterMainPath))
		if err := os.MkdirAll(filepath.Dir(mainPath), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(mainPath, []byte("package main\nfunc main() {}\n"), 0600); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("fixture\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, dir, "add", ".")
	runGit(t, dir, "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "commit", "-m", "fixture")
	head := strings.TrimSpace(runGit(t, dir, "rev-parse", "--verify", "HEAD"))
	return dir, head
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v (%s)", args, err, strings.TrimSpace(string(out)))
	}
	return string(out)
}
