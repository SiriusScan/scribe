package deploy_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func readNormalized(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

func TestCheckedInUnitPortableDefaults(t *testing.T) {
	unit := readNormalized(t, filepath.Join(repoRoot(t), "deploy", "scribe.service"))

	for _, want := range []string{
		"Type=simple",
		"DynamicUser=yes",
		"StateDirectory=scribe",
		"WorkingDirectory=/var/lib/scribe",
		"ExecStart=/usr/local/bin/scribe serve --listen 127.0.0.1:8080",
		"NoNewPrivileges=true",
		"PrivateTmp=true",
		"ProtectSystem=strict",
		"ProtectHome=true",
		"UMask=0077",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("deploy/scribe.service missing %q", want)
		}
	}
	for _, forbid := range []string{"\nUser=", "\nGroup=", "/home/", "/opt/scribe"} {
		if strings.Contains(unit, forbid) {
			t.Errorf("deploy/scribe.service must not hard-code site-specific setting %q", forbid)
		}
	}
}

func TestDropInExampleContract(t *testing.T) {
	dropin := readNormalized(t, filepath.Join(repoRoot(t), "deploy", "override.conf.example"))
	for _, want := range []string{
		"[Service]",
		"DynamicUser=no",
		"User=scribe",
		"Group=scribe",
		"StateDirectory=",
		"ProtectSystem=full",
		"ProtectHome=no",
		"WorkingDirectory=/var/lib/scribe",
		"ExecStart=\nExecStart=/usr/local/bin/scribe serve --listen 127.0.0.1:18081",
	} {
		if !strings.Contains(dropin, want) {
			t.Errorf("deploy/override.conf.example missing %q", want)
		}
	}
}

func TestMakefileSeparatesInstallAndStageFromSystemctl(t *testing.T) {
	lines := strings.Split(readNormalized(t, filepath.Join(repoRoot(t), "Makefile")), "\n")
	recipes := map[string][]string{}
	var current string
	for _, line := range lines {
		if strings.HasPrefix(line, "\t") {
			if current != "" {
				recipes[current] = append(recipes[current], line)
			}
			continue
		}
		current = ""
		if idx := strings.Index(line, ":"); idx > 0 && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, ".") {
			name := strings.TrimSpace(line[:idx])
			if !strings.ContainsAny(name, " \t=") {
				current = name
			}
		}
	}
	for _, target := range []string{"install", "stage"} {
		body := strings.Join(recipes[target], "\n")
		if body == "" {
			t.Fatalf("Makefile target %q not found", target)
		}
		if strings.Contains(body, "systemctl") {
			t.Errorf("Makefile target %q must not invoke systemctl:\n%s", target, body)
		}
	}
}

func requireUnixShell(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("systemd packaging harness requires POSIX shell")
	}
}

func makeFakeBinary(t *testing.T, dir, name, version, commit string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  printf 'scribe %s (%s)\\n'\n  exit 0\nfi\nexit 0\n", version, commit)
	if err := os.WriteFile(path, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	return path
}

type fakeSystemctl struct {
	binPath     string
	logPath     string
	binDir      string
	activeFile  string
	enabledFile string
}

// makeFakeSystemctl builds a stateful offline fake systemctl that records every call,
// tracks active/enabled state on disk, and supports optional failure hooks in extraCase.
func makeFakeSystemctl(t *testing.T, dir string, initActive, initEnabled bool, extraCase string) fakeSystemctl {
	t.Helper()
	binDir := filepath.Join(dir, "fakebin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "systemctl.log")
	countPath := filepath.Join(dir, "systemctl.counts")
	activeFile := filepath.Join(dir, "systemctl.active")
	enabledFile := filepath.Join(dir, "systemctl.enabled")
	binPath := filepath.Join(binDir, "systemctl")
	writeFlag := func(p string, v bool) {
		val := "0"
		if v {
			val = "1"
		}
		if err := os.WriteFile(p, []byte(val), 0644); err != nil {
			t.Fatal(err)
		}
	}
	writeFlag(activeFile, initActive)
	writeFlag(enabledFile, initEnabled)

	script := fmt.Sprintf(`#!/bin/sh
set -eu
log=%q
counts=%q
active_file=%q
enabled_file=%q
printf '%%s\n' "$*" >> "$log"
cmd=$1
%s
case "$cmd" in
  is-active)
    [ "$(cat "$active_file")" = "1" ] && exit 0 || exit 3
    ;;
  is-enabled)
    [ "$(cat "$enabled_file")" = "1" ] && exit 0 || exit 1
    ;;
  enable)
    printf '1' > "$enabled_file"
    ;;
  disable)
    printf '0' > "$enabled_file"
    ;;
  restart|start)
    printf '1' > "$active_file"
    ;;
  stop)
    printf '0' > "$active_file"
    ;;
  daemon-reload)
    ;;
esac
exit 0
`, logPath, countPath, activeFile, enabledFile, extraCase)
	if err := os.WriteFile(binPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	return fakeSystemctl{
		binPath:     binPath,
		logPath:     logPath,
		binDir:      binDir,
		activeFile:  activeFile,
		enabledFile: enabledFile,
	}
}

func (f fakeSystemctl) calls(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(f.logPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func (f fakeSystemctl) isActive(t *testing.T) bool {
	t.Helper()
	b, err := os.ReadFile(f.activeFile)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b)) == "1"
}

func (f fakeSystemctl) isEnabled(t *testing.T) bool {
	t.Helper()
	b, err := os.ReadFile(f.enabledFile)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b)) == "1"
}

func runCmd(t *testing.T, dir string, env []string, name string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func runDeploy(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	root := repoRoot(t)
	allArgs := append([]string{filepath.Join(root, "scripts", "deploy-service.sh")}, args...)
	return runCmd(t, root, env, "sh", allArgs...)
}

func readVersion(t *testing.T, binPath string) string {
	t.Helper()
	out, err := exec.Command(binPath, "--version").CombinedOutput()
	if err != nil {
		t.Fatalf("%s --version failed: %v\n%s", binPath, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestStageOfflineIsolationAndCustomPrefix(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	stageRoot := filepath.Join(tmp, "stage")
	outsideSentinel := filepath.Join(tmp, "outside.txt")
	insideExisting := filepath.Join(stageRoot, "keep", "existing.txt")
	if err := os.MkdirAll(filepath.Dir(insideExisting), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideSentinel, []byte("untouched-outside"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(insideExisting, []byte("untouched-inside"), 0644); err != nil {
		t.Fatal(err)
	}

	fakeBin := makeFakeBinary(t, tmp, "scribe-v1", "v1.0.0", "aaaa111")
	sc := makeFakeSystemctl(t, tmp, false, false, "exit 99")
	env := []string{"SYSTEMCTL=" + sc.binPath}

	out, err := runCmd(t, repoRoot(t), env, "make", "--no-print-directory", "stage",
		"DESTDIR="+stageRoot,
		"PREFIX=/opt/custom-scribe",
		"BINARY="+fakeBin,
		"EXPECTED_VERSION=v1.0.0",
		"EXPECTED_COMMIT=aaaa111",
	)
	if err != nil {
		t.Fatalf("make stage failed: %v\n%s", err, out)
	}

	if calls := sc.calls(t); len(calls) != 0 {
		t.Fatalf("staging must never call systemctl, observed: %v", calls)
	}

	gotOutside, err := os.ReadFile(outsideSentinel)
	if err != nil || string(gotOutside) != "untouched-outside" {
		t.Fatalf("outside file changed: %q %v", gotOutside, err)
	}
	gotInside, err := os.ReadFile(insideExisting)
	if err != nil || string(gotInside) != "untouched-inside" {
		t.Fatalf("preexisting file inside nonempty stage root changed: %q %v", gotInside, err)
	}

	stagedBin := filepath.Join(stageRoot, "opt", "custom-scribe", "bin", "scribe")
	if got := readVersion(t, stagedBin); got != "scribe v1.0.0 (aaaa111)" {
		t.Fatalf("staged binary version = %q", got)
	}
	stagedUnit := filepath.Join(stageRoot, "etc", "systemd", "system", "scribe.service")
	unitBytes, err := os.ReadFile(stagedUnit)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unitBytes), "ExecStart=/opt/custom-scribe/bin/scribe serve --listen 127.0.0.1:8080") {
		t.Fatalf("custom prefix unit contract mismatch:\n%s", unitBytes)
	}

	out, err = runCmd(t, repoRoot(t), env, "make", "--no-print-directory", "validate-service",
		"DESTDIR="+stageRoot,
		"PREFIX=/opt/custom-scribe",
		"EXPECTED_VERSION=v1.0.0",
		"EXPECTED_COMMIT=aaaa111",
	)
	if err != nil {
		t.Fatalf("make validate-service failed: %v\n%s", err, out)
	}
	if calls := sc.calls(t); len(calls) != 0 {
		t.Fatalf("validate-service must never call systemctl, observed: %v", calls)
	}

	// Staging must reject empty DESTDIR, "..", "/", symlinks to "/", and symlink escapes inside DESTDIR.
	if out, err := runDeploy(t, env, "stage", "--binary", fakeBin); err == nil {
		t.Fatalf("stage without DESTDIR unexpectedly succeeded:\n%s", out)
	}
	if out, err := runDeploy(t, env, "stage", "--destdir", "/tmp/..", "--binary", fakeBin); err == nil {
		t.Fatalf("stage with DESTDIR=/tmp/.. unexpectedly succeeded:\n%s", out)
	}
	rootLink := filepath.Join(tmp, "link-to-root")
	if err := os.Symlink("/", rootLink); err != nil {
		t.Fatal(err)
	}
	if out, err := runDeploy(t, env, "stage", "--destdir", rootLink, "--binary", fakeBin); err == nil {
		t.Fatalf("stage with symlink to / unexpectedly succeeded:\n%s", out)
	}
	escapeOutside := filepath.Join(tmp, "escape-target")
	if err := os.MkdirAll(escapeOutside, 0755); err != nil {
		t.Fatal(err)
	}
	escapeStage := filepath.Join(tmp, "escape-stage")
	if err := os.MkdirAll(filepath.Join(escapeStage, "usr", "local"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(escapeOutside, filepath.Join(escapeStage, "usr", "local", "bin")); err != nil {
		t.Fatal(err)
	}
	if out, err := runDeploy(t, env, "stage", "--destdir", escapeStage, "--binary", fakeBin); err == nil {
		t.Fatalf("stage traversing symlink inside DESTDIR unexpectedly succeeded:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(escapeOutside, "scribe")); !os.IsNotExist(err) {
		t.Fatalf("symlinked stage destination wrote outside stage root")
	}
}

func TestRestageWithoutDropInClearsStaleOverrideAndRejectsExtraConf(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	stageRoot := filepath.Join(tmp, "stage")
	fakeBin := makeFakeBinary(t, tmp, "scribe-v1", "v1.0.0", "aaaa111")
	sc := makeFakeSystemctl(t, tmp, false, false, "exit 99")
	env := []string{"SYSTEMCTL=" + sc.binPath}

	overrideDropIn := filepath.Join(repoRoot(t), "deploy", "override.conf.example")
	if out, err := runDeploy(t, env, "stage", "--destdir", stageRoot, "--binary", fakeBin, "--dropin", overrideDropIn); err != nil {
		t.Fatalf("initial stage with drop-in failed: %v\n%s", err, out)
	}
	overridePath := filepath.Join(stageRoot, "etc", "systemd", "system", "scribe.service.d", "override.conf")
	if _, err := os.Stat(overridePath); err != nil {
		t.Fatalf("expected staged override.conf: %v", err)
	}

	// Re-stage into same nonempty root without --dropin: stale override.conf must be cleared.
	if out, err := runDeploy(t, env, "stage", "--destdir", stageRoot, "--binary", fakeBin); err != nil {
		t.Fatalf("re-stage without drop-in failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(overridePath); !os.IsNotExist(err) {
		t.Fatalf("stale override.conf was not cleared when re-staging without --dropin")
	}

	// An extra *.conf file placed in staged drop-in dir must be rejected during activation.
	extraConf := filepath.Join(stageRoot, "etc", "systemd", "system", "scribe.service.d", "99-extra.conf")
	if err := os.MkdirAll(filepath.Dir(extraConf), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extraConf, []byte("[Service]\nNoNewPrivileges=true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	hostRoot := filepath.Join(tmp, "host")
	if out, err := runDeploy(t, env, "activate", "--stage-dir", stageRoot, "--root", hostRoot); err == nil || !strings.Contains(out, "may contain only override.conf") {
		t.Fatalf("expected extra staged drop-in rejection, got err=%v out=%s", err, out)
	}
	if calls := sc.calls(t); len(calls) != 0 {
		t.Fatalf("rejected activation must not call systemctl: %v", calls)
	}
}

func TestCleanInstallValidationWithoutSiteAccountOrCheckout(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	stageRoot := filepath.Join(tmp, "clean-root")
	fakeBin := makeFakeBinary(t, tmp, "scribe-clean", "v1.2.3", "1234567")
	sc := makeFakeSystemctl(t, tmp, false, false, "exit 99")
	env := []string{
		"SYSTEMCTL=" + sc.binPath,
		// Prove clean-install validation succeeds even when static user/group lookups fail.
		"USER_CHECK_CMD=exit 1",
		"GROUP_CHECK_CMD=exit 1",
	}

	if out, err := runDeploy(t, env, "stage",
		"--destdir", stageRoot,
		"--binary", fakeBin,
	); err != nil {
		t.Fatalf("clean-install stage failed: %v\n%s", err, out)
	}

	if out, err := runDeploy(t, env, "validate",
		"--root", stageRoot,
		"--check-host",
		"--expected-version", "v1.2.3",
		"--expected-commit", "1234567",
	); err != nil {
		t.Fatalf("clean-install host validation failed: %v\n%s", err, out)
	}

	if calls := sc.calls(t); len(calls) != 0 {
		t.Fatalf("clean-install validation must not call systemctl: %v", calls)
	}
}

func TestDropInValidationAndRejection(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	fakeBin := makeFakeBinary(t, tmp, "scribe-v1", "v1.0.0", "aaaa111")
	sc := makeFakeSystemctl(t, tmp, false, false, "exit 99")

	stageRoot := filepath.Join(tmp, "override-stage")
	overrideDropIn := filepath.Join(repoRoot(t), "deploy", "override.conf.example")
	if out, err := runDeploy(t, []string{"SYSTEMCTL=" + sc.binPath}, "stage",
		"--destdir", stageRoot,
		"--binary", fakeBin,
		"--dropin", overrideDropIn,
	); err != nil {
		t.Fatalf("stage with example drop-in failed: %v\n%s", err, out)
	}

	// Fails host check when static User does not exist.
	if out, err := runDeploy(t, []string{
		"SYSTEMCTL=" + sc.binPath,
		"USER_CHECK_CMD=exit 1",
		"GROUP_CHECK_CMD=exit 0",
	}, "validate", "--root", stageRoot, "--check-host"); err == nil || !strings.Contains(out, "User does not exist") {
		t.Fatalf("expected missing User failure, got err=%v out=%s", err, out)
	}

	// Fails host check when WorkingDirectory checkout path does not exist.
	if out, err := runDeploy(t, []string{
		"SYSTEMCTL=" + sc.binPath,
		"USER_CHECK_CMD=exit 0",
		"GROUP_CHECK_CMD=exit 0",
	}, "validate", "--root", stageRoot, "--check-host"); err == nil || !strings.Contains(out, "WorkingDirectory does not exist") {
		t.Fatalf("expected missing WorkingDirectory failure, got err=%v out=%s", err, out)
	}

	// Passes once checkout directory exists under root and identity check succeeds.
	if err := os.MkdirAll(filepath.Join(stageRoot, "var", "lib", "scribe"), 0755); err != nil {
		t.Fatal(err)
	}
	if out, err := runDeploy(t, []string{
		"SYSTEMCTL=" + sc.binPath,
		"USER_CHECK_CMD=exit 0",
		"GROUP_CHECK_CMD=exit 0",
	}, "validate", "--root", stageRoot, "--check-host"); err != nil {
		t.Fatalf("expected example drop-in validation to succeed: %v\n%s", err, out)
	}

	badCases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "missing_execstart_reset",
			body: "[Service]\nExecStart=/usr/local/bin/scribe serve --listen 127.0.0.1:18081\n",
			want: "reset ExecStart=",
		},
		{
			name: "wrong_prefix_binary",
			body: "[Service]\nExecStart=\nExecStart=/opt/other/bin/scribe serve --listen 127.0.0.1:8080\n",
			want: "ExecStart must invoke /usr/local/bin/scribe serve",
		},
		{
			name: "root_user",
			body: "[Service]\nDynamicUser=no\nUser=root\n",
			want: "must not be root",
		},
		{
			name: "disabled_no_new_privileges",
			body: "[Service]\nNoNewPrivileges=false\n",
			want: "NoNewPrivileges must be enabled",
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			badDropIn := filepath.Join(tmp, tc.name+".conf")
			if err := os.WriteFile(badDropIn, []byte(tc.body), 0644); err != nil {
				t.Fatal(err)
			}
			badStage := filepath.Join(tmp, "bad-"+tc.name)
			out, err := runDeploy(t, []string{"SYSTEMCTL=" + sc.binPath}, "stage",
				"--destdir", badStage,
				"--binary", fakeBin,
				"--dropin", badDropIn,
			)
			if err == nil || !strings.Contains(out, tc.want) {
				t.Fatalf("expected failure containing %q, got err=%v out=%s", tc.want, err, out)
			}
		})
	}
	if calls := sc.calls(t); len(calls) != 0 {
		t.Fatalf("drop-in validation tests must not call systemctl: %v", calls)
	}
}

func seedInstalledV1(t *testing.T, root, prefix, dropinBody string) (binV1, unitV1 string) {
	t.Helper()
	binDir := filepath.Join(root, strings.TrimPrefix(prefix, "/"), "bin")
	unitDir := filepath.Join(root, "etc", "systemd", "system")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(unitDir, 0755); err != nil {
		t.Fatal(err)
	}
	binV1 = makeFakeBinary(t, binDir, "scribe", "v1.0.0", "aaaa111")
	unitV1 = fmt.Sprintf(`[Unit]
Description=Sirius Scribe HTTP execution service (v1)
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
DynamicUser=yes
StateDirectory=scribe
WorkingDirectory=/var/lib/scribe
ExecStart=%s/bin/scribe serve --listen 127.0.0.1:8080
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
UMask=0077

[Install]
WantedBy=multi-user.target
`, prefix)
	if err := os.WriteFile(filepath.Join(unitDir, "scribe.service"), []byte(unitV1), 0644); err != nil {
		t.Fatal(err)
	}
	if dropinBody != "" {
		dropinDir := filepath.Join(unitDir, "scribe.service.d")
		if err := os.MkdirAll(dropinDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dropinDir, "override.conf"), []byte(dropinBody), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return binV1, unitV1
}

func TestUpgradeSingleActivationAndPreservesLocalDropIn(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	hostRoot := filepath.Join(tmp, "host")
	stageRoot := filepath.Join(tmp, "stage")

	overrideDropIn := readNormalized(t, filepath.Join(repoRoot(t), "deploy", "override.conf.example"))
	seedInstalledV1(t, hostRoot, "/usr/local", overrideDropIn)
	if err := os.MkdirAll(filepath.Join(hostRoot, "var", "lib", "scribe"), 0755); err != nil {
		t.Fatal(err)
	}

	fakeBinV2 := makeFakeBinary(t, tmp, "scribe-v2", "v2.0.0", "bbbb222")
	sc := makeFakeSystemctl(t, tmp, true, true, "")
	listenCapture := filepath.Join(tmp, "listen.txt")
	env := []string{
		"SYSTEMCTL=" + sc.binPath,
		"USER_CHECK_CMD=exit 0",
		"GROUP_CHECK_CMD=exit 0",
		"READINESS_CHECK_CMD=printf '%s' \"$SCRIBE_LISTEN_ADDR\" > " + listenCapture,
	}

	// Stage v2 without DROPIN; upgrade must preserve existing machine-local drop-in.
	if out, err := runCmd(t, repoRoot(t), env, "make", "--no-print-directory", "stage",
		"DESTDIR="+stageRoot,
		"BINARY="+fakeBinV2,
	); err != nil {
		t.Fatalf("stage v2 failed: %v\n%s", err, out)
	}
	if calls := sc.calls(t); len(calls) != 0 {
		t.Fatalf("stage must not call systemctl: %v", calls)
	}

	out, err := runCmd(t, repoRoot(t), env, "make", "--no-print-directory", "activate-service",
		"STAGE_DIR="+stageRoot,
		"ROOT="+hostRoot,
		"EXPECTED_VERSION=v2.0.0",
		"EXPECTED_COMMIT=bbbb222",
	)
	if err != nil {
		t.Fatalf("activate-service failed: %v\n%s", err, out)
	}

	wantCalls := []string{
		"is-active --quiet scribe.service",
		"is-enabled --quiet scribe.service",
		"enable --no-reload scribe.service",
		"daemon-reload",
		"restart scribe.service",
		"is-active --quiet scribe.service",
	}
	gotCalls := sc.calls(t)
	if strings.Join(gotCalls, "\n") != strings.Join(wantCalls, "\n") {
		t.Fatalf("systemctl calls mismatch:\ngot:\n%s\nwant:\n%s", strings.Join(gotCalls, "\n"), strings.Join(wantCalls, "\n"))
	}

	if got := readVersion(t, filepath.Join(hostRoot, "usr", "local", "bin", "scribe")); got != "scribe v2.0.0 (bbbb222)" {
		t.Fatalf("installed version = %q", got)
	}
	gotDropIn := readNormalized(t, filepath.Join(hostRoot, "etc", "systemd", "system", "scribe.service.d", "override.conf"))
	if gotDropIn != overrideDropIn {
		t.Fatalf("machine-local drop-in was not preserved:\ngot:\n%s\nwant:\n%s", gotDropIn, overrideDropIn)
	}
	gotListen, err := os.ReadFile(listenCapture)
	if err != nil || string(gotListen) != "127.0.0.1:18081" {
		t.Fatalf("readiness probe listen address = %q (err=%v), want 127.0.0.1:18081", gotListen, err)
	}
}

func TestFailedActivationRestoresPreviousAndReportsFailure(t *testing.T) {
	requireUnixShell(t)

	cases := []struct {
		name          string
		systemctlCase string
		readinessCmd  string
		healthCmd     string
		wantStep      string
	}{
		{
			name: "restart_failure",
			systemctlCase: `
case "$cmd" in
  restart)
    if [ ! -f "$counts.restart" ]; then
      : > "$counts.restart"
      exit 1
    fi
    ;;
esac`,
			wantStep: "step=restart",
		},
		{
			name: "health_active_failure",
			systemctlCase: `
case "$cmd" in
  is-active)
    n=0
    [ -f "$counts.active" ] && n=$(cat "$counts.active")
    n=$((n + 1))
    printf '%d' "$n" > "$counts.active"
    # 1st: prior active check (ok); 2nd: post-upgrade check (fail); 3rd: rollback check (ok)
    if [ "$n" -eq 2 ]; then
      exit 3
    fi
    ;;
esac`,
			wantStep: "step=health-active",
		},
		{
			name:         "readiness_failure_after_restart",
			readinessCmd: "exit 1",
			wantStep:     "step=readiness",
		},
		{
			name:      "health_check_cmd_failure",
			healthCmd: "exit 1",
			wantStep:  "step=health-check",
		},
		{
			name: "daemon_reload_failure",
			systemctlCase: `
case "$cmd" in
  daemon-reload)
    if [ ! -f "$counts.reload" ]; then
      : > "$counts.reload"
      exit 1
    fi
    ;;
esac`,
			wantStep: "step=daemon-reload",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			hostRoot := filepath.Join(tmp, "host")
			stageRoot := filepath.Join(tmp, "stage")
			_, unitV1 := seedInstalledV1(t, hostRoot, "/usr/local", "")

			fakeBinV2 := makeFakeBinary(t, tmp, "scribe-v2", "v2.0.0", "bbbb222")
			sc := makeFakeSystemctl(t, tmp, true, true, tc.systemctlCase)
			env := []string{"SYSTEMCTL=" + sc.binPath}
			if tc.readinessCmd != "" {
				env = append(env, "READINESS_CHECK_CMD="+tc.readinessCmd)
			}

			if out, err := runDeploy(t, env, "stage", "--destdir", stageRoot, "--binary", fakeBinV2); err != nil {
				t.Fatalf("stage failed: %v\n%s", err, out)
			}

			args := []string{
				"activate",
				"--stage-dir", stageRoot,
				"--root", hostRoot,
				"--expected-version", "v2.0.0",
				"--expected-commit", "bbbb222",
			}
			if tc.healthCmd != "" {
				args = append(args, "--health-check", tc.healthCmd)
			}
			out, err := runDeploy(t, env, args...)
			if err == nil {
				t.Fatalf("expected activation failure for %s, got success:\n%s", tc.name, out)
			}
			for _, want := range []string{tc.wantStep, "version=v2.0.0", "commit=bbbb222", "rolled back to version=v1.0.0 commit=aaaa111"} {
				if !strings.Contains(out, want) {
					t.Errorf("failure output missing %q:\n%s", want, out)
				}
			}

			if got := readVersion(t, filepath.Join(hostRoot, "usr", "local", "bin", "scribe")); got != "scribe v1.0.0 (aaaa111)" {
				t.Fatalf("restored binary version = %q", got)
			}
			gotUnit := readNormalized(t, filepath.Join(hostRoot, "etc", "systemd", "system", "scribe.service"))
			if gotUnit != unitV1 {
				t.Fatalf("restored unit mismatch:\ngot:\n%s\nwant:\n%s", gotUnit, unitV1)
			}
			if !sc.isActive(t) {
				t.Fatalf("expected restored previously-active service to remain active")
			}

			calls := sc.calls(t)
			if len(calls) < 2 || calls[len(calls)-2] != "restart scribe.service" || calls[len(calls)-1] != "is-active --quiet scribe.service" {
				t.Fatalf("expected rollback restart + is-active at tail of systemctl calls, got: %v", calls)
			}
		})
	}
}

func TestFailedStoppedServiceUpgradeStopsCandidateAndRestoresDisabledState(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	hostRoot := filepath.Join(tmp, "host")
	stageRoot := filepath.Join(tmp, "stage")
	_, unitV1 := seedInstalledV1(t, hostRoot, "/usr/local", "")

	fakeBinV2 := makeFakeBinary(t, tmp, "scribe-v2", "v2.0.0", "bbbb222")
	// Prior service was installed but stopped and disabled.
	sc := makeFakeSystemctl(t, tmp, false, false, "")
	env := []string{"SYSTEMCTL=" + sc.binPath}

	if out, err := runDeploy(t, env, "stage", "--destdir", stageRoot, "--binary", fakeBinV2); err != nil {
		t.Fatalf("stage failed: %v\n%s", err, out)
	}
	out, err := runDeploy(t, env, "activate",
		"--stage-dir", stageRoot,
		"--root", hostRoot,
		"--health-check", "exit 1",
	)
	if err == nil || !strings.Contains(out, "step=health-check") || !strings.Contains(out, "rolled back to version=v1.0.0 commit=aaaa111") {
		t.Fatalf("expected health-check rollback, got err=%v out=%s", err, out)
	}
	if sc.isActive(t) {
		t.Fatalf("failed upgrade of previously stopped service left candidate running")
	}
	if sc.isEnabled(t) {
		t.Fatalf("failed upgrade of previously disabled service left unit enabled")
	}
	if got := readVersion(t, filepath.Join(hostRoot, "usr", "local", "bin", "scribe")); got != "scribe v1.0.0 (aaaa111)" {
		t.Fatalf("restored binary version = %q", got)
	}
	if gotUnit := readNormalized(t, filepath.Join(hostRoot, "etc", "systemd", "system", "scribe.service")); gotUnit != unitV1 {
		t.Fatalf("restored unit mismatch")
	}
}

func TestCleanInstallFailedHealthCheckStopsDisablesAndCleansUp(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	hostRoot := filepath.Join(tmp, "fresh-host")
	stageRoot := filepath.Join(tmp, "stage")
	fakeBin := makeFakeBinary(t, tmp, "scribe-v1", "v1.0.0", "aaaa111")
	sc := makeFakeSystemctl(t, tmp, false, false, "")
	env := []string{"SYSTEMCTL=" + sc.binPath}

	if out, err := runDeploy(t, env, "stage", "--destdir", stageRoot, "--binary", fakeBin); err != nil {
		t.Fatalf("stage failed: %v\n%s", err, out)
	}
	out, err := runDeploy(t, env, "activate",
		"--stage-dir", stageRoot,
		"--root", hostRoot,
		"--health-check", "exit 1",
	)
	if err == nil {
		t.Fatalf("expected clean-install health-check failure:\n%s", out)
	}
	if !strings.Contains(out, "step=health-check") || !strings.Contains(out, "cleaned up partial clean install") {
		t.Fatalf("unexpected clean-install failure output:\n%s", out)
	}
	if sc.isActive(t) {
		t.Fatalf("failed clean install left candidate service running")
	}
	if sc.isEnabled(t) {
		t.Fatalf("failed clean install left candidate service enabled")
	}
	if _, err := os.Stat(filepath.Join(hostRoot, "usr", "local", "bin", "scribe")); !os.IsNotExist(err) {
		t.Fatalf("expected newly installed binary to be removed on failed clean install, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(hostRoot, "etc", "systemd", "system", "scribe.service")); !os.IsNotExist(err) {
		t.Fatalf("expected newly installed unit to be removed on failed clean install, err=%v", err)
	}

	// Verify cleanup failure (disable fails) is reported honestly instead of claiming success.
	scFailDisable := makeFakeSystemctl(t, filepath.Join(tmp, "fail-disable"), false, false, `if [ "$cmd" = "disable" ]; then exit 1; fi`)
	out, err = runDeploy(t, []string{"SYSTEMCTL=" + scFailDisable.binPath}, "activate",
		"--stage-dir", stageRoot,
		"--root", filepath.Join(tmp, "fresh-host-2"),
		"--health-check", "exit 1",
	)
	if err == nil || !strings.Contains(out, "rollback encountered errors") {
		t.Fatalf("expected rollback error diagnostic when disable fails, got err=%v out=%s", err, out)
	}
}

func TestPreActivationValidationFailureMakesNoMutationsOrServiceCalls(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	hostRoot := filepath.Join(tmp, "host")
	stageRoot := filepath.Join(tmp, "stage")
	_, unitV1 := seedInstalledV1(t, hostRoot, "/usr/local", "")

	fakeBinV2 := makeFakeBinary(t, tmp, "scribe-v2", "v2.0.0", "bbbb222")
	sc := makeFakeSystemctl(t, tmp, true, true, "exit 99")
	env := []string{"SYSTEMCTL=" + sc.binPath}

	if out, err := runDeploy(t, env, "stage", "--destdir", stageRoot, "--binary", fakeBinV2); err != nil {
		t.Fatalf("stage failed: %v\n%s", err, out)
	}

	out, err := runDeploy(t, env, "activate",
		"--stage-dir", stageRoot,
		"--root", hostRoot,
		"--expected-version", "v2.0.0",
		"--expected-commit", "wrongcommit",
	)
	if err == nil || !strings.Contains(out, "step=validate") || !strings.Contains(out, "commit mismatch") {
		t.Fatalf("expected validation failure, got err=%v out=%s", err, out)
	}
	if calls := sc.calls(t); len(calls) != 0 {
		t.Fatalf("failed pre-activation validation must not call systemctl: %v", calls)
	}
	if got := readVersion(t, filepath.Join(hostRoot, "usr", "local", "bin", "scribe")); got != "scribe v1.0.0 (aaaa111)" {
		t.Fatalf("live binary mutated on validation failure: %q", got)
	}
	if gotUnit := readNormalized(t, filepath.Join(hostRoot, "etc", "systemd", "system", "scribe.service")); gotUnit != unitV1 {
		t.Fatalf("live unit mutated on validation failure")
	}
}

func TestManualRollbackRestoresPreviousDeployment(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	hostRoot := filepath.Join(tmp, "host")
	stageRoot := filepath.Join(tmp, "stage")
	_, unitV1 := seedInstalledV1(t, hostRoot, "/usr/local", "")

	fakeBinV2 := makeFakeBinary(t, tmp, "scribe-v2", "v2.0.0", "bbbb222")
	sc := makeFakeSystemctl(t, tmp, true, true, "")
	env := []string{"SYSTEMCTL=" + sc.binPath}

	if out, err := runDeploy(t, env, "stage", "--destdir", stageRoot, "--binary", fakeBinV2); err != nil {
		t.Fatalf("stage failed: %v\n%s", err, out)
	}
	if out, err := runDeploy(t, env, "activate", "--stage-dir", stageRoot, "--root", hostRoot); err != nil {
		t.Fatalf("activate failed: %v\n%s", err, out)
	}
	if got := readVersion(t, filepath.Join(hostRoot, "usr", "local", "bin", "scribe")); got != "scribe v2.0.0 (bbbb222)" {
		t.Fatalf("expected v2 after activate, got %q", got)
	}

	// Clear log so we inspect rollback's exact systemctl sequence.
	if err := os.Remove(sc.logPath); err != nil {
		t.Fatal(err)
	}

	out, err := runCmd(t, repoRoot(t), env, "make", "--no-print-directory", "rollback-service", "ROOT="+hostRoot)
	if err != nil {
		t.Fatalf("rollback-service failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "rolled back scribe to v1.0.0 (aaaa111)") {
		t.Fatalf("unexpected rollback output:\n%s", out)
	}
	if got := readVersion(t, filepath.Join(hostRoot, "usr", "local", "bin", "scribe")); got != "scribe v1.0.0 (aaaa111)" {
		t.Fatalf("expected v1 after rollback, got %q", got)
	}
	if gotUnit := readNormalized(t, filepath.Join(hostRoot, "etc", "systemd", "system", "scribe.service")); gotUnit != unitV1 {
		t.Fatalf("unit not restored on manual rollback")
	}
	wantCalls := []string{
		"is-active --quiet scribe.service",
		"daemon-reload",
		"restart scribe.service",
		"is-active --quiet scribe.service",
	}
	if got := sc.calls(t); strings.Join(got, "\n") != strings.Join(wantCalls, "\n") {
		t.Fatalf("rollback systemctl calls = %v, want %v", got, wantCalls)
	}
}

func TestFailedDropInActivationRestoresPreviousDropIn(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	hostRoot := filepath.Join(tmp, "host")
	stageRoot := filepath.Join(tmp, "stage")
	oldDropIn := "[Service]\nExecStart=\nExecStart=/usr/local/bin/scribe serve --listen 127.0.0.1:18081\n"
	newDropInPath := filepath.Join(tmp, "new-override.conf")
	newDropIn := "[Service]\nExecStart=\nExecStart=/usr/local/bin/scribe serve --listen 127.0.0.1:18082\n"
	if err := os.WriteFile(newDropInPath, []byte(newDropIn), 0644); err != nil {
		t.Fatal(err)
	}
	seedInstalledV1(t, hostRoot, "/usr/local", oldDropIn)

	fakeBinV2 := makeFakeBinary(t, tmp, "scribe-v2", "v2.0.0", "bbbb222")
	sc := makeFakeSystemctl(t, tmp, true, true, `
case "$cmd" in
  restart)
    if [ ! -f "$counts.restart" ]; then
      : > "$counts.restart"
      exit 1
    fi
    ;;
esac`)
	env := []string{"SYSTEMCTL=" + sc.binPath}

	if out, err := runDeploy(t, env, "stage",
		"--destdir", stageRoot,
		"--binary", fakeBinV2,
		"--dropin", newDropInPath,
	); err != nil {
		t.Fatalf("stage with new drop-in failed: %v\n%s", err, out)
	}
	out, err := runDeploy(t, env, "activate", "--stage-dir", stageRoot, "--root", hostRoot)
	if err == nil || !strings.Contains(out, "step=restart") {
		t.Fatalf("expected restart failure, got err=%v out=%s", err, out)
	}
	gotDropIn := readNormalized(t, filepath.Join(hostRoot, "etc", "systemd", "system", "scribe.service.d", "override.conf"))
	if gotDropIn != oldDropIn {
		t.Fatalf("drop-in not restored on failed activation:\ngot:\n%s\nwant:\n%s", gotDropIn, oldDropIn)
	}
}

func TestCLIOnlyInstallDoesNotCallSystemctlAndRejectsDirDestination(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	cliDest := filepath.Join(tmp, "cli-dest")
	builtBin := filepath.Join(tmp, "build", "scribe")
	sc := makeFakeSystemctl(t, tmp, false, false, "exit 99")

	env := []string{
		"PATH=" + sc.binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
	}
	out, err := runCmd(t, repoRoot(t), env, "make", "--no-print-directory", "install",
		"DESTDIR="+cliDest,
		"PREFIX=/opt/cli-only",
		"BINARY="+builtBin,
	)
	if err != nil {
		t.Fatalf("make install failed: %v\n%s", err, out)
	}
	if calls := sc.calls(t); len(calls) != 0 {
		t.Fatalf("make install must never call systemctl, observed: %v", calls)
	}
	installed := filepath.Join(cliDest, "opt", "cli-only", "bin", "scribe")
	if got := readVersion(t, installed); !strings.HasPrefix(got, "scribe ") {
		t.Fatalf("installed CLI --version = %q", got)
	}
	if _, err := os.Stat(filepath.Join(cliDest, "etc", "systemd", "system", "scribe.service")); !os.IsNotExist(err) {
		t.Fatalf("CLI-only install must not install systemd unit files")
	}

	// Destination that is an existing directory must fail cleanly instead of moving into it.
	dirDest := filepath.Join(tmp, "dir-dest")
	if err := os.MkdirAll(filepath.Join(dirDest, "opt", "cli-only", "bin", "scribe"), 0755); err != nil {
		t.Fatal(err)
	}
	if out, err := runDeploy(t, env, "install-bin",
		"--destdir", dirDest,
		"--prefix", "/opt/cli-only",
		"--binary", builtBin,
	); err == nil || !strings.Contains(out, "destination is a directory") {
		t.Fatalf("expected directory destination failure, got err=%v out=%s", err, out)
	}
}

func TestInstallServiceComposedSingleActivation(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	hostRoot := filepath.Join(tmp, "host")
	builtBin := filepath.Join(tmp, "build", "scribe")
	seedInstalledV1(t, hostRoot, "/opt/scribe-svc", "")

	sc := makeFakeSystemctl(t, tmp, true, true, "")
	env := []string{
		"SYSTEMCTL=" + sc.binPath,
		"PATH=" + sc.binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
	}
	out, err := runCmd(t, repoRoot(t), env, "make", "--no-print-directory", "install-service",
		"PREFIX=/opt/scribe-svc",
		"ROOT="+hostRoot,
		"BINARY="+builtBin,
		"VERSION=v9.8.7-test",
		"COMMIT=cccc333", // the test may run from a source archive without .git
	)
	if err != nil {
		t.Fatalf("make install-service failed: %v\n%s", err, out)
	}

	wantCalls := []string{
		"is-active --quiet scribe.service",
		"is-enabled --quiet scribe.service",
		"enable --no-reload scribe.service",
		"daemon-reload",
		"restart scribe.service",
		"is-active --quiet scribe.service",
	}
	gotCalls := sc.calls(t)
	if strings.Join(gotCalls, "\n") != strings.Join(wantCalls, "\n") {
		t.Fatalf("install-service must reload and restart strictly once:\ngot:\n%s\nwant:\n%s", strings.Join(gotCalls, "\n"), strings.Join(wantCalls, "\n"))
	}
	installed := filepath.Join(hostRoot, "opt", "scribe-svc", "bin", "scribe")
	if got := readVersion(t, installed); got != "scribe v9.8.7-test (cccc333)" {
		t.Fatalf("installed version = %q", got)
	}
}
