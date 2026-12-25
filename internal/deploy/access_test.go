package deploy_test

import (
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const testToken = "sentinel-token-value-that-must-never-leak-0123456789"

func writeTestFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func assertNoToken(t *testing.T, where, text string) {
	t.Helper()
	if strings.Contains(text, testToken) {
		t.Errorf("token leaked into %s", where)
	}
}

func TestLANDropInExampleContract(t *testing.T) {
	dropin := readNormalized(t, filepath.Join(repoRoot(t), "deploy", "override-lan.conf.example"))
	for _, want := range []string{
		"\n[Service]\n",
		"\nLoadCredential=token:/etc/scribe/token\n",
		"\nExecStart=\nExecStart=/usr/local/bin/scribe serve --listen 192.0.2.10:18081 ",
		" --token-file ${CREDENTIALS_DIRECTORY}/token ",
		" --script-dir /srv/scribe/scripts ",
		" --allowed-host scribe.example.internal\n",
	} {
		if !strings.Contains(dropin, want) {
			t.Errorf("deploy/override-lan.conf.example missing %q", want)
		}
	}
	// systemd 247 (Debian 11) has no %d specifier.
	if strings.Contains(dropin, "%d") {
		t.Error("deploy/override-lan.conf.example must use ${CREDENTIALS_DIRECTORY}, not the systemd 250+ specifier")
	}
	base := readNormalized(t, filepath.Join(repoRoot(t), "deploy", "scribe.service"))
	for _, forbid := range []string{"token", "LoadCredential", "allow-unauthenticated-remote"} {
		if strings.Contains(base, forbid) {
			t.Errorf("deploy/scribe.service must stay loopback-only and token-free, found %q", forbid)
		}
	}
}

func TestValidationRefusesUnauthenticatedRemoteListener(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	fakeBin := makeFakeBinary(t, tmp, "scribe-v2", "v2.0.0", "bbbb222")
	sc := makeFakeSystemctl(t, tmp, true, true, "exit 99")
	env := []string{"SYSTEMCTL=" + sc.binPath}

	for _, tc := range []struct {
		args string
		ok   bool
	}{
		{"", true},
		{"--listen 127.0.0.1:18081", true},
		{"-listen 127.8.9.10:18081", true},
		{"--listen=localhost:18081", true},
		{"-listen=LOCALHOST:18081", true},
		{"--listen [::1]:18081", true},
		{"--listen 0.0.0.0:1 --listen 127.0.0.1:18081", true},
		{"--listen 192.0.2.10:18081", false},
		{"-listen 192.0.2.10:18081", false},
		{"--listen=192.0.2.10:18081", false},
		{"-listen=192.0.2.10:18081", false},
		{`"--listen=192.0.2.10:18081"`, false},
		{"--listen :18081", false},
		{"--listen=:18081", false},
		{"--listen 0.0.0.0:18081", false},
		{"--listen [::]:18081", false},
		{"--listen [2001:db8::1]:18081", false},
		{"--listen 127.0.0.1.example.internal:18081", false},
		{"--listen scribe.example.internal:18081", false},
		{"--listen ${LISTEN}", false},
		{"--listen 127.0.0.1:18081 --listen 0.0.0.0:18081", false},
		{"--listen 0.0.0.0:18081 --token-file /etc/scribe/token", true},
		{"-token-file=/etc/scribe/token --listen 0.0.0.0:18081", true},
		{"--listen 0.0.0.0:18081 --token-file ${CREDENTIALS_DIRECTORY}/token", true},
		{"--listen 0.0.0.0:18081 --allow-unauthenticated-remote", true},
		{"--listen 0.0.0.0:18081 -allow-unauthenticated-remote=true", true},
		{"--listen 0.0.0.0:18081 --allow-unauthenticated-remote=false", false},
		{"--listen 0.0.0.0:18081 --token-file=", false},
		{"--listen 0.0.0.0:18081 --token-file", false},
		{"\\\n --listen=0.0.0.0:18081 --token-file=/etc/scribe/token", false},
		{"--token-file /etc/scribe/token $SCRIBE_ARGS", false},
	} {
		t.Run(tc.args, func(t *testing.T) {
			dir := t.TempDir()
			dropin := filepath.Join(dir, "site.conf")
			writeTestFile(t, dropin, "[Service]\nExecStart=\nExecStart=/usr/local/bin/scribe serve "+tc.args+"\n", 0644)
			out, err := runDeploy(t, env, "stage", "--destdir", filepath.Join(dir, "stage"), "--binary", fakeBin, "--dropin", dropin)
			if tc.ok != (err == nil) {
				t.Fatalf("ok=%v, got err=%v out=%s", tc.ok, err, out)
			}
			if strings.ContainsAny(tc.args, "\n") || strings.Contains(tc.args, "$SCRIBE_ARGS") {
				if !strings.Contains(out, "line continuation") && !strings.Contains(out, "cannot be checked") {
					t.Fatalf("unclear refusal: %s", out)
				}
				return
			}
			if !tc.ok && !strings.Contains(out, "--token-file") {
				t.Fatalf("refusal does not name --token-file: %s", out)
			}
			if !tc.ok && !strings.Contains(tc.args, "--token-file") && !strings.Contains(out, "--allow-unauthenticated-remote") {
				t.Fatalf("refusal does not name --allow-unauthenticated-remote: %s", out)
			}
		})
	}

	// A preserved site drop-in is part of the effective unit: activation must refuse
	// it before the live binary, unit, drop-in, snapshot or service change.
	host := filepath.Join(tmp, "host")
	stage := filepath.Join(tmp, "stage")
	site := "[Service]\nExecStart=\nExecStart=/usr/local/bin/scribe serve --listen 192.0.2.10:18081\n"
	_, unitV1 := seedInstalledV1(t, host, "/usr/local", site)
	if out, err := runDeploy(t, env, "stage", "--destdir", stage, "--binary", fakeBin); err != nil {
		t.Fatalf("stage failed: %v\n%s", err, out)
	}
	out, err := runDeploy(t, env, "activate", "--stage-dir", stage, "--root", host)
	if err == nil || !strings.Contains(out, "step=validate") || !strings.Contains(out, "not a loopback address") {
		t.Fatalf("expected refusal, got err=%v out=%s", err, out)
	}
	if calls := sc.calls(t); len(calls) != 0 {
		t.Fatalf("refused activation called systemctl: %v", calls)
	}
	if got := readVersion(t, filepath.Join(host, "usr/local/bin/scribe")); got != "scribe v1.0.0 (aaaa111)" {
		t.Fatalf("refused activation changed the binary: %s", got)
	}
	if readNormalized(t, filepath.Join(host, "etc/systemd/system/scribe.service")) != unitV1 ||
		readNormalized(t, filepath.Join(host, "etc/systemd/system/scribe.service.d/override.conf")) != site {
		t.Fatal("refused activation changed the unit or drop-in")
	}
	if _, err := os.Stat(filepath.Join(host, "usr/local/lib/scribe/rollback")); !os.IsNotExist(err) {
		t.Fatalf("refused activation wrote a rollback snapshot: %v", err)
	}
}

// A hand-installed unit with its site settings and LAN listener in the unit file
// itself: the base unit replaces it, so the drop-in carries the identity over.
func TestLANMigrationKeepsTokenPrivateAndRollsBack(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	host := filepath.Join(tmp, "host")
	stage := filepath.Join(tmp, "stage")
	unitPath := filepath.Join(host, "etc/systemd/system/scribe.service")
	dropinPath := filepath.Join(host, "etc/systemd/system/scribe.service.d/override.conf")
	tokenPath := filepath.Join(host, "etc/scribe/token")
	oldUnit := "[Unit]\nDescription=Scribe\n\n[Service]\nUser=scanner\nGroup=scanner\nWorkingDirectory=/srv/checkout\nExecStart=/usr/local/bin/scribe serve --listen 192.0.2.10:18081\n\n[Install]\nWantedBy=multi-user.target\n"
	writeTestFile(t, unitPath, oldUnit, 0644)
	binDir := filepath.Join(host, "usr/local/bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	makeFakeBinary(t, binDir, "scribe", "(devel)", "unknown")

	example := readNormalized(t, filepath.Join(repoRoot(t), "deploy", "override-lan.conf.example"))
	site := example + "DynamicUser=no\nUser=scanner\nGroup=scanner\nStateDirectory=\nWorkingDirectory=/srv/checkout\n"
	sitePath := filepath.Join(tmp, "site.conf")
	writeTestFile(t, sitePath, site, 0644)

	fakeBin := makeFakeBinary(t, tmp, "scribe-v2", "v2.0.0", "bbbb222")
	sc := makeFakeSystemctl(t, tmp, true, true, "")
	env := []string{"SYSTEMCTL=" + sc.binPath, "USER_CHECK_CMD=[ \"$1\" = scanner ]", "GROUP_CHECK_CMD=[ \"$1\" = scanner ]"}
	if out, err := runCmd(t, repoRoot(t), env, "make", "--no-print-directory", "stage", "DESTDIR="+stage, "BINARY="+fakeBin, "DROPIN="+sitePath); err != nil {
		t.Fatalf("stage failed: %v\n%s", err, out)
	}

	activate := func() (string, error) {
		out, err := runCmd(t, repoRoot(t), env, "make", "--no-print-directory", "activate-service", "STAGE_DIR="+stage, "ROOT="+host)
		assertNoToken(t, "activation output", out)
		return out, err
	}
	refused := func(want string) {
		t.Helper()
		if out, err := activate(); err == nil || !strings.Contains(out, want) {
			t.Fatalf("expected refusal %q, got err=%v out=%s", want, err, out)
		}
		if calls := sc.calls(t); len(calls) != 0 || readNormalized(t, unitPath) != oldUnit {
			t.Fatalf("refusal changed the live service: %v", calls)
		}
	}
	for _, dir := range []string{"srv/checkout", "srv/scribe"} {
		if err := os.MkdirAll(filepath.Join(host, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	refused("--script-dir does not exist")
	if err := os.Mkdir(filepath.Join(host, "srv/scribe/scripts"), 0755); err != nil {
		t.Fatal(err)
	}
	refused("token or credential file does not exist")
	writeTestFile(t, tokenPath, testToken+"\n", 0644)
	refused("accessible to other users")
	if err := os.Chmod(tokenPath, 0600); err != nil {
		t.Fatal(err)
	}

	if out, err := activate(); err != nil {
		t.Fatalf("activate failed: %v\n%s", err, out)
	}
	if readNormalized(t, dropinPath) != site {
		t.Fatal("site drop-in was not installed as written")
	}

	checkToken := func(when string) {
		t.Helper()
		info, err := os.Stat(tokenPath)
		if err != nil || info.Mode().Perm() != 0600 || readNormalized(t, tokenPath) != testToken+"\n" {
			t.Fatalf("token file not preserved after %s: %v", when, err)
		}
		err = filepath.WalkDir(tmp, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || !entry.Type().IsRegular() || path == tokenPath {
				return err
			}
			assertNoToken(t, path, readNormalized(t, path))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	checkToken("activation")

	out, err := runCmd(t, repoRoot(t), env, "make", "--no-print-directory", "rollback-service", "ROOT="+host)
	if err != nil || !strings.Contains(out, "rolled back scribe to (devel) (unknown)") {
		t.Fatalf("rollback failed: %v\n%s", err, out)
	}
	assertNoToken(t, "rollback output", out)
	if readNormalized(t, unitPath) != oldUnit {
		t.Fatal("hand-installed unit was not restored")
	}
	if _, err := os.Stat(dropinPath); !os.IsNotExist(err) {
		t.Fatalf("rollback left the new drop-in in place: %v", err)
	}
	checkToken("rollback")
}

func TestOnlyTheTokenCredentialMustBePrivate(t *testing.T) {
	requireUnixShell(t)
	tmp := t.TempDir()
	host := filepath.Join(tmp, "host")
	seedInstalledV1(t, host, "/usr/local", "")
	certPath := filepath.Join(host, "etc/scribe/cert.pem")
	tokenPath := filepath.Join(host, "etc/scribe/token")
	dropinPath := filepath.Join(host, "etc/systemd/system/scribe.service.d/override.conf")
	validate := func(tokenFile string) (string, error) {
		writeTestFile(t, dropinPath, "[Service]\nLoadCredential=cert:/etc/scribe/cert.pem\nLoadCredential=token:/etc/scribe/token\n"+
			"ExecStart=\nExecStart=/usr/local/bin/scribe serve --listen 192.0.2.10:18081 --token-file "+tokenFile+"\n", 0644)
		return runDeploy(t, nil, "validate", "--root", host, "--check-host")
	}
	writeTestFile(t, tokenPath, testToken+"\n", 0600)
	if out, err := validate("${CREDENTIALS_DIRECTORY}/token"); err == nil || !strings.Contains(out, "does not exist") {
		t.Fatalf("missing certificate credential was accepted: err=%v out=%s", err, out)
	}
	writeTestFile(t, certPath, "public certificate\n", 0644)
	for _, tokenFile := range []string{"${CREDENTIALS_DIRECTORY}/token", "%d/token", "/etc/scribe/token"} {
		writeTestFile(t, tokenPath, testToken+"\n", 0600)
		if out, err := validate(tokenFile); err != nil {
			t.Fatalf("%s: public certificate next to a private token was refused: %v\n%s", tokenFile, err, out)
		}
		writeTestFile(t, tokenPath, testToken+"\n", 0644)
		if out, err := validate(tokenFile); err == nil || !strings.Contains(out, "accessible to other users") || !strings.Contains(out, "etc/scribe/token") {
			t.Fatalf("%s: public token was accepted: err=%v out=%s", tokenFile, err, out)
		}
	}
}

func TestUnclearTokenSourceIsRefused(t *testing.T) {
	requireUnixShell(t)
	host := filepath.Join(t.TempDir(), "host")
	seedInstalledV1(t, host, "/usr/local", "")
	writeTestFile(t, filepath.Join(host, "etc/scribe/token"), testToken+"\n", 0644)
	dropin := filepath.Join(host, "etc/systemd/system/scribe.service.d/override.conf")
	for _, tc := range []struct{ creds, tokenFile, want string }{
		{"LoadCredential=token:/etc/scribe/token", "${SCRIBE_TOKEN_FILE}", "accessible to other users"},
		{"LoadCredential=token:%E/scribe/token", "${CREDENTIALS_DIRECTORY}/token", "absolute path"},
		{"SetCredential=token:inline-value", "${CREDENTIALS_DIRECTORY}/token", "SetCredential"},
	} {
		writeTestFile(t, dropin, "[Service]\n"+tc.creds+"\nExecStart=\nExecStart=/usr/local/bin/scribe serve --listen 192.0.2.10:18081 --token-file "+tc.tokenFile+"\n", 0644)
		out, err := runDeploy(t, nil, "validate", "--root", host, "--check-host")
		if err == nil || !strings.Contains(out, tc.want) || strings.Contains(out, "inline-value") {
			t.Errorf("%s: err=%v out=%s", tc.creds, err, out)
		}
	}
}

func TestInterruptedActivationRollsBackOnce(t *testing.T) {
	requireUnixShell(t)
	// The parent of the health check and of systemctl is the deployment script.
	const signalDuringRestore = "if [ \"$cmd\" = daemon-reload ] && [ \"$(grep -c daemon-reload \"$log\")\" = 2 ]; then kill -TERM $PPID; kill -INT $PPID; fi"
	afterRestart := []string{"daemon-reload", "restart scribe.service", "is-active --quiet scribe.service"}
	for _, tc := range []struct {
		name         string
		signal       syscall.Signal
		health       string
		systemctl    string
		wasEnabled   bool
		closedOutput bool
		wantRestore  []string
	}{
		{name: "hangup", signal: syscall.SIGHUP, health: "kill -HUP $PPID", systemctl: signalDuringRestore, wasEnabled: true, wantRestore: afterRestart},
		{name: "terminate", signal: syscall.SIGTERM, health: "kill -TERM $PPID", wasEnabled: true, wantRestore: afterRestart},
		{name: "ctrl-c also kills the health check", signal: syscall.SIGINT, health: "kill -INT $PPID; kill -INT $$", systemctl: signalDuringRestore, wasEnabled: true, wantRestore: afterRestart},
		{name: "closed terminal", signal: syscall.SIGHUP, health: "kill -HUP $PPID; echo lost", wasEnabled: true, closedOutput: true, wantRestore: afterRestart},
		{name: "during enable", signal: syscall.SIGTERM, systemctl: "if [ \"$cmd\" = enable ]; then printf 1 > \"$enabled_file\"; kill -TERM $PPID; exit 0; fi",
			wantRestore: append([]string{"disable --no-reload scribe.service"}, afterRestart...)},
	} {
		// Debian runs the script with dash, macOS with bash.
		for _, shell := range []string{"sh", "dash"} {
			t.Run(tc.name+"/"+shell, func(t *testing.T) {
				if _, err := exec.LookPath(shell); err != nil {
					t.Skip(err)
				}
				if signal.Ignored(tc.signal) {
					t.Skip("a shell cannot trap a signal that was ignored when it started")
				}
				tmp := t.TempDir()
				host := filepath.Join(tmp, "host")
				_, unitV1 := seedInstalledV1(t, host, "/usr/local", "")
				fakeBin := makeFakeBinary(t, tmp, "scribe-v2", "v2.0.0", "bbbb222")
				sc := makeFakeSystemctl(t, tmp, true, tc.wasEnabled, tc.systemctl)

				cmd := exec.Command(shell, filepath.Join(repoRoot(t), "scripts", "deploy-service.sh"), "activate",
					"--binary", fakeBin, "--root", host, "--health-check", tc.health)
				cmd.Env = append(os.Environ(), "SYSTEMCTL="+sc.binPath)
				var output strings.Builder
				cmd.Stdout, cmd.Stderr = &output, &output
				if tc.closedOutput {
					r, w, err := os.Pipe()
					if err != nil {
						t.Fatal(err)
					}
					r.Close()
					defer w.Close()
					cmd.Stdout, cmd.Stderr = w, w
				}
				err := cmd.Run()
				out := output.String()
				if code := cmd.ProcessState.ExitCode(); code <= 0 {
					t.Fatalf("expected a non-zero exit, got %v\n%s", err, out)
				}
				if !tc.closedOutput && (strings.Count(out, "rolled back to version=v1.0.0 commit=aaaa111") != 1 || !strings.Contains(out, "(interrupted)")) {
					t.Fatalf("expected one interrupted rollback:\n%s", out)
				}
				if got := readVersion(t, filepath.Join(host, "usr/local/bin/scribe")); got != "scribe v1.0.0 (aaaa111)" {
					t.Errorf("old binary was not restored: %s", got)
				}
				if readNormalized(t, filepath.Join(host, "etc/systemd/system/scribe.service")) != unitV1 {
					t.Error("old unit was not restored")
				}
				want := []string{"is-active --quiet scribe.service", "is-enabled --quiet scribe.service", "enable --no-reload scribe.service"}
				if tc.health != "" {
					want = append(want, afterRestart...)
				}
				want = append(want, tc.wantRestore...)
				if got := sc.calls(t); strings.Join(got, "\n") != strings.Join(want, "\n") {
					t.Errorf("systemctl calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
				}
				if !sc.isActive(t) || sc.isEnabled(t) != tc.wasEnabled {
					t.Error("service state was not restored")
				}
			})
		}
	}
}
