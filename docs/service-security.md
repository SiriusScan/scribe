# `scribe serve` access control

`scribe serve` runs whatever script a caller sends against whatever target the
caller names. Treat access to `POST /run` as access to the host's network position.

The shipped unit listens on `127.0.0.1:8080` and needs no token: every local
account on that host can use it. Any other listen address needs a decision:

| Flag | Meaning |
| --- | --- |
| `--token-file PATH` | Every request must carry this bearer token. Read once at startup. |
| `--allow-unauthenticated-remote` | Accept a non-loopback address without a token. Prints a warning. |
| `--allowed-host HOST` | Extra name or IP accepted in the `Host` header, without scheme or port. Repeat up to 32 times. |
| `--script-dir DIR` | Paths in a request may only name files inside `DIR`. |

Without `--token-file` or `--allow-unauthenticated-remote`, a non-loopback address
(including an empty host, `0.0.0.0` and `[::]`) stops startup before the port is
opened. `make stage`, `make validate-service` and `make activate-service` refuse the
same unit earlier, before any live file changes. They accept only `localhost`,
`127.x.x.x` and `[::1]` as loopback, so write one of those.

They also need to read the options, so write `ExecStart` on one line with every option
spelled out, and load the token with `LoadCredential` and a plain absolute path.

## What is checked, in order

Every request passes these checks before it takes a request slot:

| # | Check | Refusal | `X-Scribe-Service-Reason` |
| --- | --- | --- | --- |
| 1 | `Host` names this service: the address the connection arrived on, the host given to `--listen`, an `--allowed-host`, or `localhost` and loopback addresses on a loopback connection. The port is ignored. Defends against DNS rebinding. | 421 | `host_not_allowed` |
| 2 | No sign of another website: `Sec-Fetch-Site` is absent, `same-origin` or `none`; `Origin` is absent or equals `http://` plus the `Host` header. CORS headers are never sent. | 403 | `cross_origin_rejected` |
| 3 | With `--token-file`: exactly one `Authorization: Bearer <token>` header with the right token. | 401 with `WWW-Authenticate` | `unauthorized` |
| 4 | `POST /run` only: `Content-Type: application/json`. | 415 | `unsupported_media_type` |

With `--script-dir`, a path outside the directory in `--script`, `--facts`,
`--facts-jsonl` or `--pingpp-jsonl` is refused with 403 and `path_not_allowed` before
anything is executed. Use a path relative to `DIR`, or an absolute path that starts
with `DIR` as written in the flag. Symlinks that leave `DIR`, and all symlinks with an
absolute target (even one inside `DIR`), are refused. Use relative links.

Limits, deadlines and shutdown use the reasons described in
[engine throughput](engine-throughput.md#http-service-execution-and-shutdown-budget).
A rejected request is answered at once and its connection is closed without waiting for
the body. Refusals are logged as `access_rejected` with the reason and a counter, never with
the token, a header or an address.

## Limits you should know

- **HTTP is clear text.** The token, scripts, targets and results cross the network
  unencrypted, and anyone who can read the traffic can reuse the token. Outside a
  network you trust, keep Scribe on loopback and use an SSH tunnel or a TLS reverse
  proxy (below).
- **A token holder can run any script against any target this host can reach.** There
  is one token, with no roles, per-caller identity or target allowlist. Restrict
  outgoing traffic with the host firewall if you need to.
- **`--script-dir` restricts files, not scripts.** Inline `scripts` in a request are
  still accepted.
- **The token is read at startup.** Changing it needs a restart, and there is no
  period in which both the old and the new token work.
- Host and Origin checks protect browsers' users. A program can send any header it
  likes; only the token stops it.

### SSH tunnel

Leave the service on its loopback default and forward a local port:

```bash
ssh -N -L 8080:127.0.0.1:8080 operator@scribe.example.internal
```

Callers use `http://127.0.0.1:8080/run`. For a service that listens only on its LAN
address, forward to that address instead and start it with `--allowed-host localhost`.

### TLS reverse proxy

Listen on `127.0.0.1` with `--token-file`, and let the proxy terminate TLS and pass on
the `Authorization` header. If the proxy keeps the public `Host` header, add
`--allowed-host scribe.example.internal`; otherwise Scribe answers 421. The token
still matters: to Scribe, everything the proxy forwards is a loopback connection.

## Create the token

Keep it in a root-owned file that only root can read. Run this once:

```bash
sudo install -d -m 0755 /etc/scribe
sudo sh -c 'set -eu; umask 077; test ! -e /etc/scribe/token; openssl rand -hex 32 > /etc/scribe/token'
```

`LoadCredential=token:/etc/scribe/token` makes systemd (247 or later) hand the service
a private copy, so the service account never needs access to `/etc/scribe`. The unit
refers to it as `${CREDENTIALS_DIRECTORY}/token`; see
[deploy/override-lan.conf.example](../deploy/override-lan.conf.example).

Without systemd, the file must be a regular file of at most 4 KiB, not accessible to
"other" users, holding 32 to 512 characters from `A-Z a-z 0-9 - . _ ~ + /` with
optional trailing `=`.

The deployment script checks only that the file exists and is private. It never reads
it, prints it, or copies it into the rollback snapshot. Rollback leaves it in place.

## Rotate the token

Callers with the old token get 401 from the restart until they have the new one, and
the restart cancels runs in progress. Pick a quiet moment.

```bash
sudo sh -c 'set -eu; umask 077; openssl rand -hex 32 > /etc/scribe/token.new; mv -f /etc/scribe/token.new /etc/scribe/token'
sudo systemctl restart scribe.service
```

Then give callers the new token.

## Call the service

Keep the token out of command arguments, where other local users can see it. `curl`
(7.55 or later) reads headers from a file or standard input:

```bash
# ~/.config/scribe/header holds one line: Authorization: Bearer <token>  (mode 0600)
curl --fail-with-body http://192.0.2.10:18081/run \
  -H @"$HOME/.config/scribe/header" \
  -H 'Content-Type: application/json' \
  --data '{"args":["--dialect","sirius","--host","example.internal"],"scripts":[{"id":"check.lua","source":"return {api_version=1,action=function() return {verdict=\"unknown\"} end}"}]}'
```

With `--script-dir /srv/scribe/scripts`, this runs
`/srv/scribe/scripts/http/header.lua`:

```bash
curl --fail-with-body http://192.0.2.10:18081/run \
  -H @"$HOME/.config/scribe/header" \
  -H 'Content-Type: application/json' \
  --data '{"args":["--dialect","sirius","--script","http/header.lua","--host","example.internal"]}'
```

`make smoke-http` tests a running service from its own host. It sends its probe inline.
When `SCRIBE_TOKEN_FILE` is set it also requires 401 for a missing and a wrong token:

```bash
sudo env SCRIBE_URL=http://192.0.2.10:18081/run SCRIBE_TOKEN_FILE=/etc/scribe/token make smoke-http
```

## Upgrade an existing LAN install

For a unit installed by hand at `/etc/systemd/system/scribe.service`, with `User=`,
`Group=`, `WorkingDirectory=` and
`ExecStart=/usr/local/bin/scribe serve --listen <LAN-IP>:18081` in the file itself, no
drop-in and no token. A binary that reports `scribe (devel) (unknown)` is fine.

Activation replaces that unit file with the shipped one. A new drop-in therefore
carries over the account, the working directory and the address, and adds the token.
Callers get the token first: old versions ignore the header, so nothing breaks while
you update them.

Run everything in one `bash` session on the service host, as your normal account, from
a checkout of the new version. You need `sudo`, `make`, `git`, Go 1.24 or later,
`curl`, `openssl` and `python3`. If the service's working directory is itself a
checkout, use a different one here, so that its scripts do not change under the running
service.

### 1. Read the current settings

```bash
SERVICE=scribe.service
SVC_USER=$(systemctl show -p User --value "$SERVICE")
SVC_GROUP=$(systemctl show -p Group --value "$SERVICE")
WORKDIR=$(systemctl show -p WorkingDirectory --value "$SERVICE" | sed 's/^!//')
OLD_ARGV=$(systemctl show -p ExecStart --value "$SERVICE" | sed -n 's/.*argv\[\]=\(.*\) ; ignore_errors=.*/\1/p')
LISTEN=$(printf '%s\n' "$OLD_ARGV" | sed -n 's/.*-listen[= ]\([^ ]*\).*/\1/p')
SCRIPT_DIR=$WORKDIR
printf '%s=[%s]\n' user "$SVC_USER" group "$SVC_GROUP" workdir "$WORKDIR" listen "$LISTEN" argv "$OLD_ARGV"
id -u "$SVC_USER"
sudo test -d "$WORKDIR" && echo 'workdir ok' || echo 'workdir MISSING'
if [ -n "$SVC_GROUP" ]; then getent group "$SVC_GROUP"; fi
systemctl cat "$SERVICE"
```

Check the output before you go on:

- `user`, `workdir` and `listen` must not be empty, and the user and group must not be
  root: the shipped unit does not run as root. An empty group is fine.
- The output must have a line with the user's number and the line `workdir ok`.
- `listen` must be a specific address. For `0.0.0.0` or an empty host, set `LISTEN` to
  the address callers use, such as `LISTEN=192.0.2.10:18081`.
- Paths must not contain spaces.
- If `argv` has flags other than `--listen`, or the unit has other settings you rely on
  (`Environment=`, extra privileges), add them to the drop-in in step 4.

`SCRIPT_DIR=$WORKDIR` keeps relative script paths working as before. Files outside it
will be refused, and the new unit gets a private `/tmp`. If callers name files
elsewhere, move those files first or set `SCRIPT_DIR` to a directory that holds them all.

Then look for symlinks with an absolute target, which will be refused:

```bash
sudo find "$SCRIPT_DIR/" -type l -lname '/*'
```

Expect no output. If it lists links that callers use, replace each one with a relative
link (`ln -sfnr TARGET LINK`) whose target is inside `SCRIPT_DIR`, or with a copy of
the file. You can ignore links that no caller uses.

### 2. Back up and create the token

```bash
sudo install -d -m 0700 /root/scribe-before-token
sudo cp -p /usr/local/bin/scribe /etc/systemd/system/scribe.service /root/scribe-before-token/
sudo install -d -m 0755 /etc/scribe
sudo sh -c 'set -eu; umask 077; test ! -e /etc/scribe/token; openssl rand -hex 32 > /etc/scribe/token'
```

### 3. Update every caller, while the old version runs

Each caller must:

1. send `Authorization: Bearer <token>`;
2. send `Content-Type: application/json` (plain `curl --data` does not: it gets 415);
3. use the IP address from `listen`, or a name you list as `--allowed-host` in step 4
   (anything else gets 421).

Move the token over an encrypted channel, such as `ssh`. This sends one test request
to the running old version; expect `200`:

```bash
auth_header() { sudo sed 's/^/Authorization: Bearer /' /etc/scribe/token; }
BODY='{"args":["--dialect","sirius","--host","127.0.0.1"],"scripts":[{"id":"check.lua","source":"return {api_version=1,action=function() return {verdict=\"unknown\"} end}"}]}'
auth_header | curl -sS -w '\n%{http_code}\n' -H @- -H 'Content-Type: application/json' --data "$BODY" "http://$LISTEN/run"
```

Do not continue until all callers send all three. The old version cannot tell you who
does not.

### 4. Build, write the drop-in, stage and validate

Nothing here touches the running service.

```bash
make build
NEW_VERSION=$(git describe --tags --always)
NEW_COMMIT=$(git rev-parse HEAD)
bin/scribe --version
WORK=$(mktemp -d)
STAGE=$WORK/stage
cat > "$WORK/site.conf" <<EOF
[Service]
DynamicUser=no
User=$SVC_USER
Group=$SVC_GROUP
StateDirectory=
WorkingDirectory=$WORKDIR
ProtectHome=read-only
LoadCredential=token:/etc/scribe/token
ExecStart=
ExecStart=/usr/local/bin/scribe serve --listen $LISTEN --token-file \${CREDENTIALS_DIRECTORY}/token --script-dir $SCRIPT_DIR
EOF
cat "$WORK/site.conf"
```

If callers use names, append ` --allowed-host NAME` for each one to the last line of
`$WORK/site.conf`. `${CREDENTIALS_DIRECTORY}` must appear there literally. Then:

```bash
make stage DESTDIR="$STAGE" DROPIN="$WORK/site.conf" EXPECTED_VERSION="$NEW_VERSION" EXPECTED_COMMIT="$NEW_COMMIT"
make validate-service DESTDIR="$STAGE" EXPECTED_VERSION="$NEW_VERSION" EXPECTED_COMMIT="$NEW_COMMIT"
```

### 5. Activate

The service restarts once here, which cancels runs in progress. Before changing
anything, this checks the account, directories and token file on this host. If the
restart or the smoke test fails, or you press Ctrl-C, it puts the old binary and unit
back and restarts the service.

```bash
sudo make activate-service STAGE_DIR="$STAGE" \
  EXPECTED_VERSION="$NEW_VERSION" EXPECTED_COMMIT="$NEW_COMMIT" \
  HEALTH_CHECK_CMD="env SCRIBE_URL=http://$LISTEN/run SCRIBE_TOKEN_FILE=/etc/scribe/token python3 scripts/smoke-http.py"
```

Expect six smoke-test lines and then `activated scribe ...`. `sudo` needs no special
`PATH` here because Go already ran in step 4. In your own `HEALTH_CHECK_CMD`, use
single quotes inside the value, not double quotes: `make` puts it in double quotes.

If the session is lost during activation, the script normally notices, waits for the
command it is running, and rolls back by itself. Its message is lost with the session,
so log in again, go to the same checkout and check:

```bash
pgrep -af deploy-service.sh
/usr/local/bin/scribe --version
sudo systemctl status --no-pager scribe.service
systemctl cat scribe.service
```

If `pgrep` lists the script, wait until it has ended and check again. Then:

- **New version, `active (running)`, new drop-in:** activation got as far as the restart.
  Repeat step 1, set `BODY` and `auth_header` as in step 3, and do step 6. If a check
  fails, roll back.
- **Old version, `active (running)`, old unit:** it was rolled back or never started.
  There is nothing to undo.
- **Anything else:** run `sudo make rollback-service` before any new activation, because
  a new activation replaces the saved state with the broken one. If the rollback fails,
  use the copies from step 2 as shown in step 7.

To activate again, repeat steps 1, 4 and 5 in the new session. Skip step 2: the token
and the copies already exist.

### 6. Verify

```bash
code() { curl -sS -o /dev/null -w '%{http_code}\n' -H 'Content-Type: application/json' "$@" "http://$LISTEN/run"; }
code --data "$BODY"
auth_header | code -H @- --data "$BODY"
auth_header | code -H @- -H 'Host: wrong.example.internal' --data "$BODY"
auth_header | code -H @- --data '{"args":["--dialect","sirius","--script","/etc/hostname","--host","127.0.0.1"]}'
```

Expect `401`, `200`, `421` and `403`, in that order. Then watch for callers you missed:

```bash
sudo journalctl -u scribe.service --since '10 minutes ago' | grep access_rejected
```

The reason in each line tells you which of the three points in step 3 a caller misses.
Your own checks above and the smoke test appear here too.

### 7. Roll back if needed

```bash
sudo make rollback-service
curl -sS -w '\n%{http_code}\n' -H 'Content-Type: application/json' --data "$BODY" "http://$LISTEN/run"
```

This restores the old binary and unit, removes the new drop-in and restarts once; the
second command then answers `200` without a token. **The service is open to the network
again**, so treat this as temporary. Callers can keep sending the header, and the token
file stays.

`rollback-service` goes back to the state before the *last* activation. After a second
activation, use the copies from step 2 instead:

```bash
sudo install -m 0755 /root/scribe-before-token/scribe /usr/local/bin/scribe.old
sudo mv -f /usr/local/bin/scribe.old /usr/local/bin/scribe
sudo install -m 0644 /root/scribe-before-token/scribe.service /etc/systemd/system/scribe.service
sudo rm -f /etc/systemd/system/scribe.service.d/override.conf
sudo systemctl daemon-reload
sudo systemctl restart scribe.service
```

### Later upgrades

The drop-in stays in place, so leave out `DROPIN`. Check out the new version, then
start in its directory; nothing from an earlier session is needed:

```bash
LISTEN=$(systemctl show -p ExecStart --value scribe.service | sed -n 's/.*argv\[\]=\(.*\) ; ignore_errors=.*/\1/p' | sed -n 's/.*-listen[= ]\([^ ]*\).*/\1/p')
make build
NEW_VERSION=$(git describe --tags --always)
NEW_COMMIT=$(git rev-parse HEAD)
STAGE=$(mktemp -d)/stage
printf '%s=[%s]\n' listen "$LISTEN" version "$NEW_VERSION" commit "$NEW_COMMIT"
bin/scribe --version
```

`listen` must be the address callers use, and the last line must show the same version
and commit as the lines above it. Then:

```bash
make stage DESTDIR="$STAGE" EXPECTED_VERSION="$NEW_VERSION" EXPECTED_COMMIT="$NEW_COMMIT"
make validate-service DESTDIR="$STAGE" EXPECTED_VERSION="$NEW_VERSION" EXPECTED_COMMIT="$NEW_COMMIT"
sudo make activate-service STAGE_DIR="$STAGE" \
  EXPECTED_VERSION="$NEW_VERSION" EXPECTED_COMMIT="$NEW_COMMIT" \
  HEALTH_CHECK_CMD="env SCRIBE_URL=http://$LISTEN/run SCRIBE_TOKEN_FILE=/etc/scribe/token python3 scripts/smoke-http.py"
```

Expect the same output as in step 5. The notes there about a lost session apply here
too, but the copies from step 2 hold the version from before the token.
