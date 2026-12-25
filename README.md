# Sirius Scribe

**An embeddable Go runtime for Lua vulnerability scripts.**

Scribe runs selected scripts against host and service facts supplied by a caller.
Use it as a Go module inside an endpoint agent or scanner, or run the same engine
through the `scribe` CLI. It does not discover hosts, scan port ranges, fingerprint
services, consume job queues, or persist findings.

Version v0.2.0 provides an importable SDK. The native Sirius dialect and experimental
NSE profile have distinct contracts. **Full Nmap NSE compatibility has not been established; native Sirius capabilities
are the development priority.** See the [compatibility contract](docs/compatibility.md).

## Script contributions

Submit community modules to the [SiriusScan community script repository](https://github.com/SiriusScan/sirius-scripts/tree/main/scribe).
Keep runtime fixtures and API demonstrations under `testdata/` and `examples/`.

## Two script dialects

- **`sirius`**: a versioned Lua 5.4 contract with structured findings and explicitly
  registered, in-process Go capabilities. No subprocess is needed to call Go code.
- **`nse`**: an experimental Lua 5.4 compatibility profile for a documented subset
  of NSE rule/action behavior and helper APIs. Unsupported modules fail explicitly.
  This repository contains original fixtures, not Nmap's script corpus.

Both profiles use a pinned pure-Go Lua runtime, isolated state per invocation, and
finite execution budgets. The root package contains the scheduler and transport
types; `runtime/lua54` provides the interpreter implementations without exposing VM
types through the root API. Native Go capabilities remain trusted process code.

## Build and run

Requires Go 1.24 or later.

For the native demonstration, first run `go run ./examples/fixture` from a clone
in another terminal. The sample script recognizes that server's explicit marker;
it is an API demonstration, not a real-world CVE detector.

```sh
go install github.com/SiriusScan/scribe/cmd/scribe@latest

# Execute a native check against a known HTTP endpoint.
scribe --dialect sirius --script examples/scripts/http-header.lua \
  --host 127.0.0.1 --port 8080 --service http

# Execute an original NSE-shaped fixture, with no network discovery.
scribe --dialect nse --script examples/scripts/service-info.nse \
  --host 127.0.0.1 --port 8080 --service http --state open
```

CLI results are JSONL on stdout. Diagnostics go to stderr. Script failures produce
error results and a nonzero exit; a completed script with no findings is only an
execution outcome, not proof that a target has no vulnerabilities.

## Embed in Go

```go
native, err := lua54.NewNative(lua54.Options{
    Functions: map[string]scribe.Function{
        "my.protocol.check": myProtocolCheck, // Go function called in-process
    },
})
if err != nil { return err }

engine, err := scribe.New(scribe.Options{Concurrency: 4}, native)
if err != nil { return err }

return engine.Run(ctx, []scribe.Task{{
    Script: scribe.Script{
        ID: "my-check", Dialect: scribe.Sirius, Source: scriptSource,
    },
    Target: scribe.Target{Host: "example.test", IP: "192.0.2.10", Port: 443, TLS: true},
}}, func(result scribe.Result) error {
    return saveResult(result)
})
```

Imports are `github.com/SiriusScan/scribe` and
`github.com/SiriusScan/scribe/runtime/lua54`. The complete
[embedding example](examples/embed/main.go) registers a Go function and executes
the same public API used by the CLI. Hosts choose their capabilities; the core
does not install HTTP, filesystem, shell, or credential access implicitly.

## Design and adoption

- [Architecture and decisions](docs/architecture.md)
- [Native script API](docs/script-api.md)
- [NSE compatibility and limitations](docs/compatibility.md)
- [Sirius scanner and endpoint-agent integration](docs/integration.md)
- [Delivery roadmap and acceptance gates](docs/roadmap.md)
- [Research with pinned primary sources](docs/research/)
- [Third-party notices](THIRD_PARTY_NOTICES.md)

The architecture follows the importable-module and CLI delivery model seen in
ProjectDiscovery's httpx, naabu, and Nuclei. Scribe does not depend on those scanner
engines. The [research memo](docs/research/go-patterns.md) records the actual API
patterns and their differences.

## Development

```sh
make check
make build
make compat   # measured NSE-fixture report -> compat/report.json
```

Tests use deterministic local services and original scripts. They cover execution,
limits, scheduling, dialect isolation, and the target-bound HTTP capability.
`make compat` measures the original NSE-shaped fixtures in `compat/` with pinned
digests and asserted outputs. Neither establishes compatibility with the 612-script
Sirius NSE catalog or deployment into a running Sirius scanner or endpoint agent.

## License

First-party code, documentation, and original examples are [MIT](LICENSE).
Dependencies retain their own licenses. No Nmap code, scripts, or libraries are
relicensed here; distributing a supported upstream corpus requires reviewing its
actual licenses. See [licensing research](docs/research/nse-runtime.md#mit-licensing-boundary).

Diagnostics are retained in JSONL `output.logs` (up to 64 KiB per invocation);
`output.logs_truncated` marks discarded bytes. Capture includes `print`, `log`,
and the experimental stdnse diagnostic helpers, including on errors and skips.
Diagnostic text never supplies a verdict.

Use `scribe --check --dialect sirius --script script.lua` without a target
to compile and check literal requires and direct module member references.
The same check supports the existing experimental NSE subset. It does not
execute initialization, rules, actions, or network calls. A successful check
does not certify dynamic accesses or runtime behavior; dynamic requires fail.
Reports are JSONL with a nonzero exit on unsupported references or syntax errors.

`scribe --version` prints the module/build version and commit.
`make install` is a CLI-only install: it builds with the current Git revision embedded
and atomically installs the binary into `$(DESTDIR)$(PREFIX)/bin/scribe` (default
`PREFIX=/usr/local`). It never invokes `systemctl` or restarts an active service, so
updating the CLI binary stays separate from service activation decisions.

HTTP mode: run `scribe serve --listen 127.0.0.1:8080`, then send
`POST /run` with `{"args":["--dialect","sirius","--script","examples/scripts/example.lua","--host","example.internal"]}`
(replace the script path with an installed script). Execution arguments share the
CLI's validation, defaults, and local script files. Responses stream the same
JSONL records with `Content-Type: application/x-ndjson`. Validation failures return
400; execution failures remain structured result records under HTTP 200. Always
inspect execution status and verdict, and handle interrupted streams as incomplete.
Other routes return 404 and unsupported methods return 405.

Outgoing HTTPS capability calls verify server certificates by default.
Use `scribe --insecure-tls` to disable HTTP server certificate verification when
scanning hosts with self-signed or private-CA certificates. For HTTP mode, use
`scribe serve --insecure-tls` at startup to apply the setting to every run.
POST `/run` rejects `--insecure-tls` in request arguments.

This is a trusted-caller service: callers choose scripts, server-local script paths and
network targets. On loopback it needs no token. Any other listen address needs
`--token-file` (a bearer token on every request) or the explicit
`--allow-unauthenticated-remote`; without either, startup fails. `--allowed-host` adds
accepted `Host` names and `--script-dir` confines request-supplied file paths. Requests
need `Content-Type: application/json`. HTTP does not encrypt the token: see
[service access control](docs/service-security.md) for the checks, reason codes, token
handling and TLS or SSH options. Request bodies are limited to 128 KiB, with four concurrent requests (excess
requests return 503), and finite HTTP read/write timeouts. Client disconnects and
server termination cancel execution through the existing context path. There is no
queue or persistence. CLI help/version commands are not HTTP execution requests.

## Systemd service packaging and deployment

The checked-in unit [deploy/scribe.service](deploy/scribe.service) uses a portable,
local-only default (`127.0.0.1:8080`, `DynamicUser=yes`, `StateDirectory=scribe`,
`WorkingDirectory=/var/lib/scribe`) with least-privilege restrictions
(`NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ProtectHome=true`,
`UMask=0077`). It requires no preexisting site account or repository checkout.

Build, stage, validate, activate, and rollback are separate steps implemented by
[scripts/deploy-service.sh](scripts/deploy-service.sh):

```sh
# 1. Clean install or upgrade: build as an unprivileged user
make build

# 2. Stage binary and prefix-matched unit under a stage root (never calls systemctl)
make stage DESTDIR=/tmp/scribe-stage PREFIX=/usr/local

# 3. Validate the staged root offline (or omit DESTDIR to check host identity/paths)
make validate-service DESTDIR=/tmp/scribe-stage PREFIX=/usr/local

# 4. Activate on the target host: validates binary/version, unit + drop-ins,
#    identity, and working directory; snapshots the prior release; atomically swaps
#    files; runs one daemon-reload and one restart; verifies version and health;
#    and automatically rolls back on failure, reporting the failed step and version.
sudo make activate-service STAGE_DIR=/tmp/scribe-stage PREFIX=/usr/local
```

- **Custom prefix**: pass `PREFIX=/opt/scribe` to `stage`, `validate-service`,
  `activate-service`, and `rollback-service`. Staging renders `ExecStart` in the unit
  (and any staged `DROPIN`) to `${PREFIX}/bin/scribe` so the binary and unit stay aligned.
- **Composed upgrade**: `sudo env PATH="$PATH" make install-service` runs `build`,
  stages into a temporary directory without calling `systemctl`, and runs
  `activate-service` with `EXPECTED_VERSION`/`EXPECTED_COMMIT` checks and a single
  reload/restart. Optional `HEALTH_CHECK_CMD` (for example `python3 scripts/smoke-http.py`)
  runs after `systemctl is-active` and triggers automatic rollback on failure.
- **Manual rollback**: `sudo make rollback-service` (with the same `PREFIX`, if custom)
  atomically restores the preserved previous binary, unit, and modified drop-in from
  `$(PREFIX)/lib/scribe/rollback`, verifies the restored `--version`, and performs one
  reload/restart.
- **CLI-only binary updates**: `make install` installs only the CLI binary and never
  calls `systemctl`. Use `make activate-service` or `make restart-service` when you
  intend to release to a running service.

## Systemd HTTP deployment

Default service URL: `http://127.0.0.1:8080/run` (POST). The shipped systemd unit
binds loopback by default and needs no token. For a LAN address, start from
[deploy/override-lan.conf.example](deploy/override-lan.conf.example), which adds a
bearer token through systemd `LoadCredential`. Staging, validation and activation
refuse a non-loopback `--listen` without `--token-file` or
`--allow-unauthenticated-remote` before any live file changes.

To move a hand-installed LAN service to this unit without cutting off callers, follow
[Upgrade an existing LAN install](docs/service-security.md#upgrade-an-existing-lan-install).

Site-specific settings (for example, `User=scribe`, `Group=scribe`,
`WorkingDirectory=/var/lib/scribe`, and `--listen 127.0.0.1:18081`)
live in the explicit machine-local drop-in
`/etc/systemd/system/scribe.service.d/override.conf`, modeled in
[deploy/override.conf.example](deploy/override.conf.example).

On initial setup with site-specific settings or on first-time migration from a
static unit without an existing drop-in, adjust the example for your host and
pass the drop-in explicitly to retain the intended listener and service identity:
```sh
make build
make stage DESTDIR=/tmp/scribe-stage DROPIN=deploy/override.conf.example
sudo make activate-service STAGE_DIR=/tmp/scribe-stage \
  HEALTH_CHECK_CMD='env SCRIBE_URL=http://127.0.0.1:18081/run python3 scripts/smoke-http.py'
```
`smoke-http.py` sends its probe inline, so the service needs no access to the checkout.
With `--token-file`, also set `SCRIBE_TOKEN_FILE` to the token file. Subsequent upgrades omit
`DROPIN`; `activate-service` (and `install-service`) preserve the existing
`/etc/systemd/system/scribe.service.d/override.conf` untouched while validating
the effective unit + drop-in contract (binary prefix, non-root identity,
working directory, and filesystem restrictions) before
reloading and restarting once. Scripts must exist on the server; its private
`/tmp` is separate from caller `/tmp`. Use `systemctl status scribe` and
`journalctl -u scribe` for diagnostics.

Example request body (script path relative to the service working directory):
```json
{"args":["--dialect","sirius","--script","examples/scripts/http-header.lua","--host","127.0.0.1","--port","8080"]}
```
The response is newline-delimited JSON, with `schema_version`, script identity
and digest, target, execution `status`, explicit `verdict`, `output`, optional
`error`, and elapsed time. HTTP 400 means request/pre-execution rejection; 503
means capacity exhausted. HTTP 200 only means result streaming started.

Caller pass/fail rule: require a complete stream and the expected number
of records, each with `status == "completed"`. Only explicit `vulnerable` is a
positive detection; only explicit `not_vulnerable` is a negative detection.
`unknown`, errors, skips, empty output, and interrupted streams are inconclusive
and must never become a clean bill of health or a positive detection.

Run `make smoke-http` in a separate shell while the service is running. It starts
local ephemeral HTTP/TCP fixtures, POSTs real Sirius scripts to the installed
service, asserts all three verdicts and the exact `tcp.exchange` banner, then
cleans up. Override `SCRIBE_URL` if needed. Set `SCRIBE_TOKEN_FILE` for a service with a
token; the smoke test then also requires 401 without it. This verifies the HTTP execution
boundary, not external workflow or Sirius scanner/agent integration.

The external acceptance module retains its local `replace` so `make check`
tests this checkout and its CLI offline, including changes before a release.


HTTP callers may supply inline source with `scripts`. Each entry requires a
nonempty `id` and `source`; `--script` is optional when inline scripts are
present. File and inline scripts may be combined (64 total). The existing
128 KiB JSON body cap applies, including JSON escaping; each source also obeys
the same source size limit as files. Inline scripts use the selected dialect,
arguments, validation, digest calculation, and JSONL result contract.
Invalid Lua produces a structured execution error. Require a complete response
and inspect execution status and explicit verdict; HTTP 200 is insufficient.

```sh
curl --fail-with-body http://127.0.0.1:8080/run \
  -H 'Content-Type: application/json' \
  --data '{"args":["--dialect","sirius","--host","example.internal"],"scripts":[{"id":"check.lua","source":"return {api_version=1,action=function() return {verdict=\"unknown\"} end}"}]}'
```

Scanner adapter preparation: --facts endpoints.json and POST /run's facts array
supply multiple known endpoints with service, product and version facts. Every
selected script runs on every endpoint. See [script API](docs/script-api.md)
for the input contract and the exported report.Map version 1 evidence envelope.
This does not establish app-scanner integration acceptance.


### Throughput controls

The SDK and CLI use bounded target lookahead with per-run host controls:
`--host-concurrency 2`, `--host-interval 100ms`, `--host-error-budget 3` and
`--strategy host-spray` (default `script-spray`). `--facts-jsonl FILE` streams
endpoint objects from a bounded server-local regular file. A hint exclusion or
exhausted host budget produces a skipped/unknown JSONL record with a reason;
it does not establish a negative vulnerability result. Lua code-template caching
preserves fresh invocation state, and HTTP reuse is partitioned by logical
hostname, fixed IP, port and TLS. See [engine throughput](docs/engine-throughput.md)
for SDK options, cancellation/streaming behavior and measured before/after results.

Consume `pingpp.scan/v1` JSONL with
`scribe --dialect sirius --script check.lua --pingpp-jsonl scan.jsonl` (see
[ping++ producer compatibility](#ping-producer-compatibility) for revision
status and fixture verification).
The importable `adapter/pingpp.NewReader(r).Next` feeds `RunTargetStream` and
existing selection. Only attempted confirmed-open endpoints are scheduled;
strong/exact endpoint claims supply unambiguous service/product/version facts.
No eligible endpoints means no results, never a clean assessment. Upstream target
errors fail the stream. Input is bounded to 4 MiB/document and 65536 documents.

## Go SDK v0.2.0

Import `github.com/SiriusScan/scribe` for `Options`, `New`, tasks and results.
Register an explicit runtime from `runtime/lua54`; the root package has no CLI
flags, logging side effects or interpreter types. `Engine.Run` accepts tasks and a
serial callback; `Batch` collects results in completion order; `Stream` consumes
endpoint facts with bounded lookahead and smart selection. `RunSelected` handles
a known endpoint slice. Existing entry points remain supported.

See [executable godoc examples](sdk_example_test.go) for a single invocation,
ping++ JSONL batch input, and selection with skip reasons. `adapter/pingpp`
preserves supplied endpoint claims; it does no fingerprinting. Producers own
blocking input interruption. Pass a context to every run; inspect both the
returned error and every record's status/verdict. Unsupported calls and selection
skips remain unknown. A callback failure can prevent terminal delivery.

The public extension contracts are `Runtime` and `Function`; capabilities and
adapters remain opt-in packages. Selection metadata is private implementation.
The local [integration test](sdk_integration_test.go) feeds a pinned JSONL fixture
through selection and parallel HTTP execution and checks unsupported coverage.
This is SDK fixture evidence, not full Sirius scanner/agent acceptance.

Declarative selection metadata may use a `match` block, for example:
`-- scribe: {"match":{"products":["Acme"],"services":["http"],"min_version":"1.2.0","max_version":"2.0.0"}}`.
Fields combine with AND; string arrays use case-insensitive OR. `any_of` and
`all_of` contain nested match blocks (at most eight levels). Inclusive version
bounds require semantic versions; missing or invalid target versions cannot match.
`banner_regex` uses Go regular expressions against caller-supplied `Target.Banner`.
Ports are advisory. Missing or mismatched required facts yield skipped/unknown.
A clean verdict with a match block requires a matching product declaration;
service, port and banner alone cannot establish product identity. Direct engine
runs enforce the same gate. Legacy metadata keeps its previous behavior.

Planner identification facts include target `cpe` (an array of exact identifiers)
and `confidence` (0–1; zero means unspecified). Match metadata accepts the same
fields: CPE alternatives use OR, and confidence is a minimum threshold. These
constraints combine with existing fields using AND. Low confidence skips include
a threshold reason; exhaustive execution still preserves the clean-verdict gate.

Selected runs with `on_unknown:"probe"` can collect a passive TCP banner, then
HTTP HEAD response headers, or TLS handshake facts when the target has TLS set.
Results include `cert_subject`, `alpn`, and `tls_version`. Certificate collection
does not validate trust. Probes offer HTTP/1.1 ALPN, have a 250 ms endpoint budget
and an 8 KiB response input bound. Successful HTTP identification uses confidence
0.8. Probe failures are cached, as are successes, within each run up to MaxHosts.
Caller product/version facts are preserved. CPEs remain caller supplied.

Direct SDK Run enables this same bounded cache with `Options{PlannerProbes:true}`;
the default performs no probes. UDP, automatic TLS detection, certificate trust
assessment, HTTP/2, redirects, and CPE inference remain unsupported. These checks
provide build/runtime evidence, not scanner or external workflow integration acceptance.

Planner probes use a 250 ms endpoint budget, an 8 KiB response header/banner limit, TLS detection on common HTTPS ports and a handshake attempt on silent TCP endpoints. Certificate subjects, TLS version and ALPN are observations without certificate trust validation. HTTP HEAD redirects allow at most three requests on the same host and port. Pinned nginx, Apache and OpenSSH fingerprints infer CPE hints; these are not vulnerability verdicts. CLI JSONL and POST /run expose facts and confidence under `target`, and planner skip reasons under `output.skip_reason`. Missing verdicts remain unknown. UDP and arbitrary product inference remain unsupported.

### Runnable Go SDK quickstart

Import `github.com/SiriusScan/scribe` and `github.com/SiriusScan/scribe/runtime/lua54`.
Construct a native runtime with `lua54.NewNative(lua54.Options{})`, then pass it
to `scribe.New(scribe.Options{Concurrency: 2}, runtime)`. Handle both errors.
Each task supplies a script with explicit `Dialect: scribe.Sirius` and target facts.

The executable godoc examples in [sdk_example_test.go](sdk_example_test.go) show:

- `Engine.Run(ctx, tasks, sink)` delivers each result to a caller-owned callback.
- `Engine.Batch(ctx, tasks)` collects a finite task batch.
- `Engine.Stream(ctx, index, nextTarget, sink)` applies selection to a bounded target stream.

Run all three with `go test -v -run '^ExampleEngine_' .`. The Stream example
builds an immutable `NewIndex` and demonstrates a service exclusion. Use declarative
`-- scribe: {"match":{"services":["http"]}}` metadata for new scripts.
See [examples/external](examples/external) for a runnable separate-module consumer.
Always check execution status and explicit verdict separately: completed unknown,
skips, errors and missing records are inconclusive. Caller facts take precedence
when optional planner probes fill missing identification.

SNMP planner identification is disabled by default. SDK callers may set
`Options.SNMPCommunity`; CLI and HTTP callers may pass `--snmp-community VALUE`.
The policy uses exactly one supplied v2c community (maximum 255 bytes), with no
credential guessing. It applies to planner probes on UDP port 161 or supplied
`snmp` service endpoints and identifies only the service, never product or verdict.
Communities are credentials; use trusted callers and avoid retaining request args.
See package godoc for API versioning and CHANGELOG.md for release history.

v0.6.0 planning and limits: `--plan` emits skipped/unknown JSONL records for
all script/target pairs. `output.skip_reason` reports exclusions or `plan: would
run`; dynamic Lua rules are not evaluated and no probes or actions execute.
Library callers set `Options.Plan` with the existing Run/Batch/Stream methods.
`--timeout` (default 5s) bounds each invocation; library callers can set
`Options.ScriptTimeout` to tighten runtime deadlines. `--concurrency` (default 4,
maximum 256) bounds active scripts. `--global-interval 100ms` spaces starts across
hosts within each run (`Options.GlobalInterval`); these limits are per run, not
shared across independent Engine calls or HTTP requests. POST /run accepts these
same flags in its args array. Planning records never establish a verdict.

Pinned fingerprint rules additionally recognize IIS, lighttpd, Tomcat, Jetty,
Postfix, Exim, vsftpd, ProFTPD, MySQL/MariaDB version banners, Redis INFO version
lines and Dropbear SSH banners. These produce identification/CPE hints only.
Passive probes do not actively request database or Redis identification; callers
can use package fingerprint on protocol payloads they already collected.

### Result summaries for library consumers

Import `github.com/SiriusScan/scribe`. After collecting SDK results, use
`unique := scribe.Deduplicate(results)` and
`summary := scribe.Summarize(unique)`. The executable godoc example
`ExampleSummarize` demonstrates this API. Deduplication compares full evidence
except elapsed time; conflicting results remain separate. Memory scales with
the supplied result slice. Streaming consumers can call `Summary.Add` without
retaining execution records.

CLI `--summary` appends a schema-version-1 record with `type: "summary"`,
`total`, `by_status`, `by_verdict`, and `by_skip_reason`. Pass the same flag
in POST /run args. Counts include every delivered record (no implicit dedupe).
Only completed explicit verdicts count as vulnerable or not_vulnerable.
A summary describes delivered evidence; it does not prove stream completeness.
Service shutdown cancels execution and allows up to five seconds for handlers
to drain terminal records before closing connections.

Module inventory: `scribe --dialect sirius --script path/to/check.lua --list-modules`
prints one JSONL object per script with `script`, `dialect`, `match`, and
`warnings`. It validates metadata without executing scripts or probing targets.
Invalid metadata fails the invocation; missing match blocks produce lint warnings.

### Embedding checklist

Use the runnable [embed example](examples/embed) for callback handling and
per-run admission limits. GlobalInterval and HostInterval pace task starts, not
network requests inside a script. ModuleConcurrency limits active invocations by
exact dialect and script ID; separate Run calls have independent limits.
Keep the result sink open through cooperative cancellation and verify complete
terminal records before assessing a batch. Job envelopes must supply exact
capability grants; missing grants deny calls.

The pinned `testdata/sirius/http-security-headers.lua` checks CSP and nosniff
configuration on successful HTTP responses. It is an original configuration
fixture, not a CVE detector; non-200 responses remain unknown. Its declared
fixture product must be replaced with an appropriate reviewed deployment policy
before operational use.

Since v1.56.0, `--pingpp-jsonl` also preserves upstream `cpe` hints from accepted
strong/exact endpoint product claims. Hints are sorted and deduplicated, and
product or version conflicts suppress them. Existing CPE planner constraints can
select these enumeration facts; CPEs never establish a vulnerability verdict.

tcp.exchange(payload, byte_count) optionally reads exactly 1–65536 bytes across
fragmented TCP/TLS records. The second argument is a Lua integer. Omitting it
retains single-chunk reads. The existing five-second/context deadline covers the
whole exchange; premature EOF fails without returning partial successful data.
This supports fixed-length protocol replies without treating socket read
boundaries as message boundaries.


v1.58.0 adds delimiter-framed tcp.exchange replies: a string second argument
reads through that delimiter (1..256 bytes), inclusive, within the existing 64 KiB
reply ceiling and five-second deadline. Missing delimiters and premature EOF are
errors without partial successful output. Connection setup and verified TLS use
the existing path. Multi-exchange sessions remain follow-up work; Phase 3 stays
paused. Controlled loopback evidence is separate from live consumer acceptance.

For a line-framed reply, use `sirius.call("tcp.exchange", "PING\r\n", "\r\n")`.
The returned `data` includes the delimiter. This performs one exchange on one
connection; it does not create a persistent session.

TCP sessions (v1.59.0): `sirius.call("tcp.exchange", {{"", "\r\n"},
{"PING\r\n", "\r\n"}})` reads a greeting then sends a command on the same
connection. The result contains `replies`, in order, with each exchange's `data`
and `eof`; TLS metadata remains at the top level. Sessions accept 1..16 exchanges,
each using the existing optional byte-count/delimiter selector and 64 KiB bounds.
All steps share one five-second deadline and verified TLS setup. Any failed step
returns an execution error without partial successful output. Missing verdicts
remain unknown.


v1.60.0 adds original pinned Cherokee HTTP Server identity and CPE hints through
the shared fingerprint/planner mapper. Boundary tests reject misleading prefixes
and malformed versions; versionless identity retains an unknown version. Shared
selection tests preserve caller authority and conservative clean gates. No
throughput claim; live consumer persistence remains separate. Phase 3 stays paused.

v1.61.0 uses one invocation-owned 4 KiB read buffer per TCP/verified TLS
connection. Delimiter reads retain subsequent frames for later exact-length,
delimiter or default reads. Existing reply limits, session validation, deadline
and all-or-error results remain intact. A deterministic coalesced-frame regression
checks ordered mixed framing and one underlying read for a 3 KiB reply sequence.
This removes per-byte socket reads; no end-to-end throughput claim is made.
Local transport evidence is separate from live consumer persistence. Phase 3 stays paused.

Module scheduling: CLI and POST /run args accept `--module-concurrency N`
and `--module-interval 100ms`. Limits apply per exact dialect/script ID within
a run alongside global and host limits. Zero uses global concurrency or disables
module pacing respectively. For example, `--concurrency 8 --module-concurrency 2
--module-interval 100ms` limits each module while allowing other modules to run.


## v1.65.0 — write-only session commands

v1.65.0 adds write-only tcp.exchange steps: integer read selector 0 sends the
payload and returns empty data with eof=false without reading. This supports
commands without replies within existing bounded TCP/verified TLS sessions.
Write failures still discard session output; all steps validate before dialing.
Existing deadlines, grants and reply limits apply. Phase 3 stays paused; local
transport evidence is separate from live consumer persistence acceptance.

For example, `sirius.call("tcp.exchange", {{"PING", 0}, {"", 4}})` sends
PING without waiting, then reads exactly four bytes on the same connection.


v1.66.0 adds bounded read-to-EOF tcp.exchange replies with integer selector -1.
Use `sirius.call("tcp.exchange", "REQUEST\r\n", -1)` for close-delimited
responses. Empty EOF succeeds with eof=true; replies above 64 KiB and transport
errors fail without partial output. The existing verified TLS/session path and
shared five-second deadline apply. Local socket evidence is separate from live
consumer persistence acceptance. Phase 3 stays paused.


v1.67.0 adds `udp.exchange` through the existing native capability registry and
CLI/POST runner: `sirius.call("udp.exchange", "REQUEST")` sends one datagram and
returns `{data=...}` from the connected explicit UDP endpoint. Payload and reply
are bounded to 65507 bytes, with one five-second deadline tightened by context.
Empty datagrams are valid; transport errors produce no successful output.
Scripts must validate protocol correlation and explicitly decide verdicts. SDK
users opt in with capability/udpcap.Function and exact udp.exchange grants.
This closes the native UDP transport gap; it adds no discovery or retries.
Local socket evidence is separate from live consumer persistence acceptance.
Phase 3 stays paused.


v1.68.0 adds bounded UDP sessions: `sirius.call("udp.exchange", {"FIRST", "SECOND"})`
sends 1..16 string datagrams sequentially on one connected endpoint and returns
an ordered array of `{data=...}` replies. The source port remains stable. All
payloads validate before dialing; one five-second context-bounded deadline covers
the entire session. Any failed exchange discards all results. Single-string calls
retain their existing result shape. Scripts remain responsible for correlation;
no retries or discovery are added. Local socket evidence is separate from live
consumer persistence acceptance. Phase 3 stays paused.


v1.69.0 rejects duplicate endpoint subjects within a pingpp.scan/v1 document
before returning any targets, including conflicting states and equivalent IPv6
spellings. Distinct ports and transports remain independent; separate documents
remain independent. This prevents duplicate script scheduling from ambiguous
enumeration input. No throughput claim; live consumer persistence remains
separate and Phase 3 stays paused.


v1.70.0 adds an optional integer reply ceiling to `udp.exchange` (1..65507):
`sirius.call("udp.exchange", "REQUEST", 512)`. The same ceiling applies to every
reply in a session. Oversized datagrams fail without partial output; a one-byte
sentinel detects truncation. Defaults, exact grants, source-port stability and the
shared context-bounded five-second deadline remain intact. This extends bounded
raw protocol execution without discovery or retries. Local socket evidence is
separate from live consumer persistence acceptance. Phase 3 stays paused.

## Binary TCP and UDP exchanges

Pass `{encoding = "hex"}` as the last argument to exchange binary data. The option
table accepts only the `encoding` key with the string value `"hex"`. Supply hex as
an even number of ASCII digits in upper or lower case, with no spaces or `0x`
prefix. Replies use lowercase hex in `data_hex`. Calls without the option
continue to use the text API.

```lua
local opts = {encoding = "hex"}
local tcp = sirius.call("tcp.exchange", "0080FF", 3, opts)
local session = sirius.call("tcp.exchange", {{"0080FF", 0}, {"", "0D0A"}}, opts)
local udp = sirius.call("udp.exchange", "0080FF", nil, opts)
local batch = sirius.call("udp.exchange", {"0080FF", ""}, 512, opts)
```

For a single TCP exchange, pass a payload and framing selector before the options.
Use `nil` for one read, `-1` to read until EOF, `0` to write without reading,
or a positive integer for an exact byte count. A hex string selector reads
through the decoded delimiter, including it in the reply. The delimiter must
decode to 1–256 bytes. In a session of 1–16 steps, each step can omit its framing
selector. An empty TCP payload sends no bytes. Single exchanges return
`{data_hex = string, eof = boolean}`. Sessions return the same fields in each
entry of `replies`. When the target uses verified TLS, both forms include
top-level `tls` metadata.

For UDP, pass one hex payload or an array of 1–16 payloads, then a reply ceiling
of 1–65,507 bytes or `nil` for the default. A single exchange returns
`{data_hex = string}`. A batch returns an ordered array of those replies. An
empty hex payload sends an empty datagram, and an empty reply has `data_hex = ""`.

TCP payloads and replies are limited to 65,536 decoded bytes per step, and UDP
payloads and replies are limited to 65,507 decoded bytes per datagram. Each call
also has a 448 KiB decoded outbound budget, including TCP delimiters, and a
448 KiB decoded reply budget. Scribe validates the full plan and the sum of
explicit TCP exact reads or UDP reply ceilings before dialing. Each read is
bounded by the remaining reply budget. A timeout, cancellation, framing failure,
or overflow fails the entire call. TCP default framing reads one chunk. Use
explicit framing when a reply spans multiple reads.



v1.71.0 requires each selection metadata declaration to contain exactly one JSON
value; trailing objects, values and malformed text fail index construction.
Index construction scans source lines incrementally instead of allocating a full
line slice. Behavioral fixtures retain product selection for large sources and
LF/CRLF/unterminated final lines. No public API change or throughput claim.
Live consumer persistence remains separate; Phase 3 stays paused.



v1.72.0 makes planner probe eligibility respect observed contradictions before
requesting missing facts. Required branches and impossible alternatives suppress
unnecessary probes; viable alternatives and improvable confidence retain them.
Probes never replace caller facts or establish clean verdicts. Behavioral tests
cover nested branches and missing product evidence. No public API change or
measured throughput claim. Live consumer persistence remains separate; Phase 3
stays paused.


v1.73.0 canonicalizes pingpp.scan/v1 endpoint claim subjects before indexing,
so equivalent IPv6 spellings combine accepted identity evidence. Exact port and
transport isolation, confidence filtering and conservative conflict handling remain
intact. Host-wide and malformed subjects supply no identity. No public API change
or throughput claim; live consumer persistence remains separate. Phase 3 paused.


v1.74.0 reuses prepared selection metadata for repeated direct Engine.Run scripts
within each run, keyed by source SHA-256 and bounded by Window entries. Excess
unique sources retain ordinary validation and execution. Endpoint matching and
clean gates remain invocation-specific; invalid metadata retains execution errors.
This extends selected-run metadata reuse to direct SDK batches. No public API
change or measured throughput claim. Live consumer persistence remains separate;
Phase 3 stays paused.


v1.75.0 makes direct SDK batch identification probes demand-driven through the
existing matcher. Satisfied facts and observed contradictions avoid network I/O;
missing eligible identity facts retain bounded cached probes. Scripts without
match declarations retain explicit PlannerProbes behavior. Conservative clean
gates and per-run cache ownership remain intact. No throughput claim or public
API change. Live consumer persistence remains separate; Phase 3 stays paused.

v1.76.0 avoids redundant full-source snapshots while preparing metadata for direct
SDK execution. Public indexes and selections retain owned source snapshots;
endpoint selection and conservative verdict gates remain unchanged. This removes
an allocation path, with no measured throughput claim.

v1.77.0 exposes field-specific planner skip diagnostics for service, transport,
version, banner and CPE constraints through the shared nested matcher. Missing
facts remain distinct from observed mismatches; mixed alternative failures retain
the general reason. Selection and false-clean gates remain conservative. No public
API change or throughput claim. Live consumer persistence remains separate;
Phase 3 stays paused.

Planner banner probes assemble fragmented first lines on TCP and TLS within the
existing 50 ms banner window, 250 ms endpoint budget and 8 KiB response ceiling.
This supports split protocol greetings without adding retries or discovery.
Fingerprint observations remain separate from vulnerability verdicts.


v1.79.0 keys per-run planner probe observations by structured endpoint and service
hint. A cached unsupported UDP probe no longer suppresses later DNS/NTP/SNMP
eligibility on the same endpoint with a different supplied service. Failures remain
cached per key and cache capacity stays bounded. Caller facts and conservative
verdict gates remain authoritative. No public API change or throughput claim;
live consumer persistence remains separate and Phase 3 stays paused.


v1.80.0 gates merged planner probe confidence and CPE hints on agreement with
both caller product and version. Conflicting versions retain caller identity and
transport/banner observations without importing incompatible identity evidence.
Unrecognized banners no longer establish product confidence. Regression tests
cover agreeing, absent and conflicting versions/products and caller evidence
authority. No public API change or throughput claim; live consumer persistence
remains separate and Phase 3 stays paused.


v1.81.0 moves direct SDK batch declarative exclusions ahead of scheduler host
admission, reusing prepared metadata and the existing skip-record path. Excluded
endpoints no longer exhaust MaxHosts or occupy pending worker capacity. Probes
still precede final matching; exhaustive execution retains host bounds and clean
gates. Regression coverage runs twenty endpoints with one host slot, requiring
complete skipped/unknown records and the one eligible action. No public API
change or measured throughput claim. Live consumer persistence remains separate;
Phase 3 stays paused.


v1.82.0 removes pending-window shifts when dispatch selects the queue head.
Consumed references are cleared before advancing the slice; non-head dispatch
retains stable ordering and host-spray fairness. A 4096-action regression pins
ordered completed/unknown output alongside existing cancellation completeness
coverage. This reduces queue movement; no measured throughput claim is made.
Live consumer persistence remains separate; Phase 3 stays paused.


v1.83.0 adds optional min_version_exclusive/max_version_exclusive match flags.
They require their corresponding semantic-version bounds; empty ranges fail
metadata validation. Existing bounds remain inclusive by default. Exclusive
boundaries share nested selection, probe eligibility and version skip diagnostics;
missing versions never establish clean identification. No throughput claim.
Live consumer persistence remains separate; Phase 3 stays paused.

For a fixed release boundary, use for example
`"match":{"products":["widget"],"max_version":"2.0.0","max_version_exclusive":true}`
in the existing script metadata declaration. Version 2.0.0 is excluded; earlier
semantic versions match. `min_version_exclusive` works analogously. Each flag
requires its corresponding bound. Omitted flags preserve inclusive matching.

The native `http.head` capability accepts an origin-form path, for example
`sirius.call("http.head", "/status")`, and returns the same status/header shape
as `http.get` with an empty body. Redirects are not followed. SDK users register
`Client.HeadFunction` under the exact `http.head` grant.

For a single library call from ping++ JSONL into the planner, use
`pingpp.Run(ctx, engine, index, input, sink)`. It reuses the bounded reader and
`Engine.RunTargetStream`; register Lua runtimes/capabilities on the engine as
usual. The caller owns interruption of blocking input. Require a nil returned
error and complete terminal records before assessing explicit verdicts: results
from earlier documents can precede a later input or sink failure.


v1.94.0 rejects empty script indexes before requesting streaming targets. This
prevents an invalid plan from blocking on caller-owned ping++ input or triggering
producer I/O. Shared planner tests cover streaming and draining paths; the
pingpp.Run regression requires zero reads and zero result callbacks. Existing
nonempty selection, cancellation and verdict semantics remain authoritative.
No public API change or throughput claim. Live consumer persistence remains
separate; Phase 3 stays paused.

HTTP scripts may supply explicit request headers with either capability:
`sirius.call("http.get", "/status", {["X-Probe"] = "marker"})` (also
`http.head`). Headers are invocation-local string values, limited to 64 entries
and 8 KiB combined names/values. Invalid names, control characters, duplicate
case-insensitive names and authority/framing/proxy headers fail before network
I/O. The existing fixed endpoint, verified TLS, response limits and redirect
policy apply. Responses remain evidence; scripts must explicitly decide verdicts.


v1.96.0 bounds pingpp.scan/v1 document admission to 65,536 endpoints and
262,144 claims before indexing or target conversion, including direct SDK calls.
Oversized documents fail atomically with zero targets; JSONL byte limits remain
in force. Behavioral tests cover both SDK ceilings. No public API change or
throughput claim. Live consumer persistence remains separate; Phase 3 stays paused.


v1.97.0 adds native http.post for body-dependent HTTP probes through the shared
HTTP client and CLI/POST runner. Use
`sirius.call("http.post", "/probe", "marker=value", {["Content-Type"]="application/x-www-form-urlencoded"})`.
The string request body is limited to 1 MiB; optional headers follow GET/HEAD
policy. Endpoint confinement, verified TLS, redirects-as-evidence and response
limits share the existing path. SDK callers register Client.PostFunction with
the exact http.post grant. The additive method preserves existing signatures;
the API fixture was reviewed and updated. Behavioral loopback and real Lua CLI
tests require response evidence, including non-2xx responses. Missing verdicts
remain unknown. No throughput claim; live consumer persistence remains separate.
Phase 3 stays paused.

v1.99.0 adds native `http.put` with the same path, body and optional header
arguments as `http.post`. SDK users register `Client.PutFunction` with exact
`http.put` grants. Requests and responses retain the shared finite HTTP limits.

Planner skip diagnostics distinguish patched releases selected by
`exclude_versions` ("declarative match: version explicitly excluded") from
ordinary version-range mismatches. Nested alternatives preserve a specific
reason only when their failures agree. Missing version facts remain inconclusive.

v1.106.0 adds native `http.patch` for partial-update probes:
`sirius.call("http.patch", "/resource", '{"enabled":true}', {["Content-Type"]="application/merge-patch+json"})`.
SDK callers register `Client.PatchFunction` and grant exact `http.patch`.
The shared POST/PUT path bounds bodies to 1 MiB, confines the endpoint, verifies
TLS and returns non-2xx responses as evidence. Scripts decide explicit verdicts.


## v1.107.0 — conservative Tomcat planner identity

Tomcat and Apache Tomcat HTTP Server identities now require exact product
boundaries and numeric version components. Misleading prefixes and malformed
versions provide no product or CPE evidence and retain missing-product skips.
Versionless identity remains supported. Behavioral fixtures cover accepted and
rejected headers through the shared fingerprint and planner paths. No public API
change or throughput claim. Local service smoke is separate from live consumer
persistence acceptance. Phase 3 stays paused.


## v1.108.0 — bounded planner match trees

Declarative match validation now enforces a shared 256-node budget across
all nested all_of and any_of branches, in addition to existing depth and
per-node width limits. Oversized trees fail preparation rather than expanding
planner work. Boundary fixtures preserve product identification and missing-product
false-clean guards. No public API change or throughput claim. Live consumer
persistence remains separate; Phase 3 stays paused.

### ping++ producer compatibility

Checked-in inert JSONL fixtures are the portable way to verify the
`pingpp.scan/v1` decoder without an external scanner or sibling checkout. The
default Go CI matrix runs the fixture conformance suite and opt-in validation
checks on every OS and Go version:

```sh
go test -race -v ./adapter/pingpp ./internal/pingpprepo -run '^Test(Reader|FixtureConformance|RealEmitter|Validate)$'
```

The committed inert fixtures under `adapter/pingpp/testdata/` all use RFC 5737
documentation addresses (`192.0.2.1`) with no live scan execution:

- [`adapter/pingpp/testdata/scan.jsonl`](adapter/pingpp/testdata/scan.jsonl):
  hand-authored fixture modeled on the `pingpp.scan/v1` schema reference from
  `SiriusScan/pingpp` PR #1 (`ff4085905039cbbc759a0a75fab897b49316ef1a`),
  covering confirmed-open vs `responsive` filtering and TLS/HTTP/nginx claims.
- [`adapter/pingpp/testdata/prototype-emitter.jsonl`](adapter/pingpp/testdata/prototype-emitter.jsonl):
  hand-constructed fixture matching the exact JSON document emitted by
  `SiriusScan/pingpp` `cmd/pingpp-scan/main.go` at
  `24ac3f261cfeee2576b95b82e81231671a730885` (one `open` and one `unknown` TCP
  endpoint, no identity claims).
- [`adapter/pingpp/testdata/truncated.jsonl`](adapter/pingpp/testdata/truncated.jsonl):
  hand-authored stream with one valid `pingpp.scan/v1` document followed by a
  truncated trailing JSON line, verifying that prior targets do not imply clean
  EOF.

| ping++ source snapshot | Parser compatibility (`pingpp.scan/v1`) | Prototype availability (`cmd/pingpp-scan`) | Release support (Sirius engine) |
| --- | --- | --- | --- |
| [Sirius engine pin](https://github.com/SiriusScan/pingpp/tree/9508a16c40a49746feb7cab4b8c1c358246169b0) (`9508a16c...`) | Not applicable (no emitter) | Absent (`cmd/pingpp-scan` missing) | Unsupported |
| [Default branch `master`](https://github.com/SiriusScan/pingpp/tree/a6e4289ccaf46421257f418d3f4a8b30c76d863b) (`a6e4289c...`) | Not applicable (no emitter) | Absent (`cmd/pingpp-scan` missing) | Unsupported |
| [PR #1 head](https://github.com/SiriusScan/pingpp/tree/ff4085905039cbbc759a0a75fab897b49316ef1a/cmd) (`ff408590...`) | Schema reference (`cmd/pingpp scan --format jsonl` emits `pingpp.scan/v1` by source inspection; real producer output unverified) | Absent (`cmd/pingpp` only; no `cmd/pingpp-scan`) | Unsupported (unmerged PR) |
| [Prototype emitter branch `scribe-v1.2.0-emitter`](https://github.com/SiriusScan/pingpp/tree/24ac3f261cfeee2576b95b82e81231671a730885/cmd/pingpp-scan) (`24ac3f26...`) | Supported (emits `pingpp.scan/v1` TCP observations) | Available on separate prototype branch | Unsupported (unreleased prototype) |

Scribe supports the `pingpp.scan/v1` wire format. Native integration with the
Sirius engine is not verified or advertised until a tested Sirius release
carries a compatible producer.

To opt into the external producer checks against a local checkout of
`SiriusScan/pingpp` at `24ac3f261cfeee2576b95b82e81231671a730885`, set
`PINGPP_REPO` to its path and run:

```sh
PINGPP_REPO=/abs/path/to/pingpp go test -count=1 -v ./adapter/pingpp -run '^TestRealEmitter$'
PINGPP_REPO=/abs/path/to/pingpp go test -count=1 -v ./cmd/scribe -run '^TestRealEmitterExecution$'
```

When `PINGPP_REPO` is unset, both tests skip with an explicit reason. When
`PINGPP_REPO` is set to a missing path, non-Git directory, wrong revision,
modified `cmd/pingpp-scan` working tree, or a checkout lacking
`cmd/pingpp-scan/main.go`, the tests fail with an actionable diagnostic.

With the prototype `cmd/pingpp-scan` binary built from revision
`24ac3f261cfeee2576b95b82e81231671a730885`, you can pipe its output directly
into Scribe without an intermediate file:

```sh
set -o pipefail
pingpp-scan 127.0.0.1:8080 | scribe --dialect sirius --script check.lua --pingpp-jsonl -
```

The CLI owns stdin; POST /run rejects this form. Input uses the existing bounded
pingpp.scan/v1 reader and planner. Require both producer and Scribe success and
complete JSONL output: a late input failure can follow earlier results. Only
completed explicit verdicts establish an assessment. The producer must close its
pipe; input reads are caller-owned and are not interrupted by engine cancellation.

Exact affected releases can use `"versions":["1.2.3","2.0.1"]` in a match block
(up to 64 semantic versions). Alternatives use semantic equality and intersect
with version bounds and exclusions. Missing versions remain inconclusive.

Use --window to bound pending plus active engine tasks in CLI and POST /run
requests (1..65536; 0 selects 256). Smaller windows reduce scheduling lookahead;
a window below --concurrency also limits usable workers. Result callbacks retain
their existing serialized backpressure behavior.

Planner UDP identification supports a single unicast SSDP root-device search on
port 1900 or caller-supplied `ssdp` service endpoints. Complete matching responses
supply service evidence only, within the existing 250 ms and 8 KiB bounds.
It does not perform multicast discovery or fetch advertised locations.

Match blocks may use `"required_ports":[443,8443]` to require an endpoint port
(maximum 64 nonzero ports). This combines with other fields and nested branches;
`ports` remains advisory. A required port supplies no product identification.

### HTTP service execution and shutdown budget

`scribe serve` accepts operator-owned budget flags with finite defaults:
`--max-requests` (default `4`), `--max-invocations` (default `8`, shared across
all concurrent `POST /run` handlers), `--request-timeout` (default `1m`,
parenting preparation and execution), `--shutdown-timeout` (default `5s`),
`--max-cpu` (default `10000000`), and `--max-memory` (default `32 MiB`, Lua VM
accounting per invocation, not process RSS). Requests may tighten these limits;
explicit requests above service ceilings fail with HTTP 400 before preparation.
Stable service reasons are published via `X-Scribe-Service-Reason`
(`service_busy`, `service_policy_exceeded`, `request_deadline_exceeded`,
`service_shutting_down`, `client_cancelled`) as a response header before
streaming or a trailer after streaming starts, while preserving JSONL schema v1
terminal records. Standalone CLI and Go SDK limits remain per-run. See
[engine throughput](docs/engine-throughput.md#http-service-execution-and-shutdown-budget)
for ownership boundaries, counter logging, and conservative deployment sizing.

### Opt-in terminal receipt (`evidence-jsonl`)

Raw JSONL (`--format jsonl`, HTTP `application/x-ndjson`) remains the default.
Callers that need to distinguish complete delivery from a partial HTTP 200 or
CLI stream can opt into `--format evidence-jsonl` (or HTTP
`Accept: application/vnd.sirius.scribe.evidence+ndjson`) with optional
`--correlation-id TOKEN`. Scribe responds with
`Content-Type: application/vnd.sirius.scribe.evidence+ndjson` and appends one
bounded `schema_version: 1`, `type: "receipt"` line after the final
Result/Event and optional `--summary` line recording `delivered_results`
(counting each logical result once in `--events` streams), orchestration
`outcome` (`finished`, `failed`, `cancelled`), and a sanitized `reason` enum.
Receipt completeness describes delivery only; per-result `status` and `verdict`
remain independent, and `scribe.DecodeEvidenceStream` rejects missing,
duplicate, trailing, malformed, correlation-mismatched, or count-mismatched
receipts. See [JSONL schema v1](docs/jsonl-v1.md#opt-in-evidence-export-format-evidence-jsonl).
