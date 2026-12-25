# Changelog

## Unreleased

- **Breaking:** `scribe serve` refuses a non-loopback `--listen` address unless
  `--token-file` or `--allow-unauthenticated-remote` is set. `make stage`,
  `validate-service` and `activate-service` refuse such a unit before changing any
  live file.
- **Breaking:** `POST /run` requires `Content-Type: application/json` (415), a `Host`
  that names the service (421; add names with `--allowed-host`), and no cross-origin
  browser headers (403).
- Add bearer-token authentication (`--token-file`) and `--script-dir`, which confines
  request-supplied paths to one directory. Inline scripts are still accepted.
- Add `deploy/override-lan.conf.example`, and check before activation that the
  token file is present and private and that `--script-dir` exists.
- Interrupting `activate-service` (Ctrl-C, a lost session or `TERM`) after live files
  start to change now restores the previous deployment.
- `scripts/smoke-http.py` sends its probe inline, supports `SCRIBE_TOKEN_FILE`, checks
  that callers without the token are refused, and waits for the listener.
- Add `docs/service-security.md` with token handling, limits and a runbook for
  upgrading an existing LAN install.

## Unreleased — v1.2.0

- Allow Go embedders to configure HTTP TLS trust and add `--insecure-tls` for CLI runs and server startup.
- Align external SDK cancellation acceptance with terminal records for unstarted tasks.
- Add optional real ping++ TCP emitter-to-adapter acceptance.
- Extend product clean guards to PostgreSQL, MongoDB, Apache, IIS, Exim and Dovecot.
- Execute real emitter output through the CLI and Lua, asserting complete terminal JSONL and explicit verdict.
- Pin tested ping++ emitter 24ac3f2; expand ProFTPD/Dropbear observations and HTTP negative fixtures.
- Extend false-clean guards to ProFTPD, lighttpd, Tomcat and Jetty.

## v1.1.0 — 2026-11-11

- Expand pinned HTTP/FTP/SMTP identities and real-service false-clean guards, including TLS-marked targets.
- Reject embedded nginx mentions as product identities.
- Add controlled loopback SSH fingerprint listener acceptance.
- Audit local consumer source access and record the ping++ emitter/binary gap.

## v1.0.2 — 2026-11-11

- Reuse immutable table builtins while retaining fresh invocation library tables.
- Add grant/error/sink and ping++ reader fuzz coverage and isolation regression.
- Confirm the existing pinned pingpp.scan/v1 adapter; no upstream changes needed.

## v1.0.1 — 2026-11-11

- Stop redundant script-spray scheduling scans after the first eligible task.
- Report verified executed-Lua actions/s and add bounded planner/engine fuzz coverage.
- Record raw measurements and remaining post-v1 work; Phase 3 stays paused.

## v1.0.0 — 2026-11-11

- Complete the exported-field audit across the SDK, adapters, capabilities, jobs, reports, compatibility tools and Lua runtime; document units, defaults and zero behavior.
- Add focused validation for orchestration/runtime defaults, invalid options, confidence bounds, inclusive version matching, advisory ports and empty/conservative evidence.
- Preserve existing API signatures and runtime behavior. Phase 3 remains paused; local build/service checks do not establish scanner/agent or external workflow acceptance.

## v0.9.0

- Add SDK evidence deduplication and conservative summary counts; expose --summary in CLI and /run.
- Drain HTTP handlers during bounded graceful shutdown.
- Refresh library result-processing quickstart and executable examples.

## v0.8.0

- Add structured SDK lifecycle observations and versioned event JSONL.

## v0.7.0

- Add mixed-corpus planner regression and execution benchmarks.

## v0.6.0

- Extend identification, planning and bounded execution controls.

## v0.5.0

- Require match metadata in corpus lint; declare products for legacy fixtures.
- Add opt-in SNMP v2c planner service identification with an explicit community,
  correlated responses, a 250 ms budget and an 8 KiB response ceiling.
- Document library versioning and independent execution/verdict semantics.

## v0.4.0

- Add bounded, correlated DNS/NTP UDP planner probes.
- Add library quickstart examples and corpus metadata lint.

## v0.3.0

- Extend planner identification with TLS, HTTP headers, CPE and confidence.
- Add strict identification, exhaustive execution and cached planner probes.

## v0.2.0

- Polish SDK Run, Batch and Stream entry points and examples.
- Add bounded scheduling, immutable compiler caches and ping++ facts adapter.

## v0.1.0

- Introduce importable SDK, explicit Sirius/NSE dialects and isolated Lua execution.
- Add bounded capabilities, CLI/HTTP execution, conservative report envelopes,
  embedded jobs and opt-in endpoint-local capabilities.

Build, fixture and local transport checks do not establish compatibility with
an upstream NSE corpus or Sirius scanner/agent integration acceptance.

## v0.6.0

- Expand product fingerprint and CPE hints across HTTP, mail, FTP, database,
  Redis and SSH identities; identification never supplies vulnerability verdicts.
- Add CLI/HTTP --plan and library Options.Plan without actions or planner probes.
- Add per-run global start pacing and SDK per-script timeout; preserve existing
  concurrency and CLI/HTTP timeout controls.

## v0.7.0

- Add a shared mixed-corpus planner regression and executed benchmark across 512
  script/target pairs, including failures, missing identities and explicit verdicts.
- Assert complete unique terminal records, conservative verdicts and skip reasons;
  record selected and exhaustive benchmark samples in the roadmap.

## v0.8.0

- Add SDK Event/Options.OnEvent callbacks for terminal planning decisions, skip
  reasons, module timing and verdicts.
- Share opt-in --events JSONL across CLI and streaming POST /run.
- Document schema v1, callback ownership and compatibility; pin a golden fixture.

## Unreleased — v1.0.0 preparation

- Add JSONL module metadata inventory with `--list-modules`.
- Add match metadata and inventory JSONL fuzz targets and a root exported-symbol golden.

- Fill missing public declaration godoc and correct misplaced option/type comments.
- Expand original pinned HTTP fingerprints and unknown-identity negative fixtures.
- Preserve public API declarations; refresh signature-golden formatting only.

## v0.9.1

- Pin false-clean behavior and exact skip reasons for unknown and mismatched
  identities in selected and exhaustive Sirius execution.
- Document Limits accounting units and task ceiling semantics.
- Defer v1.0.0 pending the complete exported-field documentation/behavior audit.
  Phase 3 remains paused.

## v1.1.0 — 2026-11-11

- Add make acceptance-local, reusing local protocol and external SDK checks.
- Verify complete SDK ping++ fixture result persistence through a synced JSONL
  journal, including failed and skipped records.
- Live consumer acceptance and expanded vulnerability corpus remain outstanding.

## v1.2.0 — 2026-11-11

- Complete pinned real ping++ emitter-to-Lua acceptance and expand identity guards.
- Benchmark samples were run on a shared host. The idle-host benchmark gate is
  explicitly waived for this release; no performance improvement is claimed.
- Repository checks and local acceptance passed; live consumer workflow acceptance
  remains separate. Phase 3 stays paused.

## v1.3.0 — planner identity evidence hardening (2026-11-11)

Probe merges now reject inferred CPE and confidence when the probe product
conflicts with the supplied product. Previously those fields could strengthen
an unrelated caller identity. Matching products retain enrichment; supplied
facts remain authoritative. Focused regression covers both paths. No public API
or wire schema changes, interpreter sharing, or NSE coverage expansion.

make check and make acceptance-local passed, covering race tests, vet,
CGO-disabled CLI, cross-builds, parallel engine fixtures and pinned real ping++
emitter-to-Lua execution. These establish repository/local transport evidence.
Real Sirius consumer cancellation and persisted report acceptance remain unfinished;
Phase 3 remains paused. Shared-host benchmark evidence and its v1.2.0 waiver
remain recorded above; this change makes no throughput claim.

## v1.104.0 — 2026-11-12

- Distinguish explicitly excluded patched releases in shared planner skip diagnostics.
- Pin nested reason agreement, mixed failures and ordinary range mismatch behavior.
