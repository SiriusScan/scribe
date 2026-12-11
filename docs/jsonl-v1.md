# JSONL schema v1

CLI execution and POST /run share one encoder and SDK path. Default output is
one Result per accepted module/endpoint pair. Each line is a complete JSON object
with schema_version: 1. Result fields are defined by the public Go Result,
Target and Output types. status and verdict are independent: only completed
explicit vulnerable/not_vulnerable verdicts establish an assessment. Errors,
skips, unknowns and missing records are inconclusive. elapsed_ms measures module
execution including planning, excluding scheduler queue time.

Opt in with --events (HTTP: include it in args) to receive the SDK Event schema:
schema_version (integer 1), type (planning, timing, verdict), result (the complete
Result object). Each terminal record generates those three events in order;
different modules arrive in completion order. Planning observations are emitted
retrospectively at terminal delivery and include output.skip_reason. Timing and
verdict observations retain the same evidence. This avoids duplicate policy or
assessment logic between SDK and transports.

OnEvent in Options receives these same records serially within a run. It may
return an error to stop delivery; callbacks shared by concurrent runs must
synchronize their own state. Callbacks must return promptly. No callback operates
on a Lua state. Events do not include separate Lua compilation/action timings.

HTTP flushes each JSONL write. HTTP 200 is not completion evidence. Require a
complete stream and expected terminal module records; transport loss is
inconclusive. Existing size, concurrency and timeout limits apply.

Consumers must tolerate additional object fields. Incompatible field or semantic
changes require a new schema version independent of the module release.
testdata/events-v1.golden.json pins representative skipped event output.

## Opt-in evidence-export format (`evidence-jsonl`)

Raw Result/Event/summary JSONL (`--format jsonl`, HTTP `application/x-ndjson`)
remains the default with unchanged bytes and CLI exit behavior. Callers that
need delivery-completeness evidence opt into `evidence-jsonl`:

- **CLI:** `--format evidence-jsonl` with optional `--correlation-id TOKEN`
  (at most 128 printable non-whitespace ASCII bytes).
- **HTTP (`POST /run`):** either `--format evidence-jsonl` in `args` or
  `Accept: application/vnd.sirius.scribe.evidence+ndjson` (with non-zero
  quality). Responses use `Content-Type: application/vnd.sirius.scribe.evidence+ndjson`.
  Conflicting negotiation (`Accept` requesting `evidence-jsonl` alongside
  explicit `--format jsonl`) and invalid pre-start options continue returning
  the established 4xx HTTP response before streaming begins.

When `evidence-jsonl` is active, Scribe appends one bounded, versioned terminal
receipt record (`schema_version: 1`, `type: "receipt"`, max 4096 bytes) after
the final Result/Event record and optional `--summary` line:

```json
{"schema_version":1,"type":"receipt","correlation_id":"run-2026-001","delivered_results":1,"outcome":"finished","reason":"completed"}
```

Fields:

- `schema_version`: integer `1`.
- `type`: `"receipt"`.
- `correlation_id`: optional caller correlation token (`omitempty`).
- `delivered_results`: integer count of delivered logical `Result` records
  (always present, including `0`). An `--events` stream emits three events
  (`planning`, `timing`, `verdict`) per result and counts each result once.
- `outcome`: `"finished"`, `"failed"`, or `"cancelled"`.
- `reason`: stable sanitized enum — never raw stderr, endpoint facts, or script
  content:
  - For `finished`: `"completed"` (`delivered_results > 0`) or `"zero_results"`
    (`delivered_results == 0`).
  - For `failed`: `"input_error"`, `"script_failed"`, or `"execution_error"`.
  - For `cancelled`: `"cancelled"`, `"deadline_exceeded"`,
    `"service_shutting_down"`, or `"client_cancelled"`.

### Verification rules and documented outcomes

Receipt completeness describes delivery for that run only. Individual skips,
errors, unknowns, and absent cases remain unassessed; per-result `status` and
`verdict` stay independent of receipt `outcome`. Compare `delivered_results`
against the caller's independent case denominator rather than relying on
elapsed timing or receipt presence alone.

Strict consumers (including `scribe.DecodeEvidenceStream`) require newline-framed
JSON objects without duplicate keys, at most one optional summary before the
receipt, **exactly one** valid bounded terminal receipt matching the expected
`correlation_id` and decoded logical-result count, and immediate EOF after the
receipt:

| Case | Wire / CLI / HTTP behavior | Decoder outcome |
| --- | --- | --- |
| Clean success | Results/events (+ optional summary) + `outcome: "finished"`, `reason: "completed"`; CLI exits 0; HTTP 200 | Verified, `Complete() == true` |
| Zero-record success | Optional empty summary + `outcome: "finished"`, `reason: "zero_results"`, `delivered_results: 0`; CLI exits 0; HTTP 200 | Verified, `Complete() == true` |
| Late error | Delivered records (+ optional well-formed summary) + `outcome: "failed"`, `reason: "input_error"` / `"script_failed"` / `"execution_error"`; CLI exits nonzero with stderr; HTTP 200 | Verified receipt, `Complete() == false` |
| Cancellation | Delivered terminal records (+ optional summary) + `outcome: "cancelled"` (`cancelled` / `deadline_exceeded` / `service_shutting_down` / `client_cancelled`); CLI exits nonzero; HTTP 200 + `X-Scribe-Service-Reason` trailer | Verified receipt, `Complete() == false` |
| Broken writer / client write error | Stream stops immediately on write failure; no summary or receipt is synthesized; CLI exits nonzero with stderr | Rejected (`ErrMissingReceipt` or `ErrMalformedStream`), `Complete() == false` |
| Missing receipt | EOF reached without a receipt record | Rejected (`ErrMissingReceipt`), `Complete() == false` |
| Duplicate receipt | Second receipt record after the first | Rejected (`ErrDuplicateReceipt`), `Complete() == false` |
| Trailing record | Any record, blank line, or bytes after the receipt before EOF | Rejected (`ErrTrailingRecord`), `Complete() == false` |
| Correlation mismatch | `receipt.correlation_id` differs from caller's expected value | Rejected (`ErrCorrelationMismatch`), `Complete() == false` |
| Count mismatch | `receipt.delivered_results` differs from decoded logical results | Rejected (`ErrCountMismatch`), `Complete() == false` |
| Malformed receipt | Missing required fields, bad version/type/enum/size, or invalid framing | Rejected (`ErrMalformedReceipt` or `ErrMalformedStream`), `Complete() == false` |

Golden fixtures under `testdata/receipt-v1-*.golden.jsonl` pin the wire
contract for finished, events, zero-record, failed, and cancelled streams.
