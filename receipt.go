package scribe

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"

	"github.com/SiriusScan/scribe/internal/jsonwire"
)

const (
	// ReceiptSchemaVersion is the wire schema version for terminal evidence receipts.
	ReceiptSchemaVersion = 1
	// ReceiptRecordType identifies a terminal receipt record in evidence-jsonl streams.
	ReceiptRecordType = "receipt"
	// EvidenceMediaType is the HTTP media type for opt-in evidence-jsonl streams.
	EvidenceMediaType = "application/vnd.sirius.scribe.evidence+ndjson"
	// MaxCorrelationIDBytes bounds caller-supplied correlation identifiers.
	MaxCorrelationIDBytes = 128
	// MaxReceiptRecordBytes bounds the serialized size of a terminal receipt JSONL line.
	MaxReceiptRecordBytes = 4096

	maxEvidenceLineBytes = 4 << 20
)

// ReceiptOutcome is the orchestration outcome recorded by a terminal evidence receipt.
type ReceiptOutcome string

const (
	// ReceiptFinished indicates input exhaustion and complete sink delivery with no runner error.
	ReceiptFinished ReceiptOutcome = "finished"
	// ReceiptFailed indicates the run ended with an input, execution, or orchestration error.
	ReceiptFailed ReceiptOutcome = "failed"
	// ReceiptCancelled indicates the run stopped due to cancellation, deadline, or shutdown.
	ReceiptCancelled ReceiptOutcome = "cancelled"
)

// ReceiptReason is a stable, sanitized terminal reason enum.
// It never contains raw stderr, endpoint facts, or script content.
type ReceiptReason string

const (
	// ReceiptReasonCompleted marks a finished run that delivered at least one logical result.
	ReceiptReasonCompleted ReceiptReason = "completed"
	// ReceiptReasonZeroResults marks a finished run that exhausted input with zero logical results.
	ReceiptReasonZeroResults ReceiptReason = "zero_results"
	// ReceiptReasonScriptFailed marks a run where one or more scripts ended with failed status.
	ReceiptReasonScriptFailed ReceiptReason = "script_failed"
	// ReceiptReasonInputError marks a run that failed while reading or validating target input.
	ReceiptReasonInputError ReceiptReason = "input_error"
	// ReceiptReasonExecutionError marks a run that failed due to another orchestration error.
	ReceiptReasonExecutionError ReceiptReason = "execution_error"
	// ReceiptReasonCancelled marks a run stopped by generic context cancellation.
	ReceiptReasonCancelled ReceiptReason = "cancelled"
	// ReceiptReasonDeadlineExceeded marks a run stopped by a context or request deadline.
	ReceiptReasonDeadlineExceeded ReceiptReason = "deadline_exceeded"
	// ReceiptReasonServiceShuttingDown marks an HTTP run stopped by service shutdown.
	ReceiptReasonServiceShuttingDown ReceiptReason = "service_shutting_down"
	// ReceiptReasonClientCancelled marks an HTTP run stopped by client cancellation.
	ReceiptReasonClientCancelled ReceiptReason = "client_cancelled"
)

var (
	// ErrMalformedStream indicates invalid JSONL framing or record structure.
	ErrMalformedStream = errors.New("malformed evidence stream")
	// ErrMalformedReceipt indicates a terminal receipt failed schema or bounds validation.
	ErrMalformedReceipt = errors.New("malformed terminal receipt")
	// ErrMissingReceipt indicates the stream reached EOF without a terminal receipt.
	ErrMissingReceipt = errors.New("missing terminal receipt")
	// ErrDuplicateReceipt indicates more than one terminal receipt appeared in the stream.
	ErrDuplicateReceipt = errors.New("duplicate terminal receipt")
	// ErrTrailingRecord indicates data appeared after the terminal receipt before EOF.
	ErrTrailingRecord = errors.New("trailing record after terminal receipt")
	// ErrCorrelationMismatch indicates the receipt correlation_id did not match the expected value.
	ErrCorrelationMismatch = errors.New("receipt correlation_id mismatch")
	// ErrCountMismatch indicates delivered_results did not match the decoded logical result count.
	ErrCountMismatch = errors.New("receipt delivered_results count mismatch")
)

// Receipt is the bounded, versioned terminal record appended to opt-in
// evidence-jsonl streams after the final Result/Event and optional Summary line.
// Receipt completeness describes delivery for that run, not vulnerability
// verdicts or target coverage; individual skips, errors, unknowns, and absent
// cases remain unassessed.
type Receipt struct {
	// SchemaVersion is 1 in initialized receipts; zero is uninitialized.
	SchemaVersion int `json:"schema_version"`
	// Type is "receipt" in initialized records; empty is uninitialized.
	Type string `json:"type"`
	// CorrelationID echoes an optional bounded caller-supplied correlation token.
	CorrelationID string `json:"correlation_id,omitempty"`
	// DeliveredResults counts logical Result records delivered before this receipt.
	// An events stream emits three events per Result and counts each Result once.
	DeliveredResults int `json:"delivered_results"`
	// Outcome is finished, failed, or cancelled.
	Outcome ReceiptOutcome `json:"outcome"`
	// Reason is a stable sanitized reason enum for Outcome.
	Reason ReceiptReason `json:"reason"`
}

// ValidateCorrelationID checks that an optional correlation identifier is
// bounded to MaxCorrelationIDBytes printable non-whitespace ASCII bytes.
func ValidateCorrelationID(id string) error {
	if len(id) > MaxCorrelationIDBytes {
		return fmt.Errorf("correlation_id exceeds %d bytes", MaxCorrelationIDBytes)
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return errors.New("correlation_id must contain only printable non-whitespace ASCII characters")
		}
	}
	return nil
}

// NewReceipt constructs and validates a versioned terminal Receipt.
func NewReceipt(deliveredResults int, outcome ReceiptOutcome, reason ReceiptReason, correlationID string) (Receipt, error) {
	r := Receipt{
		SchemaVersion:    ReceiptSchemaVersion,
		Type:             ReceiptRecordType,
		CorrelationID:    correlationID,
		DeliveredResults: deliveredResults,
		Outcome:          outcome,
		Reason:           reason,
	}
	if err := r.Validate(); err != nil {
		return Receipt{}, err
	}
	return r, nil
}

// Validate checks schema version, type, bounds, and outcome/reason consistency.
func (r Receipt) Validate() error {
	if r.SchemaVersion != ReceiptSchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %d", ErrMalformedReceipt, r.SchemaVersion)
	}
	if r.Type != ReceiptRecordType {
		return fmt.Errorf("%w: invalid type %q", ErrMalformedReceipt, r.Type)
	}
	if err := ValidateCorrelationID(r.CorrelationID); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedReceipt, err)
	}
	if r.DeliveredResults < 0 {
		return fmt.Errorf("%w: negative delivered_results %d", ErrMalformedReceipt, r.DeliveredResults)
	}
	switch r.Outcome {
	case ReceiptFinished:
		if r.DeliveredResults == 0 {
			if r.Reason != ReceiptReasonZeroResults {
				return fmt.Errorf("%w: finished zero-result receipt requires reason %q, got %q", ErrMalformedReceipt, ReceiptReasonZeroResults, r.Reason)
			}
		} else if r.Reason != ReceiptReasonCompleted {
			return fmt.Errorf("%w: finished receipt with results requires reason %q, got %q", ErrMalformedReceipt, ReceiptReasonCompleted, r.Reason)
		}
	case ReceiptFailed:
		switch r.Reason {
		case ReceiptReasonScriptFailed, ReceiptReasonInputError, ReceiptReasonExecutionError:
		default:
			return fmt.Errorf("%w: invalid failed reason %q", ErrMalformedReceipt, r.Reason)
		}
	case ReceiptCancelled:
		switch r.Reason {
		case ReceiptReasonCancelled, ReceiptReasonDeadlineExceeded, ReceiptReasonServiceShuttingDown, ReceiptReasonClientCancelled:
		default:
			return fmt.Errorf("%w: invalid cancelled reason %q", ErrMalformedReceipt, r.Reason)
		}
	default:
		return fmt.Errorf("%w: invalid outcome %q", ErrMalformedReceipt, r.Outcome)
	}
	return nil
}

// EvidenceStream holds the decoded records and verified terminal receipt from
// an opt-in evidence-jsonl stream.
type EvidenceStream struct {
	Results []Result
	Events  []Event
	Summary *Summary
	Receipt Receipt
}

// LogicalResults returns the number of logical Result records in the stream,
// counting each three-event sequence once, or -1 if events are malformed.
func (s EvidenceStream) LogicalResults() int {
	if len(s.Results) > 0 && len(s.Events) > 0 {
		return -1
	}
	if len(s.Events) > 0 {
		if len(s.Events)%3 != 0 {
			return -1
		}
		return len(s.Events) / 3
	}
	return len(s.Results)
}

// Complete reports whether the stream carries a valid finished terminal receipt
// matching its decoded logical result count. Complete delivery never promotes
// skipped, failed, unknown, or absent cases to a vulnerability assessment.
func (s EvidenceStream) Complete() bool {
	logical := s.LogicalResults()
	if logical < 0 {
		return false
	}
	if err := s.Receipt.Validate(); err != nil {
		return false
	}
	return s.Receipt.Outcome == ReceiptFinished && s.Receipt.DeliveredResults == logical
}

// DecodeEvidenceStream strictly parses and verifies an opt-in evidence-jsonl
// stream. It requires newline-framed JSON objects, zero or more Result records
// (or complete planning/timing/verdict Event triples), at most one optional
// Summary record, exactly one bounded valid terminal Receipt record matching
// expectedCorrelationID and the delivered logical-result count, and immediate
// EOF after the receipt. Missing or malformed receipts always return an error.
func DecodeEvidenceStream(r io.Reader, expectedCorrelationID string) (EvidenceStream, error) {
	if r == nil {
		return EvidenceStream{}, fmt.Errorf("%w: nil reader", ErrMalformedStream)
	}
	br := bufio.NewReader(r)
	var (
		stream         EvidenceStream
		sawReceipt     bool
		mode           int // 0=unset, 1=results, 2=events
		eventPhase     int // 0=planning, 1=timing, 2=verdict
		tripleResult   Result
		logicalResults int
	)
	expectedEventTypes := [3]string{"planning", "timing", "verdict"}

	for {
		line, eof, terminated, err := readEvidenceLine(br, maxEvidenceLineBytes)
		if err != nil {
			if sawReceipt && len(line) > 0 {
				return EvidenceStream{}, fmt.Errorf("%w: %v", ErrTrailingRecord, err)
			}
			return EvidenceStream{}, err
		}
		if eof {
			break
		}
		if sawReceipt {
			if isReceiptJSON(line) {
				return EvidenceStream{}, ErrDuplicateReceipt
			}
			return EvidenceStream{}, ErrTrailingRecord
		}
		if !terminated {
			return EvidenceStream{}, fmt.Errorf("%w: unterminated line before EOF", ErrMalformedStream)
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			return EvidenceStream{}, fmt.Errorf("%w: empty line", ErrMalformedStream)
		}
		if trimmed[0] != '{' {
			return EvidenceStream{}, fmt.Errorf("%w: expected JSON object", ErrMalformedStream)
		}
		if err := jsonwire.Validate(trimmed); err != nil {
			return EvidenceStream{}, fmt.Errorf("%w: %v", ErrMalformedStream, err)
		}
		if err := rejectCaseInsensitiveDuplicateKeys(trimmed); err != nil {
			return EvidenceStream{}, fmt.Errorf("%w: %v", ErrMalformedStream, err)
		}
		var env struct {
			Type *string `json:"type"`
		}
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return EvidenceStream{}, fmt.Errorf("%w: %v", ErrMalformedStream, err)
		}
		if env.Type == nil {
			if stream.Summary != nil {
				return EvidenceStream{}, fmt.Errorf("%w: result record after summary", ErrMalformedStream)
			}
			if mode == 2 {
				return EvidenceStream{}, fmt.Errorf("%w: mixed result and event records", ErrMalformedStream)
			}
			mode = 1
			var res Result
			if err := decodeJSONUseNumber(trimmed, &res); err != nil {
				return EvidenceStream{}, fmt.Errorf("%w: invalid result: %v", ErrMalformedStream, err)
			}
			if err := validateEvidenceResult(res); err != nil {
				return EvidenceStream{}, fmt.Errorf("%w: %v", ErrMalformedStream, err)
			}
			stream.Results = append(stream.Results, res)
			logicalResults++
			continue
		}

		switch *env.Type {
		case ReceiptRecordType:
			if eventPhase != 0 {
				return EvidenceStream{}, fmt.Errorf("%w: incomplete event sequence before receipt", ErrMalformedStream)
			}
			if len(line)+1 > MaxReceiptRecordBytes {
				return EvidenceStream{}, fmt.Errorf("%w: receipt exceeds %d bytes", ErrMalformedReceipt, MaxReceiptRecordBytes)
			}
			rec, err := decodeReceipt(trimmed)
			if err != nil {
				return EvidenceStream{}, err
			}
			stream.Receipt = rec
			sawReceipt = true

		case "summary":
			if stream.Summary != nil {
				return EvidenceStream{}, fmt.Errorf("%w: duplicate summary record", ErrMalformedStream)
			}
			if eventPhase != 0 {
				return EvidenceStream{}, fmt.Errorf("%w: incomplete event sequence before summary", ErrMalformedStream)
			}
			var sum Summary
			if err := json.Unmarshal(trimmed, &sum); err != nil {
				return EvidenceStream{}, fmt.Errorf("%w: invalid summary: %v", ErrMalformedStream, err)
			}
			if sum.SchemaVersion != 1 || sum.Type != "summary" || sum.Total < 0 || sum.ByVerdict == nil || sum.ByStatus == nil || sum.BySkipReason == nil {
				return EvidenceStream{}, fmt.Errorf("%w: invalid summary fields", ErrMalformedStream)
			}
			stream.Summary = &sum

		case "planning", "timing", "verdict":
			if stream.Summary != nil {
				return EvidenceStream{}, fmt.Errorf("%w: event record after summary", ErrMalformedStream)
			}
			if mode == 1 {
				return EvidenceStream{}, fmt.Errorf("%w: mixed result and event records", ErrMalformedStream)
			}
			mode = 2
			if *env.Type != expectedEventTypes[eventPhase] {
				return EvidenceStream{}, fmt.Errorf("%w: expected %q event, got %q", ErrMalformedStream, expectedEventTypes[eventPhase], *env.Type)
			}
			var ev Event
			if err := decodeJSONUseNumber(trimmed, &ev); err != nil {
				return EvidenceStream{}, fmt.Errorf("%w: invalid event: %v", ErrMalformedStream, err)
			}
			if ev.SchemaVersion != 1 {
				return EvidenceStream{}, fmt.Errorf("%w: unsupported event schema_version %d", ErrMalformedStream, ev.SchemaVersion)
			}
			if err := validateEvidenceResult(ev.Result); err != nil {
				return EvidenceStream{}, fmt.Errorf("%w: invalid event result: %v", ErrMalformedStream, err)
			}
			if eventPhase == 0 {
				tripleResult = ev.Result
			} else if !reflect.DeepEqual(tripleResult, ev.Result) {
				return EvidenceStream{}, fmt.Errorf("%w: mismatched result within event sequence", ErrMalformedStream)
			}
			stream.Events = append(stream.Events, ev)
			eventPhase = (eventPhase + 1) % 3
			if eventPhase == 0 {
				tripleResult = Result{}
				logicalResults++
			}

		default:
			return EvidenceStream{}, fmt.Errorf("%w: unknown record type %q", ErrMalformedStream, *env.Type)
		}
	}

	if !sawReceipt {
		return EvidenceStream{}, ErrMissingReceipt
	}
	if stream.Receipt.CorrelationID != expectedCorrelationID {
		return EvidenceStream{}, fmt.Errorf("%w: got %q, want %q", ErrCorrelationMismatch, stream.Receipt.CorrelationID, expectedCorrelationID)
	}
	if stream.Receipt.DeliveredResults != logicalResults {
		return EvidenceStream{}, fmt.Errorf("%w: receipt reports %d, decoded %d", ErrCountMismatch, stream.Receipt.DeliveredResults, logicalResults)
	}
	return stream, nil
}

func decodeJSONUseNumber(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(dst)
}

func rejectCaseInsensitiveDuplicateKeys(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := make(map[string]struct{})
			for d.More() {
				key, err := d.Token()
				if err != nil {
					return err
				}
				lower := strings.ToLower(key.(string))
				if _, dup := seen[lower]; dup {
					return fmt.Errorf("ambiguous case-variant JSON field %q", key.(string))
				}
				seen[lower] = struct{}{}
				if err := walk(); err != nil {
					return err
				}
			}
		case '[':
			for d.More() {
				if err := walk(); err != nil {
					return err
				}
			}
		}
		_, err = d.Token()
		return err
	}
	return walk()
}

func validateEvidenceResult(res Result) error {
	if res.SchemaVersion != 1 {
		return fmt.Errorf("unsupported result schema_version %d", res.SchemaVersion)
	}
	if res.ScriptID == "" {
		return errors.New("result missing script_id")
	}
	switch res.Status {
	case Completed, Skipped, Failed, Cancelled:
	default:
		return fmt.Errorf("invalid result status %q", res.Status)
	}
	switch res.Verdict {
	case Vulnerable, NotVulnerable, Unknown:
	default:
		return fmt.Errorf("invalid result verdict %q", res.Verdict)
	}
	return nil
}

func decodeReceipt(data []byte) (Receipt, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return Receipt{}, fmt.Errorf("%w: %v", ErrMalformedReceipt, err)
	}
	for k := range fields {
		switch strings.ToLower(k) {
		case "schema_version", "type", "correlation_id", "delivered_results", "outcome", "reason":
			if k != strings.ToLower(k) {
				return Receipt{}, fmt.Errorf("%w: ambiguous field casing %q", ErrMalformedReceipt, k)
			}
		}
	}
	unmarshalExact := func(name string, dst any) error {
		raw, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return fmt.Errorf("%w: missing required field %q", ErrMalformedReceipt, name)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("%w: invalid field %q: %v", ErrMalformedReceipt, name, err)
		}
		return nil
	}
	var rec Receipt
	if err := unmarshalExact("schema_version", &rec.SchemaVersion); err != nil {
		return Receipt{}, err
	}
	if err := unmarshalExact("type", &rec.Type); err != nil {
		return Receipt{}, err
	}
	if err := unmarshalExact("delivered_results", &rec.DeliveredResults); err != nil {
		return Receipt{}, err
	}
	if err := unmarshalExact("outcome", &rec.Outcome); err != nil {
		return Receipt{}, err
	}
	if err := unmarshalExact("reason", &rec.Reason); err != nil {
		return Receipt{}, err
	}
	if raw, ok := fields["correlation_id"]; ok {
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return Receipt{}, fmt.Errorf("%w: invalid field \"correlation_id\"", ErrMalformedReceipt)
		}
		if err := json.Unmarshal(raw, &rec.CorrelationID); err != nil {
			return Receipt{}, fmt.Errorf("%w: invalid field \"correlation_id\": %v", ErrMalformedReceipt, err)
		}
	}
	if err := rec.Validate(); err != nil {
		return Receipt{}, err
	}
	return rec, nil
}

func isReceiptJSON(line []byte) bool {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var env struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(trimmed, &env) == nil && env.Type == ReceiptRecordType
}

func readEvidenceLine(br *bufio.Reader, maxBytes int) (line []byte, eof bool, terminated bool, err error) {
	for {
		frag, rerr := br.ReadSlice('\n')
		if len(line)+len(frag) > maxBytes {
			return frag, false, false, fmt.Errorf("%w: line exceeds %d bytes", ErrMalformedStream, maxBytes)
		}
		line = append(line, frag...)
		if rerr == nil {
			return line[:len(line)-1], false, true, nil
		}
		if errors.Is(rerr, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(rerr, io.EOF) {
			if len(line) == 0 {
				return nil, true, false, nil
			}
			return line, false, false, nil
		}
		return nil, false, false, fmt.Errorf("%w: %w", ErrMalformedStream, rerr)
	}
}
