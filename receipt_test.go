package scribe

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestReceiptValidationAndZeroValues(t *testing.T) {
	if err := (Receipt{}).Validate(); !errors.Is(err, ErrMalformedReceipt) {
		t.Fatalf("zero receipt validated: %v", err)
	}
	if (EvidenceStream{}).Complete() {
		t.Fatal("zero EvidenceStream reported complete")
	}
	if err := ValidateCorrelationID(""); err != nil {
		t.Fatalf("empty correlation id rejected: %v", err)
	}
	if err := ValidateCorrelationID(strings.Repeat("a", MaxCorrelationIDBytes)); err != nil {
		t.Fatalf("max-length correlation id rejected: %v", err)
	}
	for _, bad := range []string{
		strings.Repeat("a", MaxCorrelationIDBytes+1),
		"has space",
		"has\nnewline",
		"has\ttab",
		"non-ascii-\xc3\xa9",
	} {
		if err := ValidateCorrelationID(bad); err == nil {
			t.Errorf("accepted invalid correlation id %q", bad)
		}
	}

	validCases := []struct {
		n       int
		outcome ReceiptOutcome
		reason  ReceiptReason
		corr    string
	}{
		{0, ReceiptFinished, ReceiptReasonZeroResults, ""},
		{1, ReceiptFinished, ReceiptReasonCompleted, "run-123"},
		{0, ReceiptFailed, ReceiptReasonInputError, ""},
		{2, ReceiptFailed, ReceiptReasonScriptFailed, "req-2"},
		{1, ReceiptFailed, ReceiptReasonExecutionError, ""},
		{0, ReceiptCancelled, ReceiptReasonCancelled, ""},
		{1, ReceiptCancelled, ReceiptReasonDeadlineExceeded, "req-3"},
		{1, ReceiptCancelled, ReceiptReasonServiceShuttingDown, ""},
		{1, ReceiptCancelled, ReceiptReasonClientCancelled, ""},
	}
	for _, tc := range validCases {
		r, err := NewReceipt(tc.n, tc.outcome, tc.reason, tc.corr)
		if err != nil {
			t.Fatalf("NewReceipt(%+v) failed: %v", tc, err)
		}
		if err := r.Validate(); err != nil {
			t.Fatalf("Validate(%+v) failed: %v", r, err)
		}
	}

	invalidCases := []Receipt{
		{SchemaVersion: 2, Type: ReceiptRecordType, DeliveredResults: 0, Outcome: ReceiptFinished, Reason: ReceiptReasonZeroResults},
		{SchemaVersion: 1, Type: "summary", DeliveredResults: 0, Outcome: ReceiptFinished, Reason: ReceiptReasonZeroResults},
		{SchemaVersion: 1, Type: ReceiptRecordType, DeliveredResults: -1, Outcome: ReceiptFailed, Reason: ReceiptReasonInputError},
		{SchemaVersion: 1, Type: ReceiptRecordType, DeliveredResults: 0, Outcome: ReceiptFinished, Reason: ReceiptReasonCompleted},
		{SchemaVersion: 1, Type: ReceiptRecordType, DeliveredResults: 1, Outcome: ReceiptFinished, Reason: ReceiptReasonZeroResults},
		{SchemaVersion: 1, Type: ReceiptRecordType, DeliveredResults: 1, Outcome: ReceiptFailed, Reason: ReceiptReasonCompleted},
		{SchemaVersion: 1, Type: ReceiptRecordType, DeliveredResults: 1, Outcome: ReceiptFailed, Reason: "raw stderr: dial tcp 10.0.0.1:80"},
		{SchemaVersion: 1, Type: ReceiptRecordType, DeliveredResults: 1, Outcome: ReceiptCancelled, Reason: ReceiptReasonInputError},
		{SchemaVersion: 1, Type: ReceiptRecordType, DeliveredResults: 1, Outcome: "ok", Reason: ReceiptReasonCompleted},
		{SchemaVersion: 1, Type: ReceiptRecordType, DeliveredResults: 1, Outcome: ReceiptFinished, Reason: ReceiptReasonCompleted, CorrelationID: "bad\nid"},
	}
	for _, r := range invalidCases {
		if err := r.Validate(); !errors.Is(err, ErrMalformedReceipt) {
			t.Errorf("accepted invalid receipt %+v: err=%v", r, err)
		}
	}
}

func TestReceiptGoldenFixtures(t *testing.T) {
	completedRes := Result{
		SchemaVersion: 1,
		ScriptID:      "fixture.lua",
		ScriptSHA256:  "0000000000000000000000000000000000000000000000000000000000000000",
		Dialect:       Sirius,
		Target:        Target{Host: "fixture.invalid", Port: 443, Protocol: "tcp", Service: "https", TLS: true},
		Status:        Completed,
		Verdict:       Unknown,
		ElapsedMS:     1,
	}
	cancelledRes := Result{
		SchemaVersion: 1,
		ScriptID:      "fixture.lua",
		ScriptSHA256:  "0000000000000000000000000000000000000000000000000000000000000000",
		Dialect:       Sirius,
		Target:        Target{Host: "fixture.invalid"},
		Status:        Cancelled,
		Verdict:       Unknown,
		Error:         "context canceled",
	}
	skippedRes := Result{
		SchemaVersion: 1,
		ScriptID:      "fixture.lua",
		ScriptSHA256:  "0000000000000000000000000000000000000000000000000000000000000000",
		Dialect:       Sirius,
		Target:        Target{Host: "fixture.invalid"},
		Status:        Skipped,
		Verdict:       Unknown,
		Output:        Output{Skipped: true, SkipReason: "product mismatch"},
	}

	mustJSONL := func(records ...any) []byte {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		for _, rec := range records {
			if err := enc.Encode(rec); err != nil {
				t.Fatal(err)
			}
		}
		return buf.Bytes()
	}
	mustReceipt := func(n int, outcome ReceiptOutcome, reason ReceiptReason, corr string) Receipt {
		r, err := NewReceipt(n, outcome, reason, corr)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	sumOne := Summarize([]Result{completedRes})
	eventsOne := Events(skippedRes)
	fixtures := []struct {
		path         string
		data         []byte
		corr         string
		wantComplete bool
		wantOutcome  ReceiptOutcome
		wantReason   ReceiptReason
		wantLogical  int
	}{
		{
			path:         "testdata/receipt-v1-finished.golden.jsonl",
			data:         mustJSONL(completedRes, sumOne, mustReceipt(1, ReceiptFinished, ReceiptReasonCompleted, "run-2026-001")),
			corr:         "run-2026-001",
			wantComplete: true,
			wantOutcome:  ReceiptFinished,
			wantReason:   ReceiptReasonCompleted,
			wantLogical:  1,
		},
		{
			path:         "testdata/receipt-v1-events.golden.jsonl",
			data:         mustJSONL(eventsOne[0], eventsOne[1], eventsOne[2], mustReceipt(1, ReceiptFinished, ReceiptReasonCompleted, "events-001")),
			corr:         "events-001",
			wantComplete: true,
			wantOutcome:  ReceiptFinished,
			wantReason:   ReceiptReasonCompleted,
			wantLogical:  1,
		},
		{
			path:         "testdata/receipt-v1-zero.golden.jsonl",
			data:         mustJSONL(mustReceipt(0, ReceiptFinished, ReceiptReasonZeroResults, "zero-001")),
			corr:         "zero-001",
			wantComplete: true,
			wantOutcome:  ReceiptFinished,
			wantReason:   ReceiptReasonZeroResults,
			wantLogical:  0,
		},
		{
			path:         "testdata/receipt-v1-failed.golden.jsonl",
			data:         mustJSONL(completedRes, sumOne, mustReceipt(1, ReceiptFailed, ReceiptReasonInputError, "late-err-001")),
			corr:         "late-err-001",
			wantComplete: false,
			wantOutcome:  ReceiptFailed,
			wantReason:   ReceiptReasonInputError,
			wantLogical:  1,
		},
		{
			path:         "testdata/receipt-v1-cancelled.golden.jsonl",
			data:         mustJSONL(cancelledRes, mustReceipt(1, ReceiptCancelled, ReceiptReasonCancelled, "cancel-001")),
			corr:         "cancel-001",
			wantComplete: false,
			wantOutcome:  ReceiptCancelled,
			wantReason:   ReceiptReasonCancelled,
			wantLogical:  1,
		},
	}

	for _, fx := range fixtures {
		t.Run(fx.path, func(t *testing.T) {
			if os.Getenv("UPDATE_GOLDEN") == "1" {
				if err := os.WriteFile(fx.path, fx.data, 0644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(fx.path)
			if err != nil {
				t.Fatal(err)
			}
			if string(fx.data) != string(want) {
				t.Fatalf("wire format changed for %s:\ngot:\n%s\nwant:\n%s", fx.path, fx.data, want)
			}
			stream, err := DecodeEvidenceStream(bytes.NewReader(want), fx.corr)
			if err != nil {
				t.Fatalf("DecodeEvidenceStream(%s) failed: %v", fx.path, err)
			}
			if stream.Complete() != fx.wantComplete || stream.Receipt.Outcome != fx.wantOutcome || stream.Receipt.Reason != fx.wantReason || stream.LogicalResults() != fx.wantLogical {
				t.Fatalf("decoded %+v, want complete=%v outcome=%s reason=%s logical=%d", stream.Receipt, fx.wantComplete, fx.wantOutcome, fx.wantReason, fx.wantLogical)
			}
		})
	}
}

func TestDecodeEvidenceStreamOutcomes(t *testing.T) {
	res := Result{
		SchemaVersion: 1,
		ScriptID:      "check.lua",
		Dialect:       Sirius,
		Target:        Target{Host: "fixture.invalid"},
		Status:        Completed,
		Verdict:       NotVulnerable,
	}
	resLine, _ := json.Marshal(res)
	sumLine, _ := json.Marshal(Summarize([]Result{res}))
	evs := Events(res)
	ev0, _ := json.Marshal(evs[0])
	ev1, _ := json.Marshal(evs[1])
	ev2, _ := json.Marshal(evs[2])
	okRec, _ := json.Marshal(Receipt{
		SchemaVersion:    1,
		Type:             ReceiptRecordType,
		CorrelationID:    "corr-1",
		DeliveredResults: 1,
		Outcome:          ReceiptFinished,
		Reason:           ReceiptReasonCompleted,
	})
	zeroRec, _ := json.Marshal(Receipt{
		SchemaVersion:    1,
		Type:             ReceiptRecordType,
		DeliveredResults: 0,
		Outcome:          ReceiptFinished,
		Reason:           ReceiptReasonZeroResults,
	})

	t.Run("forward-compatible extra receipt fields accepted", func(t *testing.T) {
		wire := string(resLine) + "\n" + `{"schema_version":1,"type":"receipt","delivered_results":1,"outcome":"finished","reason":"completed","extra":"future"}` + "\n"
		stream, err := DecodeEvidenceStream(strings.NewReader(wire), "")
		if err != nil || !stream.Complete() || len(stream.Results) != 1 {
			t.Fatalf("got stream=%+v err=%v", stream, err)
		}
	})

	t.Run("events stream counts three events as one logical result", func(t *testing.T) {
		wire := string(ev0) + "\n" + string(ev1) + "\n" + string(ev2) + "\n" + string(sumLine) + "\n" + string(okRec) + "\n"
		stream, err := DecodeEvidenceStream(strings.NewReader(wire), "corr-1")
		if err != nil || !stream.Complete() || len(stream.Events) != 3 || stream.LogicalResults() != 1 || stream.Summary == nil {
			t.Fatalf("got stream=%+v err=%v", stream, err)
		}
	})

	t.Run("rejects error cases without marking complete", func(t *testing.T) {
		cases := []struct {
			name string
			wire string
			corr string
			want error
		}{
			{
				name: "empty stream missing receipt",
				wire: "",
				want: ErrMissingReceipt,
			},
			{
				name: "results without receipt",
				wire: string(resLine) + "\n" + string(sumLine) + "\n",
				want: ErrMissingReceipt,
			},
			{
				name: "unterminated receipt line (broken writer)",
				wire: string(resLine) + "\n" + string(okRec),
				corr: "corr-1",
				want: ErrMalformedStream,
			},
			{
				name: "truncated mid-JSON line (broken writer)",
				wire: string(resLine) + "\n" + `{"schema_version":1,"type":"rec`,
				want: ErrMalformedStream,
			},
			{
				name: "duplicate receipt",
				wire: string(resLine) + "\n" + string(okRec) + "\n" + string(okRec) + "\n",
				corr: "corr-1",
				want: ErrDuplicateReceipt,
			},
			{
				name: "trailing result after receipt",
				wire: string(resLine) + "\n" + string(okRec) + "\n" + string(resLine) + "\n",
				corr: "corr-1",
				want: ErrTrailingRecord,
			},
			{
				name: "trailing blank line after receipt",
				wire: string(zeroRec) + "\n\n",
				want: ErrTrailingRecord,
			},
			{
				name: "trailing non-JSON bytes after receipt",
				wire: string(zeroRec) + "\ngarbage",
				want: ErrTrailingRecord,
			},
			{
				name: "correlation mismatch expected non-empty got empty",
				wire: string(zeroRec) + "\n",
				corr: "expected-id",
				want: ErrCorrelationMismatch,
			},
			{
				name: "correlation mismatch expected empty got non-empty",
				wire: string(resLine) + "\n" + string(okRec) + "\n",
				corr: "",
				want: ErrCorrelationMismatch,
			},
			{
				name: "correlation mismatch different values",
				wire: string(resLine) + "\n" + string(okRec) + "\n",
				corr: "corr-other",
				want: ErrCorrelationMismatch,
			},
			{
				name: "count mismatch receipt undercounts",
				wire: string(resLine) + "\n" + string(zeroRec) + "\n",
				want: ErrCountMismatch,
			},
			{
				name: "count mismatch receipt overcounts",
				wire: string(okRec) + "\n",
				corr: "corr-1",
				want: ErrCountMismatch,
			},
			{
				name: "count mismatch events counted raw instead of logical",
				wire: string(ev0) + "\n" + string(ev1) + "\n" + string(ev2) + "\n" + `{"schema_version":1,"type":"receipt","delivered_results":3,"outcome":"finished","reason":"completed"}` + "\n",
				want: ErrCountMismatch,
			},
			{
				name: "malformed receipt missing delivered_results",
				wire: `{"schema_version":1,"type":"receipt","outcome":"finished","reason":"zero_results"}` + "\n",
				want: ErrMalformedReceipt,
			},
			{
				name: "malformed receipt wrong schema version",
				wire: `{"schema_version":2,"type":"receipt","delivered_results":0,"outcome":"finished","reason":"zero_results"}` + "\n",
				want: ErrMalformedReceipt,
			},
			{
				name: "malformed receipt duplicate JSON keys",
				wire: `{"schema_version":1,"type":"receipt","delivered_results":0,"outcome":"finished","outcome":"failed","reason":"zero_results"}` + "\n",
				want: ErrMalformedStream,
			},
			{
				name: "malformed receipt exceeds size ceiling",
				wire: `{"schema_version":1,"type":"receipt","delivered_results":0,"outcome":"finished","reason":"zero_results","pad":"` + strings.Repeat("x", MaxReceiptRecordBytes) + `"}` + "\n",
				want: ErrMalformedReceipt,
			},
			{
				name: "incomplete event sequence before receipt",
				wire: string(ev0) + "\n" + string(ev1) + "\n" + string(zeroRec) + "\n",
				want: ErrMalformedStream,
			},
			{
				name: "mixed results and events",
				wire: string(resLine) + "\n" + string(ev0) + "\n" + string(ev1) + "\n" + string(ev2) + "\n" + string(okRec) + "\n",
				corr: "corr-1",
				want: ErrMalformedStream,
			},
			{
				name: "duplicate summary",
				wire: string(resLine) + "\n" + string(sumLine) + "\n" + string(sumLine) + "\n" + string(okRec) + "\n",
				corr: "corr-1",
				want: ErrMalformedStream,
			},
			{
				name: "result after summary",
				wire: string(resLine) + "\n" + string(sumLine) + "\n" + string(resLine) + "\n" + string(okRec) + "\n",
				corr: "corr-1",
				want: ErrMalformedStream,
			},
			{
				name: "null JSON line",
				wire: "null\n" + string(zeroRec) + "\n",
				want: ErrMalformedStream,
			},
			{
				name: "minimal result missing script_id status verdict",
				wire: `{"schema_version":1}` + "\n" + string(okRec) + "\n",
				corr: "corr-1",
				want: ErrMalformedStream,
			},
			{
				name: "event triple with mismatched embedded results",
				wire: func() string {
					other := res
					other.ScriptID = "other.lua"
					otherEvs := Events(other)
					otherVerdict, _ := json.Marshal(otherEvs[2])
					return string(ev0) + "\n" + string(ev1) + "\n" + string(otherVerdict) + "\n" + string(okRec) + "\n"
				}(),
				corr: "corr-1",
				want: ErrMalformedStream,
			},
			{
				name: "receipt with ambiguous case-variant field",
				wire: `{"schema_version":1,"type":"receipt","delivered_results":0,"outcome":"failed","Outcome":"finished","reason":"zero_results"}` + "\n",
				want: ErrMalformedStream,
			},
			{
				name: "receipt with single wrong-cased field",
				wire: `{"schema_version":1,"type":"receipt","delivered_results":0,"Outcome":"finished","reason":"zero_results"}` + "\n",
				want: ErrMalformedReceipt,
			},
			{
				name: "result with ambiguous case-variant verdict field",
				wire: `{"schema_version":1,"script_id":"check.lua","status":"completed","verdict":"unknown","Verdict":"not_vulnerable"}` + "\n" + string(okRec) + "\n",
				corr: "corr-1",
				want: ErrMalformedStream,
			},
			{
				name: "event triple with large integer mismatch in output.data",
				wire: func() string {
					base := `{"schema_version":1,"type":"planning","result":{"schema_version":1,"script_id":"check.lua","status":"completed","verdict":"unknown","output":{"data":9007199254740992}}}`
					mid := `{"schema_version":1,"type":"timing","result":{"schema_version":1,"script_id":"check.lua","status":"completed","verdict":"unknown","output":{"data":9007199254740992}}}`
					end := `{"schema_version":1,"type":"verdict","result":{"schema_version":1,"script_id":"check.lua","status":"completed","verdict":"unknown","output":{"data":9007199254740993}}}`
					return base + "\n" + mid + "\n" + end + "\n" + string(okRec) + "\n"
				}(),
				corr: "corr-1",
				want: ErrMalformedStream,
			},
			{
				name: "whitespace-padded receipt line exceeds size ceiling including newline",
				wire: strings.Repeat(" ", MaxReceiptRecordBytes-len(zeroRec)) + string(zeroRec) + "\n",
				want: ErrMalformedReceipt,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				stream, err := DecodeEvidenceStream(strings.NewReader(tc.wire), tc.corr)
				if !errors.Is(err, tc.want) {
					t.Fatalf("got err=%v, want %v (stream=%+v)", err, tc.want, stream)
				}
				if stream.Complete() {
					t.Fatalf("error stream must never report Complete()")
				}
			})
		}
	})

	t.Run("reader error after receipt does not decode as complete", func(t *testing.T) {
		r := io.MultiReader(strings.NewReader(string(zeroRec)+"\n"), errReader{err: errors.New("connection reset")})
		stream, err := DecodeEvidenceStream(r, "")
		if !errors.Is(err, ErrMalformedStream) || stream.Complete() {
			t.Fatalf("got stream=%+v err=%v, want ErrMalformedStream", stream, err)
		}
	})
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
