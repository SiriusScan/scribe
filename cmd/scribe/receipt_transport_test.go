package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func inertFakeRuntime(execFn func(context.Context, scribe.Task) (scribe.Output, error)) runtimeFactory {
	return func(dialect scribe.Dialect, _ lua54.Options) (scribe.Runtime, error) {
		return &fakeServiceRuntime{dialect: dialect, execFn: execFn}, nil
	}
}

func newFakeService(t *testing.T, policy servicePolicy, rt runtimeFactory, producer func() func(context.Context) (scribe.Target, bool, error)) *httpService {
	t.Helper()
	svc, err := newHTTPService(policy, nil, rt)
	if err != nil {
		t.Fatal(err)
	}
	svc.targetStreamFactory = producer
	return svc
}

func TestEvidenceReceiptLateErrorCLIAndHTTP(t *testing.T) {
	const (
		corrID        = "batch-late-err-42"
		sensitiveHost = "secret-target.internal"
		sensitiveErr  = "raw stderr leak: 10.99.88.77 secret-script-body"
	)
	inertScript := []inlineScript{{ID: "fixture.lua", Source: "-- inert secret-script-body"}}
	makeProducer := func() func(context.Context) (scribe.Target, bool, error) {
		step := 0
		return func(context.Context) (scribe.Target, bool, error) {
			step++
			if step == 1 {
				return scribe.Target{Host: sensitiveHost, Port: 443, Protocol: "tcp", Service: "https", TLS: true}, true, nil
			}
			return scribe.Target{}, false, errors.New(sensitiveErr)
		}
	}
	rt := inertFakeRuntime(func(context.Context, scribe.Task) (scribe.Output, error) {
		return scribe.Output{Verdict: scribe.NotVulnerable, Data: "ok"}, nil
	})
	args := []string{"--dialect", "sirius", "--format", "evidence-jsonl", "--correlation-id", corrID, "--summary"}

	// CLI path: emits record + well-formed summary + failed receipt, writes stderr, exits nonzero.
	var cliOut, cliErr bytes.Buffer
	code := runWithOptions(context.Background(), args, runOptions{
		inline:         inertScript,
		targetStream:   makeProducer(),
		runtimeFactory: rt,
	}, &cliOut, &cliErr)
	if code == 0 {
		t.Fatalf("CLI exit code = 0, want nonzero (out=%s)", cliOut.String())
	}
	if !strings.Contains(cliErr.String(), sensitiveErr) {
		t.Fatalf("CLI stderr missing diagnostic: %q", cliErr.String())
	}

	// HTTP path: HTTP 200 with opt-in Content-Type, record + well-formed summary + failed receipt.
	svc := newFakeService(t, defaultServicePolicy(), rt, makeProducer)
	rec := httptest.NewRecorder()
	body := fakePostBody(t, args, nil, inertScript)
	svc.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != scribe.EvidenceMediaType {
		t.Fatalf("HTTP Content-Type = %q, want %q", got, scribe.EvidenceMediaType)
	}

	// Verify both CLI and HTTP decode identically and expose a failed receipt despite well-formed summary.
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"cli", cliOut.Bytes()},
		{"http", rec.Body.Bytes()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream, err := scribe.DecodeEvidenceStream(bytes.NewReader(tc.raw), corrID)
			if err != nil {
				t.Fatalf("DecodeEvidenceStream failed: %v\nraw:\n%s", err, tc.raw)
			}
			if stream.Complete() {
				t.Fatalf("late error stream reported Complete(): %+v", stream.Receipt)
			}
			if stream.Receipt.Outcome != scribe.ReceiptFailed || stream.Receipt.Reason != scribe.ReceiptReasonInputError || stream.Receipt.DeliveredResults != 1 {
				t.Fatalf("unexpected receipt: %+v", stream.Receipt)
			}
			if stream.Summary == nil || stream.Summary.Total != 1 {
				t.Fatalf("expected well-formed summary with total=1, got %+v", stream.Summary)
			}
			if len(stream.Results) != 1 || stream.Results[0].Status != scribe.Completed || stream.Results[0].Verdict != scribe.NotVulnerable {
				t.Fatalf("per-result status/verdict altered: %+v", stream.Results)
			}
			// Receipt line itself must never carry raw stderr, endpoint facts, or script content.
			lines := strings.Split(strings.TrimSuffix(string(tc.raw), "\n"), "\n")
			receiptLine := lines[len(lines)-1]
			for _, forbidden := range []string{sensitiveHost, sensitiveErr, "secret-script-body", "10.99.88.77"} {
				if strings.Contains(receiptLine, forbidden) {
					t.Fatalf("receipt leaked %q: %s", forbidden, receiptLine)
				}
			}
		})
	}
}

func TestEvidenceReceiptZeroResultsAndLegacyCompatibility(t *testing.T) {
	inertScript := []inlineScript{{ID: "fixture.lua", Source: "-- inert"}}
	emptyProducer := func() func(context.Context) (scribe.Target, bool, error) {
		return func(context.Context) (scribe.Target, bool, error) {
			return scribe.Target{}, false, nil
		}
	}
	rt := inertFakeRuntime(func(context.Context, scribe.Task) (scribe.Output, error) {
		t.Fatal("runtime must not execute on zero targets")
		return scribe.Output{}, nil
	})

	// Opt-in evidence-jsonl via CLI: zero results is a distinguishable finished terminal receipt.
	var cliOut, cliErr bytes.Buffer
	code := runWithOptions(context.Background(), []string{"--dialect", "sirius", "--format", "evidence-jsonl", "--correlation-id", "zero-1"}, runOptions{
		inline:         inertScript,
		targetStream:   emptyProducer(),
		runtimeFactory: rt,
	}, &cliOut, &cliErr)
	if code != 0 || cliErr.Len() != 0 {
		t.Fatalf("CLI zero-record code=%d stderr=%q out=%q", code, cliErr.String(), cliOut.String())
	}
	cliStream, err := scribe.DecodeEvidenceStream(&cliOut, "zero-1")
	if err != nil || !cliStream.Complete() || cliStream.Receipt.Reason != scribe.ReceiptReasonZeroResults || cliStream.Receipt.DeliveredResults != 0 {
		t.Fatalf("CLI zero-record decode: stream=%+v err=%v", cliStream, err)
	}

	// Opt-in evidence-jsonl via HTTP Accept header (without --format flag): returns 200 + zero_results receipt.
	svc := newFakeService(t, defaultServicePolicy(), rt, emptyProducer)
	req := httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(fakePostBody(t, []string{"--dialect", "sirius", "--correlation-id", "zero-http"}, nil, inertScript)))
	req.Header.Set("Accept", scribe.EvidenceMediaType)
	rec := httptest.NewRecorder()
	svc.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != scribe.EvidenceMediaType {
		t.Fatalf("HTTP zero-record status=%d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	httpStream, err := scribe.DecodeEvidenceStream(rec.Body, "zero-http")
	if err != nil || !httpStream.Complete() || httpStream.Receipt.Reason != scribe.ReceiptReasonZeroResults || httpStream.Receipt.DeliveredResults != 0 {
		t.Fatalf("HTTP zero-record decode: stream=%+v err=%v", httpStream, err)
	}

	// Legacy raw JSONL keeps existing HTTP 400 "no results" and empty CLI stdout.
	var legacyOut, legacyErr bytes.Buffer
	legacyCode := runWithOptions(context.Background(), []string{"--dialect", "sirius"}, runOptions{
		inline:         inertScript,
		targetStream:   emptyProducer(),
		runtimeFactory: rt,
	}, &legacyOut, &legacyErr)
	if legacyCode != 0 || legacyOut.Len() != 0 || legacyErr.Len() != 0 {
		t.Fatalf("legacy zero-record CLI changed: code=%d out=%q err=%q", legacyCode, legacyOut.String(), legacyErr.String())
	}
	legacyRec := httptest.NewRecorder()
	svc.handler().ServeHTTP(legacyRec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(fakePostBody(t, []string{"--dialect", "sirius"}, nil, inertScript))))
	if legacyRec.Code != http.StatusBadRequest {
		t.Fatalf("legacy zero-record HTTP status=%d, want 400", legacyRec.Code)
	}
}

func TestEvidenceReceiptCleanSuccessEventsAndPerResultIndependence(t *testing.T) {
	inertScript := []inlineScript{{ID: "fixture.lua", Source: "-- inert"}}
	targets := []scribe.Target{{Host: "a.invalid"}, {Host: "b.invalid"}}
	rt := inertFakeRuntime(func(_ context.Context, task scribe.Task) (scribe.Output, error) {
		if task.Target.Host == "a.invalid" {
			return scribe.Output{Skipped: true, SkipReason: "fixture skip"}, nil
		}
		return scribe.Output{Verdict: scribe.Vulnerable, Data: "matched"}, nil
	})

	svc := newFakeService(t, defaultServicePolicy(), rt, nil)
	args := []string{"--dialect", "sirius", "--events", "--summary", "--format", "evidence-jsonl", "--correlation-id", "ev-corr"}
	rec := httptest.NewRecorder()
	svc.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(fakePostBody(t, args, targets, inertScript))))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != scribe.EvidenceMediaType {
		t.Fatalf("status=%d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}

	stream, err := scribe.DecodeEvidenceStream(rec.Body, "ev-corr")
	if err != nil {
		t.Fatalf("DecodeEvidenceStream failed: %v", err)
	}
	if !stream.Complete() || stream.Receipt.Reason != scribe.ReceiptReasonCompleted {
		t.Fatalf("unexpected receipt: %+v", stream.Receipt)
	}
	// 2 logical results => 6 events, receipt counts logical results once (2).
	if len(stream.Events) != 6 || stream.LogicalResults() != 2 || stream.Receipt.DeliveredResults != 2 {
		t.Fatalf("events=%d logical=%d receipt=%+v", len(stream.Events), stream.LogicalResults(), stream.Receipt)
	}
	if stream.Summary == nil || stream.Summary.Total != 2 || stream.Summary.ByStatus[scribe.Skipped] != 1 || stream.Summary.ByVerdict[scribe.Vulnerable] != 1 || stream.Summary.ByVerdict[scribe.Unknown] != 1 {
		t.Fatalf("unexpected summary: %+v", stream.Summary)
	}
	// Per-result status/verdict stay independent of finished receipt.
	seenSkipped, seenVuln := false, false
	for _, ev := range stream.Events {
		if ev.Type != "verdict" {
			continue
		}
		if ev.Result.Status == scribe.Skipped && ev.Result.Verdict == scribe.Unknown {
			seenSkipped = true
		}
		if ev.Result.Status == scribe.Completed && ev.Result.Verdict == scribe.Vulnerable {
			seenVuln = true
		}
	}
	if !seenSkipped || !seenVuln {
		t.Fatalf("missing independent per-result outcomes: skipped=%v vuln=%v", seenSkipped, seenVuln)
	}
}

func TestEvidenceReceiptScriptFailure(t *testing.T) {
	inertScript := []inlineScript{{ID: "fail.lua", Source: "-- inert"}}
	rt := inertFakeRuntime(func(context.Context, scribe.Task) (scribe.Output, error) {
		return scribe.Output{}, errors.New("sensitive lua failure at 192.0.2.99")
	})

	var out, diag bytes.Buffer
	code := runWithOptions(context.Background(), []string{"--dialect", "sirius", "--host", "example.invalid", "--format", "evidence-jsonl"}, runOptions{
		inline:         inertScript,
		runtimeFactory: rt,
	}, &out, &diag)
	if code == 0 || diag.Len() == 0 {
		t.Fatalf("expected nonzero exit and stderr, got code=%d stderr=%q", code, diag.String())
	}
	raw := out.String()
	stream, err := scribe.DecodeEvidenceStream(strings.NewReader(raw), "")
	if err != nil {
		t.Fatalf("DecodeEvidenceStream failed: %v\n%s", err, raw)
	}
	if stream.Complete() || stream.Receipt.Outcome != scribe.ReceiptFailed || stream.Receipt.Reason != scribe.ReceiptReasonScriptFailed || stream.Receipt.DeliveredResults != 1 {
		t.Fatalf("unexpected receipt: %+v", stream.Receipt)
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	if strings.Contains(lines[len(lines)-1], "192.0.2.99") {
		t.Fatalf("receipt leaked script error detail: %s", lines[len(lines)-1])
	}
}

func TestEvidenceReceiptCancellations(t *testing.T) {
	inertScript := []inlineScript{{ID: "slow.lua", Source: "-- inert"}}
	facts := []scribe.Target{{Host: "h1.invalid"}, {Host: "h2.invalid"}}

	t.Run("CLI cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		started := make(chan struct{})
		var once sync.Once
		rt := inertFakeRuntime(func(ctx context.Context, _ scribe.Task) (scribe.Output, error) {
			once.Do(func() { close(started) })
			<-ctx.Done()
			return scribe.Output{}, ctx.Err()
		})
		var out, diag bytes.Buffer
		done := make(chan int, 1)
		go func() {
			done <- runWithOptions(ctx, []string{"--dialect", "sirius", "--concurrency", "1", "--format", "evidence-jsonl", "--correlation-id", "cli-cancel"}, runOptions{
				inline:         inertScript,
				facts:          facts,
				hasFacts:       true,
				runtimeFactory: rt,
			}, &out, &diag)
		}()
		<-started
		cancel()
		code := <-done
		if code == 0 || diag.Len() == 0 {
			t.Fatalf("code=%d stderr=%q", code, diag.String())
		}
		stream, err := scribe.DecodeEvidenceStream(&out, "cli-cancel")
		if err != nil || stream.Complete() || stream.Receipt.Outcome != scribe.ReceiptCancelled || stream.Receipt.Reason != scribe.ReceiptReasonCancelled || stream.Receipt.DeliveredResults != 2 {
			t.Fatalf("decoded stream=%+v err=%v", stream, err)
		}
	})

	t.Run("HTTP request deadline", func(t *testing.T) {
		policy := defaultServicePolicy()
		policy.RequestTimeout = 60 * time.Millisecond
		rt := inertFakeRuntime(func(ctx context.Context, _ scribe.Task) (scribe.Output, error) {
			<-ctx.Done()
			return scribe.Output{}, ctx.Err()
		})
		svc := newFakeService(t, policy, rt, nil)
		rec := httptest.NewRecorder()
		body := fakePostBody(t, []string{"--dialect", "sirius", "--concurrency", "1", "--format", "evidence-jsonl", "--correlation-id", "http-dl"}, facts, inertScript)
		svc.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
		}
		if got := rec.Result().Trailer.Get(serviceReasonHeader); got != serviceReasonDeadlineExceeded {
			t.Fatalf("trailer=%q want %q", got, serviceReasonDeadlineExceeded)
		}
		stream, err := scribe.DecodeEvidenceStream(rec.Body, "http-dl")
		if err != nil || stream.Complete() || stream.Receipt.Outcome != scribe.ReceiptCancelled || stream.Receipt.Reason != scribe.ReceiptReasonDeadlineExceeded || stream.Receipt.DeliveredResults != 2 {
			t.Fatalf("decoded stream=%+v err=%v", stream, err)
		}
	})

	t.Run("HTTP client cancel", func(t *testing.T) {
		started := make(chan struct{})
		var once sync.Once
		rt := inertFakeRuntime(func(ctx context.Context, _ scribe.Task) (scribe.Output, error) {
			once.Do(func() { close(started) })
			<-ctx.Done()
			return scribe.Output{}, ctx.Err()
		})
		svc := newFakeService(t, defaultServicePolicy(), rt, nil)
		clientCtx, cancelClient := context.WithCancel(context.Background())
		recCh := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			rec := httptest.NewRecorder()
			body := fakePostBody(t, []string{"--dialect", "sirius", "--concurrency", "1", "--format", "evidence-jsonl"}, facts, inertScript)
			svc.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)).WithContext(clientCtx))
			recCh <- rec
		}()
		<-started
		cancelClient()
		rec := <-recCh
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
		}
		if got := rec.Result().Trailer.Get(serviceReasonHeader); got != serviceReasonClientCancelled {
			t.Fatalf("trailer=%q want %q", got, serviceReasonClientCancelled)
		}
		stream, err := scribe.DecodeEvidenceStream(rec.Body, "")
		if err != nil || stream.Complete() || stream.Receipt.Outcome != scribe.ReceiptCancelled || stream.Receipt.Reason != scribe.ReceiptReasonClientCancelled || stream.Receipt.DeliveredResults != 2 {
			t.Fatalf("decoded stream=%+v err=%v", stream, err)
		}
	})

	t.Run("HTTP service shutdown", func(t *testing.T) {
		started := make(chan struct{})
		var once sync.Once
		rt := inertFakeRuntime(func(ctx context.Context, _ scribe.Task) (scribe.Output, error) {
			once.Do(func() { close(started) })
			<-ctx.Done()
			return scribe.Output{}, ctx.Err()
		})
		svc := newFakeService(t, defaultServicePolicy(), rt, nil)
		recCh := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			rec := httptest.NewRecorder()
			body := fakePostBody(t, []string{"--dialect", "sirius", "--concurrency", "1", "--format", "evidence-jsonl"}, facts, inertScript)
			svc.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
			recCh <- rec
		}()
		<-started
		svc.beginShutdown()
		rec := <-recCh
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
		}
		if got := rec.Result().Trailer.Get(serviceReasonHeader); got != serviceReasonShuttingDown {
			t.Fatalf("trailer=%q want %q", got, serviceReasonShuttingDown)
		}
		stream, err := scribe.DecodeEvidenceStream(rec.Body, "")
		if err != nil || stream.Complete() || stream.Receipt.Outcome != scribe.ReceiptCancelled || stream.Receipt.Reason != scribe.ReceiptReasonServiceShuttingDown || stream.Receipt.DeliveredResults != 2 {
			t.Fatalf("decoded stream=%+v err=%v", stream, err)
		}
	})
}

type failingAfterNWrites struct {
	limit      int
	calls      int
	afterError int
	buf        bytes.Buffer
}

func (w *failingAfterNWrites) Write(p []byte) (int, error) {
	w.calls++
	if w.calls > w.limit {
		if w.calls > w.limit+1 {
			w.afterError++
		}
		return 0, errors.New("broken pipe")
	}
	return w.buf.Write(p)
}

type failingResponseWriter struct {
	header      http.Header
	code        int
	writer      *failingAfterNWrites
	flushErr    error
	flushCalls  int
}

func (w *failingResponseWriter) Header() http.Header         { return w.header }
func (w *failingResponseWriter) WriteHeader(statusCode int)  { w.code = statusCode }
func (w *failingResponseWriter) Write(p []byte) (int, error) { return w.writer.Write(p) }
func (w *failingResponseWriter) FlushError() error {
	w.flushCalls++
	return w.flushErr
}

func TestEvidenceReceiptBrokenWriterDoesNotContinueOrSynthesizeReceipt(t *testing.T) {
	inertScript := []inlineScript{{ID: "fixture.lua", Source: "-- inert"}}
	facts := []scribe.Target{{Host: "h1.invalid"}, {Host: "h2.invalid"}}
	rt := inertFakeRuntime(func(context.Context, scribe.Task) (scribe.Output, error) {
		return scribe.Output{Verdict: scribe.Unknown}, nil
	})

	t.Run("CLI broken writer after first result", func(t *testing.T) {
		w := &failingAfterNWrites{limit: 1}
		var diag bytes.Buffer
		code := runWithOptions(context.Background(), []string{"--dialect", "sirius", "--concurrency", "1", "--summary", "--format", "evidence-jsonl"}, runOptions{
			inline:         inertScript,
			facts:          facts,
			hasFacts:       true,
			runtimeFactory: rt,
		}, w, &diag)
		if code == 0 || !strings.Contains(diag.String(), "broken pipe") {
			t.Fatalf("code=%d stderr=%q", code, diag.String())
		}
		if w.afterError != 0 {
			t.Fatalf("attempted %d writes after writer error", w.afterError)
		}
		if strings.Contains(w.buf.String(), `"type":"receipt"`) || strings.Contains(w.buf.String(), `"type":"summary"`) {
			t.Fatalf("synthesized receipt or summary after write failure: %s", w.buf.String())
		}
		stream, err := scribe.DecodeEvidenceStream(&w.buf, "")
		if !errors.Is(err, scribe.ErrMissingReceipt) || stream.Complete() {
			t.Fatalf("broken writer stream decoded as stream=%+v err=%v, want ErrMissingReceipt", stream, err)
		}
	})

	t.Run("CLI broken writer mid-events sequence", func(t *testing.T) {
		w := &failingAfterNWrites{limit: 2}
		var diag bytes.Buffer
		code := runWithOptions(context.Background(), []string{"--dialect", "sirius", "--concurrency", "1", "--events", "--format", "evidence-jsonl"}, runOptions{
			inline:         inertScript,
			facts:          facts,
			hasFacts:       true,
			runtimeFactory: rt,
		}, w, &diag)
		if code == 0 || w.afterError != 0 {
			t.Fatalf("code=%d afterError=%d stderr=%q", code, w.afterError, diag.String())
		}
		stream, err := scribe.DecodeEvidenceStream(&w.buf, "")
		if err == nil || stream.Complete() {
			t.Fatalf("partial events stream decoded as complete: stream=%+v err=%v", stream, err)
		}
	})

	t.Run("HTTP broken writer", func(t *testing.T) {
		svc := newFakeService(t, defaultServicePolicy(), rt, nil)
		fw := &failingAfterNWrites{limit: 1}
		rw := &failingResponseWriter{header: make(http.Header), writer: fw}
		body := fakePostBody(t, []string{"--dialect", "sirius", "--concurrency", "1", "--summary", "--format", "evidence-jsonl"}, facts, inertScript)
		svc.handler().ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
		if rw.code != http.StatusOK || fw.afterError != 0 || rw.flushCalls != 1 {
			t.Fatalf("code=%d afterError=%d flushCalls=%d", rw.code, fw.afterError, rw.flushCalls)
		}
		stream, err := scribe.DecodeEvidenceStream(&fw.buf, "")
		if !errors.Is(err, scribe.ErrMissingReceipt) || stream.Complete() {
			t.Fatalf("HTTP broken writer stream decoded as stream=%+v err=%v, want ErrMissingReceipt", stream, err)
		}
	})

	t.Run("HTTP flush failure stops before summary or receipt", func(t *testing.T) {
		svc := newFakeService(t, defaultServicePolicy(), rt, nil)
		fw := &failingAfterNWrites{limit: 10}
		rw := &failingResponseWriter{header: make(http.Header), writer: fw, flushErr: errors.New("flush broken pipe")}
		body := fakePostBody(t, []string{"--dialect", "sirius", "--concurrency", "1", "--summary", "--format", "evidence-jsonl"}, facts, inertScript)
		svc.handler().ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
		if rw.code != http.StatusOK || fw.calls != 1 || rw.flushCalls != 1 {
			t.Fatalf("code=%d writes=%d flushes=%d (expected stop immediately on first flush error)", rw.code, fw.calls, rw.flushCalls)
		}
		if strings.Contains(fw.buf.String(), `"type":"receipt"`) || strings.Contains(fw.buf.String(), `"type":"summary"`) {
			t.Fatalf("wrote summary or receipt after flush error: %s", fw.buf.String())
		}
		stream, err := scribe.DecodeEvidenceStream(&fw.buf, "")
		if !errors.Is(err, scribe.ErrMissingReceipt) || stream.Complete() {
			t.Fatalf("flush error stream decoded as stream=%+v err=%v", stream, err)
		}
	})
}

func TestEvidenceReceiptZeroDeliveryHTTPErrorsPreservePreStreamStatus(t *testing.T) {
	inertScript := []inlineScript{{ID: "fixture.lua", Source: "-- inert"}}
	rt := inertFakeRuntime(func(context.Context, scribe.Task) (scribe.Output, error) {
		t.Fatal("runtime must not execute when producer fails before yielding a target")
		return scribe.Output{}, nil
	})

	t.Run("producer error before first record returns HTTP 400 without receipt", func(t *testing.T) {
		svc := newFakeService(t, defaultServicePolicy(), rt, func() func(context.Context) (scribe.Target, bool, error) {
			return func(context.Context) (scribe.Target, bool, error) {
				return scribe.Target{}, false, errors.New("bad first record")
			}
		})
		rec := httptest.NewRecorder()
		body := fakePostBody(t, []string{"--dialect", "sirius", "--summary", "--format", "evidence-jsonl"}, nil, inertScript)
		svc.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want 400 (body=%q)", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), `"type":"receipt"`) || strings.Contains(rec.Body.String(), `"type":"summary"`) {
			t.Fatalf("unexpected JSONL record in 400 response: %q", rec.Body.String())
		}
	})

	t.Run("deadline before first record returns HTTP 504 with reason header", func(t *testing.T) {
		policy := defaultServicePolicy()
		policy.RequestTimeout = 40 * time.Millisecond
		svc := newFakeService(t, policy, rt, func() func(context.Context) (scribe.Target, bool, error) {
			return func(ctx context.Context) (scribe.Target, bool, error) {
				<-ctx.Done()
				return scribe.Target{}, false, ctx.Err()
			}
		})
		rec := httptest.NewRecorder()
		body := fakePostBody(t, []string{"--dialect", "sirius", "--summary", "--format", "evidence-jsonl"}, nil, inertScript)
		svc.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
		if rec.Code != http.StatusGatewayTimeout {
			t.Fatalf("status=%d want 504 (body=%q)", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get(serviceReasonHeader); got != serviceReasonDeadlineExceeded {
			t.Fatalf("header=%q want %q", got, serviceReasonDeadlineExceeded)
		}
	})
}

func TestEvidenceReceiptPreStartValidationAndNegotiation(t *testing.T) {
	inertScript := []inlineScript{{ID: "fixture.lua", Source: "-- inert"}}
	rt := inertFakeRuntime(func(context.Context, scribe.Task) (scribe.Output, error) {
		t.Fatal("runtime must not run on invalid request")
		return scribe.Output{}, nil
	})
	svc := newFakeService(t, defaultServicePolicy(), rt, nil)

	badHTTP := []struct {
		name   string
		args   []string
		accept string
	}{
		{"unknown format", []string{"--dialect", "sirius", "--host", "example.invalid", "--format", "unknown"}, ""},
		{"correlation without evidence format", []string{"--dialect", "sirius", "--host", "example.invalid", "--correlation-id", "abc"}, ""},
		{"invalid correlation whitespace", []string{"--dialect", "sirius", "--host", "example.invalid", "--format", "evidence-jsonl", "--correlation-id", "bad id"}, ""},
		{"oversized correlation", []string{"--dialect", "sirius", "--host", "example.invalid", "--format", "evidence-jsonl", "--correlation-id", strings.Repeat("a", 129)}, ""},
		{"conflicting Accept and --format jsonl", []string{"--dialect", "sirius", "--host", "example.invalid", "--format", "jsonl"}, scribe.EvidenceMediaType},
		{"check with evidence format", []string{"--dialect", "sirius", "--check", "--format", "evidence-jsonl"}, ""},
		{"list-modules with evidence format", []string{"--dialect", "sirius", "--list-modules", "--format", "evidence-jsonl"}, ""},
	}
	for _, tc := range badHTTP {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(fakePostBody(t, tc.args, nil, inertScript)))
			if tc.accept != "" {
				req.Header.Set("Accept", tc.accept)
			}
			rec := httptest.NewRecorder()
			svc.handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("HTTP status = %d, want 400 (body=%q)", rec.Code, rec.Body.String())
			}
		})
	}

	// CLI --version with --format evidence-jsonl is rejected pre-start.
	var out, diag bytes.Buffer
	if code := run(context.Background(), []string{"--version", "--format", "evidence-jsonl"}, &out, &diag); code == 0 || out.Len() != 0 {
		t.Fatalf("version with evidence format: code=%d out=%q err=%q", code, out.String(), diag.String())
	}

	// Accept with q=0 does not opt into evidence-jsonl; legacy application/x-ndjson stays intact.
	rtOK := inertFakeRuntime(func(context.Context, scribe.Task) (scribe.Output, error) {
		return scribe.Output{Verdict: scribe.Unknown}, nil
	})
	svcOK := newFakeService(t, defaultServicePolicy(), rtOK, nil)
	req := httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(fakePostBody(t, []string{"--dialect", "sirius", "--host", "example.invalid"}, nil, inertScript)))
	req.Header.Set("Accept", scribe.EvidenceMediaType+";q=0, application/x-ndjson")
	rec := httptest.NewRecorder()
	svcOK.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("status=%d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"type":"receipt"`) {
		t.Fatalf("q=0 opted into receipt: %s", rec.Body.String())
	}
	var raw scribe.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("legacy result decode failed: %v", err)
	}
}

func TestEvidenceReceiptWithInertPingppZeroOpenEndpoints(t *testing.T) {
	dir := t.TempDir()
	pingppFile := filepath.Join(dir, "empty-open.jsonl")
	// Valid pingpp.scan/v1 document with zero open endpoints yields zero targets cleanly.
	doc := `{"schema_version":"pingpp.scan/v1","asset":{"endpoints":[{"address":"192.0.2.10","port":80,"transport":"tcp","state":"closed","execution":"attempted"}]}}` + "\n"
	if err := os.WriteFile(pingppFile, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	inertScript := []inlineScript{{ID: "fixture.lua", Source: "-- inert"}}
	rt := inertFakeRuntime(func(context.Context, scribe.Task) (scribe.Output, error) {
		t.Fatal("runtime should not run when pingpp document has no open endpoints")
		return scribe.Output{}, nil
	})

	var out, diag bytes.Buffer
	code := runWithOptions(context.Background(), []string{"--dialect", "sirius", "--pingpp-jsonl", pingppFile, "--format", "evidence-jsonl", "--correlation-id", "pingpp-zero"}, runOptions{
		inline:         inertScript,
		runtimeFactory: rt,
	}, &out, &diag)
	if code != 0 || diag.Len() != 0 {
		t.Fatalf("code=%d stderr=%q out=%q", code, diag.String(), out.String())
	}
	stream, err := scribe.DecodeEvidenceStream(&out, "pingpp-zero")
	if err != nil || !stream.Complete() || stream.Receipt.Reason != scribe.ReceiptReasonZeroResults || stream.Receipt.DeliveredResults != 0 {
		t.Fatalf("stream=%+v err=%v", stream, err)
	}
}
