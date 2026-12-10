package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

type fakeServiceRuntime struct {
	dialect scribe.Dialect
	execFn  func(context.Context, scribe.Task) (scribe.Output, error)
}

type delayedReader struct {
	delay time.Duration
	once  sync.Once
	r     io.Reader
}

func (d *delayedReader) Read(p []byte) (int, error) {
	d.once.Do(func() { time.Sleep(d.delay) })
	return d.r.Read(p)
}

func (f *fakeServiceRuntime) Dialect() scribe.Dialect { return f.dialect }

func (f *fakeServiceRuntime) Execute(ctx context.Context, task scribe.Task) (scribe.Output, error) {
	return f.execFn(ctx, task)
}

func decodeJSONLResults(t *testing.T, body []byte) []scribe.Result {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(body))
	var results []scribe.Result
	for {
		var r scribe.Result
		err := dec.Decode(&r)
		if err == io.EOF {
			return results
		}
		if err != nil {
			t.Fatalf("decode JSONL result %d: %v (body=%q)", len(results), err, string(body))
		}
		results = append(results, r)
	}
}

func fakePostBody(t *testing.T, args []string, facts []scribe.Target, scripts []inlineScript) []byte {
	t.Helper()
	payload := map[string]any{"args": args, "scripts": scripts}
	if facts != nil {
		payload["facts"] = facts
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestServeStartupPolicyValidation(t *testing.T) {
	cases := [][]string{
		{"--max-requests", "0"},
		{"--max-requests", "257"},
		{"--max-invocations", "0"},
		{"--max-invocations", "257"},
		{"--request-timeout", "0s"},
		{"--request-timeout", "-1s"},
		{"--shutdown-timeout", "0s"},
		{"--shutdown-timeout", "-50ms"},
		{"--max-cpu", "0"},
		{"--max-memory", "0"},
		{"unexpected"},
	}
	for _, args := range cases {
		var stderr bytes.Buffer
		if code := serve(context.Background(), args, &stderr); code == 0 {
			t.Fatalf("serve(%v) succeeded, want rejection", args)
		}
	}
	var helpOut bytes.Buffer
	if code := serve(context.Background(), []string{"--help"}, &helpOut); code != 0 {
		t.Fatalf("serve(--help) = %d, want 0", code)
	}
	for _, flagName := range []string{"max-requests", "max-invocations", "request-timeout", "shutdown-timeout", "max-cpu", "max-memory"} {
		if !strings.Contains(helpOut.String(), flagName) {
			t.Fatalf("serve --help missing %q: %s", flagName, helpOut.String())
		}
	}
}

func TestServiceAggregateInvocationCeilingAndPolicyRejection(t *testing.T) {
	policy := servicePolicy{
		MaxRequests:     4,
		MaxInvocations:  2,
		RequestTimeout:  5 * time.Second,
		ShutdownTimeout: 2 * time.Second,
		MaxCPU:          1000,
		MaxMemory:       4096,
	}

	var factoryCalls atomic.Int64
	var runtimeCalls atomic.Int64
	var active atomic.Int64
	var peak atomic.Int64
	var lastLimitsMu sync.Mutex
	var lastLimits lua54.Limits

	hold := make(chan struct{})
	twoEntered := make(chan struct{})
	var enteredOnce sync.Once
	var gateEnabled atomic.Bool

	factory := func(dialect scribe.Dialect, opts lua54.Options) (scribe.Runtime, error) {
		factoryCalls.Add(1)
		lastLimitsMu.Lock()
		lastLimits = opts.Limits
		lastLimitsMu.Unlock()
		return &fakeServiceRuntime{
			dialect: dialect,
			execFn: func(ctx context.Context, task scribe.Task) (scribe.Output, error) {
				runtimeCalls.Add(1)
				cur := active.Add(1)
				defer active.Add(-1)
				for {
					prev := peak.Load()
					if cur <= prev || peak.CompareAndSwap(prev, cur) {
						break
					}
				}
				if gateEnabled.Load() {
					if cur >= 2 {
						enteredOnce.Do(func() { close(twoEntered) })
					}
					select {
					case <-hold:
					case <-ctx.Done():
						return scribe.Output{}, ctx.Err()
					}
				}
				return scribe.Output{Data: task.Target.Host}, nil
			},
		}, nil
	}

	var logs bytes.Buffer
	svc, err := newHTTPService(policy, &logs, factory)
	if err != nil {
		t.Fatal(err)
	}
	handler := svc.handler()
	inertScript := []inlineScript{{ID: "inert.lua", Source: "-- inert fixture"}}

	// Requests exceeding operator limits must fail before runtime creation or work.
	rejectedArgs := [][]string{
		{"--dialect", "sirius", "--host", "fixture.invalid", "--concurrency", "3"},
		{"--dialect", "sirius", "--host", "fixture.invalid", "--host-concurrency", "3"},
		{"--dialect", "sirius", "--host", "fixture.invalid", "--module-concurrency", "3"},
		{"--dialect", "sirius", "--host", "fixture.invalid", "--timeout", "10s"},
		{"--dialect", "sirius", "--host", "fixture.invalid", "--cpu", "1001"},
		{"--dialect", "sirius", "--host", "fixture.invalid", "--memory", "4097"},
	}
	for _, args := range rejectedArgs {
		rec := httptest.NewRecorder()
		body := fakePostBody(t, args, nil, inertScript)
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("args=%v: got status %d, want 400 (body=%q)", args, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get(serviceReasonHeader); got != serviceReasonPolicyExceeded {
			t.Fatalf("args=%v: got header %q, want %q", args, got, serviceReasonPolicyExceeded)
		}
	}
	if factoryCalls.Load() != 0 || runtimeCalls.Load() != 0 {
		t.Fatalf("rejected requests invoked runtime: factory=%d runtime=%d", factoryCalls.Load(), runtimeCalls.Load())
	}

	// Omitted limits normalize down to the service ceiling.
	rec := httptest.NewRecorder()
	body := fakePostBody(t, []string{"--dialect", "sirius", "--host", "fixture.invalid"}, nil, inertScript)
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("normalized request failed: %d %s", rec.Code, rec.Body.String())
	}
	lastLimitsMu.Lock()
	gotNormalized := lastLimits
	lastLimitsMu.Unlock()
	if gotNormalized.CPU != 1000 || gotNormalized.Memory != 4096 || gotNormalized.Timeout != 5*time.Second {
		t.Fatalf("unexpected normalized limits: %+v", gotNormalized)
	}

	// Requests can tighten the service policy.
	rec = httptest.NewRecorder()
	body = fakePostBody(t, []string{"--dialect", "sirius", "--host", "fixture.invalid", "--concurrency", "1", "--timeout", "2s", "--cpu", "500", "--memory", "2048"}, nil, inertScript)
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("tightened request failed: %d %s", rec.Code, rec.Body.String())
	}
	lastLimitsMu.Lock()
	gotTightened := lastLimits
	lastLimitsMu.Unlock()
	if gotTightened.CPU != 500 || gotTightened.Memory != 2048 || gotTightened.Timeout != 2*time.Second {
		t.Fatalf("unexpected tightened limits: %+v", gotTightened)
	}

	// Two concurrent requests (each asking for concurrency=2 across 4 targets)
	// must share the aggregate ceiling of 2 active invocations.
	peak.Store(0)
	runtimeCalls.Store(0)
	gateEnabled.Store(true)

	factsA := []scribe.Target{{Host: "a1.invalid"}, {Host: "a2.invalid"}, {Host: "a3.invalid"}, {Host: "a4.invalid"}}
	factsB := []scribe.Target{{Host: "b1.invalid"}, {Host: "b2.invalid"}, {Host: "b3.invalid"}, {Host: "b4.invalid"}}

	var wg sync.WaitGroup
	recs := make([]*httptest.ResponseRecorder, 2)
	for i, facts := range [][]scribe.Target{factsA, factsB} {
		wg.Add(1)
		go func(idx int, targets []scribe.Target) {
			defer wg.Done()
			r := httptest.NewRecorder()
			payload := fakePostBody(t, []string{"--dialect", "sirius", "--concurrency", "2"}, targets, inertScript)
			handler.ServeHTTP(r, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(payload)))
			recs[idx] = r
		}(i, facts)
	}

	select {
	case <-twoEntered:
	case <-time.After(2 * time.Second):
		close(hold)
		t.Fatal("timed out waiting for two concurrent invocations")
	}
	// Give the other request workers a brief window to contend for the shared ceiling.
	time.Sleep(25 * time.Millisecond)
	if p := peak.Load(); p != 2 {
		close(hold)
		t.Fatalf("peak concurrent invocations = %d, want 2", p)
	}
	close(hold)
	wg.Wait()

	if p := peak.Load(); p > int64(policy.MaxInvocations) {
		t.Fatalf("aggregate invocation ceiling exceeded: peak=%d ceiling=%d", p, policy.MaxInvocations)
	}
	if runtimeCalls.Load() != 8 {
		t.Fatalf("runtimeCalls = %d, want 8", runtimeCalls.Load())
	}
	for i, r := range recs {
		if r.Code != http.StatusOK {
			t.Fatalf("request %d status=%d body=%s", i, r.Code, r.Body.String())
		}
		results := decodeJSONLResults(t, r.Body.Bytes())
		if len(results) != 4 {
			t.Fatalf("request %d got %d results, want 4", i, len(results))
		}
		for _, res := range results {
			if res.Status != scribe.Completed || res.Verdict != scribe.Unknown {
				t.Fatalf("request %d unexpected result: %+v", i, res)
			}
		}
	}

	snap := svc.counters.snapshot()
	if snap.PolicyRejections != uint64(len(rejectedArgs)) || snap.Rejections != uint64(len(rejectedArgs)) {
		t.Fatalf("unexpected rejection counters: %+v", snap)
	}
	if snap.Admissions != 4 || snap.ActiveRequests != 0 || snap.ActiveInvocations != 0 {
		t.Fatalf("unexpected admission/active counters: %+v", snap)
	}
}

func TestServiceRequestDeadlineClientCancelAndNoAdmissionLeak(t *testing.T) {
	inertScript := []inlineScript{{ID: "inert.lua", Source: "-- inert fixture"}}
	facts := []scribe.Target{{Host: "h1.invalid"}, {Host: "h2.invalid"}, {Host: "h3.invalid"}}

	t.Run("server deadline cancels active and queued work and releases capacity", func(t *testing.T) {
		policy := servicePolicy{
			MaxRequests:     1,
			MaxInvocations:  1,
			RequestTimeout:  80 * time.Millisecond,
			ShutdownTimeout: time.Second,
			MaxCPU:          defaultMaxCPU,
			MaxMemory:       defaultMaxMemory,
		}
		var blockNext atomic.Bool
		blockNext.Store(true)
		factory := func(dialect scribe.Dialect, _ lua54.Options) (scribe.Runtime, error) {
			return &fakeServiceRuntime{
				dialect: dialect,
				execFn: func(ctx context.Context, task scribe.Task) (scribe.Output, error) {
					if blockNext.Load() {
						<-ctx.Done()
						return scribe.Output{}, ctx.Err()
					}
					return scribe.Output{Data: "ok"}, nil
				},
			}, nil
		}
		var logs bytes.Buffer
		svc, err := newHTTPService(policy, &logs, factory)
		if err != nil {
			t.Fatal(err)
		}
		handler := svc.handler()

		start := time.Now()
		rec := httptest.NewRecorder()
		body := fakePostBody(t, []string{"--dialect", "sirius", "--concurrency", "1"}, facts, inertScript)
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("request deadline stalled: %v", elapsed)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("got status %d, want 200 streaming terminal records (body=%q)", rec.Code, rec.Body.String())
		}
		if got := rec.Result().Trailer.Get(serviceReasonHeader); got != serviceReasonDeadlineExceeded {
			t.Fatalf("trailer %q = %q, want %q", serviceReasonHeader, got, serviceReasonDeadlineExceeded)
		}
		results := decodeJSONLResults(t, rec.Body.Bytes())
		if len(results) != 3 {
			t.Fatalf("got %d terminal records, want 3: %+v", len(results), results)
		}
		for _, res := range results {
			if res.Verdict != scribe.Unknown {
				t.Fatalf("expected unknown verdict on deadline: %+v", res)
			}
			if res.Status != scribe.Failed && res.Status != scribe.Cancelled {
				t.Fatalf("expected failed or cancelled status on deadline: %+v", res)
			}
			if !strings.Contains(res.Error, context.DeadlineExceeded.Error()) {
				t.Fatalf("expected deadline error detail: %+v", res)
			}
		}

		// Follow-up request must succeed immediately, proving no admission leak.
		blockNext.Store(false)
		rec2 := httptest.NewRecorder()
		body2 := fakePostBody(t, []string{"--dialect", "sirius", "--host", "after.invalid"}, nil, inertScript)
		handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body2)))
		if rec2.Code != http.StatusOK {
			t.Fatalf("follow-up request failed: %d %s", rec2.Code, rec2.Body.String())
		}
		snap := svc.counters.snapshot()
		if snap.Deadlines != 1 || snap.Admissions != 2 || snap.ActiveRequests != 0 || snap.ActiveInvocations != 0 {
			t.Fatalf("unexpected counters after deadline + recovery: %+v", snap)
		}
	})

	t.Run("client cancel exits cleanly and releases capacity", func(t *testing.T) {
		policy := servicePolicy{
			MaxRequests:     1,
			MaxInvocations:  1,
			RequestTimeout:  5 * time.Second,
			ShutdownTimeout: time.Second,
			MaxCPU:          defaultMaxCPU,
			MaxMemory:       defaultMaxMemory,
		}
		started := make(chan struct{})
		var startedOnce sync.Once
		var blockNext atomic.Bool
		blockNext.Store(true)
		factory := func(dialect scribe.Dialect, _ lua54.Options) (scribe.Runtime, error) {
			return &fakeServiceRuntime{
				dialect: dialect,
				execFn: func(ctx context.Context, _ scribe.Task) (scribe.Output, error) {
					if blockNext.Load() {
						startedOnce.Do(func() { close(started) })
						<-ctx.Done()
						return scribe.Output{}, ctx.Err()
					}
					return scribe.Output{Data: "ok"}, nil
				},
			}, nil
		}
		svc, err := newHTTPService(policy, nil, factory)
		if err != nil {
			t.Fatal(err)
		}
		handler := svc.handler()

		clientCtx, cancelClient := context.WithCancel(context.Background())
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			rec := httptest.NewRecorder()
			body := fakePostBody(t, []string{"--dialect", "sirius", "--concurrency", "1"}, facts, inertScript)
			req := httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)).WithContext(clientCtx)
			handler.ServeHTTP(rec, req)
			done <- rec
		}()

		select {
		case <-started:
		case <-time.After(2 * time.Second):
			cancelClient()
			t.Fatal("timed out waiting for active invocation")
		}
		cancelClient()

		var rec *httptest.ResponseRecorder
		select {
		case rec = <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("client cancel stalled")
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("got status %d, want 200 terminal records (body=%q)", rec.Code, rec.Body.String())
		}
		if got := rec.Result().Trailer.Get(serviceReasonHeader); got != serviceReasonClientCancelled {
			t.Fatalf("trailer %q = %q, want %q", serviceReasonHeader, got, serviceReasonClientCancelled)
		}
		results := decodeJSONLResults(t, rec.Body.Bytes())
		if len(results) != 3 {
			t.Fatalf("got %d terminal records, want 3", len(results))
		}
		for _, res := range results {
			if res.Status != scribe.Cancelled || res.Verdict != scribe.Unknown {
				t.Fatalf("expected cancelled/unknown terminal record: %+v", res)
			}
		}

		// Busy + malformed + recovery check.
		blockNext.Store(false)
		badRec := httptest.NewRecorder()
		handler.ServeHTTP(badRec, httptest.NewRequest(http.MethodPost, "/run", strings.NewReader("{bad json")))
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("malformed JSON got %d, want 400", badRec.Code)
		}
		okRec := httptest.NewRecorder()
		body2 := fakePostBody(t, []string{"--dialect", "sirius", "--host", "after.invalid"}, nil, inertScript)
		handler.ServeHTTP(okRec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body2)))
		if okRec.Code != http.StatusOK {
			t.Fatalf("recovery request failed: %d %s", okRec.Code, okRec.Body.String())
		}
		snap := svc.counters.snapshot()
		if snap.ClientCancels != 1 || snap.Admissions != 2 || snap.ActiveRequests != 0 || snap.ActiveInvocations != 0 {
			t.Fatalf("unexpected counters after client cancel + recovery: %+v", snap)
		}
	})

	t.Run("pre-stream deadline and client cancel return stable HTTP status and reason header", func(t *testing.T) {
		var runtimeCalls atomic.Int64
		factory := func(dialect scribe.Dialect, _ lua54.Options) (scribe.Runtime, error) {
			return &fakeServiceRuntime{
				dialect: dialect,
				execFn: func(ctx context.Context, _ scribe.Task) (scribe.Output, error) {
					runtimeCalls.Add(1)
					return scribe.Output{Data: "ok"}, nil
				},
			}, nil
		}

		// Pre-stream deadline: body delivery outlasts RequestTimeout so the
		// deadline expires before execution starts (works across OS timer ticks).
		deadSvc, err := newHTTPService(servicePolicy{
			MaxRequests:     1,
			MaxInvocations:  1,
			RequestTimeout:  15 * time.Millisecond,
			ShutdownTimeout: time.Second,
			MaxCPU:          defaultMaxCPU,
			MaxMemory:       defaultMaxMemory,
		}, nil, factory)
		if err != nil {
			t.Fatal(err)
		}
		body := fakePostBody(t, []string{"--dialect", "sirius", "--host", "pre.invalid"}, nil, inertScript)
		rec := httptest.NewRecorder()
		delayedBody := &delayedReader{delay: 60 * time.Millisecond, r: bytes.NewReader(body)}
		deadSvc.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", delayedBody))
		if rec.Code != http.StatusGatewayTimeout {
			t.Fatalf("pre-stream deadline status=%d, want 504 (body=%q)", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get(serviceReasonHeader); got != serviceReasonDeadlineExceeded {
			t.Fatalf("pre-stream deadline reason=%q, want %q", got, serviceReasonDeadlineExceeded)
		}
		if snap := deadSvc.counters.snapshot(); snap.Deadlines != 1 || snap.ActiveRequests != 0 {
			t.Fatalf("unexpected pre-stream deadline counters: %+v", snap)
		}

		// Pre-stream client cancel: cancelled before request enters execution.
		cancelSvc, err := newHTTPService(defaultServicePolicy(), nil, factory)
		if err != nil {
			t.Fatal(err)
		}
		cancelledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		rec2 := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)).WithContext(cancelledCtx)
		cancelSvc.handler().ServeHTTP(rec2, req)
		if rec2.Code != http.StatusRequestTimeout {
			t.Fatalf("pre-stream client cancel status=%d, want 408 (body=%q)", rec2.Code, rec2.Body.String())
		}
		if got := rec2.Header().Get(serviceReasonHeader); got != serviceReasonClientCancelled {
			t.Fatalf("pre-stream client cancel reason=%q, want %q", got, serviceReasonClientCancelled)
		}
		if runtimeCalls.Load() != 0 {
			t.Fatalf("pre-stream cancelled/expired requests invoked runtime %d times, want 0", runtimeCalls.Load())
		}
		if snap := cancelSvc.counters.snapshot(); snap.ClientCancels != 1 || snap.ActiveRequests != 0 {
			t.Fatalf("unexpected pre-stream client cancel counters: %+v", snap)
		}
	})

	t.Run("stalled upload hits request deadline and releases admission slot", func(t *testing.T) {
		policy := servicePolicy{
			MaxRequests:     1,
			MaxInvocations:  1,
			RequestTimeout:  80 * time.Millisecond,
			ShutdownTimeout: time.Second,
			MaxCPU:          defaultMaxCPU,
			MaxMemory:       defaultMaxMemory,
		}
		factory := func(dialect scribe.Dialect, _ lua54.Options) (scribe.Runtime, error) {
			return &fakeServiceRuntime{
				dialect: dialect,
				execFn: func(context.Context, scribe.Task) (scribe.Output, error) {
					return scribe.Output{Data: "ok"}, nil
				},
			}, nil
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		serverCtx, cancelServer := context.WithCancel(context.Background())
		serveDone := make(chan int, 1)
		var logs bytes.Buffer
		go func() { serveDone <- serveListener(serverCtx, listener, policy, &logs, factory) }()
		defer func() {
			cancelServer()
			<-serveDone
		}()

		pr, pw := io.Pipe()
		go func() {
			_, _ = pw.Write([]byte(`{"args":["--dialect","sirius"`))
		}()
		defer pw.Close()

		start := time.Now()
		resp, err := http.Post("http://"+listener.Addr().String()+"/run", "application/json", pr)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("stalled upload POST failed: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if elapsed > 2*time.Second {
			t.Fatalf("stalled upload held slot past request deadline: %v", elapsed)
		}
		if resp.StatusCode != http.StatusGatewayTimeout {
			t.Fatalf("stalled upload status=%d, want 504", resp.StatusCode)
		}
		if got := resp.Header.Get(serviceReasonHeader); got != serviceReasonDeadlineExceeded {
			t.Fatalf("stalled upload reason=%q, want %q", got, serviceReasonDeadlineExceeded)
		}

		// Subsequent valid request succeeds immediately, proving no slot leak.
		body := fakePostBody(t, []string{"--dialect", "sirius", "--host", "after-stall.invalid"}, nil, inertScript)
		resp2, err := http.Post("http://"+listener.Addr().String()+"/run", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("follow-up POST failed: %v", err)
		}
		defer resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK {
			t.Fatalf("follow-up status=%d, want 200", resp2.StatusCode)
		}
	})
}

func TestServiceBusyRejectionAndShutdownDrain(t *testing.T) {
	inertScript := []inlineScript{{ID: "inert.lua", Source: "-- inert fixture"}}
	facts := []scribe.Target{{Host: "s1.invalid"}, {Host: "s2.invalid"}, {Host: "s3.invalid"}}

	t.Run("busy rejection returns 503 with stable reason and recovers", func(t *testing.T) {
		policy := servicePolicy{
			MaxRequests:     1,
			MaxInvocations:  1,
			RequestTimeout:  5 * time.Second,
			ShutdownTimeout: time.Second,
			MaxCPU:          defaultMaxCPU,
			MaxMemory:       defaultMaxMemory,
		}
		entered := make(chan struct{})
		release := make(chan struct{})
		var gate atomic.Bool
		gate.Store(true)
		factory := func(dialect scribe.Dialect, _ lua54.Options) (scribe.Runtime, error) {
			return &fakeServiceRuntime{
				dialect: dialect,
				execFn: func(ctx context.Context, _ scribe.Task) (scribe.Output, error) {
					if gate.CompareAndSwap(true, false) {
						close(entered)
						select {
						case <-release:
						case <-ctx.Done():
							return scribe.Output{}, ctx.Err()
						}
					}
					return scribe.Output{Data: "ok"}, nil
				},
			}, nil
		}
		svc, err := newHTTPService(policy, nil, factory)
		if err != nil {
			t.Fatal(err)
		}
		handler := svc.handler()

		firstDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			rec := httptest.NewRecorder()
			body := fakePostBody(t, []string{"--dialect", "sirius", "--host", "first.invalid"}, nil, inertScript)
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
			firstDone <- rec
		}()

		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			close(release)
			t.Fatal("first request did not enter runtime")
		}

		busyRec := httptest.NewRecorder()
		body := fakePostBody(t, []string{"--dialect", "sirius", "--host", "second.invalid"}, nil, inertScript)
		handler.ServeHTTP(busyRec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
		if busyRec.Code != http.StatusServiceUnavailable {
			close(release)
			t.Fatalf("busy request status=%d, want 503", busyRec.Code)
		}
		if got := busyRec.Header().Get(serviceReasonHeader); got != serviceReasonBusy {
			close(release)
			t.Fatalf("busy reason=%q, want %q", got, serviceReasonBusy)
		}

		close(release)
		firstRec := <-firstDone
		if firstRec.Code != http.StatusOK {
			t.Fatalf("first request status=%d body=%s", firstRec.Code, firstRec.Body.String())
		}

		// Recovery request succeeds after busy rejection.
		afterRec := httptest.NewRecorder()
		handler.ServeHTTP(afterRec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
		if afterRec.Code != http.StatusOK {
			t.Fatalf("post-busy request failed: %d %s", afterRec.Code, afterRec.Body.String())
		}
		snap := svc.counters.snapshot()
		if snap.BusyRejections != 1 || snap.Rejections != 1 || snap.Admissions != 2 || snap.ActiveRequests != 0 {
			t.Fatalf("unexpected counters: %+v", snap)
		}
	})

	t.Run("server shutdown rejects new admissions and drains active and queued work", func(t *testing.T) {
		policy := servicePolicy{
			MaxRequests:     2,
			MaxInvocations:  1,
			RequestTimeout:  5 * time.Second,
			ShutdownTimeout: 2 * time.Second,
			MaxCPU:          defaultMaxCPU,
			MaxMemory:       defaultMaxMemory,
		}
		entered := make(chan struct{})
		var enteredOnce sync.Once
		factory := func(dialect scribe.Dialect, _ lua54.Options) (scribe.Runtime, error) {
			return &fakeServiceRuntime{
				dialect: dialect,
				execFn: func(ctx context.Context, _ scribe.Task) (scribe.Output, error) {
					enteredOnce.Do(func() { close(entered) })
					<-ctx.Done()
					return scribe.Output{}, ctx.Err()
				},
			}, nil
		}

		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		serverCtx, cancelServer := context.WithCancel(context.Background())
		var logBuf bytes.Buffer
		serveDone := make(chan int, 1)
		go func() {
			serveDone <- serveListener(serverCtx, listener, policy, &logBuf, factory)
		}()

		body := fakePostBody(t, []string{"--dialect", "sirius", "--concurrency", "1"}, facts, inertScript)
		type httpOutcome struct {
			status  int
			trailer string
			body    []byte
			err     error
		}
		respCh := make(chan httpOutcome, 1)
		go func() {
			resp, err := http.Post("http://"+listener.Addr().String()+"/run", "application/json", bytes.NewReader(body))
			if err != nil {
				respCh <- httpOutcome{err: err}
				return
			}
			defer resp.Body.Close()
			data, readErr := io.ReadAll(resp.Body)
			respCh <- httpOutcome{
				status:  resp.StatusCode,
				trailer: resp.Trailer.Get(serviceReasonHeader),
				body:    data,
				err:     readErr,
			}
		}()

		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			cancelServer()
			t.Fatal("timed out waiting for in-flight request")
		}

		cancelServer()

		var outcome httpOutcome
		select {
		case outcome = <-respCh:
		case <-time.After(2 * time.Second):
			t.Fatal("in-flight request did not finish during shutdown")
		}
		if outcome.err != nil {
			t.Fatalf("in-flight HTTP request error: %v", outcome.err)
		}
		if outcome.status != http.StatusOK {
			t.Fatalf("in-flight status=%d, want 200 terminal JSONL (body=%q)", outcome.status, string(outcome.body))
		}
		if outcome.trailer != serviceReasonShuttingDown {
			t.Fatalf("in-flight trailer=%q, want %q", outcome.trailer, serviceReasonShuttingDown)
		}
		results := decodeJSONLResults(t, outcome.body)
		if len(results) != 3 {
			t.Fatalf("got %d terminal records during shutdown, want 3: %+v", len(results), results)
		}
		for _, res := range results {
			if res.Status != scribe.Cancelled || res.Verdict != scribe.Unknown {
				t.Fatalf("expected cancelled/unknown result on shutdown: %+v", res)
			}
		}

		select {
		case code := <-serveDone:
			if code != 0 {
				t.Fatalf("serveListener returned %d, want 0", code)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("serveListener did not exit within shutdown budget")
		}

		// Direct service check: after beginShutdown, new requests are immediately rejected with 503 + service_shutting_down.
		svc, err := newHTTPService(policy, nil, factory)
		if err != nil {
			t.Fatal(err)
		}
		svc.beginShutdown()
		rec := httptest.NewRecorder()
		svc.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body)))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("post-shutdown status=%d, want 503", rec.Code)
		}
		if got := rec.Header().Get(serviceReasonHeader); got != serviceReasonShuttingDown {
			t.Fatalf("post-shutdown reason=%q, want %q", got, serviceReasonShuttingDown)
		}
		if snap := svc.counters.snapshot(); snap.Shutdowns != 1 || snap.ShutdownRejects != 1 || snap.Rejections != 1 {
			t.Fatalf("unexpected shutdown counters: %+v", snap)
		}
	})
}

func TestServiceCounterLogsCorrelateWithoutSensitiveData(t *testing.T) {
	policy := servicePolicy{
		MaxRequests:     1,
		MaxInvocations:  1,
		RequestTimeout:  50 * time.Millisecond,
		ShutdownTimeout: time.Second,
		MaxCPU:          1000,
		MaxMemory:       4096,
	}
	factory := func(dialect scribe.Dialect, _ lua54.Options) (scribe.Runtime, error) {
		return &fakeServiceRuntime{
			dialect: dialect,
			execFn: func(ctx context.Context, _ scribe.Task) (scribe.Output, error) {
				<-ctx.Done()
				return scribe.Output{}, ctx.Err()
			},
		}, nil
	}
	var logBuf bytes.Buffer
	svc, err := newHTTPService(policy, &logBuf, factory)
	if err != nil {
		t.Fatal(err)
	}
	handler := svc.handler()

	secretSource := "-- SECRET_LUA_SOURCE_MARKER"
	secretArg := `{"token":"SECRET_SUBMITTED_ARG_MARKER"}`
	secretHost := "secret-dest.invalid"
	secretIP := "198.51.100.77"
	scripts := []inlineScript{{ID: "secret-check.lua", Source: secretSource}}

	// 1. Policy rejection.
	rec1 := httptest.NewRecorder()
	body1 := fakePostBody(t, []string{"--dialect", "sirius", "--host", secretHost, "--ip", secretIP, "--args", secretArg, "--concurrency", "5"}, nil, scripts)
	handler.ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body1)))
	if rec1.Code != http.StatusBadRequest {
		t.Fatalf("policy rejection status=%d, want 400", rec1.Code)
	}

	// 2. Request deadline.
	rec2 := httptest.NewRecorder()
	body2 := fakePostBody(t, []string{"--dialect", "sirius", "--host", secretHost, "--ip", secretIP, "--args", secretArg}, nil, scripts)
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body2)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("deadline request status=%d, want 200", rec2.Code)
	}

	// 3. Shutdown + post-shutdown rejection.
	svc.beginShutdown()
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body2)))
	if rec3.Code != http.StatusServiceUnavailable {
		t.Fatalf("shutdown rejection status=%d, want 503", rec3.Code)
	}

	rawLogs := logBuf.String()
	for _, forbidden := range []string{"SECRET_LUA_SOURCE_MARKER", "SECRET_SUBMITTED_ARG_MARKER", secretHost, secretIP, "secret-check.lua"} {
		if strings.Contains(rawLogs, forbidden) {
			t.Fatalf("service counter logs leaked %q:\n%s", forbidden, rawLogs)
		}
	}

	type logEntry struct {
		Event    string                 `json:"event"`
		Reason   string                 `json:"reason"`
		Counters serviceCounterSnapshot `json:"counters"`
	}
	var entries []logEntry
	dec := json.NewDecoder(strings.NewReader(rawLogs))
	for {
		var entry logEntry
		err := dec.Decode(&entry)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("invalid service log JSON: %v\n%s", err, rawLogs)
		}
		entries = append(entries, entry)
	}
	if len(entries) != 4 {
		t.Fatalf("got %d log events, want 4: %+v", len(entries), entries)
	}
	finalCounters := entries[len(entries)-1].Counters
	want := svc.counters.snapshot()
	if finalCounters != want {
		t.Fatalf("final logged counters %+v != service counters %+v", finalCounters, want)
	}
	if want.Admissions != 1 || want.Rejections != 2 || want.PolicyRejections != 1 || want.ShutdownRejects != 1 || want.Deadlines != 1 || want.Shutdowns != 1 {
		t.Fatalf("unexpected final counters: %+v", want)
	}
}

func TestStandaloneCLIRetainsPerRunLimits(t *testing.T) {
	script := scriptFile(t, `return {api_version=1,action=function() return {data="cli-ok"} end}`)
	var out, diag bytes.Buffer
	// Concurrency 12 exceeds the HTTP service default --max-invocations (8),
	// and empty --strategy preserves scribe.New's default script-spray behavior.
	code := run(context.Background(), []string{
		"--dialect", "sirius",
		"--script", script,
		"--host", "fixture.invalid",
		"--concurrency", "12",
		"--cpu", "20000000",
		"--strategy", "",
	}, &out, &diag)
	if code != 0 {
		t.Fatalf("standalone CLI failed: code=%d diag=%s", code, diag.String())
	}
	results := decodeJSONLResults(t, out.Bytes())
	if len(results) != 1 || results[0].Status != scribe.Completed || results[0].Output.Data != "cli-ok" {
		t.Fatalf("unexpected CLI results: %+v", results)
	}
}
