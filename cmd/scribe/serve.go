package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SiriusScan/scribe"
)

// runHandler deliberately delegates validation, execution and result encoding to run.
func runHandler() http.Handler {
	return runHandlerWithInsecureTLS(false)
}

func runHandlerWithInsecureTLS(insecureTLS bool) http.Handler {
	policy := defaultServicePolicy()
	policy.InsecureTLS = insecureTLS
	svc, err := newHTTPService(policy, nil, nil)
	if err != nil {
		panic(err)
	}
	return svc.handler()
}

func (s *httpService) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /run", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireJSON(w, r) {
			return
		}
		reason, admitted := s.admit()
		if !admitted {
			s.logEvent("admission_rejected", reason)
			detail := "server busy"
			if reason == serviceReasonShuttingDown {
				detail = "server shutting down"
			}
			writeServiceError(w, http.StatusServiceUnavailable, reason, detail)
			return
		}
		defer s.release()

		reqCtx, cancelReq := s.requestContext(r.Context())
		defer cancelReq()

		rc := http.NewResponseController(w)
		stopReadCancel := context.AfterFunc(reqCtx, func() {
			_ = rc.SetReadDeadline(time.Now())
		})
		defer stopReadCancel()

		r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
		var request struct {
			Facts   []scribe.Target `json:"facts"`
			Args    []string        `json:"args"`
			Scripts []inlineScript  `json:"scripts"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&request); err != nil {
			if s.handleContextEnd(w, r, reqCtx, false) {
				return
			}
			http.Error(w, "invalid request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
			if s.handleContextEnd(w, r, reqCtx, false) {
				return
			}
			http.Error(w, "expected one JSON object", http.StatusBadRequest)
			return
		}
		stopReadCancel()
		if s.handleContextEnd(w, r, reqCtx, false) {
			return
		}
		for _, arg := range request.Args {
			name, _, _ := strings.Cut(arg, "=")
			if name == "--"+insecureTLSFlag || name == "-"+insecureTLSFlag {
				http.Error(w, "--"+insecureTLSFlag+" must be set at server startup", http.StatusBadRequest)
				return
			}
			if arg == "serve" || arg == "--version" || arg == "-version" || arg == "--help" || arg == "-help" || arg == "-h" {
				http.Error(w, "expected execution arguments", http.StatusBadRequest)
				return
			}
		}

		// Buffer only enough to identify pre-execution failures; results stream as JSONL.
		out := &resultWriter{w: w, contentType: "application/x-ndjson"}
		var diagnostics bytes.Buffer
		var policyErr *policyViolationError
		pathRefused := false
		var targetStream func(context.Context) (scribe.Target, bool, error)
		if s.targetStreamFactory != nil {
			targetStream = s.targetStreamFactory()
		}
		code := runWithOptions(reqCtx, request.Args, runOptions{
			inline:         request.Scripts,
			facts:          request.Facts,
			hasFacts:       request.Facts != nil,
			targetStream:   targetStream,
			policy:         &s.policy,
			files:          s.policy.Access.files,
			onPathRefused:  func() { pathRefused = true },
			insecureTLS:    s.policy.InsecureTLS,
			runtimeFactory: s.runtimeFactory,
			wrapRuntime:    s.wrapRuntime,
			onPolicyError:  func(err *policyViolationError) { policyErr = err },
			onAdmitted:     func() { s.counters.Admissions.Add(1) },
			acceptEvidence: acceptsEvidenceJSONL(r.Header.Get("Accept")),
			onFormat:       func(mediaType string) { out.contentType = mediaType },
			isClientCancel: func() bool { return r.Context().Err() != nil },
		}, out, &diagnostics)

		if policyErr != nil {
			s.counters.Rejections.Add(1)
			s.counters.PolicyRejections.Add(1)
			s.logEvent("admission_rejected", serviceReasonPolicyExceeded)
			if !out.started {
				writeServiceError(w, http.StatusBadRequest, serviceReasonPolicyExceeded, policyErr.Error())
			}
			return
		}
		if pathRefused {
			s.countAccessRejection(serviceReasonPathNotAllowed)
			if out.started {
				w.Header().Set(serviceReasonHeader, serviceReasonPathNotAllowed)
			} else {
				writeServiceError(w, http.StatusForbidden, serviceReasonPathNotAllowed, errPathNotAllowed.Error())
			}
			return
		}

		if s.handleContextEnd(w, r, reqCtx, out.started) {
			return
		}

		if !out.started {
			if code != 0 {
				http.Error(w, diagnostics.String(), http.StatusBadRequest)
			} else {
				http.Error(w, "no results", http.StatusBadRequest)
			}
		}
	})
	return s.protect(mux)
}

func (s *httpService) handleContextEnd(w http.ResponseWriter, r *http.Request, reqCtx context.Context, started bool) bool {
	cause := context.Cause(reqCtx)
	switch {
	case errors.Is(cause, errServiceShuttingDown):
		s.counters.ShutdownCancels.Add(1)
		s.logEvent("request_cancelled", serviceReasonShuttingDown)
		if started {
			w.Header().Set(serviceReasonHeader, serviceReasonShuttingDown)
		} else {
			writeServiceError(w, http.StatusServiceUnavailable, serviceReasonShuttingDown, "server shutting down")
		}
		return true
	case errors.Is(cause, errRequestDeadlineExceeded):
		s.counters.Deadlines.Add(1)
		s.logEvent("request_deadline_exceeded", serviceReasonDeadlineExceeded)
		if started {
			w.Header().Set(serviceReasonHeader, serviceReasonDeadlineExceeded)
		} else {
			writeServiceError(w, http.StatusGatewayTimeout, serviceReasonDeadlineExceeded, "request deadline exceeded")
		}
		return true
	case r.Context().Err() != nil:
		s.counters.ClientCancels.Add(1)
		s.logEvent("request_cancelled", serviceReasonClientCancelled)
		if started {
			w.Header().Set(serviceReasonHeader, serviceReasonClientCancelled)
		} else {
			writeServiceError(w, http.StatusRequestTimeout, serviceReasonClientCancelled, "client cancelled request")
		}
		return true
	}
	return false
}

type resultWriter struct {
	w           http.ResponseWriter
	contentType string
	started     bool
}

func (w *resultWriter) Write(p []byte) (int, error) {
	if !w.started {
		ct := w.contentType
		if ct == "" {
			ct = "application/x-ndjson"
		}
		w.w.Header().Set("Content-Type", ct)
		w.w.Header().Add("Trailer", serviceReasonHeader)
		w.w.WriteHeader(http.StatusOK)
		w.started = true
	}
	n, err := w.w.Write(p)
	if err != nil {
		return n, err
	}
	if err := http.NewResponseController(w.w).Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return n, err
	}
	return n, nil
}

func acceptsEvidenceJSONL(header string) bool {
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		mediaType, params, _ := strings.Cut(part, ";")
		if !strings.EqualFold(strings.TrimSpace(mediaType), scribe.EvidenceMediaType) {
			continue
		}
		if hasZeroQuality(params) {
			continue
		}
		return true
	}
	return false
}

func hasZeroQuality(params string) bool {
	for _, param := range strings.Split(params, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
			continue
		}
		q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err == nil && q <= 0 {
			return true
		}
	}
	return false
}

func serve(ctx context.Context, args []string, stderr io.Writer) int {
	defaults := defaultServicePolicy()
	flags := flag.NewFlagSet("scribe serve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	listen := flags.String("listen", "127.0.0.1:8080", "HTTP listen address")
	insecureTLS := flags.Bool(insecureTLSFlag, false, insecureTLSHelp)
	maxRequests := flags.Int("max-requests", defaults.MaxRequests, "maximum simultaneous accepted POST /run batches, 1-256")
	maxInvocations := flags.Int("max-invocations", defaults.MaxInvocations, "maximum aggregate concurrent script invocations across all requests, 1-256")
	requestTimeout := flags.Duration("request-timeout", defaults.RequestTimeout, "wall-clock deadline covering preparation and execution of each POST /run request")
	shutdownTimeout := flags.Duration("shutdown-timeout", defaults.ShutdownTimeout, "bounded wait on shutdown for cooperative workers and response writer cleanup")
	maxCPU := flags.Uint64("max-cpu", defaults.MaxCPU, "maximum per-script Lua CPU accounting budget permitted in POST /run")
	maxMemory := flags.Uint64("max-memory", defaults.MaxMemory, "maximum per-script Lua memory accounting budget in bytes permitted in POST /run")
	access := registerAccessFlags(flags)
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "scribe serve: unexpected positional arguments")
		return 1
	}
	policy := servicePolicy{
		MaxRequests:     *maxRequests,
		MaxInvocations:  *maxInvocations,
		RequestTimeout:  *requestTimeout,
		ShutdownTimeout: *shutdownTimeout,
		MaxCPU:          *maxCPU,
		MaxMemory:       *maxMemory,
		InsecureTLS:     *insecureTLS,
	}
	if err := policy.validate(); err != nil {
		fmt.Fprintf(stderr, "scribe serve: %v\n", err)
		return 1
	}
	accessPolicy, addr, err := access.open(*listen)
	if err != nil {
		fmt.Fprintf(stderr, "scribe serve: %v\n", err)
		return 1
	}
	defer accessPolicy.close()
	policy.Access = accessPolicy
	// Bind the address that was checked; resolving the name again could differ.
	listener, err := net.ListenTCP("tcp", addr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	access.warnUnauthenticated(addr, stderr)
	return serveListener(ctx, listener, policy, stderr, nil)
}

func serveListener(ctx context.Context, listener net.Listener, policy servicePolicy, stderr io.Writer, factory runtimeFactory) int {
	svc, err := newHTTPService(policy, stderr, factory)
	if err != nil {
		fmt.Fprintf(stderr, "scribe serve: %v\n", err)
		_ = listener.Close()
		return 1
	}
	writeTimeout := policy.RequestTimeout + policy.ShutdownTimeout
	if writeTimeout < policy.RequestTimeout {
		writeTimeout = policy.RequestTimeout
	}
	server := &http.Server{
		Handler:           svc.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       writeTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		// net/http otherwise answers "OPTIONS *" itself, ahead of the access checks.
		DisableGeneralOptionsHandler: true,
		BaseContext:                  func(net.Listener) context.Context { return svc.runCtx },
	}
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
			svc.beginShutdown()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), policy.ShutdownTimeout)
			defer cancel()
			if err := server.Shutdown(shutdownCtx); err != nil {
				_ = server.Close()
				svc.logEvent("service_shutdown_timeout", serviceReasonShuttingDown)
			} else {
				svc.logEvent("service_shutdown_complete", serviceReasonShuttingDown)
			}
		case <-done:
			svc.cancelRuns(errServiceShuttingDown)
		}
	}()
	err = server.Serve(listener)
	close(done)
	<-stopped
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
