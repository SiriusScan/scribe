// Command scribe runs explicitly selected Lua scripts against a known endpoint.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/adapter/pingpp"
	"github.com/SiriusScan/scribe/capability/amqpcap"
	"github.com/SiriusScan/scribe/capability/httpcap"
	"github.com/SiriusScan/scribe/capability/mailcap"
	"github.com/SiriusScan/scribe/capability/smbcap"
	"github.com/SiriusScan/scribe/capability/sshcap"
	"github.com/SiriusScan/scribe/capability/tcpcap"
	"github.com/SiriusScan/scribe/capability/tdscap"
	"github.com/SiriusScan/scribe/capability/tlscap"
	"github.com/SiriusScan/scribe/capability/tlsnegcap"
	"github.com/SiriusScan/scribe/capability/udpcap"
	"github.com/SiriusScan/scribe/capability/vmwarecap"
	"github.com/SiriusScan/scribe/capability/xmppcap"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

var version = "dev"
var commit = "unknown"

const insecureTLSFlag = "insecure-tls"
const insecureTLSHelp = "disable HTTP server certificate verification when scanning hosts with self-signed or private-CA certificates"

func buildVersion() string {
	v, c := version, commit
	if info, ok := debug.ReadBuildInfo(); ok {
		if v == "dev" && info.Main.Version != "" {
			v = info.Main.Version
		}
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && c == "unknown" {
				c = s.Value
			}
		}
	}
	return fmt.Sprintf("scribe %s (%s)", v, c)
}

type scriptPaths []string

func (p *scriptPaths) String() string { return fmt.Sprint([]string(*p)) }

func (p *scriptPaths) Set(path string) error {
	if path == "" {
		return errors.New("script path must not be empty")
	}
	if len(*p) >= 64 {
		return errors.New("at most 64 script files may be selected per invocation")
	}
	*p = append(*p, path)
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

type inlineScript struct {
	ID     string `json:"id"`
	Source string `json:"source"`
}

const (
	formatJSONL         = "jsonl"
	formatEvidenceJSONL = "evidence-jsonl"
)

type runOptions struct {
	inline         []inlineScript
	facts          []scribe.Target
	hasFacts       bool
	input          io.Reader
	targetStream   func(context.Context) (scribe.Target, bool, error)
	policy         *servicePolicy
	files          *scriptDir
	onPathRefused  func()
	insecureTLS    bool
	runtimeFactory runtimeFactory
	wrapRuntime    func(scribe.Runtime) scribe.Runtime
	onPolicyError  func(*policyViolationError)
	onAdmitted     func()
	acceptEvidence bool
	onFormat       func(mediaType string)
	isClientCancel func() bool
}

func run(ctx context.Context, argv []string, stdout, stderr io.Writer) int {
	return runWithOptions(ctx, argv, runOptions{input: os.Stdin}, stdout, stderr)
}

func runScripts(ctx context.Context, argv []string, inline []inlineScript, stdout, stderr io.Writer) int {
	return runWithOptions(ctx, argv, runOptions{inline: inline}, stdout, stderr)
}

func runScriptsInput(ctx context.Context, argv []string, inline []inlineScript, input io.Reader, stdout, stderr io.Writer) int {
	return runWithOptions(ctx, argv, runOptions{inline: inline, input: input}, stdout, stderr)
}

func runWithOptions(ctx context.Context, argv []string, opts runOptions, stdout, stderr io.Writer) int {
	inline, input := opts.inline, opts.input
	if len(argv) > 0 && argv[0] == "serve" {
		return serve(ctx, argv[1:], stderr)
	}
	flags := flag.NewFlagSet("scribe", flag.ContinueOnError)
	flags.SetOutput(stderr)
	pingppPath := flags.String("pingpp-jsonl", "", "read pingpp.scan/v1 JSONL endpoint facts (CLI: - reads stdin)")
	factsJSONL := flags.String("facts-jsonl", "", "stream known endpoint facts from a JSONL file; at most 65536 records of 64 KiB")
	summary := flags.Bool("summary", false, "append a summary JSONL record")
	events := flags.Bool("events", false, "emit schema v1 SDK lifecycle events as JSONL")
	format := flags.String("format", formatJSONL, "output format: jsonl or evidence-jsonl (appends one terminal receipt)")
	correlationID := flags.String("correlation-id", "", "optional caller correlation token for --format evidence-jsonl")
	factsPath := flags.String("facts", "", "JSON array of known endpoint facts (maximum 1024)")
	community := flags.String("snmp-community", "", "explicit SNMP v2c planner community (empty disables)")
	strict := flags.Bool("strict-identification", false, "require declared matching product for clean verdicts")
	exhaustive := flags.Bool("exhaustive", false, "execute excluded scripts and report planner misses")
	listModules := flags.Bool("list-modules", false, "emit validated module metadata and lint warnings as JSONL without execution")
	check := flags.Bool("check", false, "compile and check literal module/API references without execution; dynamic access is not certified")
	showVersion := flags.Bool("version", false, "print module version and commit")
	var paths scriptPaths
	flags.Var(&paths, "script", "Lua script file (repeatable, at most 64)")
	dialect := flags.String("dialect", "", "required script contract: sirius or nse (experimental subset)")
	host := flags.String("host", "", "known hostname or IP address, without scheme or port")
	ip := flags.String("ip", "", "optional fixed connection IP, preserving logical host")
	port := flags.Int("port", 0, "known port, 1-65535; 0 for a host-only task")
	protocol := flags.String("protocol", "tcp", "known transport: tcp or udp")
	product := flags.String("product", "", "caller-supplied product identity")
	service := flags.String("service", "", "caller-supplied service name")
	state := flags.String("state", "", "caller-supplied port state, for example open; empty means unknown")
	useTLS := flags.Bool("tls", false, "known endpoint uses TLS")
	insecureTLS := flags.Bool(insecureTLSFlag, false, insecureTLSHelp)
	argsJSON := flags.String("args", "{}", "script arguments as a JSON object (at most 64 KiB)")
	plan := flags.Bool("plan", false, "report selection without executing scripts or probes")
	moduleInterval := flags.Duration("module-interval", 0, "minimum interval between starts of the same dialect/script per run")
	moduleConcurrency := flags.Int("module-concurrency", 0, "maximum concurrent invocations per dialect/script; 0 uses concurrency")
	globalInterval := flags.Duration("global-interval", 0, "minimum interval between all script starts per run")
	concurrency := flags.Int("concurrency", 4, "maximum concurrent scripts, 1-256")
	window := flags.Int("window", 0, "maximum pending plus active tasks; 0 uses 256 (1..65536)")
	hostConcurrency := flags.Int("host-concurrency", 0, "maximum concurrent scripts per host; 0 uses concurrency")
	hostInterval := flags.Duration("host-interval", 0, "minimum interval between script starts per host")
	hostErrors := flags.Int("host-error-budget", 0, "execution errors before skipping remaining host work; 0 disables")
	strategy := flags.String("strategy", string(scribe.ScriptSpray), "host-spray or script-spray")
	timeout := flags.Duration("timeout", 5*time.Second, "per-script runtime and host-call deadline")
	cpu := flags.Uint64("cpu", 10_000_000, "per-script Lua CPU accounting budget")
	memory := flags.Uint64("memory", 32<<20, "per-script Lua memory accounting budget in bytes")
	if err := flags.Parse(argv); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	fail := func(err error) int {
		if errors.Is(err, errPathNotAllowed) && opts.onPathRefused != nil {
			opts.onPathRefused()
		}
		fmt.Fprintf(stderr, "scribe: %v\n", err)
		return 1
	}
	explicit := make(map[string]bool)
	flags.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if opts.acceptEvidence {
		if explicit["format"] && *format != formatEvidenceJSONL {
			return fail(fmt.Errorf("conflicting format negotiation: Accept requests %s while --format specifies %q", formatEvidenceJSONL, *format))
		}
		*format = formatEvidenceJSONL
	}
	if *format != formatJSONL && *format != formatEvidenceJSONL {
		return fail(errors.New("--format must be jsonl or evidence-jsonl"))
	}
	evidenceMode := *format == formatEvidenceJSONL
	if *correlationID != "" {
		if !evidenceMode {
			return fail(errors.New("--correlation-id requires --format evidence-jsonl"))
		}
		if err := scribe.ValidateCorrelationID(*correlationID); err != nil {
			return fail(err)
		}
	}
	if evidenceMode && (*showVersion || *listModules || *check) {
		return fail(errors.New("--format evidence-jsonl is only supported for script execution"))
	}
	if opts.onFormat != nil {
		if evidenceMode {
			opts.onFormat(scribe.EvidenceMediaType)
		} else {
			opts.onFormat("application/x-ndjson")
		}
	}
	if *showVersion {
		fmt.Fprintln(stdout, buildVersion())
		return 0
	}
	if flags.NArg() != 0 {
		return fail(errors.New("unexpected positional arguments; use --script and --host"))
	}
	if *dialect != string(scribe.Sirius) && *dialect != string(scribe.NSE) {
		return fail(errors.New("--dialect must explicitly select sirius or nse"))
	}
	if len(paths)+len(inline) == 0 {
		return fail(errors.New("at least one --script file is required"))
	}
	if len(paths)+len(inline) > 64 {
		return fail(errors.New("at most 64 scripts may be selected per invocation"))
	}
	for _, script := range inline {
		if script.ID == "" || len(script.Source) == 0 || len(script.Source) > scribe.MaxSourceBytes {
			return fail(fmt.Errorf("inline script requires an id and 1-%d source bytes", scribe.MaxSourceBytes))
		}
	}
	if *port < 0 || *port > 65535 {
		return fail(errors.New("--port must be between 0 and 65535"))
	}
	if *timeout <= 0 || *cpu == 0 || *memory == 0 {
		return fail(errors.New("--timeout, --cpu, and --memory must be positive"))
	}
	if *concurrency < 1 || *concurrency > 256 {
		return fail(errors.New("--concurrency must be between 1 and 256"))
	}
	if opts.policy != nil {
		budget := runBudget{
			concurrency:       *concurrency,
			hostConcurrency:   *hostConcurrency,
			moduleConcurrency: *moduleConcurrency,
			timeout:           *timeout,
			cpu:               *cpu,
			memory:            *memory,
		}
		if err := opts.policy.apply(&budget, explicit); err != nil {
			var pErr *policyViolationError
			if errors.As(err, &pErr) && opts.onPolicyError != nil {
				opts.onPolicyError(pErr)
			}
			return fail(err)
		}
		*concurrency = budget.concurrency
		*timeout = budget.timeout
		*cpu = budget.cpu
		*memory = budget.memory
	}
	engineOpts := scribe.Options{
		Plan:                 *plan,
		ScriptTimeout:        *timeout,
		GlobalInterval:       *globalInterval,
		ModuleInterval:       *moduleInterval,
		ModuleConcurrency:    *moduleConcurrency,
		SNMPCommunity:        *community,
		StrictIdentification: *strict,
		Exhaustive:           *exhaustive,
		Concurrency:          *concurrency,
		Window:               *window,
		HostConcurrency:      *hostConcurrency,
		HostInterval:         *hostInterval,
		HostErrorBudget:      *hostErrors,
		Strategy:             scribe.Strategy(*strategy),
	}
	if _, err := scribe.New(engineOpts, validationRuntime(scribe.Dialect(*dialect))); err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	requestPaths := append([]string{*factsPath, *factsJSONL}, paths...)
	if *pingppPath != "-" {
		requestPaths = append(requestPaths, *pingppPath)
	}
	if err := opts.files.check(requestPaths...); err != nil {
		return fail(err)
	}
	if opts.onAdmitted != nil {
		opts.onAdmitted()
	}
	if *listModules {
		scripts := make([]scribe.Script, 0, len(paths)+len(inline))
		for _, path := range paths {
			if err := ctx.Err(); err != nil {
				return fail(err)
			}
			source, err := readSource(opts.files, path)
			if err != nil {
				return fail(err)
			}
			scripts = append(scripts, scribe.Script{ID: path, Dialect: scribe.Dialect(*dialect), Source: source})
		}
		for _, item := range inline {
			scripts = append(scripts, scribe.Script{ID: item.ID, Dialect: scribe.Dialect(*dialect), Source: []byte(item.Source)})
		}
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		index, err := scribe.NewIndex(scripts)
		if err != nil {
			return fail(err)
		}
		for _, module := range index.Modules() {
			if err := ctx.Err(); err != nil {
				return fail(err)
			}
			if err := json.NewEncoder(stdout).Encode(module); err != nil {
				return fail(err)
			}
		}
		return 0
	}
	if *check {
		failed := false
		for _, path := range paths {
			if err := ctx.Err(); err != nil {
				return fail(err)
			}
			source, err := readSource(opts.files, path)
			if err == nil {
				err = lua54.Check(scribe.Script{ID: filepath.Base(path), Dialect: scribe.Dialect(*dialect), Source: source})
				if err == nil && *strict {
					err = scribe.CheckIdentification(scribe.Script{ID: filepath.Base(path), Dialect: scribe.Dialect(*dialect), Source: source})
				}
			}
			report := struct {
				Script string `json:"script"`
				Status string `json:"status"`
				Error  string `json:"error,omitempty"`
			}{Script: path, Status: "checked"}
			if err != nil {
				report.Status = "error"
				report.Error = err.Error()
				failed = true
			}
			if err := json.NewEncoder(stdout).Encode(report); err != nil {
				return fail(err)
			}
		}
		for _, script := range inline {
			if err := ctx.Err(); err != nil {
				return fail(err)
			}
			err := lua54.Check(scribe.Script{ID: script.ID, Dialect: scribe.Dialect(*dialect), Source: []byte(script.Source)})
			if err == nil && *strict {
				err = scribe.CheckIdentification(scribe.Script{ID: script.ID, Dialect: scribe.Dialect(*dialect), Source: []byte(script.Source)})
			}
			report := map[string]string{"script": script.ID, "status": "checked"}
			if err != nil {
				report["status"] = "error"
				report["error"] = err.Error()
				failed = true
			}
			if err := json.NewEncoder(stdout).Encode(report); err != nil {
				return fail(err)
			}
		}
		if failed {
			return 1
		}
		return 0
	}
	sources := 0
	for _, active := range []bool{*factsPath != "", *factsJSONL != "", *pingppPath != "", opts.hasFacts, opts.targetStream != nil} {
		if active {
			sources++
		}
	}
	if sources > 1 {
		return fail(errors.New("choose --facts, --facts-jsonl or --pingpp-jsonl"))
	}
	target := scribe.Target{Host: *host, IP: *ip, Port: uint16(*port), Protocol: *protocol, Product: *product, Service: *service, State: *state, TLS: *useTLS}
	targets := []scribe.Target{target}
	targetStream := opts.targetStream
	if targetStream != nil {
		targets = nil
	}
	if *pingppPath == "-" {
		if input == nil {
			return fail(errors.New("--pingpp-jsonl - requires CLI stdin"))
		}
		targetStream = pingpp.NewReader(input).Next
		targets = nil
	} else if *pingppPath != "" {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		file, err := openRegularFile(opts.files, *pingppPath, "--pingpp-jsonl")
		if err != nil {
			return fail(err)
		}
		defer file.Close()
		targetStream = pingpp.NewReader(file).Next
		targets = nil
	}
	if *factsJSONL != "" {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		file, err := openRegularFile(opts.files, *factsJSONL, "--facts-jsonl")
		if err != nil {
			return fail(err)
		}
		defer file.Close()
		scan := bufio.NewScanner(file)
		scan.Buffer(make([]byte, 4096), 64<<10)
		count := 0
		targetStream = func(ctx context.Context) (scribe.Target, bool, error) {
			if err := ctx.Err(); err != nil {
				return scribe.Target{}, false, err
			}
			if !scan.Scan() {
				if err := scan.Err(); err != nil {
					return scribe.Target{}, false, err
				}
				if count == 0 {
					return scribe.Target{}, false, errors.New("facts require at least one target")
				}
				return scribe.Target{}, false, nil
			}
			count++
			if count > 65536 {
				return scribe.Target{}, false, errors.New("facts exceed 65536 targets")
			}
			var t scribe.Target
			if err := json.Unmarshal(scan.Bytes(), &t); err != nil {
				return t, false, fmt.Errorf("facts line %d: %w", count, err)
			}
			if err := t.Validate(); err != nil {
				return t, false, fmt.Errorf("facts line %d: %w", count, err)
			}
			return t, true, nil
		}
		targets = nil
	}
	if opts.hasFacts {
		targets = opts.facts
	}
	if *factsPath != "" {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		data, err := readSource(opts.files, *factsPath)
		if err != nil {
			return fail(err)
		}
		if err := json.Unmarshal(data, &targets); err != nil {
			return fail(err)
		}
	}
	if targetStream == nil && (len(targets) == 0 || len(targets) > 1024) {
		return fail(errors.New("facts require 1-1024 targets"))
	}
	for _, target := range targets {
		if err := target.Validate(); err != nil {
			return fail(err)
		}
	}
	if len(*argsJSON) > 64<<10 {
		return fail(errors.New("--args must be at most 64 KiB"))
	}
	var args map[string]any
	decoder := json.NewDecoder(strings.NewReader(*argsJSON))
	decoder.UseNumber()
	if err := decoder.Decode(&args); err != nil {
		return fail(fmt.Errorf("--args must be a JSON object: %w", err))
	}
	if args == nil {
		return fail(errors.New("--args must be a JSON object"))
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return fail(errors.New("--args must contain exactly one JSON object"))
	}
	tasks := make([]scribe.Task, 0, len(paths))
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		source, err := readSource(opts.files, path)
		if err != nil {
			return fail(err)
		}
		tasks = append(tasks, scribe.Task{
			Script: scribe.Script{ID: filepath.Base(path), Dialect: scribe.Dialect(*dialect), Source: source, Args: args},
			Target: target,
		})
	}
	for _, script := range inline {
		tasks = append(tasks, scribe.Task{Script: scribe.Script{ID: script.ID, Dialect: scribe.Dialect(*dialect), Source: []byte(script.Source), Args: args}, Target: target})
	}
	scripts := make([]scribe.Script, len(tasks))
	for i, t := range tasks {
		scripts[i] = t.Script
	}
	idx, err := scribe.NewIndex(scripts)
	if err != nil {
		return fail(err)
	}
	httpOptions := httpcap.Options{Timeout: *timeout}
	if *insecureTLS || opts.insecureTLS {
		httpOptions.TLSConfig = &tls.Config{InsecureSkipVerify: true}
	}
	httpClient, err := httpcap.New(httpOptions)
	if err != nil {
		return fail(err)
	}
	defer httpClient.Close()
	tlsClient, err := tlscap.New(tlscap.Options{Timeout: *timeout})
	if err != nil {
		return fail(err)
	}
	tlsNegClient, err := tlsnegcap.New(tlsnegcap.Options{Timeout: *timeout})
	if err != nil {
		return fail(err)
	}
	options := lua54.Options{
		Limits: lua54.Limits{CPU: *cpu, Memory: *memory, Timeout: *timeout},
		Functions: map[string]scribe.Function{
			"amqp.negotiate":        amqpcap.Function,
			"http.get":              httpClient.Function,
			"http.head":             httpClient.HeadFunction,
			"http.patch":            httpClient.PatchFunction,
			"http.post":             httpClient.PostFunction,
			"http.put":              httpClient.PutFunction,
			"mail.capabilities":    mailcap.Function,
			"smb.negotiate":         smbcap.Function,
			"ssh.handshake":         sshcap.Function,
			"tcp.exchange":          tcpcap.Function,
			"tds.prelogin":          tdscap.Function,
			"tls.certificate_chain": tlsClient.Function,
			tlsnegcap.Name:          tlsNegClient.Function,
			"udp.exchange":          udpcap.Function,
			"vmware.about":          vmwarecap.Function,
			"xmpp.features":         xmppcap.Function,
		},
	}
	var runtime scribe.Runtime
	if opts.runtimeFactory != nil {
		runtime, err = opts.runtimeFactory(scribe.Dialect(*dialect), options)
	} else if *dialect == string(scribe.Sirius) {
		runtime, err = lua54.NewNative(options)
	} else {
		runtime, err = lua54.NewNSE(options)
	}
	if err != nil {
		return fail(err)
	}
	if opts.wrapRuntime != nil {
		runtime = opts.wrapRuntime(runtime)
	}
	encoder := json.NewEncoder(stdout)
	var (
		writeErr         error
		producerErr      error
		deliveredResults int
		failedResults    int
	)
	writeRecord := func(v any) error {
		if writeErr != nil {
			return writeErr
		}
		if err := encoder.Encode(v); err != nil {
			writeErr = err
			return err
		}
		return nil
	}
	if *events {
		engineOpts.OnEvent = func(event scribe.Event) error { return writeRecord(event) }
	}
	engine, err := scribe.New(engineOpts, runtime)
	if err != nil {
		return fail(err)
	}
	if targetStream != nil {
		baseStream := targetStream
		targetStream = func(ctx context.Context) (scribe.Target, bool, error) {
			t, ok, err := baseStream(ctx)
			if err != nil {
				producerErr = err
				return t, ok, err
			}
			if ok {
				if vErr := t.Validate(); vErr != nil {
					producerErr = vErr
					return t, false, vErr
				}
			}
			return t, ok, nil
		}
	}
	counts := scribe.Summarize(nil)
	sink := func(result scribe.Result) error {
		if !*events {
			if err := writeRecord(result); err != nil {
				return err
			}
		}
		deliveredResults++
		if result.Status == scribe.Failed {
			failedResults++
		}
		if *summary {
			counts.Add(result)
		}
		return nil
	}
	if targetStream != nil {
		err = engine.RunTargetStream(ctx, idx, targetStream, sink)
	} else {
		err = engine.RunSelected(ctx, idx, targets, sink)
	}
	if writeErr != nil {
		return fail(err)
	}
	// When HTTP fails before delivering any record, leave the response unstarted
	// so the handler can return its established 4xx/5xx pre-stream status.
	if err != nil && deliveredResults == 0 && opts.policy != nil {
		return fail(err)
	}
	if *summary {
		if encodeErr := writeRecord(counts); encodeErr != nil {
			return fail(encodeErr)
		}
	}
	if evidenceMode {
		outcome, reason := classifyReceipt(ctx, err, producerErr, deliveredResults, failedResults, opts.isClientCancel)
		receipt, receiptErr := scribe.NewReceipt(deliveredResults, outcome, reason, *correlationID)
		if receiptErr != nil {
			return fail(receiptErr)
		}
		if encodeErr := writeRecord(receipt); encodeErr != nil {
			return fail(encodeErr)
		}
	}
	if err != nil {
		return fail(err)
	}
	return 0
}

func classifyReceipt(ctx context.Context, runErr, producerErr error, deliveredResults, failedResults int, isClientCancel func() bool) (scribe.ReceiptOutcome, scribe.ReceiptReason) {
	if runErr == nil {
		if deliveredResults == 0 {
			return scribe.ReceiptFinished, scribe.ReceiptReasonZeroResults
		}
		return scribe.ReceiptFinished, scribe.ReceiptReasonCompleted
	}
	if ctx.Err() != nil {
		cause := context.Cause(ctx)
		switch {
		case errors.Is(cause, errServiceShuttingDown):
			return scribe.ReceiptCancelled, scribe.ReceiptReasonServiceShuttingDown
		case errors.Is(cause, errRequestDeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(runErr, context.DeadlineExceeded):
			return scribe.ReceiptCancelled, scribe.ReceiptReasonDeadlineExceeded
		case isClientCancel != nil && isClientCancel():
			return scribe.ReceiptCancelled, scribe.ReceiptReasonClientCancelled
		default:
			return scribe.ReceiptCancelled, scribe.ReceiptReasonCancelled
		}
	}
	if producerErr != nil {
		return scribe.ReceiptFailed, scribe.ReceiptReasonInputError
	}
	if failedResults > 0 && runErr.Error() == fmt.Sprintf("%d script execution(s) failed", failedResults) {
		return scribe.ReceiptFailed, scribe.ReceiptReasonScriptFailed
	}
	return scribe.ReceiptFailed, scribe.ReceiptReasonExecutionError
}

func openRegularFile(files *scriptDir, path, flagName string) (*os.File, error) {
	info, err := files.stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s requires a regular file", flagName)
	}
	file, err := files.open(path)
	if err != nil {
		return nil, err
	}
	finfo, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !finfo.Mode().IsRegular() {
		_ = file.Close()
		return nil, fmt.Errorf("%s requires a regular file", flagName)
	}
	return file, nil
}

func readSource(files *scriptDir, path string) ([]byte, error) {
	info, err := files.stat(path)
	if err != nil {
		return nil, fmt.Errorf("read script %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("read script %q: requires a regular file", path)
	}
	file, err := files.open(path)
	if err != nil {
		return nil, fmt.Errorf("read script %q: %w", path, err)
	}
	defer file.Close()
	source, err := io.ReadAll(io.LimitReader(file, scribe.MaxSourceBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read script %q: %w", path, err)
	}
	if len(source) == 0 || len(source) > scribe.MaxSourceBytes {
		return nil, fmt.Errorf("script %q must contain 1-%d bytes", path, scribe.MaxSourceBytes)
	}
	return source, nil
}

type validationRuntime scribe.Dialect

func (r validationRuntime) Dialect() scribe.Dialect { return scribe.Dialect(r) }

func (r validationRuntime) Execute(context.Context, scribe.Task) (scribe.Output, error) {
	return scribe.Output{}, errors.New("validation runtime cannot execute")
}
