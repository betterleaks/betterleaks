package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/alecthomas/kong"
	"github.com/betterleaks/betterleaks/v2/analyze"
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/fingerprint"
	"github.com/betterleaks/betterleaks/v2/internal/logging"
	"github.com/betterleaks/betterleaks/v2/internal/urlredact"
	"github.com/betterleaks/betterleaks/v2/pipeline"
	"github.com/betterleaks/betterleaks/v2/regexp"
	regexpre2 "github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/prefilter"
	"github.com/betterleaks/betterleaks/v2/version"
	"golang.org/x/term"
)

const (
	bannerIndent = "  "
	plainLogo    = bannerIndent + "+ ○\n" + bannerIndent + "  ▾"
)

func isTerminalWriter(w io.Writer) bool {
	file, ok := w.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}

func printBanner(w io.Writer, noColor bool) {
	logo := plainLogo
	if !noColor && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && isTerminalWriter(w) {
		// Eight columns by four rows approximate a square in a typical terminal font.
		const tile = "\x1b[1;38;2;255;255;255;48;2;15;89;132m"
		const reset = "\x1b[0m"
		rows := []string{
			"        ",
			"  +  ○  ",
			"     ▾  ",
			"        ",
		}
		const rowStart = bannerIndent + tile
		logo = rowStart + strings.Join(rows, reset+"\n"+rowStart) + reset
	}
	_, _ = fmt.Fprintf(w, "\n%s\n\n%sbetterleaks %s\n\n", logo, bannerIndent, version.Version)
}

const configDescription = `config file path
order of precedence:
1. --config/-c
2. env var BETTERLEAKS_CONFIG
3. env var BETTERLEAKS_CONFIG_TOML with the file content
If none of these options are used, the embedded default config is used.
Config files in scan targets or the current directory are not loaded automatically.`

type GlobalFlags struct {
	Config       string      `short:"c"`
	LogLevel     string      `name:"log-level" short:"l" default:"info" help:"Log level: trace, debug, info, warn, error, fatal."`
	NoColor      bool        `name:"no-color" help:"Turn off color in terminal output."`
	RegexEngine  string      `name:"regex-engine" default:"re2" help:"Regex engine: stdlib or re2."`
	RegexpEngine string      `name:"regexp-engine" hidden:"" help:"Deprecated alias for --regex-engine."`
	Version      versionFlag `short:"V" help:"Print version information and quit."`
}

type CLI struct {
	GlobalFlags `embed:""`

	Auto        AutoCmd        `cmd:"" default:"withargs" help:"Detect and scan a local path or remote URL (auto may be omitted)."`
	Directory   DirectoryCmd   `cmd:"" name:"filesystem" aliases:"fs" help:"Scan files and directories."`
	URL         URLCmd         `cmd:"" name:"url" help:"Download and scan one HTTP(S) URL for secrets."`
	Git         GitCmd         `cmd:"" help:"Scan Git repositories for secrets."`
	GitHub      GitHubCmd      `cmd:"" name:"github" help:"Scan GitHub repositories and resources for secrets."`
	GitLab      GitLabCmd      `cmd:"" name:"gitlab" help:"Scan GitLab projects and resources for secrets."`
	HuggingFace HuggingFaceCmd `cmd:"" name:"huggingface" aliases:"hf" help:"Scan Hugging Face repositories and community resources for secrets."`
	S3          S3Cmd          `cmd:"" name:"s3" help:"Scan an S3 or S3-compatible bucket for secrets."`
	Container   ContainerCmd   `cmd:"" name:"container" aliases:"docker" help:"Scan container images, every platform, historical layers, and metadata."`
	Redact      RedactCmd      `cmd:"" help:"Redact detected secrets from a file or stdin."`
	Stdin       StdinCmd       `cmd:"" help:"Detect secrets from stdin."`
	Fingerprint FingerprintCmd `cmd:"" help:"Generate a value fingerprint from stdin (SHA-256, or HMAC-SHA-256 with a key)."`
	Validate    ValidateCmd    `cmd:"" help:"Validate a known secret without running detection."`
	Analyze     AnalyzeCmd     `cmd:"" help:"Check credential validity, identity, permissions, and severity."`
	Revoke      RevokeCmd      `cmd:"" help:"Revoke a known credential using its rule's revoke expression."`
	ConfigCmd   ConfigCmd      `cmd:"" name:"config" help:"Validate and inspect betterleaks configs."`
	VersionCmd  VersionCmd     `cmd:"" name:"version" help:"Display betterleaks version."`
}

type commandRuntime struct {
	context.Context
	stdin             io.Reader
	stdout            io.Writer
	stderr            io.Writer
	logger            *slog.Logger
	engine            regexp.Engine
	exit              func(int)
	ignoreFileFlagSet bool
}

func (r *commandRuntime) regexEngine() regexp.Engine {
	if r == nil || r.engine == nil {
		return regexp.Stdlib{}
	}
	return r.engine
}

var discardLogger = slog.New(slog.DiscardHandler)

func (r *commandRuntime) Logger() *slog.Logger {
	if r == nil || r.logger == nil {
		return discardLogger
	}
	return r.logger
}

func (r *commandRuntime) logContext() context.Context {
	if r == nil || r.Context == nil {
		return context.Background()
	}
	return r.Context
}

const (
	exitCodeOK       = 0
	exitCodeFindings = 1
	exitCodeError    = 2
)

func (r *commandRuntime) fatal(msg string, args ...any) {
	r.Logger().Log(r.logContext(), logging.LevelFatal, msg, args...)
	if r == nil || r.exit == nil {
		panic("command runtime exit function is not configured")
	}
	r.exit(exitCodeError)
}

// diagnostics manager is global to ensure it can be started before a scan
// begins and stopped after a scan completes.
var diagnosticsManager *DiagnosticsManager

const (
	BYTE     = 1.0
	KILOBYTE = BYTE * 1000
	MEGABYTE = KILOBYTE * 1000
	GIGABYTE = MEGABYTE * 1000
)

func initLog(globals *GlobalFlags, ctx *kong.Context, runtime *commandRuntime) error {
	logLevel := slog.LevelInfo
	var unknownLevel string
	switch strings.ToLower(globals.LogLevel) {
	case "trace":
		logLevel = logging.LevelTrace
	case "debug":
		logLevel = slog.LevelDebug
	case "info":
		logLevel = slog.LevelInfo
	case "warn":
		logLevel = slog.LevelWarn
	case "err", "error":
		logLevel = slog.LevelError
	case "fatal":
		logLevel = logging.LevelFatal
	default:
		logLevel = slog.LevelInfo
		unknownLevel = globals.LogLevel
	}
	runtime.logger = logging.NewConsole(runtime.stderr, logging.ConsoleOptions{
		Level:   logLevel,
		NoColor: globals.NoColor,
	})
	if unknownLevel != "" {
		runtime.Logger().Warn("unknown log level", "level", unknownLevel)
	}

	runtime.ignoreFileFlagSet = flagWasSet(ctx, "ignore-file")
	engineName := globals.RegexEngine
	if !flagWasSet(ctx, "regex-engine") && flagWasSet(ctx, "regexp-engine") {
		engineName = globals.RegexpEngine
	}
	switch engineName {
	case "re2":
		runtime.engine = regexpre2.RE2{}
	case "stdlib":
		runtime.engine = regexp.Stdlib{}
	default:
		return fmt.Errorf("unknown regex engine %q (valid values: re2, stdlib)", engineName)
	}
	return nil
}

func flagWasSet(ctx *kong.Context, name string) bool {
	for _, trace := range ctx.Path {
		if trace.Flag != nil && trace.Flag.Name == name {
			return true
		}
	}
	return false
}

var bannerPrinted bool

func initConfig(runtime *commandRuntime, globals *GlobalFlags, flags *ScanFlags) *config.Config {
	if !flags.NoBanner && !flags.Silent && !bannerPrinted {
		printBanner(runtime.stderr, globals.NoColor)
		bannerPrinted = true
	}
	if flags.ExitCode == exitCodeError {
		runtime.Logger().Warn("--exit-code=2 matches the exit code for errors and incomplete scans; omit --exit-code (default 1) or choose another value to keep them distinct")
	}
	runtime.Logger().Debug("using regex engine", "version", runtime.regexEngine().Version())
	resolved, err := resolveConfig(runtime, globals.Config, "")
	if err != nil {
		runtime.fatal("unable to load config", "error", err)
	}
	runtime.Logger().Debug("using config", "source", resolved.source)
	// Apply rule selection once, before any target constructs its engines.
	if err := applyRuleSelection(runtime.Logger(), flags.IsolateRule, flags.DisableRule, resolved.cfg); err != nil {
		runtime.fatal("unable to apply rule selection", "error", err)
	}
	return resolved.cfg
}

func initDiagnostics(runtime *commandRuntime, flags *ScanFlags) {
	var diagErr error
	diagnosticsManager, diagErr = NewDiagnosticsManager(flags.Diagnostics, flags.DiagnosticsDir, runtime.Logger())
	if diagErr != nil {
		runtime.fatal("Error initializing diagnostics", "error", diagErr)
	}

	if diagnosticsManager.Enabled {
		runtime.Context = diagnosticsManager.withContext(runtime.Context)
		runtime.Logger().Info("Starting diagnostics...")
		if diagErr := diagnosticsManager.StartDiagnostics(); diagErr != nil {
			runtime.fatal("Failed to start diagnostics", "error", diagErr)
		}
	}

}

func Execute() {
	ExecuteContext(context.Background())
}

func ExecuteContext(ctx context.Context) {
	runtime := &commandRuntime{
		Context: ctx,
		stdin:   os.Stdin,
		stdout:  os.Stdout,
		stderr:  os.Stderr,
		logger: logging.NewConsole(os.Stderr, logging.ConsoleOptions{
			Level: slog.LevelInfo,
		}),
		exit: os.Exit,
	}
	if err := runCLIWithErrorHandling(expandRuleFlagShorthands(os.Args[1:]), runtime); err != nil {
		runtime.fatal(err.Error())
	}
}

func runCLI(args []string, runtime *commandRuntime) error {
	cli := &CLI{}
	parser, err := newCLIParser(cli, runtime)
	if err != nil {
		return err
	}
	return runCLIWithParser(args, runtime, cli, parser)
}

func runCLIWithErrorHandling(args []string, runtime *commandRuntime) error {
	cli := &CLI{}
	parser, err := newCLIParser(cli, runtime)
	if err != nil {
		return err
	}
	err = runCLIWithParser(args, runtime, cli, parser)
	if err == nil {
		return nil
	}

	// Redact is a Unix filter. Keep errors off stdout (Kong's UsageOnError
	// writes help to stdout) and exit 2 on CLI, config, or runtime errors.
	var parseErr *kong.ParseError
	isRedact := errors.As(err, &parseErr) && parseErr.Context != nil &&
		parseErr.Context.Selected() != nil && parseErr.Context.Selected().Name == "redact"
	if !isRedact {
		routed := parser.commandFirstArgs(parser.Model.Node, args)
		isRedact = len(routed) > 0 && routed[0] == "redact"
	}
	if isRedact {
		fmt.Fprintln(runtime.stderr, "redact:", err)
		runtime.exit(exitCodeError)
		return nil
	}

	if parseErr == nil {
		return err
	}
	parser.FatalIfErrorf(cliExitError{error: err, code: exitCodeError})
	return nil
}

type cliExitError struct {
	error
	code int
}

func (e cliExitError) ExitCode() int { return e.code }
func (e cliExitError) Unwrap() error { return e.error }

func runCLIWithParser(args []string, runtime *commandRuntime, cli *CLI, parser *cliParser) error {
	if len(args) == 0 {
		args = []string{"--help"}
	}
	parsed, err := parser.Parse(args)
	if err != nil {
		return err
	}
	if err := initLog(&cli.GlobalFlags, parsed, runtime); err != nil {
		return err
	}
	return parsed.Run(runtime)
}

func newCLIParser(cli *CLI, runtime *commandRuntime) (*cliParser, error) {
	// Avoid kong.Vars here: Kong interpolates every top-level var against every
	// flag across all subcommands, which turns a multi-line help text into
	// hundreds of backtracking regex passes per parser construction.
	parser, err := kong.New(
		cli,
		kong.Name("betterleaks"),
		kong.Description("Betterleaks scans code, past or present, for secrets"),
		kong.Writers(runtime.stdout, runtime.stderr),
		kong.Exit(runtime.exit),
		kong.ConfigureHelp(kong.HelpOptions{Compact: true}),
		kong.Help(printCLIHelp),
		kong.Groups{
			"scanning":    "Scanning Options:",
			"output":      "Output Options:",
			"validation":  "Validation & Analysis Options:",
			"source":      "Source Options:",
			"diagnostics": "Diagnostics Options:",
		},
		kong.AutoGroup(func(kong.Visitable, *kong.Flag) *kong.Group {
			return &kong.Group{Key: "options", Title: "Options:"}
		}),
		kong.UsageOnError(),
	)
	if err != nil {
		return nil, err
	}
	for _, flag := range parser.Model.Flags {
		if flag.Name == "config" {
			flag.Help = configDescription
			flag.OrigHelp = configDescription
			break
		}
	}
	return &cliParser{Kong: parser}, nil
}

type versionFlag bool

func (v *versionFlag) Decode(*kong.DecodeContext) error {
	*v = true
	return nil
}

func (*versionFlag) IsBool() bool { return true }

func (versionFlag) BeforeApply(app *kong.Kong) error {
	_, _ = fmt.Fprintln(app.Stdout, version.Version)
	app.Exit(exitCodeOK)
	return nil
}

func newScanPipeline(runtime *commandRuntime, globals *GlobalFlags, flags *ScanFlags, cfg *config.Config, extraOptions ...scan.Option) (*pipeline.Pipeline, error) {
	if err := validateProviderRPS(flags.ProviderRPS); err != nil {
		return nil, fmt.Errorf("provider-rps: %w", err)
	}
	providerRPSByRule, err := parseProviderRuleRPS(flags.ProviderRPSRule)
	if err != nil {
		return nil, fmt.Errorf("provider-rps-rule: %w", err)
	}
	scannerOptions := []scan.Option{
		scan.WithRegexEngine(runtime.regexEngine()),
		scan.WithWorkers(flags.Jobs),
		scan.WithMaxDecodeDepth(flags.MaxDecodeDepth),
		scan.WithMinimumConfidence(flags.Confidence),
	}
	key, err := fingerprintKey(flags.HMACKey)
	if err != nil {
		return nil, err
	}
	if len(key) > 0 {
		scannerOptions = append(scannerOptions, scan.WithFingerprintKey(key))
	}
	if flags.NoAllowSignatures {
		scannerOptions = append(scannerOptions, scan.WithAllowSignatures())
	} else if len(flags.AllowSignatures) > 0 {
		scannerOptions = append(scannerOptions, scan.WithAllowSignatures(flags.AllowSignatures...))
	}
	if flags.MatchContext != "" {
		scannerOptions = append(scannerOptions, scan.WithMatchContext(flags.MatchContext))
	}
	if flags.Redact > 0 {
		scannerOptions = append(scannerOptions, scan.WithRedaction(uint(flags.Redact)))
	}
	scannerOptions = append(scannerOptions, scan.WithLogger(runtime.Logger()))
	scannerOptions = append(scannerOptions, extraOptions...)
	scanner, err := scan.New(cfg, scannerOptions...)
	if err != nil {
		return nil, fmt.Errorf("unable to create scanner: %w", err)
	}
	var analyzer *analyze.Analyzer
	var pipelineOptions []pipeline.Option
	if flags.validationEnabled() {
		statuses, statusErr := parseValidationStatuses(flags.ValidationStatus)
		if statusErr != nil {
			return nil, fmt.Errorf("status: %w", statusErr)
		}
		pipelineOptions = append(pipelineOptions, pipeline.WithValidationStatuses(statuses...))
		analyzer, err = analyze.New(cfg,
			analyze.WithRegexEngine(runtime.regexEngine()),
			analyze.WithLogger(runtime.Logger()),
			analyze.WithWorkers(resolveAnalyzeWorkers(flags.ProviderWorkers)),
			analyze.WithDebug(flags.ProviderDebug),
			analyze.WithTimeout(flags.ProviderTimeout),
			analyze.WithMaxRequestsPerTarget(flags.ProviderMaxRequests),
			analyze.WithRequestsPerSecond(flags.ProviderRPS),
			analyze.WithRequestsPerSecondByRule(providerRPSByRule),
			analyze.WithEnvVars(flags.ProviderEnvVars...),
		)
		if err != nil {
			return nil, fmt.Errorf("unable to create analyzer: %w", err)
		}
		if !flags.analysisEnabled() {
			pipelineOptions = append(pipelineOptions, pipeline.WithValidationOnly())
		}
		if !analyzer.HasValidation() {
			runtime.Logger().Debug("no enabled rules have validation expressions")
		}
		if flags.analysisEnabled() && !analyzer.HasAnalysis() {
			runtime.Logger().Debug("no enabled rules have analysis expressions")
		}
	}
	runner, err := pipeline.New(scanner, analyzer, pipelineOptions...)
	if err != nil {
		return nil, fmt.Errorf("unable to create pipeline: %w", err)
	}
	return runner, nil
}

func parseValidationStatuses(value string) ([]report.ValidationStatus, error) {
	var statuses []report.ValidationStatus
	for value := range strings.SplitSeq(value, ",") {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" {
			continue
		}
		if value == "none" {
			statuses = append(statuses, report.ValidationStatusNone)
			continue
		}
		status := report.ValidationStatus(value)
		switch status {
		case report.ValidationStatusValid,
			report.ValidationStatusNeedsValidation,
			report.ValidationStatusInvalid,
			report.ValidationStatusRevoked,
			report.ValidationStatusUnknown,
			report.ValidationStatusError:
			statuses = append(statuses, status)
		default:
			return nil, fmt.Errorf("invalid validation status %q", value)
		}
	}
	return statuses, nil
}

const ignoreFileEnv = "BETTERLEAKS_IGNORE_FILE"

type scanFilters struct {
	shouldSkip   sources.PrefilterFunc
	fingerprints []fingerprint.Hash
}

func loadScanFilters(runtime *commandRuntime, cfg *config.Config, ignorePath, source string) (scanFilters, error) {
	hashes, excluded, err := readIgnoreFile(runtime, ignorePath, source)
	if err != nil {
		return scanFilters{}, fmt.Errorf("unable to load ignore file: %w", err)
	}
	skip, err := compileScanPrefilter(runtime, cfg, excluded)
	if err != nil {
		return scanFilters{}, err
	}
	return scanFilters{shouldSkip: skip, fingerprints: hashes}, nil
}

func compileScanPrefilter(runtime *commandRuntime, cfg *config.Config, excluded []string) (sources.PrefilterFunc, error) {
	if cfg.Path != "" {
		excluded = append(slices.Clone(excluded), cfg.Path)
	}
	skip, err := prefilter.Compile(cfg.PrefilterExpr, prefilter.Options{
		ExcludedPaths: excluded,
		RegexEngine:   runtime.regexEngine(),
		Logger:        runtime.Logger(),
	})
	if err != nil {
		return nil, fmt.Errorf("unable to compile source prefilter: %w", err)
	}
	return skip, nil
}

func composeExcludedPaths(base sources.PrefilterFunc, excluded []string) sources.PrefilterFunc {
	if len(excluded) == 0 {
		return base
	}
	skipExcluded, _ := prefilter.Compile("", prefilter.Options{ExcludedPaths: excluded})
	if base == nil {
		return skipExcluded
	}
	return func(attributes map[string]string) bool {
		return skipExcluded(attributes) || base(attributes)
	}
}

func ignoreFileExclusions(ignorePath, source string) []string {
	if ignorePath == "" || source == "" {
		return nil
	}
	excluded := []string{ignorePath}
	ignoreAbs, ignoreErr := filepath.Abs(ignorePath)
	if ignoreErr == nil {
		excluded = append(excluded, ignoreAbs)
	}
	if info, err := os.Stat(source); err == nil && info.IsDir() {
		sourceAbs, sourceErr := filepath.Abs(source)
		if sourceErr == nil && ignoreErr == nil {
			if relative, err := filepath.Rel(sourceAbs, ignoreAbs); err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				excluded = append(excluded, relative)
			}
		}
	}
	return excluded
}

func readIgnoreFile(runtime *commandRuntime, ignorePath, source string) ([]fingerprint.Hash, []string, error) {
	if ignorePath == "" {
		return nil, nil, nil
	}

	file, err := os.Open(ignorePath)
	if err != nil {
		return nil, nil, fmt.Errorf("open %q: %w", ignorePath, err)
	}
	defer file.Close()

	hashes, diagnostics, readErr := fingerprint.Load(file)
	for _, diagnostic := range diagnostics {
		if runtime != nil && runtime.stderr != nil {
			_, _ = fmt.Fprintf(runtime.stderr, "warning: %s:%d: %s; entry ignored\n", ignorePath, diagnostic.Line, diagnostic.Reason)
		}
	}
	if readErr != nil {
		return nil, nil, fmt.Errorf("read %q: %w", ignorePath, readErr)
	}

	logSource := ignorePath
	if (runtime == nil || !runtime.ignoreFileFlagSet) && os.Getenv(ignoreFileEnv) == ignorePath {
		logSource = "env:" + ignoreFileEnv + ":" + ignorePath
	}
	runtime.Logger().Debug("using ignore file", "source", logSource)

	return hashes, ignoreFileExclusions(ignorePath, source), nil
}

func bytesConvert(bytes uint64) string {
	unit := ""
	value := float32(bytes)

	switch {
	case bytes >= GIGABYTE:
		unit = "GB"
		value = value / GIGABYTE
	case bytes >= MEGABYTE:
		unit = "MB"
		value = value / MEGABYTE
	case bytes >= KILOBYTE:
		unit = "KB"
		value = value / KILOBYTE
	case bytes >= BYTE:
		unit = "bytes"
	case bytes == 0:
		return "0"
	}

	stringValue := strings.TrimSuffix(
		fmt.Sprintf("%.2f", value), ".00",
	)

	return fmt.Sprintf("%s %s", stringValue, unit)
}

func addScanSummary(total *pipeline.ScanSummary, next pipeline.ScanSummary) {
	total.BytesInspected += next.BytesInspected
	total.DetectedFindings += next.DetectedFindings
	total.EmittedFindings += next.EmittedFindings
	if total.ValidationCounts == nil {
		total.ValidationCounts = make(map[report.ValidationStatus]int)
	}
	for status, count := range next.ValidationCounts {
		total.ValidationCounts[status] += count
	}
	sources.MergeMetadata(&total.Metadata, next.Metadata)
}

// maxScanErrorBytes bounds scan.error so large multi-error strings cannot
// bloat JSON reports or break line-buffered JSONL readers.
const maxScanErrorBytes = 4096

func formatScanError(err error) string {
	if err == nil {
		return ""
	}
	var parts []string
	collectScanErrorParts(err, &parts)
	var message string
	if len(parts) > 0 {
		message = strings.Join(parts, "; ")
	} else {
		message = urlredact.Error(err).Error()
	}
	if len(message) > maxScanErrorBytes {
		const marker = "... (truncated)"
		message = strings.ToValidUTF8(message[:maxScanErrorBytes-len(marker)], "") + marker
	}
	return message
}

func collectScanErrorParts(err error, parts *[]string) {
	if err == nil {
		return
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		for _, sub := range multi.Unwrap() {
			collectScanErrorParts(sub, parts)
		}
		return
	}
	*parts = append(*parts, urlredact.Error(err).Error())
}

func findingSummaryAndExit(runtime *commandRuntime, summary pipeline.ScanSummary, validationEnabled bool, findings *findingCollector, exitCode int, start time.Time, err error) {
	runtimeErr := runtime.Err()
	if err == nil {
		err = runtimeErr
	} else if runtimeErr != nil && !errors.Is(err, runtimeErr) {
		err = errors.Join(err, runtimeErr)
	}
	findings.scan.State = report.ScanStateIncomplete
	if err == nil {
		findings.scan.State = report.ScanStateComplete
	} else {
		findings.scan.Error = formatScanError(err)
	}
	findings.scan.BytesScanned = summary.BytesInspected
	findings.scan.Source.Metadata = summary.Metadata
	// Resolve cancellation before finalization so interrupted reports cannot be
	// marked complete. Close still writes their metadata and JSON delimiters.
	if outputErr := findings.Close(); outputErr != nil {
		runtime.fatal("failed to finish finding output", "error", outputErr)
	}

	if diagnosticsManager.Enabled {
		runtime.Logger().Debug("Finalizing diagnostics...")
		diagnosticsManager.StopDiagnostics()
	}

	if validationEnabled {
		runtime.Logger().Info("validation complete",
			"valid", summary.ValidationCounts[report.ValidationStatusValid],
			"needs_validation", summary.ValidationCounts[report.ValidationStatusNeedsValidation],
			"invalid", summary.ValidationCounts[report.ValidationStatusInvalid],
			"revoked", summary.ValidationCounts[report.ValidationStatusRevoked],
			"unknown", summary.ValidationCounts[report.ValidationStatusUnknown],
			"errors", summary.ValidationCounts[report.ValidationStatusError],
			"unchecked", summary.ValidationCounts[report.ValidationStatusNone],
		)
	}

	totalBytes := summary.BytesInspected
	bytesMsg := fmt.Sprintf("scanned ~%d bytes (%s)", totalBytes, bytesConvert(totalBytes))
	if err == nil {
		runtime.Logger().Info(fmt.Sprintf("%s in %s", bytesMsg, FormatDuration(time.Since(start))))
		if findings.Count() != 0 {
			runtime.Logger().Warn(fmt.Sprintf("leaks found: %d", findings.Count()))
		} else {
			runtime.Logger().Info("no leaks found")
		}
	} else {
		runtime.Logger().Warn(bytesMsg)
		runtime.Logger().Warn(fmt.Sprintf("incomplete scan ended after %s", FormatDuration(time.Since(start))))
		if findings.Count() != 0 {
			runtime.Logger().Warn(fmt.Sprintf("%d leaks found in incomplete scan", findings.Count()))
		} else {
			runtime.Logger().Warn("no leaks found in incomplete scan")
		}
	}

	if err != nil {
		runtime.exit(exitCodeError)
		return
	}

	if findings.Count() != 0 {
		runtime.exit(exitCode)
	}
}

func FormatDuration(d time.Duration) string {
	scale := 100 * time.Second
	// look for the max scale that is smaller than d
	for scale > d {
		scale = scale / 10
	}
	return d.Round(scale / 100).String()
}
