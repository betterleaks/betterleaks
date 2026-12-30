package cmd

import (
	"fmt"
	"strconv"
	"time"

	"github.com/alecthomas/kong"

	"github.com/betterleaks/betterleaks/v2/internal/confidence"
)

// ScanFlags are shared by commands that detect findings from a source.
type ScanFlags struct {
	HMACKey           *string  `group:"scanning" name:"hmac-key" placeholder:"KEY" help:"HMAC fingerprint key; overrides BETTERLEAKS_FINGERPRINT_HMAC_KEY."`
	Jobs              int      `group:"scanning" name:"jobs" short:"j" help:"Detection concurrency (0 = 4 * GOMAXPROCS)."`
	MaxDecodeDepth    int      `group:"scanning" name:"max-decode-depth" default:"${max_decode_depth}" help:"Allow recursive decoding up to this depth."`
	DisableRule       []string `group:"scanning" name:"disable-rule" help:"Disable specific rules by id (repeatable; shorthand: -dr)."`
	IsolateRule       []string `group:"scanning" name:"isolate-rule" help:"Only enable specific rules by id (repeatable; shorthand: -ir)."`
	IgnoreFile        string   `group:"scanning" name:"ignore-file" env:"BETTERLEAKS_IGNORE_FILE" placeholder:"PATH" help:"Read value fingerprints from PATH (never auto-loaded)."`
	AllowSignatures   []string `group:"scanning" name:"allow-signature" sep:"none" help:"Allow marker matched literally on finding lines (repeatable; replaces default markers)."`
	NoAllowSignatures bool     `group:"scanning" name:"no-allow-signatures" help:"Disable all allow markers."`

	Output       string     `group:"output" name:"output" short:"o" placeholder:"PATH" help:"Write findings to PATH (.json or .jsonl; use '-' for stdout)."`
	JSONL        bool       `group:"output" name:"jsonl" help:"Print findings as JSONL."`
	Silent       bool       `group:"output" short:"s" help:"Suppress terminal findings and the banner."`
	NoBanner     bool       `group:"output" name:"no-banner" help:"Suppress banner."`
	Confidence   string     `group:"output" help:"Minimum confidence to include (low, medium, high)."`
	Redact       redactFlag `group:"output" placeholder:"PERCENT" help:"Redact secrets in findings, including report files. With no value, redact 100%; otherwise specify 0..100."`
	MatchContext string     `group:"output" name:"match-context" help:"Context around match: L (lines), C (columns/characters), e.g. 10L, 100C, -2C,+4C."`
	ExitCode     int        `group:"output" name:"exit-code" default:"${default_exit_code}" help:"Exit code for completed scans with findings (errors and incomplete scans exit 2)."`

	Validation           bool   `group:"validation" name:"validate" aliases:"validation" env:"BETTERLEAKS_VALIDATE" help:"Validate detected credentials against provider APIs (alias: --validation)."`
	Analysis             bool   `group:"validation" name:"analyze" short:"a" env:"BETTERLEAKS_ANALYZE" help:"Analyze credential identity and permissions; implies --validate."`
	ValidationStatus     string `group:"validation" name:"status" help:"Comma-separated validation statuses to include: valid, needs_validation, invalid, revoked, error, unknown, none (requires --validate or --analyze)."`
	ProviderWorkers      int    `group:"validation" name:"provider-workers" default:"${analyze_workers}" help:"Concurrent credential validation/analysis workers, independent of --jobs (0 = default)."`
	ProviderRuntimeFlags `embed:""`

	Diagnostics    string `group:"diagnostics" help:"Enable diagnostics: http or a comma-separated list of cpu,mem,trace,rules."`
	DiagnosticsDir string `group:"diagnostics" name:"diagnostics-dir" help:"Directory for diagnostics output (default: ./diagnostics)."`
}

func (f ScanFlags) Validate() error {
	if !f.validationEnabled() && f.ValidationStatus != "" {
		return fmt.Errorf("--status requires --validate or --analyze")
	}
	if f.NoAllowSignatures && len(f.AllowSignatures) > 0 {
		return fmt.Errorf("--allow-signature and --no-allow-signatures cannot be combined")
	}
	for _, signature := range f.AllowSignatures {
		if signature == "" {
			return fmt.Errorf("--allow-signature must not be empty")
		}
	}
	if f.Jobs < 0 {
		return fmt.Errorf("--jobs must be non-negative")
	}
	if _, err := confidence.Parse(f.Confidence); err != nil {
		return err
	}
	return f.ProviderRuntimeFlags.Validate()
}

func (f ScanFlags) validationEnabled() bool {
	return f.Validation || f.Analysis
}

func (f ScanFlags) analysisEnabled() bool {
	return f.Analysis
}

// ProviderRuntimeFlags configure requests made by validation, analysis, and revocation.
type ProviderRuntimeFlags struct {
	ProviderDebug       bool          `group:"validation" name:"provider-debug" help:"Include provider HTTP debug metadata in output."`
	ProviderTimeout     time.Duration `group:"validation" name:"provider-timeout" default:"10s" help:"Per-request timeout for provider checks."`
	ProviderMaxRequests int           `group:"validation" name:"provider-max-requests" help:"Maximum requests sent to each provider target (0 = unlimited)."`
	ProviderRPS         float64       `group:"validation" name:"provider-rps" help:"Global provider requests per second (0 = unlimited)."`
	ProviderRPSRule     []string      `group:"validation" name:"provider-rps-rule" help:"Rule-specific provider request rate as RULE=RPS (repeatable)."`
	ProviderEnvVars     []string      `group:"validation" name:"provider-env-vars" help:"Environment variable names provider Expr programs may read (repeatable)."`
}

func (f ProviderRuntimeFlags) Validate() error {
	if f.ProviderTimeout < 0 {
		return fmt.Errorf("--provider-timeout must be non-negative")
	}
	if f.ProviderMaxRequests < 0 {
		return fmt.Errorf("--provider-max-requests must be non-negative")
	}
	if err := validateProviderRPS(f.ProviderRPS); err != nil {
		return fmt.Errorf("--provider-rps: %w", err)
	}
	if _, err := parseProviderRuleRPS(f.ProviderRPSRule); err != nil {
		return fmt.Errorf("--provider-rps-rule: %w", err)
	}
	return nil
}

// redactFlag behaves like a boolean flag when no value is supplied, while
// still accepting --redact=PERCENT.
type redactFlag uint

func (r *redactFlag) Decode(ctx *kong.DecodeContext) error {
	if ctx.Scan.Peek().Type != kong.FlagValueToken {
		*r = 100
		return nil
	}
	token := ctx.Scan.Pop()
	value, ok := token.Value.(string)
	if !ok {
		return fmt.Errorf("expected redaction percentage, got %T", token.Value)
	}
	percent, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid redaction percentage %q: %w", value, err)
	}
	*r = redactFlag(percent)
	return nil
}

func (*redactFlag) IsBool() bool { return true }
