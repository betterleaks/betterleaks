package config

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp/syntax"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	gv "github.com/hashicorp/go-version"
	"github.com/pelletier/go-toml/v2"

	"github.com/betterleaks/betterleaks/v2/version"
)

var (
	//go:embed betterleaks.toml
	defaultConfig string
	discardLogger = slog.New(slog.DiscardHandler)
)

const maxExtendDepth = 2

// rawConfig keeps loading instructions separate from the resolved configuration.
type rawConfig struct {
	Config
	Extend extendConfig `toml:"extend"`
	logger *slog.Logger
}

// Config is a configuration struct that contains detection rules and filters.
type Config struct {
	Title       string `toml:"title"`
	Path        string `toml:"-"`
	Description string `toml:"description"`
	// Rules is the resolved rule set in deterministic configuration order.
	// Scanner construction derives all lookup and dispatch indexes from it.
	Rules []Rule `toml:"rules"`

	MinVersion string `toml:"minVersion"`

	// PrefilterExpr is a global expression (attributes only) evaluated before any
	// per-match work. Returns true = skip this fragment entirely; false = keep.
	PrefilterExpr string `toml:"prefilter"`
	// FilterExpr is a global expression (attributes + finding) evaluated per match.
	// Returns true = skip (discard) this finding; false = keep.
	FilterExpr string `toml:"filter"`
}

// LoadOption configures a config loading operation.
type LoadOption func(*loadOptions)

type loadOptions struct {
	logger *slog.Logger
}

// WithLogger sends config loading diagnostics to logger. A nil logger discards
// diagnostics, which is also the default for library callers.
func WithLogger(logger *slog.Logger) LoadOption {
	return func(options *loadOptions) {
		if logger == nil {
			logger = discardLogger
		}
		options.logger = logger
	}
}

func resolveLoadOptions(options []LoadOption) loadOptions {
	resolved := loadOptions{logger: discardLogger}
	for _, option := range options {
		if option != nil {
			option(&resolved)
		}
	}
	return resolved
}

// extendConfig describes the unresolved config extension requested by TOML.
type extendConfig struct {
	Path          string   `toml:"path"`
	UseDefault    bool     `toml:"useDefault"`
	DisabledRules []string `toml:"disabledRules"`
}

func ParseTOML(data []byte, path string, options ...LoadOption) (*Config, error) {
	cfg, err := parseTOML(data, path, options)
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func parseTOML(data []byte, path string, options []LoadOption) (*Config, error) {
	loadOptions := resolveLoadOptions(options)
	rc := rawConfig{Config: Config{Path: path}, logger: loadOptions.logger}
	if err := rc.decode(data); err != nil {
		return nil, err
	}
	if err := rc.resolve(0); err != nil {
		return nil, err
	}
	cfg := rc.Config
	if cfg.Rules == nil {
		cfg.Rules = []Rule{}
	}
	for i := range cfg.Rules {
		rule := &cfg.Rules[i]
		if rule.Keywords == nil {
			rule.Keywords = []string{}
		}
		for i, keyword := range rule.Keywords {
			rule.Keywords[i] = strings.ToLower(keyword)
		}
		if rule.Tags == nil {
			rule.Tags = []string{}
		}
	}
	return &cfg, nil
}

func (rc *rawConfig) decode(data []byte) error {
	err := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(rc)
	var unknown *toml.StrictMissingError
	if errors.As(err, &unknown) {
		fields := make([]string, 0, len(unknown.Errors))
		for _, field := range unknown.Errors {
			line, column := field.Position()
			fields = append(fields, fmt.Sprintf("%s (line %d, column %d)", strings.Join(field.Key(), "."), line, column))
		}
		err = fmt.Errorf("unknown configuration fields: %s: %w", strings.Join(fields, ", "), err)
	}
	if err != nil && rc.Path != "" {
		return fmt.Errorf("config %q: %w", rc.Path, err)
	}
	return err
}

func ParseTOMLString(content, path string, options ...LoadOption) (*Config, error) {
	return ParseTOML([]byte(content), path, options...)
}

func LoadFile(path string, options ...LoadOption) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseTOML(data, path, options...)
}

// Default returns the embedded configuration. Tests validate it, and New
// validates any configuration it is given, so Default does not parse every
// pattern a second time.
func Default(options ...LoadOption) (*Config, error) {
	return parseTOML([]byte(defaultConfig), "", options)
}

func validateMinVersion(logger *slog.Logger, minVersion, configPath string) error {
	if logger == nil {
		logger = discardLogger
	}
	if minVersion == "" {
		logger.Debug("no minVersion specified in config; consider adding minVersion to ensure compatibility", "config_path", configPath)
		return nil
	}

	minimum, err := gv.NewSemver(minVersion)
	if err != nil {
		return fmt.Errorf("invalid minVersion %q: %w", minVersion, err)
	}
	if version.Version == version.DefaultMsg {
		logger.Debug("dev build, skipping minVersion comparison", "required", minVersion)
		return nil
	}
	current, err := gv.NewSemver(version.Version)
	if err != nil {
		return fmt.Errorf("unable to parse current betterleaks version: %w", err)
	}
	if current.LessThan(minimum) {
		return fmt.Errorf("config %q requires Betterleaks %s or newer; running %s", configPath, minVersion, version.Version)
	}
	return nil
}

// Rule returns the rule with the requested ID.
func (c *Config) Rule(id string) (Rule, bool) {
	if c == nil {
		return Rule{}, false
	}
	for _, rule := range c.Rules {
		if rule.ID == id {
			return rule, true
		}
	}
	return Rule{}, false
}

// Hash identifies the resolved configuration, including rule order, finding
// metadata, global filters, and validate, analyze, and revoke expressions. Config
// title, description, path, minimum version, and rule tests are excluded.
//
// The hash describes the current configuration; it is not cached or validated.
// Compute it after customization, from the same state used to construct the
// scanner and source filters. A nil Config returns an empty string.
//
// This is one cache-key input, not an identity for scan results: callers must
// also account for input, source and scanner options, implementation versions,
// and output policy. The result is a lowercase SHA-256 hex string.
func (c *Config) Hash() string {
	if c == nil {
		return ""
	}
	data := appendHashString(nil, c.PrefilterExpr)
	data = appendHashString(data, c.FilterExpr)
	data = binary.AppendUvarint(data, uint64(len(c.Rules)))
	for _, rule := range c.Rules {
		// Every component definition is already present in the resolved rules.
		data = appendHashRule(data, rule)
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// RuleHash identifies a rule and its required and optional component definitions,
// including finding metadata and validate, analyze, and revoke expressions.
// Global filters are excluded. The resolved configuration must
// pass Validate, and ruleID must exist. No provider expressions are compiled.
//
// An unchanged hash does not guarantee unchanged final findings: global filters
// and competing rules can still affect them. Use Hash for the complete
// configuration. Like Hash, this describes current config data rather
// than an existing scanner's snapshot. The result is a lowercase SHA-256 hex string.
func (c *Config) RuleHash(ruleID string) (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	rule, ok := c.Rule(ruleID)
	if !ok {
		return "", fmt.Errorf("rule %q not found in config", ruleID)
	}
	return c.ruleHash(rule), nil
}

// RuleHashes returns the component-aware hash of every rule,
// keyed by rule ID. It validates the configuration once. The returned map belongs
// to the caller and does not change when Config is modified.
func (c *Config) RuleHashes() (map[string]string, error) {
	return c.RuleHashesFunc(nil)
}

// RuleHashesFunc is RuleHashes for a caller that also analyzes the rules'
// regexes. Validation parses each one, and visit receives each rule's index and
// parsed regex, nil for a path-only rule, so the caller need not parse it again.
// Rules are checked concurrently, so visit may run on several goroutines at
// once and in any order. It returns the first error, in rule order, from
// validation or visit.
func (c *Config) RuleHashesFunc(visit func(int, *syntax.Regexp) error) (map[string]string, error) {
	if err := c.validate(visit); err != nil {
		return nil, err
	}
	hashes := make(map[string]string, len(c.Rules))
	for _, rule := range c.Rules {
		hashes[rule.ID] = c.ruleHash(rule)
	}
	return hashes, nil
}

func (c *Config) ruleHash(rule Rule) string {
	data := appendHashRule(nil, rule)
	for _, component := range rule.Components {
		// Validate ensures references exist and components have no components.
		componentRule, _ := c.Rule(component.RuleID)
		data = appendHashRule(data, componentRule)
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// Length prefixes preserve field boundaries and arbitrary string bytes. Keep
// this explicit field order stable to avoid invalidating unchanged configs.
// Nil and empty slices intentionally share an encoding.
func appendHashRule(data []byte, rule Rule) []byte {
	data = appendHashString(data, rule.ID)
	data = appendHashString(data, rule.Description)
	data = appendHashString(data, rule.Regex)
	data = appendHashString(data, rule.Path)
	data = binary.AppendVarint(data, int64(rule.ValueGroup))
	data = appendHashStrings(data, rule.Keywords)
	data = appendHashStrings(data, rule.Tags)
	data = binary.AppendVarint(data, int64(rule.Specificity))
	data = appendHashString(data, rule.Confidence)
	data = appendHashString(data, rule.FilterExpr)
	if rule.SkipReport {
		data = append(data, 1)
	} else {
		data = append(data, 0)
	}
	data = binary.AppendUvarint(data, uint64(len(rule.Components)))
	for _, component := range rule.Components {
		data = appendHashString(data, component.RuleID)
		data = appendHashString(data, component.Within)
		if component.Optional {
			data = append(data, 1)
		} else {
			data = append(data, 0)
		}
	}
	data = appendHashString(data, rule.ValidateExpr)
	data = appendHashString(data, rule.AnalyzeExpr)
	data = appendHashString(data, rule.RevokeExpr)
	return data
}

func appendHashString(data []byte, value string) []byte {
	data = binary.AppendUvarint(data, uint64(len(value)))
	return append(data, value...)
}

func appendHashStrings(data []byte, values []string) []byte {
	data = binary.AppendUvarint(data, uint64(len(values)))
	for _, value := range values {
		data = appendHashString(data, value)
	}
	return data
}

// Validate checks the resolved declarative configuration without mutating it.
func (c *Config) Validate() error {
	return c.validate(nil)
}

func (c *Config) validate(visit func(int, *syntax.Regexp) error) error {
	if c == nil {
		return errors.New("config is required")
	}
	// Rules are independent, and parsing their patterns dominates startup, so
	// check them concurrently. Errors are still reported in rule order.
	ruleErrs := make([]error, len(c.Rules))
	visitErrs := make([]error, len(c.Rules))
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), len(c.Rules)) {
		wg.Go(func() {
			for i := int(next.Add(1) - 1); i < len(c.Rules); i = int(next.Add(1) - 1) {
				rule := c.Rules[i]
				parsed, err := rule.validate()
				if ruleErrs[i] = err; err == nil && visit != nil {
					visitErrs[i] = visit(i, parsed)
				}
			}
		})
	}
	wg.Wait()
	ruleIDs := make(map[string]Rule, len(c.Rules))
	for i, rule := range c.Rules {
		if ruleErrs[i] != nil {
			return ruleErrs[i]
		}
		if _, exists := ruleIDs[rule.ID]; exists {
			return fmt.Errorf("duplicate rule ID %q", rule.ID)
		}
		ruleIDs[rule.ID] = rule
		if visitErrs[i] != nil {
			return visitErrs[i]
		}
	}
	for _, rule := range c.Rules {
		for _, component := range rule.Components {
			componentRule, ok := ruleIDs[component.RuleID]
			if !ok {
				return fmt.Errorf("%s: component rule ID %q does not exist", rule.ID, component.RuleID)
			}
			if len(componentRule.Components) != 0 {
				return fmt.Errorf("%s: component rule %q must not itself have components", rule.ID, component.RuleID)
			}
			if componentRule.Regex == "" {
				return fmt.Errorf("%s: path-only rule %q cannot be a credential component", rule.ID, component.RuleID)
			}
		}
	}
	return nil
}

func (rc *rawConfig) resolve(depth int) error {
	if err := validateMinVersion(rc.logger, rc.MinVersion, rc.Path); err != nil {
		return err
	}
	// Duplicate IDs are errors even in overridden rules.
	ids := make(map[string]struct{}, len(rc.Rules))
	for _, rule := range rc.Rules {
		if _, exists := ids[rule.ID]; exists {
			return fmt.Errorf("duplicate rule ID %q", rule.ID)
		}
		ids[rule.ID] = struct{}{}
	}
	if rc.Extend.Path != "" && rc.Extend.UseDefault {
		return errors.New("unable to load config due to extend.path and extend.useDefault being set")
	}

	if rc.Extend.Path == "" && !rc.Extend.UseDefault {
		return nil
	}
	if depth >= maxExtendDepth {
		return fmt.Errorf("config extension exceeds maximum depth of %d", maxExtendDepth)
	}

	var data []byte
	name := rc.Extend.Path
	if rc.Extend.UseDefault {
		name = "default"
		data = []byte(defaultConfig)
	} else {
		var err error
		data, err = os.ReadFile(rc.Extend.Path)
		if err != nil {
			return fmt.Errorf("load extended config %q: %w", name, err)
		}
	}
	base := rawConfig{Config: Config{Path: rc.Extend.Path}, logger: rc.logger}
	if err := base.decode(data); err != nil {
		return fmt.Errorf("load extended config %q: %w", name, err)
	}
	rc.logger.Debug("extending config", "path", name)
	if err := base.resolve(depth + 1); err != nil {
		return fmt.Errorf("load extended config %q: %w", name, err)
	}
	rc.merge(&base)
	return nil
}

func (rc *rawConfig) merge(base *rawConfig) {
	extend := rc.Extend
	var configName string
	if extend.Path != "" {
		configName = extend.Path
	} else {
		configName = "default"
	}
	disabledRuleIDs := map[string]struct{}{}
	baseRules := make(map[string]struct{}, len(base.Rules))
	for _, rule := range base.Rules {
		baseRules[rule.ID] = struct{}{}
	}
	for _, id := range extend.DisabledRules {
		if _, ok := baseRules[id]; !ok {
			rc.logger.Warn("Disabled rule doesn't exist in extended config.", "rule_id", id, "config", configName)
		}
		disabledRuleIDs[id] = struct{}{}
	}

	currentRuleIDs := make(map[string]struct{}, len(rc.Rules))
	for _, rule := range rc.Rules {
		currentRuleIDs[rule.ID] = struct{}{}
	}
	for _, baseRule := range base.Rules {
		ruleID := baseRule.ID
		if _, ok := disabledRuleIDs[ruleID]; ok {
			rc.logger.Debug("Ignoring rule from extended config.", "rule_id", ruleID, "config", configName)
			continue
		}

		if _, replaced := currentRuleIDs[ruleID]; !replaced {
			rc.Rules = append(rc.Rules, baseRule)
		}
	}

	// Global filters are skip predicates, so extension is additive: either
	// config may suppress the input. Keep each Expr program intact and compose
	// them only at their boolean boundary.
	rc.PrefilterExpr = extendGlobalExpr(base.PrefilterExpr, rc.PrefilterExpr)
	rc.FilterExpr = extendGlobalExpr(base.FilterExpr, rc.FilterExpr)

	// Sort after merging so the resolved order does not depend on extension order.
	sort.Slice(rc.Rules, func(i, j int) bool {
		return rc.Rules[i].ID < rc.Rules[j].ID
	})
}

func extendGlobalExpr(base, current string) string {
	switch {
	case base == "":
		return current
	case current == "":
		return base
	default:
		return "(\n" + strings.TrimSpace(base) + "\n) || (\n" + strings.TrimSpace(current) + "\n)"
	}
}
