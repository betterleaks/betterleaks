package report

import (
	"encoding/json"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/betterleaks/betterleaks/v2/internal/confidence"
	"github.com/betterleaks/betterleaks/v2/sources"
)

// Finding describes what a rule matched, where it was found, and optional provider
// enrichment. Scanner owns discovery fields; Analyzer owns Analysis.
type Finding struct {
	RuleID string `json:"rule_id"`
	// RuleHash identifies the rule and its component definitions, including provider expressions.
	// Scanner supplies it; externally constructed findings may omit it.
	RuleHash    string `json:"rule_hash,omitempty"`
	Description string `json:"description"`
	Confidence  string `json:"confidence"`

	// Encodings lists distinct encodings encountered, not an ordered decoding
	// sequence. Empty means the finding was detected without decoding.
	Encodings []string `json:"encodings,omitempty"`
	// DecodeDepth is the number of decoding passes; zero means no decoding.
	DecodeDepth int `json:"decode_depth,omitempty"`

	Match Match `json:"match"`

	// Attributes holds extensible source metadata. Well-known keys are defined
	// by the sources package. Path is stored in Location; SetAttributes promotes
	// it when importing source metadata.
	Attributes map[string]string `json:"attributes,omitempty"`

	Location Location `json:"location"`
	Analysis Analysis `json:"analysis,omitzero"`

	// ComponentSets holds the Cartesian-product combinations of component findings.
	// Each set is one complete group of components that can be validated independently.
	ComponentSets []ComponentSet `json:"component_sets,omitempty"`

	// ComponentSetsTruncated means discovery omitted combinations at its hard limit.
	// A successful tested set establishes validity; failed tests cannot exhaust the search.
	ComponentSetsTruncated bool `json:"component_sets_truncated,omitempty"`

	Tags []string `json:"tags,omitempty"`
}

// MarshalJSON omits internal attributes and limits Git message metadata to its
// first line. Full attributes remain available on the in-memory finding for
// local filters.
func (f Finding) MarshalJSON() ([]byte, error) {
	type wireFinding Finding

	wire := wireFinding(f)
	wire.Attributes = reportAttributes(f.Attributes)
	return json.Marshal(wire)
}

func reportAttributes(attributes map[string]string) map[string]string {
	_, internal := attributes[sources.AttrFSFirstFragment]
	_, path := attributes[sources.AttrPath]
	message := attributes[sources.AttrGitMessage]
	lineEnd := strings.IndexAny(message, "\r\n")
	if !internal && !path && lineEnd < 0 {
		return attributes
	}

	visible := maps.Clone(attributes)
	delete(visible, sources.AttrFSFirstFragment)
	delete(visible, sources.AttrPath)
	if lineEnd >= 0 {
		visible[sources.AttrGitMessage] = message[:lineEnd]
		if strings.TrimSpace(message[lineEnd:]) != "" {
			visible[sources.AttrGitMessage] += "..."
		}
	}
	if len(visible) == 0 {
		return nil
	}
	return visible
}

// Match groups matched text, the extracted value, and retained source text.
// A component or path rule need not identify a secret.
type Match struct {
	Full  string `json:"full"`
	Value string `json:"value"`
	// Entropy is the original non-empty Value's Shannon entropy in bits per byte, rounded to three significant digits.
	Entropy json.Number `json:"entropy,omitempty"`
	// Fingerprint identifies the original Value bytes independently of rule or location.
	// It is a 64-character lowercase SHA-256 digest, or hmac-sha256: followed by
	// the HMAC-SHA-256 digest when the scanner has a fingerprint key.
	// Value may be a secret or a non-secret component. Scanner supplies the hash
	// for non-empty values; redaction and analysis preserve it. Externally
	// constructed matches may omit it.
	Fingerprint string            `json:"fingerprint,omitempty"`
	Captures    map[string]string `json:"captures,omitempty"`

	// Line contains the original source line(s) covering the match, retained for
	// pretty-output snippets and local filtering. It is not serialized or exposed
	// to provider expressions.
	Line string `json:"-"`

	// LineColumnOffset is the zero-based byte offset of Line's first byte within
	// its source line. It is non-zero when a long source line was split into
	// chunks, so Location.StartColumn (a source-wide column) can be rebased onto
	// Line for snippet rendering. It is not serialized.
	LineColumnOffset int `json:"-"`

	// ValueOffset is the one-based byte offset of Value within Line (zero when
	// unknown, such as for decoded or externally constructed findings). It lets
	// pretty output highlight the finding's own value when earlier secrets in
	// Line are redacted to the same placeholder. It is not serialized.
	ValueOffset int `json:"-"`

	// Context is the explicitly requested source window around the match, also
	// exposed as finding.context to local filters. It stays empty when no context
	// was requested; Line is never used as a default. Provider expressions cannot
	// read it.
	Context string `json:"context,omitempty"`
}

// Location identifies a finding's position in its source. Path has source-defined
// semantics and is optional. Text coordinates use one-based lines and byte columns.
type Location struct {
	Path        string `json:"path,omitempty"`
	StartLine   int    `json:"start_line,omitempty"`
	EndLine     int    `json:"end_line,omitempty"`
	StartColumn int    `json:"start_column,omitempty"`
	EndColumn   int    `json:"end_column,omitempty"`
}

// ComponentSet represents one combination of component findings (one element per
// matched component rule) from the Cartesian product. Each set can be validated
// independently and carries its own Analysis result.
type ComponentSet struct {
	Components []ComponentFinding `json:"components"`
	Analysis   Analysis           `json:"analysis,omitzero"`
}

// MarshalJSON reports only the outcome of each combination. Full analysis stays
// available in memory and is reported on the parent finding.
func (s ComponentSet) MarshalJSON() ([]byte, error) {
	type wireComponentSet ComponentSet
	wire := wireComponentSet(s)
	wire.Analysis = Analysis{Status: s.Analysis.Status, Severity: s.Analysis.Severity}
	return json.Marshal(wire)
}

// ComponentFinding is the discovery information for one component match.
type ComponentFinding struct {
	RuleHash string   `json:"rule_hash,omitempty"`
	RuleID   string   `json:"rule_id"`
	Optional bool     `json:"optional,omitempty"`
	Match    Match    `json:"match"`
	Location Location `json:"location"`
	// Encodings and DecodeDepth describe this component's decoding, independently
	// of the primary finding, with the same semantics as Finding.
	Encodings   []string `json:"encodings,omitempty"`
	DecodeDepth int      `json:"decode_depth,omitempty"`
}

// Redact removes sensitive information from a finding.
func (f *Finding) Redact(percent uint) {
	secrets := f.CredentialValues()

	// Replace all primary and component values in each match and its surrounding
	// text.
	secrets = credentialSecretsForRedaction(secrets)
	replacer := secretReplacer(secrets, percent)
	redactMatch := func(match *Match) {
		oldValue := match.Value
		match.Full = replacer.Replace(match.Full)
		match.Value = replacer.Replace(match.Value)
		match.Captures = redactStrings(match.Captures, replacer.Replace)
		match.Line, match.ValueOffset = replaceMatchLine(match.Line, oldValue, match.Value, match.ValueOffset, replacer)
		match.Context = replacer.Replace(match.Context)
	}
	f.RuleID = replacer.Replace(f.RuleID)
	f.Description = replacer.Replace(f.Description)
	f.Confidence = replacer.Replace(f.Confidence)
	f.Location.Path = replacer.Replace(f.Location.Path)
	f.Attributes = redactStrings(f.Attributes, replacer.Replace)
	for i := range f.Tags {
		f.Tags[i] = replacer.Replace(f.Tags[i])
	}
	redactMatch(&f.Match)
	for _, set := range f.ComponentSets {
		for i := range set.Components {
			component := &set.Components[i]
			component.RuleID = replacer.Replace(component.RuleID)
			component.Location.Path = replacer.Replace(component.Location.Path)
			redactMatch(&component.Match)
		}
	}

	f.Analysis = SanitizeAnalysis(f.Analysis, secrets)
	for i := range f.ComponentSets {
		f.ComponentSets[i].Analysis = SanitizeAnalysis(f.ComponentSets[i].Analysis, secrets)
	}
}

// RedactedCopy returns a redacted finding without modifying maps, component
// findings, or component sets shared with the original finding.
func (f Finding) RedactedCopy(percent uint) Finding {
	f = f.Clone()
	f.Redact(percent)
	return f
}

// RedactSourceMetadata masks shared source attributes and paths using the
// complete set of credentials from one input. Call it before masking individual
// findings, while the original values and component captures are still present.
func RedactSourceMetadata(findings []Finding, percent uint, extraSecrets ...string) {
	if len(findings) == 0 {
		return
	}
	secrets := make([]string, 0, len(findings)+len(extraSecrets))
	secrets = append(secrets, extraSecrets...)
	for _, f := range findings {
		secrets = append(secrets, f.CredentialValues()...)
	}
	replacer := secretReplacer(credentialSecretsForRedaction(secrets), percent)
	for i := range findings {
		f := &findings[i]
		f.Attributes = redactStrings(f.Attributes, replacer.Replace)
		f.Location.Path = replacer.Replace(f.Location.Path)
		for _, set := range f.ComponentSets {
			for j := range set.Components {
				path := &set.Components[j].Location.Path
				*path = replacer.Replace(*path)
			}
		}
	}
}

// RedactSourceText masks every credential value of findings reported from
// one scanned text (plus any extraSecrets suppressed by output policy such as
// minimum confidence or ignore fingerprints) wherever it appears in their
// source text: each full match, line, and context, including components'.
// That text can contain other findings' values, which redacting a finding by
// itself leaves visible. Values and captures are kept for validation; Redact
// masks them.
func RedactSourceText(findings []Finding, percent uint, extraSecrets ...string) {
	if len(findings) == 0 || (len(findings) < 2 && len(extraSecrets) == 0) {
		return
	}
	secrets := make([]string, 0, len(extraSecrets)+len(findings))
	secrets = append(secrets, extraSecrets...)
	for _, f := range findings {
		secrets = append(secrets, f.CredentialValues()...)
	}
	secrets = credentialSecretsForRedaction(secrets)
	if len(secrets) == 0 {
		return
	}
	replacer := secretReplacer(secrets, percent)
	redact := func(match *Match) {
		maskedValue := replacer.Replace(match.Value)
		match.Full = replacer.Replace(match.Full)
		match.Line, match.ValueOffset = replaceMatchLine(match.Line, match.Value, maskedValue, match.ValueOffset, replacer)
		match.Context = replacer.Replace(match.Context)
	}
	for i := range findings {
		redact(&findings[i].Match)
		for _, set := range findings[i].ComponentSets {
			for j := range set.Components {
				redact(&set.Components[j].Match)
			}
		}
	}
}

// replaceMatchLine applies replacer to line and updates the one-based byte
// offset of the finding's value when splitting around it produces the exact
// same output as replacing the whole line. If an overlapping longer secret
// crosses the value's bounds, the offset is cleared so callers fall back.
func replaceMatchLine(line, value, maskedValue string, valueOffset int, replacer *strings.Replacer) (string, int) {
	full := replacer.Replace(line)
	if valueOffset <= 0 {
		return full, 0
	}
	off := valueOffset - 1
	if value != "" && off+len(value) <= len(line) && line[off:off+len(value)] == value {
		prefix := replacer.Replace(line[:off])
		val := replacer.Replace(line[off : off+len(value)])
		suffix := replacer.Replace(line[off+len(value):])
		if len(prefix)+len(val)+len(suffix) == len(full) &&
			strings.HasPrefix(full, prefix) &&
			strings.HasPrefix(full[len(prefix):], val) &&
			strings.HasSuffix(full, suffix) {
			return full, len(prefix) + 1
		}
	} else if maskedValue != "" && off+len(maskedValue) <= len(line) && line[off:off+len(maskedValue)] == maskedValue {
		prefix := replacer.Replace(line[:off])
		suffix := replacer.Replace(line[off+len(maskedValue):])
		if len(prefix)+len(maskedValue)+len(suffix) == len(full) &&
			strings.HasPrefix(full, prefix) &&
			strings.HasPrefix(full[len(prefix):], maskedValue) &&
			strings.HasSuffix(full, suffix) {
			return full, len(prefix) + 1
		}
	}
	return full, 0
}

// secretReplacer masks secrets, which must be ordered longest first. Longest
// values win when credentials overlap; replacements are applied once so
// masking one value cannot expose or corrupt another.
func secretReplacer(secrets []string, percent uint) *strings.Replacer {
	pairs := make([]string, 0, len(secrets)*2)
	for _, secret := range secrets {
		masked := "REDACTED"
		if percent < 100 {
			masked = MaskSecret(secret, percent)
			for _, other := range secrets {
				if len(other) < len(secret) {
					visible := strings.TrimSuffix(masked, "...")
					if index := strings.Index(visible, other); index >= 0 {
						keep := len(strings.TrimSuffix(MaskSecret(other, percent), "..."))
						masked = visible[:index+keep] + "..."
					}
				}
			}
		}
		pairs = append(pairs, secret, masked)
	}
	return strings.NewReplacer(pairs...)
}

// Clone snapshots a finding's mutable maps, slices and component findings.
func (f Finding) Clone() Finding {
	f.Attributes = maps.Clone(f.Attributes)
	f.Tags = slices.Clone(f.Tags)
	f.Encodings = slices.Clone(f.Encodings)
	f.Analysis = cloneAnalysis(f.Analysis)
	f.Match.Captures = maps.Clone(f.Match.Captures)

	f.ComponentSets = slices.Clone(f.ComponentSets)
	for i := range f.ComponentSets {
		set := &f.ComponentSets[i]
		set.Analysis = cloneAnalysis(set.Analysis)
		set.Components = slices.Clone(set.Components)
		for j := range set.Components {
			set.Components[j].Match.Captures = maps.Clone(set.Components[j].Match.Captures)
			set.Components[j].Encodings = slices.Clone(set.Components[j].Encodings)
		}
	}
	return f
}

// MaskSecret applies partial masking to a secret string based on the given percentage.
// At 100% the caller should use "REDACTED" instead.
func MaskSecret(secret string, percent uint) string {
	if percent > 100 {
		percent = 100
	}
	// Operate on runes, not bytes: slicing a multi-byte UTF-8 secret by byte
	// offset can split a rune (producing invalid UTF-8) and skews the mask ratio.
	runes := []rune(secret)
	total := float64(len(runes))
	if total <= 0 {
		return secret
	}
	prc := float64(100 - percent)
	keep := int(math.RoundToEven(total * prc / float64(100)))

	return string(runes[:keep]) + "..."
}

// locateMatch returns the byte index of match within rawLine, using startCol
// (1-indexed byte offset) to disambiguate duplicate occurrences. When the
// exact position doesn't match, it searches forward then backward from the
// expected position before falling back to the first occurrence.
func locateMatch(rawLine, rawMatch string, startCol int) int {
	if rawLine == "" || rawMatch == "" {
		return -1
	}

	if startCol > 0 {
		idx := startCol - 1 // assumes StartColumn is a 1-based byte offset

		if idx >= 0 && idx+len(rawMatch) <= len(rawLine) &&
			rawLine[idx:idx+len(rawMatch)] == rawMatch {
			return idx
		}

		// Search near the expected position first, not from the start.
		if idx < 0 {
			idx = 0
		}
		if idx > len(rawLine) {
			idx = len(rawLine)
		}
		if rel := strings.Index(rawLine[idx:], rawMatch); rel >= 0 {
			return idx + rel
		}
		if prev := strings.LastIndex(rawLine[:idx], rawMatch); prev >= 0 {
			return prev
		}
	}

	// startCol <= 0 (no hint provided) or, redundantly, when the
	// forward+backward searches above already covered the full line.
	return strings.Index(rawLine, rawMatch)
}

func (f *Finding) SetAttr(key, value string) {
	if key == sources.AttrPath {
		f.Location.Path = value
		delete(f.Attributes, key)
		return
	}
	if key == confidence.Attribute {
		f.Confidence = value
		delete(f.Attributes, key)
		return
	}
	if f.Attributes == nil {
		f.Attributes = make(map[string]string)
	}
	f.Attributes[key] = value
}

func (f Finding) Attr(key string) string {
	if key == sources.AttrPath {
		return f.Location.Path
	}
	if key == confidence.Attribute {
		return f.Confidence
	}
	if f.Attributes != nil {
		return f.Attributes[key]
	}
	return ""
}

// SetAttributes stores a copy of attrs, promoting path and confidence into typed fields.
func (f *Finding) SetAttributes(attrs map[string]string) {
	f.Attributes = maps.Clone(attrs)
	f.Location.Path = attrs[sources.AttrPath]
	delete(f.Attributes, sources.AttrPath)
	if value, ok := f.Attributes[confidence.Attribute]; ok {
		f.Confidence = value
		delete(f.Attributes, confidence.Attribute)
	}
}

// CredentialValues returns primary and component values and captures that must
// be sanitized before exporting provider results. Empty values are harmless.
func (f Finding) CredentialValues() []string {
	values := matchValues(nil, f.Match)
	for _, set := range f.ComponentSets {
		for _, c := range set.Components {
			values = matchValues(values, c.Match)
		}
	}
	return values
}

func matchValues(values []string, match Match) []string {
	values = append(values, match.Value)
	for _, value := range match.Captures {
		values = append(values, value)
	}
	return values
}

func redactStrings(input map[string]string, replace func(string) string) map[string]string {
	if input == nil {
		return nil
	}
	out := make(map[string]string, len(input))
	for k, v := range input {
		out[replace(k)] = replace(v)
	}
	return out
}
