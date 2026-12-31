package generic

import (
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/require"
)

func TestTerraformPasswordDefault(t *testing.T) {
	const secret = "693cb103178f5ac67ccc56a349"
	const issue = `variable "password" {
  type        = string
  default     = "693cb103178f5ac67ccc56a349"
  description = "Password for the application"
}`
	const multiAttr = `variable "password" { # application credentials
  # Synthetic fixture only
  description = "Password for the application" // shown in plan

  type        = string
  sensitive   = true # hide from plan output
  nullable    = false
  ephemeral   = true
  default     = "693cb103178f5ac67ccc56a349"
}`
	checksum := strings.Replace(issue, `"password"`, `"checksum"`, 1)
	cfg := testConfig(t, "generic-password", "generic-username")
	for _, engine := range []regexp.Engine{regexp.Stdlib{}, re2.RE2{}} {
		t.Run(engine.Version(), func(t *testing.T) {
			s, err := scan.New(cfg, scan.WithRegexEngine(engine))
			require.NoError(t, err)
			for _, tc := range []struct {
				name, input string
				count       int
			}{
				{"issue 427", issue, 1},
				{"untyped with blank line", "variable \"password\" {\r\n\t\r\n  default = \"" + secret + "\"\r\n}", 1},
				{"after description", "variable \"password\" {\n  description = \"Password for the application\"\n  default     = \"" + secret + "\"\n}", 1},
				{"after description with braces and escapes", "variable \"password\" {\n  description = \"App \\\"admin\\\" password {format}\"\n  default     = \"" + secret + "\"\n}", 1},
				{"after sensitive", "variable \"password\" {\n  sensitive = true\n  default   = \"" + secret + "\"\n}", 1},
				{"after multiple attributes", multiAttr, 1},
				{"after legacy quoted string type", "variable \"password\" {\n  type      = \"string\"\n  sensitive = false\n  default   = \"" + secret + "\"\n}", 1},
				{"after validation block", "variable \"password\" {\n  description = \"Password for the application\"\n  type        = string\n  validation {\n    condition     = can(regex(\"^[a-z0-9]{8,}$\", var.password))\n    error_message = \"Must be at least 8 characters.\"\n  }\n  sensitive   = true\n  default     = \"" + secret + "\"\n}", 1},
				{"single-line block", `variable "password" { default = "` + secret + `" }`, 1},
				{"after commented default", "variable \"password\" {\n  # default = \"ignored_old_value\"\n  description = \"Password for the application\"\n  default     = \"" + secret + "\"\n}", 1},
				{"checksum", checksum, 0},
				{"separate blocks", "variable \"password\" {\n}\n" + checksum, 0},
				{"cross-block after attributes", "variable \"password\" {\n  description = \"Password for the application\"\n  sensitive   = true\n}\n\n" + checksum, 0},
				{"cross-block after inline closing brace", "variable \"password\" {\n  sensitive = true }\n" + checksum, 0},
				{"cross-block after empty single-line block", "variable \"password\" {}\n" + checksum, 0},
				{"cross-block after validation block", "variable \"password\" {\n  validation {\n    condition     = length(var.password) >= 8\n    error_message = \"Too short.\"\n  }\n}\n" + checksum, 0},
				{"cross-block with unclosed block", "variable \"password\" {\n  description = \"Password for the application\"\n" + checksum, 0},
				{"commented default only", "variable \"password\" {\n  description = \"Password for the application\"\n  # default   = \"" + secret + "\"\n}", 0},
				{"interpolation", strings.Replace(issue, secret, `prefix-${var.other}`, 1), 0},
				{"interpolation after attributes", strings.Replace(multiAttr, secret, `${var.other}`, 1), 0},
				{"template directive after attributes", strings.Replace(multiAttr, secret, `%{if var.enabled}value%{endif}`, 1), 0},
				{"placeholder", strings.Replace(issue, secret, "your_password", 1), 0},
				{"placeholder after attributes", strings.Replace(multiAttr, secret, "your_password", 1), 0},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var findings []report.Finding
					fragment := genericFragment{
						Raw:        tc.input,
						Attributes: map[string]string{sources.AttrPath: "variables.tf"},
					}
					_, err := s.Scan(t.Context(), fragment, func(f report.Finding) error {
						findings = append(findings, f)
						return nil
					})
					require.NoError(t, err)
					require.Len(t, findings, tc.count)
					for _, f := range findings {
						require.Equal(t, "generic-password", f.RuleID)
						require.Equal(t, secret, f.Match.Value)
						require.Equal(t, "medium", f.Confidence)
					}
				})
			}
		})
	}
}
