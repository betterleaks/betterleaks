package generic

import (
	"strings"
	"testing"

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
	checksum := strings.Replace(issue, `"password"`, `"checksum"`, 1)
	s, err := scan.New(testConfig(t, "generic-password", "generic-username"))
	require.NoError(t, err)
	for _, tc := range []struct {
		name, input string
		count       int
	}{
		{"issue 427", issue, 1},
		{"untyped with blank line", "variable \"password\" {\r\n\t\r\n  default = \"" + secret + "\"\r\n}", 1},
		{"checksum", checksum, 0},
		{"separate blocks", "variable \"password\" {\n}\n" + checksum, 0},
		{"interpolation", strings.Replace(issue, secret, `prefix-${var.other}`, 1), 0},
		{"placeholder", strings.Replace(issue, secret, "your_password", 1), 0},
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
			}
		})
	}
}
