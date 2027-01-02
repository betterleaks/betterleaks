package rules

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/betterleaks/betterleaks/v2/internal/analyze"
	"github.com/betterleaks/betterleaks/v2/internal/exprruntime"
	"github.com/betterleaks/betterleaks/v2/internal/provider"
	"github.com/betterleaks/betterleaks/v2/report"
)

type analysisFixtureTransport func(*http.Request) (*http.Response, error)

func (transport analysisFixtureTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestCredentialAnalysisProviderFixtures(t *testing.T) {
	tests := []struct {
		name             string
		validation       string
		analysis         string
		body             string
		headers          http.Header
		wantCapabilities []report.Capability
		wantIdentity     string
		wantTokenID      string
	}{
		{
			name:             "airtable",
			validation:       airtableValidateExpr,
			analysis:         airtableAnalyzeExpr,
			body:             `{"id":"usrAirtable","email":"owner@example.com","scopes":["data.records:read","schema.bases:write"]}`,
			wantCapabilities: []report.Capability{report.CapabilityRead, report.CapabilityWrite},
			wantIdentity:     "usrAirtable",
		},
		{
			name:             "gitlab",
			validation:       gitlabPatExpr,
			analysis:         gitlabPatAnalyzeExpr,
			body:             `{"id":9,"name":"automation","user_id":1140645,"scopes":["api"],"granular":false}`,
			wantCapabilities: []report.Capability{report.CapabilityRead, report.CapabilityWrite},
			wantIdentity:     "1140645",
			wantTokenID:      "9",
		},
		{
			name:             "hugging-face",
			validation:       huggingFaceValidateExpr,
			analysis:         huggingFaceAnalyzeExpr,
			body:             `{"id":"userHF","name":"octo","fullname":"Octo Cat","email":"octo@example.com","orgs":[],"auth":{"accessToken":{"role":"read"}}}`,
			wantCapabilities: []report.Capability{report.CapabilityRead},
			wantIdentity:     "userHF",
		},
		{
			name:             "hugging-face-fine-grained",
			validation:       huggingFaceValidateExpr,
			analysis:         huggingFaceAnalyzeExpr,
			body:             `{"type":"user","id":"userHF","name":"octo","fullname":"Octo Cat","orgs":[],"auth":{"type":"access_token","accessToken":{"displayName":"test token","role":"fineGrained","fineGrained":{"canReadGatedRepos":true,"global":[],"scoped":[{"entity":{"_id":"userHF","type":"user","name":"octo"},"permissions":["repo.content.read"]}]}}}}`,
			wantCapabilities: []report.Capability{report.CapabilityRead},
			wantIdentity:     "userHF",
		},
		{
			name:             "slack",
			validation:       slackValidateExpr,
			analysis:         slackAnalyzeExpr,
			body:             `{"ok":true,"team":"Acme","team_id":"T123","user":"octo","user_id":"U123"}`,
			headers:          http.Header{"X-Oauth-Scopes": []string{"channels:history,chat:write"}},
			wantCapabilities: []report.Capability{report.CapabilityRead, report.CapabilityWrite},
			wantIdentity:     "U123",
		},
		{
			name:             "github",
			validation:       githubTokenExpr,
			analysis:         githubTokenAnalyzeExpr,
			body:             `{"id":7,"login":"octocat","name":"Octo Cat","email":"octo@example.com"}`,
			headers:          http.Header{"X-Oauth-Scopes": []string{"repo, read:org"}},
			wantCapabilities: []report.Capability{report.CapabilityRead, report.CapabilityWrite},
			wantIdentity:     "7",
		},
		{
			name:             "fastly",
			validation:       fastlyValidateExpr,
			analysis:         fastlyAnalyzeExpr,
			body:             `{"id":"tok_123","user_id":"usr_123","name":"deploy","scope":"global:read purge_select","services":["svc_a","svc_b"],"expires_at":"2026-12-31T00:00:00Z"}`,
			wantCapabilities: []report.Capability{report.CapabilityRead, report.CapabilityWrite},
			wantIdentity:     "usr_123",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			requests := 0
			runtime, err := exprruntime.New(&http.Client{Transport: analysisFixtureTransport(func(request *http.Request) (*http.Response, error) {
				requests++
				if strings.HasPrefix(test.name, "hugging-face") {
					assert.Equal(t, http.MethodGet, request.Method)
					assert.Equal(t, "https://huggingface.co/api/whoami-v2", request.URL.String())
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     test.headers,
					Body:       io.NopCloser(strings.NewReader(test.body)),
				}, nil
			})})
			require.NoError(t, err)

			validationProgram, err := runtime.CompileValidation(test.validation)
			require.NoError(t, err)
			finding := map[string]string{"rule_id": test.name, "secret": "fixture-secret"}
			validationValue, err := runtime.EvalValidation(t.Context(), validationProgram, finding, nil, nil, exprruntime.EvalOptions{})
			require.NoError(t, err)
			validationResult := provider.ParseResult(validationValue.Value)
			require.Equal(t, report.ValidationStatusValid, validationResult.Status)
			assert.Empty(t, validationResult.Metadata)
			if test.wantTokenID != "" {
				assert.Equal(t, test.wantTokenID, validationResult.Analysis["token_id"])
				assert.Equal(t, false, validationResult.Analysis["granular"])
				assert.Equal(t, []any{"api"}, validationResult.Analysis["scopes"])
				assert.NotContains(t, validationResult.Analysis, "granular_scopes")
			}

			analysisProgram, err := runtime.CompileAnalysis(test.analysis)
			require.NoError(t, err)
			analysisValue, err := runtime.EvalAnalysisWithComponents(
				t.Context(), analysisProgram, finding, nil, nil, nil,
				map[string]any{
					"status":   string(validationResult.Status),
					"reason":   validationResult.Reason,
					"metadata": validationResult.Metadata,
					"analysis": validationResult.Analysis,
				},
				exprruntime.EvalOptions{},
			)
			require.NoError(t, err)
			analysisResult, err := analyze.ParseResult(analysisValue.Value)
			require.NoError(t, err)
			assert.Equal(t, 1, requests, "analysis should reuse validation evidence")
			assert.Equal(t, test.wantCapabilities, analysisResult.Capabilities)
			assert.NotEmpty(t, analysisResult.Metadata)
			require.NotNil(t, analysisResult.Identity)
			assert.Equal(t, test.wantIdentity, analysisResult.Identity.ID)
		})
	}
}

func TestCredentialAnalysisMappings(t *testing.T) {
	tests := []struct {
		name         string
		expression   string
		input        map[string]any
		severity     report.Severity
		capabilities []report.Capability
		identityID   string
		accountID    string
	}{
		{
			name:       "airtable",
			expression: airtableAnalyzeExpr,
			input: map[string]any{
				"id": "usrAirtable", "email": "owner@example.com",
				"scopes": []any{"data.records:read", "schema.bases:write", "enterprise.user:write"},
			},
			severity:     report.SeverityHigh,
			capabilities: []report.Capability{report.CapabilityRead, report.CapabilityWrite, report.CapabilityManageUsers},
			identityID:   "usrAirtable",
		},
		{
			name:       "gitlab",
			expression: gitlabPatAnalyzeExpr,
			input: map[string]any{
				"user_id": "42",
				"scopes":  []any{"api", "self_rotate"},
				"granular_scopes": []any{
					map[string]any{"permissions": []any{"read_job"}},
				},
			},
			severity:     report.SeverityHigh,
			capabilities: []report.Capability{report.CapabilityRead, report.CapabilityWrite, report.CapabilityCreateCredentials},
			identityID:   "42",
		},
		{
			name:       "hugging-face",
			expression: huggingFaceAnalyzeExpr,
			input: map[string]any{
				"id": "userHF", "username": "octo", "name": "Octo Cat",
				"auth": map[string]any{"accessToken": map[string]any{"role": "write"}},
				"orgs": []any{map[string]any{"id": "orgHF", "name": "Acme"}},
			},
			severity:     report.SeverityHigh,
			capabilities: []report.Capability{report.CapabilityRead, report.CapabilityWrite},
			identityID:   "userHF", accountID: "orgHF",
		},
		{
			name:       "slack",
			expression: slackAnalyzeExpr,
			input: map[string]any{
				"user_id": "U123", "user": "octo", "team_id": "T123", "team": "Acme",
				"scopes": []any{"channels:history", "chat:write", "admin.users:write"},
			},
			severity:     report.SeverityHigh,
			capabilities: []report.Capability{report.CapabilityRead, report.CapabilityWrite, report.CapabilityManageUsers},
			identityID:   "U123", accountID: "T123",
		},
		{
			name:       "github",
			expression: githubTokenAnalyzeExpr,
			input: map[string]any{
				"id": "7", "username": "octocat", "scopes": []any{"repo", "admin:public_key"},
			},
			severity:     report.SeverityHigh,
			capabilities: []report.Capability{report.CapabilityRead, report.CapabilityWrite, report.CapabilityCreateCredentials},
			identityID:   "7",
		},
		{
			name:       "fastly",
			expression: fastlyAnalyzeExpr,
			input: map[string]any{
				"token_id": "tok_123", "user_id": "usr_123", "token_name": "deploy",
				"scopes": []any{"global:read", "purge_select"}, "services": []any{"svc_a"},
			},
			severity:     report.SeverityHigh,
			capabilities: []report.Capability{report.CapabilityRead, report.CapabilityWrite},
			identityID:   "usr_123",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := evaluateProviderAnalysis(t, test.expression, test.input)
			assert.Equal(t, test.severity, result.Severity)
			assert.Equal(t, test.capabilities, result.Capabilities)
			require.NotNil(t, result.Identity)
			assert.Equal(t, test.identityID, result.Identity.ID)
			if test.accountID != "" {
				require.NotNil(t, result.Identity.Account)
				assert.Equal(t, test.accountID, result.Identity.Account.ID)
			}
		})
	}
}

func TestFastlyAnalysisScopeCapabilities(t *testing.T) {
	tests := []struct {
		name         string
		scopes       []any
		severity     report.Severity
		capabilities []report.Capability
	}{
		{
			name:         "global",
			scopes:       []any{"global"},
			severity:     report.SeverityHigh,
			capabilities: []report.Capability{report.CapabilityRead, report.CapabilityWrite},
		},
		{
			name:         "global read",
			scopes:       []any{"global:read"},
			severity:     report.SeverityMedium,
			capabilities: []report.Capability{report.CapabilityRead},
		},
		{
			name:         "selective purge",
			scopes:       []any{"purge_select"},
			severity:     report.SeverityHigh,
			capabilities: []report.Capability{report.CapabilityWrite},
		},
		{
			name:         "purge all",
			scopes:       []any{"purge_all"},
			severity:     report.SeverityHigh,
			capabilities: []report.Capability{report.CapabilityWrite},
		},
		{
			name:         "unknown scope",
			scopes:       []any{"future_scope"},
			severity:     report.SeverityUnknown,
			capabilities: []report.Capability{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := evaluateProviderAnalysis(t, fastlyAnalyzeExpr, map[string]any{
				"user_id": "usr_123",
				"scopes":  test.scopes,
			})
			assert.Equal(t, test.severity, result.Severity)
			assert.Equal(t, test.capabilities, result.Capabilities)
		})
	}
}

func TestFastlyAnalysisReportsServicePerimeter(t *testing.T) {
	restricted := evaluateProviderAnalysis(t, fastlyAnalyzeExpr, map[string]any{
		"scopes":   []any{"global:read"},
		"services": []any{"svc_a", "svc_b"},
	})
	assert.Equal(t, false, restricted.Metadata["all_services"])
	assert.Equal(t, []any{"svc_a", "svc_b"}, restricted.Metadata["service_ids"])

	unrestricted := evaluateProviderAnalysis(t, fastlyAnalyzeExpr, map[string]any{
		"scopes": []any{"global:read"},
	})
	assert.Equal(t, true, unrestricted.Metadata["all_services"])
	assert.Equal(t, []any{}, unrestricted.Metadata["service_ids"])
}

func TestFastlyValidationUsesTokenIntrospection(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		body       string
		status     report.ValidationStatus
		reason     string
	}{
		{
			name:       "valid",
			statusCode: http.StatusOK,
			body:       `{"id":"tok_123","user_id":"usr_123","name":"deploy","scope":"global:read purge_select","services":["svc_a"],"expires_at":"2026-12-31T00:00:00Z"}`,
			status:     report.ValidationStatusValid,
		},
		{
			name:       "expired",
			statusCode: http.StatusUnauthorized,
			body:       `{}`,
			status:     report.ValidationStatusRevoked,
			reason:     "Token expired",
		},
		{
			name:       "invalid",
			statusCode: http.StatusForbidden,
			body:       `{}`,
			status:     report.ValidationStatusInvalid,
			reason:     "Unauthorized",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runtime, err := exprruntime.New(&http.Client{Transport: analysisFixtureTransport(func(request *http.Request) (*http.Response, error) {
				assert.Equal(t, "/tokens/self", request.URL.Path)
				assert.Equal(t, "fixture-secret", request.Header.Get("Fastly-Key"))
				assert.Equal(t, "application/json", request.Header.Get("Accept"))
				return &http.Response{
					StatusCode: test.statusCode,
					Body:       io.NopCloser(strings.NewReader(test.body)),
				}, nil
			})})
			require.NoError(t, err)

			program, err := runtime.CompileValidation(fastlyValidateExpr)
			require.NoError(t, err)
			value, err := runtime.EvalValidation(
				t.Context(),
				program,
				map[string]string{"rule_id": "fastly-api-token", "secret": "fixture-secret"},
				nil,
				nil,
				exprruntime.EvalOptions{},
			)
			require.NoError(t, err)
			result := provider.ParseResult(value.Value)

			assert.Equal(t, test.status, result.Status)
			assert.Equal(t, test.reason, result.Reason)
			assert.Empty(t, result.Metadata)
			if test.status == report.ValidationStatusValid {
				assert.Equal(t, "tok_123", result.Analysis["token_id"])
				assert.Equal(t, "usr_123", result.Analysis["user_id"])
				assert.Equal(t, []string{"global:read", "purge_select"}, result.Analysis["scopes"])
				assert.Equal(t, []any{"svc_a"}, result.Analysis["services"])
			}
		})
	}
}

func TestCredentialAnalysisUnknownGrantsDoNotAddCapabilities(t *testing.T) {
	result := evaluateProviderAnalysis(t, gitlabPatAnalyzeExpr, map[string]any{
		"user_id": "42",
		"granular_scopes": []any{
			map[string]any{"permissions": []any{"future_permission"}},
		},
	})
	assert.Equal(t, report.SeverityUnknown, result.Severity)
	assert.Empty(t, result.Capabilities)

	result = evaluateProviderAnalysis(t, huggingFaceAnalyzeExpr, map[string]any{
		"id":   "userHF",
		"auth": map[string]any{"accessToken": map[string]any{"role": "fineGrained"}},
	})
	assert.Equal(t, report.SeverityUnknown, result.Severity)
	assert.Empty(t, result.Capabilities)
}

func TestCredentialAnalysisRegexScopeFamilies(t *testing.T) {
	tests := []struct {
		name       string
		expression string
		scopes     any
		want       []report.Capability
	}{
		{
			name:       "airtable read suffix",
			expression: airtableAnalyzeExpr,
			scopes:     []any{"future.resource:read"},
			want:       []report.Capability{report.CapabilityRead},
		},
		{
			name:       "github read and write prefixes",
			expression: githubTokenAnalyzeExpr,
			scopes:     []any{"read:future_resource", "write:future_resource"},
			want:       []report.Capability{report.CapabilityRead, report.CapabilityWrite},
		},
		{
			name:       "slack read and write suffixes",
			expression: slackAnalyzeExpr,
			scopes:     []any{"canvas:read", "canvas:write"},
			want:       []report.Capability{report.CapabilityRead, report.CapabilityWrite},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := evaluateProviderAnalysis(t, test.expression, map[string]any{"scopes": test.scopes})
			assert.Equal(t, test.want, result.Capabilities)
		})
	}
}

func TestGitLabAnalysisClassifiesGranularPermissionActions(t *testing.T) {
	result := evaluateProviderAnalysis(t, gitlabPatAnalyzeExpr, map[string]any{
		"user_id": "42",
		"granular_scopes": []any{
			map[string]any{
				"access": "user",
				"permissions": []any{
					"create_access_request",
					"read_personal_access_token",
					"read_deploy_key",
					"create_email",
				},
			},
		},
	})

	assert.Equal(t, report.SeverityHigh, result.Severity)
	assert.Equal(t, []report.Capability{report.CapabilityRead, report.CapabilityWrite}, result.Capabilities)
	assert.Equal(t, []any{
		"create_access_request",
		"read_personal_access_token",
		"read_deploy_key",
		"create_email",
	}, result.Metadata["permissions"])

	result = evaluateProviderAnalysis(t, gitlabPatAnalyzeExpr, map[string]any{
		"user_id": "42",
		"scopes":  []any{"read_future_resource", "write_future_resource"},
	})

	assert.Equal(t, report.SeverityHigh, result.Severity)
	assert.Equal(t, []report.Capability{report.CapabilityRead, report.CapabilityWrite}, result.Capabilities)
	assert.Equal(t, []any{"read_future_resource", "write_future_resource"}, result.Metadata["permissions"])
}

func TestGitLabAnalysisExplainsMissingFineGrainedPermissionDetails(t *testing.T) {
	result := evaluateProviderAnalysis(t, gitlabPatAnalyzeExpr, map[string]any{
		"user_id":  "1140645",
		"scopes":   []any{"granular"},
		"granular": true,
	})

	assert.Equal(t, report.SeverityUnknown, result.Severity)
	assert.Equal(t, []string{"GitLab did not return fine-grained permission details"}, result.Metadata["notes"])
	require.NotNil(t, result.Identity)
	assert.Equal(t, "1140645", result.Identity.ID)
	assert.Empty(t, result.Capabilities)
}

func TestGitLabValidationKeepsGranularInputPrivate(t *testing.T) {
	runtime, err := exprruntime.New(&http.Client{Transport: analysisFixtureTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body: io.NopCloser(strings.NewReader(
				`{"id":27109975,"name":"granular","user_id":1140645,"scopes":["granular"],"granular":true}`,
			)),
		}, nil
	})})
	require.NoError(t, err)

	program, err := runtime.CompileValidation(gitlabPatExpr)
	require.NoError(t, err)
	value, err := runtime.EvalValidation(
		t.Context(),
		program,
		map[string]string{"rule_id": "gitlab-pat", "secret": "fixture-secret"},
		nil,
		nil,
		exprruntime.EvalOptions{},
	)
	require.NoError(t, err)
	result := provider.ParseResult(value.Value)

	assert.Equal(t, report.ValidationStatusValid, result.Status)
	assert.Empty(t, result.Metadata)
	assert.Equal(t, true, result.Analysis["granular"])
	assert.Nil(t, result.Analysis["scopes"])
}

func TestGitLabAnalysisLooksUpMissingFineGrainedPermissionDetails(t *testing.T) {
	var requests []string
	runtime, err := exprruntime.New(&http.Client{Transport: analysisFixtureTransport(func(request *http.Request) (*http.Response, error) {
		requestURI := request.URL.RequestURI()
		requests = append(requests, requestURI)
		assert.Equal(t, "/api/v4/personal_access_tokens?user_id=1140645&state=active&per_page=100", requestURI)
		assert.Equal(t, "fixture-secret", request.Header.Get("PRIVATE-TOKEN"))
		return &http.Response{
			StatusCode: http.StatusOK,
			Body: io.NopCloser(strings.NewReader(
				`[{"id":7,"granular_scopes":[{"permissions":["future_permission"]}]},{"id":27109975,"granular_scopes":[{"permissions":["read_job"]}]}]`,
			)),
		}, nil
	})})
	require.NoError(t, err)

	program, err := runtime.CompileAnalysis(gitlabPatAnalyzeExpr)
	require.NoError(t, err)
	value, err := runtime.EvalAnalysisWithComponents(
		t.Context(),
		program,
		map[string]string{"rule_id": "gitlab-pat", "secret": "fixture-secret"},
		nil,
		nil,
		nil,
		map[string]any{
			"status":   "valid",
			"reason":   "",
			"metadata": map[string]any{},
			"analysis": map[string]any{
				"token_id": "27109975",
				"user_id":  "1140645",
				"scopes":   []any{"granular"},
				"granular": true,
			},
		},
		exprruntime.EvalOptions{},
	)
	require.NoError(t, err)
	result, err := analyze.ParseResult(value.Value)
	require.NoError(t, err)

	assert.Equal(t, []report.Capability{report.CapabilityRead}, result.Capabilities)
	assert.NotContains(t, result.Metadata, "notes")
	assert.Equal(t, []any{"read_job"}, result.Metadata["permissions"])
	assert.Equal(t, []string{"/api/v4/personal_access_tokens?user_id=1140645&state=active&per_page=100"}, requests)
}

func evaluateProviderAnalysis(t *testing.T, expression string, input map[string]any) report.Analysis {
	t.Helper()
	runtime, err := exprruntime.New(nil)
	require.NoError(t, err)
	program, err := runtime.CompileAnalysis(expression)
	require.NoError(t, err)
	result, err := runtime.EvalAnalysisWithComponents(
		t.Context(),
		program,
		map[string]string{"rule_id": "test-rule", "secret": "test-secret"},
		nil,
		nil,
		nil,
		map[string]any{"status": "valid", "reason": "", "metadata": map[string]any{}, "analysis": input},
		exprruntime.EvalOptions{},
	)
	require.NoError(t, err)
	analysisResult, err := analyze.ParseResult(result.Value)
	require.NoError(t, err)
	return analysisResult
}

func TestHuggingFaceFineGrainedAnalysis(t *testing.T) {
	tests := []struct {
		name         string
		grants       string
		capabilities []report.Capability
		severity     report.Severity
		permissions  []string
	}{
		{
			name:         "scoped repository read without gated access",
			grants:       `{"scoped":[{"entity":{"_id":"userHF","type":"user","name":"octo"},"permissions":["repo.content.read"]}]}`,
			capabilities: []report.Capability{report.CapabilityRead}, severity: report.SeverityMedium,
			permissions: []string{"repo.content.read"},
		},
		{
			name:         "multiple resource scopes and duplicate grants",
			grants:       `{"global":["discussion.write"],"scoped":[{"entity":{"_id":"modelHF","type":"model","name":"octo/model"},"permissions":["repo.content.read","repo.write"]},{"entity":{"_id":"orgHF","type":"org","name":"Acme"},"permissions":["repo.content.read"]}]}`,
			capabilities: []report.Capability{report.CapabilityRead, report.CapabilityWrite}, severity: report.SeverityHigh,
			permissions: []string{"discussion.write", "repo.content.read", "repo.write"},
		},
		{
			name:         "global posts only",
			grants:       `{"global":["post.write"],"scoped":[]}`,
			capabilities: []report.Capability{report.CapabilityWrite}, severity: report.SeverityHigh,
			permissions: []string{"post.write"},
		},
		{
			name:         "gated access only",
			grants:       `{"canReadGatedRepos":true,"scoped":[]}`,
			capabilities: []report.Capability{report.CapabilityRead}, severity: report.SeverityMedium,
		},
		{
			name:         "organization settings and member management",
			grants:       `{"scoped":[{"entity":{"_id":"orgHF","type":"org","name":"Acme"},"permissions":["org.write"]}]}`,
			capabilities: []report.Capability{report.CapabilityManageUsers}, severity: report.SeverityHigh,
			permissions: []string{"org.write"},
		},
		{
			name:         "secrets configuration is not secret disclosure",
			grants:       `{"scoped":[{"entity":{"_id":"spaceHF","type":"space"},"permissions":["repo.config.secrets.write"]}]}`,
			capabilities: []report.Capability{report.CapabilityWrite}, severity: report.SeverityHigh,
			permissions: []string{"repo.config.secrets.write"},
		},
		{
			name:        "inference invocation is not data write",
			grants:      `{"scoped":[{"entity":{"_id":"userHF","type":"user"},"permissions":["inference.serverless.write","inference.endpoints.infer.write"]}]}`,
			severity:    report.SeverityUnknown,
			permissions: []string{"inference.endpoints.infer.write", "inference.serverless.write"},
		},
		{
			name:        "future grants retained without guessing capabilities",
			grants:      `{"global":["future.read"],"scoped":[{"entity":{"_id":"orgHF","type":"org"},"permissions":["future.admin","future.write"]}]}`,
			severity:    report.SeverityUnknown,
			permissions: []string{"future.admin", "future.read", "future.write"},
		},
		{name: "empty grants", grants: `{"global":[],"scoped":[],"canReadGatedRepos":false}`, severity: report.SeverityUnknown},
		{name: "missing grants", grants: `{}`, severity: report.SeverityUnknown},
		{name: "null grants", grants: `{"global":null,"scoped":null,"canReadGatedRepos":null}`, severity: report.SeverityUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var grants map[string]any
			require.NoError(t, json.Unmarshal([]byte(test.grants), &grants))
			result := evaluateProviderAnalysis(t, huggingFaceAnalyzeExpr, map[string]any{
				"id": "userHF", "username": "octo", "name": "Octo Cat",
				// A membership must not override the token's actual resource scopes.
				"orgs": []any{map[string]any{"id": "unrelatedOrg", "name": "Other"}},
				"auth": map[string]any{"accessToken": map[string]any{
					"role": "fineGrained", "displayName": "test token", "fineGrained": grants,
				}},
			})
			assert.ElementsMatch(t, test.capabilities, result.Capabilities)
			assert.Equal(t, test.severity, result.Severity)
			require.NotNil(t, result.Identity)
			assert.Equal(t, "userHF", result.Identity.ID)
			assert.Nil(t, result.Identity.Account)
			assert.Equal(t, "fineGrained", result.Metadata["role"])
			assert.Equal(t, "test token", result.Metadata["token_name"])
			assert.ElementsMatch(t, test.permissions, result.Metadata["permissions"])
			assert.Len(t, result.Metadata, 3, "keep metadata to role, token name, and permissions")
		})
	}
}

func TestAzureDevopsValidation(t *testing.T) {
	for _, expression := range []string{azureDevopsValidate1, azureDevopsValidate2} {
		for _, test := range []struct {
			name         string
			organization string
			status       int
			body         string
			want         report.ValidationStatus
			requests     int
		}{
			{
				name:         "authenticated",
				organization: "build-team",
				status:       200,
				body:         `{"authenticatedUser":{"id":"user-123"}}`,
				want:         report.ValidationStatusValid,
				requests:     1,
			},
			{
				name:         "unauthorized",
				organization: "build-team",
				status:       401,
				body:         `{}`,
				want:         report.ValidationStatusInvalid,
				requests:     1,
			},
			{
				name:         "forbidden",
				organization: "build-team",
				status:       403,
				body:         `{}`,
				want:         report.ValidationStatusUnknown,
				requests:     1,
			},
			{
				name:         "rate limited",
				organization: "build-team",
				status:       429,
				body:         `{}`,
				want:         report.ValidationStatusUnknown,
				requests:     1,
			},
			{
				name:         "malformed",
				organization: "build-team",
				status:       200,
				body:         `not json`,
				want:         report.ValidationStatusUnknown,
				requests:     1,
			},
			{
				name:         "missing user",
				organization: "build-team",
				status:       200,
				body:         `{}`,
				want:         report.ValidationStatusUnknown,
				requests:     1,
			},
			{
				name:         "wrong user type",
				organization: "build-team",
				status:       200,
				body:         `{"authenticatedUser":[]}`,
				want:         report.ValidationStatusUnknown,
				requests:     1,
			},
			{
				name:         "wrong id type",
				organization: "build-team",
				status:       200,
				body:         `{"authenticatedUser":{"id":3}}`,
				want:         report.ValidationStatusUnknown,
				requests:     1,
			},
			{
				name:         "empty id",
				organization: "build-team",
				status:       200,
				body:         `{"authenticatedUser":{"id":""}}`,
				want:         report.ValidationStatusUnknown,
				requests:     1,
			},
			{
				name:         "zero id",
				organization: "build-team",
				status:       200,
				body:         `{"authenticatedUser":{"id":"00000000-0000-0000-0000-000000000000"}}`,
				want:         report.ValidationStatusUnknown,
				requests:     1,
			},
			{
				name:         "anonymous",
				organization: "build-team",
				status:       200,
				body:         `{"authenticatedUser":{"id":"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"}}`,
				want:         report.ValidationStatusUnknown,
				requests:     1,
			},
			{
				name:         "unsafe organization",
				organization: "../other",
				status:       200,
				body:         `{}`,
				want:         report.ValidationStatusUnknown,
				requests:     0,
			},
			{
				name:         "missing organization",
				organization: "",
				status:       200,
				body:         `{}`,
				want:         report.ValidationStatusUnknown,
				requests:     0,
			},
		} {
			t.Run(test.name, func(t *testing.T) {
				requests := 0
				runtime, err := exprruntime.New(&http.Client{Transport: analysisFixtureTransport(func(request *http.Request) (*http.Response, error) {
					requests++
					assert.Equal(t, "GET", request.Method)
					assert.Equal(t, "https://dev.azure.com/build-team/_apis/connectionData", request.URL.String())
					username, password, ok := request.BasicAuth()
					assert.True(t, ok)
					assert.Empty(t, username)
					assert.Equal(t, "fixture-secret", password)
					assert.Equal(t, "application/json", request.Header.Get("Accept"))
					assert.Equal(t, "Suppress", request.Header.Get("X-TFS-FedAuthRedirect"))
					return &http.Response{
						StatusCode: test.status,
						Body:       io.NopCloser(strings.NewReader(test.body)),
					}, nil
				})})
				require.NoError(t, err)
				program, err := runtime.CompileValidation(expression)
				require.NoError(t, err)
				value, err := runtime.EvalValidationWithComponents(t.Context(), program,
					map[string]string{
						"secret": "fixture-secret",
					}, nil,
					map[string]any{
						"azure-devops-organization": map[string]any{
							"secret": test.organization,
						},
					}, nil, exprruntime.EvalOptions{})
				require.NoError(t, err)
				result := provider.ParseResult(value.Value)
				assert.Equal(t, test.want, result.Status)
				assert.Equal(t, test.requests, requests)
				if test.want == report.ValidationStatusValid {
					assert.Equal(t, "build-team", result.Metadata["organization"])
					assert.Equal(t, "user-123", result.Metadata["user_id"])
				}
			})
		}
	}
}
