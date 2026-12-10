package rules

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/betterleaks/betterleaks/v2/internal/exprruntime"
	"github.com/betterleaks/betterleaks/v2/internal/provider"
	"github.com/betterleaks/betterleaks/v2/report"
)

const cadenceFixtureToken = "cad_r_Hl8AIen6RBIWm6qyyEkVTcFQDCoeW60ZcSpRdNdmiL0rCHoE_LwAThq"

type cadenceStep struct {
	method string
	path   string
	status int
	body   string
}

// cadenceRuntime answers the requests with steps, in order, and checks each one.
func cadenceRuntime(t *testing.T, steps []cadenceStep) (*exprruntime.Runtime, *int) {
	t.Helper()
	requests := 0
	runtime, err := exprruntime.New(&http.Client{Transport: analysisFixtureTransport(func(request *http.Request) (*http.Response, error) {
		require.Less(t, requests, len(steps), "unexpected request %s %s", request.Method, request.URL.Path)
		step := steps[requests]
		requests++
		assert.Equal(t, "api.melodium.tech", request.URL.Host)
		assert.Equal(t, step.method, request.Method)
		assert.Equal(t, step.path, request.URL.Path)
		switch step.path {
		case "/0.1/token/check":
			assert.Equal(t, "Bearer "+cadenceFixtureToken, request.Header.Get("Authorization"))
		case "/0.1/token/revoke":
			assert.Empty(t, request.Header.Get("Authorization"))
			assert.Equal(t, "application/json", request.Header.Get("Content-Type"))
			body, err := io.ReadAll(request.Body)
			require.NoError(t, err)
			assert.JSONEq(t, `{"tokens":["`+cadenceFixtureToken+`"]}`, string(body))
		}
		return &http.Response{StatusCode: step.status, Body: io.NopCloser(strings.NewReader(step.body))}, nil
	})})
	require.NoError(t, err)
	return runtime, &requests
}

func TestCadenceValidation(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		body       string
		wantStatus report.ValidationStatus
	}{
		{name: "live", status: http.StatusOK, body: `{"kind":"run"}`, wantStatus: report.ValidationStatusValid},
		{name: "unknown or revoked", status: http.StatusUnauthorized, wantStatus: report.ValidationStatusInvalid},
		{name: "rate limited", status: http.StatusTooManyRequests, wantStatus: report.ValidationStatusUnknown},
		{name: "200 without kind", status: http.StatusOK, body: `{}`, wantStatus: report.ValidationStatusUnknown},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runtime, requests := cadenceRuntime(t, []cadenceStep{
				{method: http.MethodGet, path: "/0.1/token/check", status: test.status, body: test.body},
			})
			program, err := runtime.CompileValidation(cadenceValidateExpr)
			require.NoError(t, err)
			value, err := runtime.EvalValidationWithComponents(
				t.Context(), program,
				map[string]string{"rule_id": "cadence-ci-token", "secret": cadenceFixtureToken},
				nil, nil, nil, exprruntime.EvalOptions{},
			)
			require.NoError(t, err)
			assert.Equal(t, test.wantStatus, provider.ParseResult(value.Value).Status)
			assert.Equal(t, 1, *requests)
		})
	}
}

func TestCadenceRevocation(t *testing.T) {
	revoke := cadenceStep{method: http.MethodPost, path: "/0.1/token/revoke", status: http.StatusAccepted}
	check := func(status int, body string) cadenceStep {
		return cadenceStep{method: http.MethodGet, path: "/0.1/token/check", status: status, body: body}
	}
	tests := []struct {
		name       string
		steps      []cadenceStep
		wantStatus report.ValidationStatus
	}{
		{
			name:       "confirmed by check",
			steps:      []cadenceStep{revoke, check(http.StatusUnauthorized, "")},
			wantStatus: report.ValidationStatusRevoked,
		},
		{
			name:       "still accepted",
			steps:      []cadenceStep{revoke, check(http.StatusOK, `{"kind":"run"}`)},
			wantStatus: report.ValidationStatusUnknown,
		},
		{
			name:       "check rate limited",
			steps:      []cadenceStep{revoke, check(http.StatusTooManyRequests, "")},
			wantStatus: report.ValidationStatusUnknown,
		},
		{
			name: "revoke refused",
			steps: []cadenceStep{
				{method: http.MethodPost, path: "/0.1/token/revoke", status: http.StatusTooManyRequests},
			},
			wantStatus: report.ValidationStatusUnknown,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runtime, requests := cadenceRuntime(t, test.steps)
			program, err := runtime.CompileRevocation(cadenceRevokeExpr)
			require.NoError(t, err)
			value, err := runtime.EvalRevocationWithComponents(
				t.Context(), program,
				map[string]string{"rule_id": "cadence-ci-token", "secret": cadenceFixtureToken},
				nil, nil, exprruntime.EvalOptions{},
			)
			require.NoError(t, err)
			assert.Equal(t, test.wantStatus, provider.ParseResult(value.Value).Status)
			assert.Equal(t, len(test.steps), *requests)
		})
	}
}
