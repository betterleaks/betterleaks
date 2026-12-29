package exprruntime

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type r2FixtureTransport func(*http.Request) (*http.Response, error)

func (f r2FixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestCloudflareValidateR2(t *testing.T) {
	const (
		accessKeyID = "0650dd45bb052bf2b39dcb189f96c0fd"
		secret      = "6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113"
		accountID   = "52c62a33673be67db1c44e6ea3e2cd4e"
	)
	for _, tc := range []struct {
		name, account, wantHost string
		status                  int
		body                    string
		wantCode                string
		wantBuckets             []any
	}{
		{
			name: "account ID", account: accountID, wantHost: accountID + ".r2.cloudflarestorage.com",
			status: http.StatusOK,
			body: `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Buckets>
<Bucket><Name>assets</Name><CreationDate>2025-01-01T00:00:00.000Z</CreationDate></Bucket>
<Bucket><Name>backups</Name><CreationDate>2025-01-02T00:00:00.000Z</CreationDate></Bucket>
</Buckets><Owner><ID>owner</ID></Owner></ListAllMyBucketsResult>`,
			wantBuckets: []any{"assets", "backups"},
		},
		{
			name: "EU endpoint URL", account: "https://" + accountID + ".eu.r2.cloudflarestorage.com/assets",
			wantHost: accountID + ".eu.r2.cloudflarestorage.com",
			status:   http.StatusForbidden,
			body:     `<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`,
			wantCode: "AccessDenied",
		},
		{
			name: "bad signature", account: accountID, wantHost: accountID + ".r2.cloudflarestorage.com",
			status:   http.StatusForbidden,
			body:     `<Error><Code>SignatureDoesNotMatch</Code><Message>The request signature we calculated does not match</Message></Error>`,
			wantCode: "SignatureDoesNotMatch",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			env, err := New(&http.Client{Transport: r2FixtureTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				assert.Equal(t, http.MethodGet, req.Method)
				assert.Equal(t, tc.wantHost, req.URL.Host)
				assert.Equal(t, "/", req.URL.Path)
				auth := req.Header.Get("Authorization")
				assert.Contains(t, auth, "Credential="+accessKeyID+"/")
				assert.Contains(t, auth, "/auto/s3/aws4_request")
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body)), Request: req}, nil
			})})
			require.NoError(t, err)
			program, err := env.CompileValidation(`cloudflare.validateR2(finding.secret, components["secret"].secret, components["account"].secret)`)
			require.NoError(t, err)
			got, err := env.EvalWithComponents(program,
				map[string]string{"secret": accessKeyID}, nil,
				map[string]any{
					"secret":  map[string]any{"secret": secret},
					"account": map[string]any{"secret": tc.account},
				})
			require.NoError(t, err)
			response := got.(map[string]any)
			assert.Equal(t, 1, requests)
			assert.Equal(t, int64(tc.status), response["status"])
			assert.Equal(t, accountID, response["account_id"])
			if tc.wantBuckets != nil {
				assert.Equal(t, tc.wantBuckets, response["buckets"])
			} else {
				assert.Equal(t, tc.wantCode, response["error_code"])
			}
		})
	}
}

func TestCloudflareValidateR2RejectsForeignHosts(t *testing.T) {
	env, err := New(&http.Client{Transport: r2FixtureTransport(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected request to %s", req.URL)
		return nil, nil
	})})
	require.NoError(t, err)
	for _, account := range []string{
		"",
		"not-an-account",
		"https://evil.example/",
		"52c62a33673be67db1c44e6ea3e2cd4e.r2.cloudflarestorage.com.evil.example",
		"https://52c62a33673be67db1c44e6ea3e2cd4e.evil.example",
	} {
		program, err := env.CompileValidation(`cloudflare.validateR2("ak", "sk", "` + account + `")`)
		require.NoError(t, err)
		got, err := env.EvalWithComponents(program, map[string]string{"secret": "ak"}, nil, nil)
		require.NoError(t, err)
		response := got.(map[string]any)
		assert.Equal(t, int64(400), response["status"], account)
		assert.Equal(t, "invalid_r2_account", response["error_code"], account)
	}
}
