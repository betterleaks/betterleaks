package exprruntime

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProviderUserAgent(t *testing.T) {
	for _, tc := range []struct{ name, headers, want string }{
		{"default", `{}`, "Betterleaks"},
		{"override", `{"user-agent": "custom-agent"}`, "custom-agent"},
		{"empty", `{"User-Agent": ""}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.UserAgent(); got != tc.want {
					t.Errorf("User-Agent = %q, want %q", got, tc.want)
				}
				if r.URL.Path == "/redirect" {
					http.Redirect(w, r, "/final", http.StatusTemporaryRedirect)
					return
				}
				fmt.Fprint(w, "ok")
			}))
			defer server.Close()
			for _, client := range []*http.Client{nil, server.Client()} {
				rt, err := New(client)
				require.NoError(t, err)
				for _, compile := range []func(string) (Program, error){rt.CompileValidation, rt.CompileAnalysis} {
					for _, expr := range []string{
						fmt.Sprintf(`http.get(%q, %s).status`, server.URL+"/redirect", tc.headers),
						fmt.Sprintf(`http.post(%q, %s, "payload").status`, server.URL+"/redirect", tc.headers),
					} {
						prg, err := compile(expr)
						require.NoError(t, err)
						got, err := rt.Eval(prg, nil, nil)
						require.NoError(t, err)
						require.Equal(t, int64(http.StatusOK), got)
					}
				}
			}
		})
	}
}

func TestUserAgentClientReconfiguration(t *testing.T) {
	calls := 0
	base := validationRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		require.Equal(t, "Betterleaks", req.UserAgent())
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
	})
	client := &http.Client{Transport: base, Timeout: time.Second}
	rt, err := New(client)
	require.NoError(t, err)
	for i := 0; i < 2; i++ {
		require.NoError(t, rt.SetValidationRequestLimits(ValidationRequestLimits{MaxRequestsPerTarget: 1}))
		rt.SetHTTPClient(client)
		req, err := http.NewRequest(http.MethodGet, "https://example.test", nil)
		require.NoError(t, err)
		resp, err := rt.client.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		require.Empty(t, req.Header, "must not mutate caller-owned headers")
		_, err = rt.client.Do(req)
		require.Error(t, err, "request limit must survive client replacement")
		require.NoError(t, rt.SetValidationRequestLimits(ValidationRequestLimits{}))
		require.Equal(t, time.Second, rt.client.Timeout)
		resp, err = rt.client.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
	}
	require.Equal(t, 4, calls)
	require.Equal(t, time.Second, client.Timeout)
	_, wrapped := client.Transport.(*userAgentTransport)
	require.False(t, wrapped, "must not mutate caller-owned client")
}

func TestDefaultClientStopsAtOriginChange(t *testing.T) {
	for _, tc := range []struct {
		start    string
		location string
	}{
		{"https://provider.test/start", "https://other.test/end"},
		{"https://provider.test/start", "https://sub.provider.test/end"},
		{"https://provider.test/start", "//other.test/end"},
		{"https://provider.test/start", "http://provider.test/end"},
		{"https://provider.test/start", "https://provider.test:8443/end"},
		{"https://provider.test/start", "https://provider.test:443/end"},
		{"https://provider.test/start", "https://example@provider.test/end"},
		{"https://provider.test/start", "https://provider.te\u017ft/end"},
		{"https://api.slack.com/start", "https://api.slac\u212a.com/end"},
		{"http://[fe80::1%25en0]/start", "http://[fe80::1%25EN0]/end"},
	} {
		t.Run(tc.location, func(t *testing.T) {
			client := DefaultHTTPClient()
			calls := 0
			client.Transport = validationRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				var resp http.Response
				resp.StatusCode = http.StatusFound
				resp.Header = http.Header{"Location": {tc.location}}
				resp.Body = http.NoBody
				return &resp, nil
			})
			resp, err := client.Get(tc.start)
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, http.StatusFound, resp.StatusCode)
			require.Equal(t, 1, calls)
		})
	}
}

func TestDefaultClientFollowsASCIICaseHostRedirects(t *testing.T) {
	for _, tc := range []struct {
		start     string
		locations []string
	}{
		{
			"https://MyDomainName.my.salesforce.com/start",
			[]string{
				"https://mydomainname.my.salesforce.com/mid",
				"https://MyDomainName.my.salesforce.com/end",
			},
		},
		{
			"https://Provider.Test:8443/start",
			[]string{"https://provider.test:8443/end"},
		},
		{
			"https://[2001:DB8::1]/start",
			[]string{"https://[2001:db8::1]/end"},
		},
	} {
		t.Run(tc.locations[0], func(t *testing.T) {
			client := DefaultHTTPClient()
			calls := 0
			client.Transport = validationRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				require.Equal(t, "Bearer test-token", req.Header.Get("Authorization"))
				require.Equal(t, "test-key", req.Header.Get("X-Api-Key"))
				var resp http.Response
				resp.Body = http.NoBody
				if calls <= len(tc.locations) {
					resp.StatusCode = http.StatusFound
					resp.Header = http.Header{"Location": {tc.locations[calls-1]}}
					return &resp, nil
				}
				resp.StatusCode = http.StatusOK
				resp.Header = make(http.Header)
				return &resp, nil
			})
			req, err := http.NewRequest(http.MethodGet, tc.start, nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer test-token")
			req.Header.Set("X-Api-Key", "test-key")
			resp, err := client.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, len(tc.locations)+1, calls)
		})
	}
}

func TestDefaultClientRedirectBoundaries(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/start":
			http.Redirect(w, r, "/end", http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()
	client := DefaultHTTPClient()
	resp, err := client.Get(server.URL + "/loop")
	if resp != nil {
		resp.Body.Close()
	}
	require.ErrorContains(t, err, "stopped after 10 redirects")
	address := strings.Replace(server.URL, "http://", "http://example@", 1) + "/start"
	for _, tc := range []struct {
		client *http.Client
		want   int64
	}{{nil, http.StatusFound}, {server.Client(), http.StatusOK}} {
		rt, err := New(tc.client)
		require.NoError(t, err)
		var limits ValidationRequestLimits
		limits.MaxRequestsPerTarget = 2
		require.NoError(t, rt.SetValidationRequestLimits(limits))
		program, err := rt.CompileValidation(fmt.Sprintf(`http.get(%q, {}).status`, address))
		require.NoError(t, err)
		status, err := rt.Eval(program, nil, nil)
		require.NoError(t, err)
		require.Equal(t, tc.want, status)
	}
}
