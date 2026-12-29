package exprruntime

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"github.com/betterleaks/betterleaks/v2/internal/sigv4"
)

// R2 exposes an S3-compatible API per account. SigV4 requires a region; R2
// accepts "auto".
// https://developers.cloudflare.com/r2/api/s3/api/
const (
	r2Region  = "auto"
	r2Service = "s3"
)

var (
	r2AccountIDPattern = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^[a-f0-9]{32}$`)
	})
	// Default, EU, and FedRAMP jurisdiction endpoints.
	r2HostPattern = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^([a-f0-9]{32})(?:\.(?:eu|fedramp))?\.r2\.cloudflarestorage\.com$`)
	})
)

func cloudflareNamespace(rt *runtimeBindings) map[string]any {
	return map[string]any{
		"validateR2": rt.cloudflareValidateR2,
	}
}

type r2ListBucketsResponse struct {
	XMLName xml.Name `xml:"ListAllMyBucketsResult"`
	Buckets []struct {
		Name string `xml:"Name"`
	} `xml:"Buckets>Bucket"`
}

type r2ErrorResponse struct {
	XMLName xml.Name `xml:"Error"`
	Code    string   `xml:"Code"`
	Message string   `xml:"Message"`
}

// cloudflareValidateR2 sends a SigV4-signed ListBuckets request to the
// account's R2 endpoint. account is a Cloudflare account ID, or an R2 endpoint
// host or URL such as https://<account>.eu.r2.cloudflarestorage.com. Only
// Cloudflare-owned hosts are accepted, so the secret is never signed for an
// arbitrary endpoint found in scanned text.
func (rt *runtimeBindings) cloudflareValidateR2(accessKeyID, secretAccessKey, account string) map[string]any {
	e := rt.validation
	if e == nil {
		e, _ = New(nil)
	}
	accessKeyID = strings.TrimSpace(accessKeyID)
	secretAccessKey = strings.TrimSpace(secretAccessKey)
	if accessKeyID == "" || secretAccessKey == "" {
		return map[string]any{"status": int64(400), "error_code": "missing_r2_access_key_or_secret"}
	}
	host, accountID, ok := r2Host(account)
	if !ok {
		return map[string]any{"status": int64(400), "error_code": "invalid_r2_account"}
	}

	ctx := rt.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	endpoint := "https://" + host + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return map[string]any{"status": int64(0), "error_message": err.Error()}
	}
	if err := sigv4.Sign(req, nil, r2Region, r2Service, sigv4.Credentials{
		AccessKey: accessKeyID,
		SecretKey: secretAccessKey,
	}); err != nil {
		return map[string]any{"status": int64(0), "error_message": err.Error()}
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return map[string]any{"status": int64(0), "error_message": err.Error()}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return map[string]any{"status": int64(resp.StatusCode), "error_message": err.Error()}
	}
	rt.captureDebug(req.Method, endpoint, "", req, resp, body)

	out := map[string]any{
		"status":     int64(resp.StatusCode),
		"account_id": accountID,
		"host":       host,
	}
	if resp.StatusCode == http.StatusOK {
		var parsed r2ListBucketsResponse
		if err := xml.Unmarshal(body, &parsed); err != nil {
			out["status"] = int64(0)
			out["error_code"] = "invalid_r2_response"
			return out
		}
		buckets := make([]any, 0, len(parsed.Buckets))
		for _, bucket := range parsed.Buckets {
			buckets = append(buckets, bucket.Name)
		}
		out["buckets"] = buckets
		return out
	}
	var parsed r2ErrorResponse
	if err := xml.Unmarshal(body, &parsed); err == nil {
		out["error_code"] = parsed.Code
		out["error_message"] = parsed.Message
	} else {
		out["error_code"] = ""
		out["error_message"] = "Non-XML error response received"
	}
	return out
}

// r2Host normalizes an account ID or R2 endpoint into the host to sign for.
func r2Host(account string) (host, accountID string, ok bool) {
	account = strings.ToLower(strings.TrimSpace(account))
	account = strings.TrimPrefix(account, "https://")
	account = strings.TrimPrefix(account, "http://")
	if i := strings.IndexAny(account, "/?#"); i >= 0 {
		account = account[:i]
	}
	if r2AccountIDPattern().MatchString(account) {
		return account + ".r2.cloudflarestorage.com", account, true
	}
	if m := r2HostPattern().FindStringSubmatch(account); m != nil {
		return account, m[1], true
	}
	return "", "", false
}
