package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	zoomTestClientID     = "w0tjTpYpsv3rtQ3P0ODDn"
	zoomTestClientSecret = "pRFwiuYTaxYX44MsXXi9ViqakhhXiYje"
)

// zoomClientSecretValidateExpr sends rulebuilder.OAuthProbeBody, which can't
// issue a token, with a Basic header. Zoom answers invalid_client for a
// disabled app as well as a wrong secret, so the reason field tells them apart.
// https://zoom.us/.well-known/openid-configuration: client_secret_basic, client_secret_post.
// Valid: 400, `{"reason":"Invalid authorization code","error":"invalid_grant"}`
//
//	400, `{"reason":"The app has been disabled by the developer","error":"invalid_client"}`
//
// Invalid: 400, `{"reason":"Invalid client_id or client_secret","error":"invalid_client"}`
const zoomClientSecretValidateExpr = `let r = http.post("https://zoom.us/oauth/token", {
  "Authorization": "Basic " + base64.encode(bytes(strings.urlQueryEscape(client_id) + ":" + strings.urlQueryEscape(client_secret))),
  "Content-Type": "application/x-www-form-urlencoded",
  "Accept": "application/json"
}, "` + rulebuilder.OAuthProbeBody + `");
let oauthError = type(r.json) == "map" ? string(r.json?.error ?? "") : "";
let reason = type(r.json) == "map" ? string(r.json?.reason ?? "") : "";
r.status == 429 || r.status >= 500 ? validate.unknown(r) :
oauthError == "invalid_grant" ? {"result": "valid", "reason": "Client ID and secret accepted"} :
oauthError == "invalid_client" && reason == "The app has been disabled by the developer" ? {"result": "valid", "reason": "Client ID and secret accepted; the app is disabled"} :
oauthError == "invalid_client" && reason == "Invalid client_id or client_secret" ? {"result": "invalid", "reason": "Client ID and secret rejected"} :
validate.unknown(r)`

var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords: []string{"zoom"},
	ClientID: rulebuilder.OAuthValue{
		ID:      "zoom-client-id",
		Pattern: `[A-Za-z0-9_-]{20,22}`,
		// Meeting SDK apps label the pair "SDK Key" and "SDK Secret"; Zoom's
		// meetingsdk-auth-endpoint-sample reads ZOOM_MEETING_SDK_KEY.
		ExtraFields: []string{"sdk key", "meeting sdk key"},
	},
	ClientSecret: rulebuilder.OAuthValue{
		ID:          "zoom-client-secret",
		Pattern:     `[A-Za-z0-9]{32}`,
		ExtraFields: []string{"sdk secret", "meeting sdk secret"},
	},
	ValidateExpr: zoomClientSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file",
			"ZOOM_CLIENT_ID="+zoomTestClientID+"\nZOOM_CLIENT_SECRET="+zoomTestClientSecret,
			zoomTestClientID, zoomTestClientSecret),
		rulebuilder.Pair("Meeting SDK",
			"ZOOM_MEETING_SDK_KEY="+zoomTestClientID+"\nZOOM_MEETING_SDK_SECRET="+zoomTestClientSecret,
			zoomTestClientID, zoomTestClientSecret),
		rulebuilder.Pair("Server-to-Server OAuth",
			"ZOOM_ACCOUNT_ID=Ab3dE5fG7hJ9kL1mNpQrSt\nZOOM_S2S_CLIENT_ID="+zoomTestClientID+"\nZOOM_S2S_CLIENT_SECRET="+zoomTestClientSecret,
			zoomTestClientID, zoomTestClientSecret),
		rulebuilder.Match("secret alone", `zoom_client_secret = "`+zoomTestClientSecret+`"`, zoomTestClientSecret),
		rulebuilder.NoMatch("bare provider name", `zoom = "`+zoomTestClientSecret+`"`),
		rulebuilder.NoMatch("near miss 1", `ZOOM_CLIENT_SECRET = "nDhcRLcrCUhbtB4cZQawJvLB3lpE85M"`),
		rulebuilder.NoMatch("near miss 2", `ZOOM_CLIENT_SECRET = "on45iHZGt7KMkr4iYGV53RTCbD3DPFBtuq527"`),
		rulebuilder.NoMatch("webhook secret token", "ZOOM_WEBHOOK_SECRET_TOKEN="+zoomTestClientSecret),
		// Other Zoom credentials.
		rulebuilder.NoMatch("JWT secret", "ZOOM_JWT_SECRET="+zoomTestClientSecret),
		rulebuilder.NoMatch("verification token", "ZOOM_VERIFICATION_TOKEN="+zoomTestClientSecret),
		rulebuilder.MatchComponent("shape 1", `zoomClientId = "`+zoomTestClientID+`"`, zoomTestClientID),
		rulebuilder.NoMatchComponent("account ID", "ZOOM_ACCOUNT_ID=Ab3dE5fG7hJ9kL1mNpQrSt"),
		rulebuilder.NoMatchComponent("near miss 1", `ZOOM_CLIENT_ID = "_F3jKUeS9x-SGPxVWg"`),
		rulebuilder.NoMatchComponent("near miss 2", `ZOOM_CLIENT_ID = "Or9WPXhg0cnY8YsBQ3KX5_b"`),
	},
}.Rules()...)
