package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	canvaTestClientID     = "OC-AZ2dqZiY_lec"
	canvaTestClientSecret = "cnvcav3RRFkl36rsXClN3-Dsygjl_oGT1-xMhXV70oxnGi6s811bfada"
)

// canvaClientSecretValidateExpr sends rulebuilder.OAuthProbeBody, which can't
// issue a token, with the client ID and secret in the form body. Canva
// reports a rejected secret with a code field rather than OAuth's error.
// Valid: 400, `{"error":"invalid_grant","error_description":"Invalid auth code"}`
//
//	400, `{"error":"unauthorized_client","error_description":"Client does not support this grant type"}`
//
// Invalid: 400, `{"code":"invalid_client","message":"Client secret is invalid for OC-..."}`
//
//	401, `{"code":"invalid_access_token","message":"Client secret is invalid for OC-..."}`
const canvaClientSecretValidateExpr = `let r = http.post("https://api.canva.com/rest/v1/oauth/token", {
  "Content-Type": "application/x-www-form-urlencoded",
  "Accept": "application/json"
}, "` + rulebuilder.OAuthProbeBody + `&client_id=" + strings.urlQueryEscape(client_id) + "&client_secret=" + strings.urlQueryEscape(client_secret));
let oauthError = type(r.json) == "map" ? string(r.json?.error ?? "") : "";
let code = type(r.json) == "map" ? string(r.json?.code ?? "") : "";
let message = type(r.json) == "map" ? string(r.json?.message ?? "") : "";
r.status == 400 && oauthError in ["invalid_grant", "unauthorized_client"] ? {"result": "valid", "reason": "Client ID and secret accepted"} :
(r.status == 400 && code == "invalid_client") || (r.status == 401 && code == "invalid_access_token" && message startsWith "Client secret is invalid") ? {"result": "invalid", "reason": "Client ID and secret rejected"} :
validate.unknown(r)`

var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords:     []string{"canva"},
	ClientID:     rulebuilder.OAuthValue{ID: "canva-client-id", Pattern: `OC-[A-Za-z0-9_-]{8,16}`, PrefixKeywords: []string{"OC-"}},
	ClientSecret: rulebuilder.OAuthValue{ID: "canva-client-secret", Pattern: `cnvca[a-zA-Z0-9_-]{51}`, PrefixKeywords: []string{"cnvca"}},
	ValidateExpr: canvaClientSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "CANVA_CLIENT_SECRET="+canvaTestClientSecret+"\nCANVA_CLIENT_ID="+canvaTestClientID, canvaTestClientID, canvaTestClientSecret),
		rulebuilder.Pair("label", "CANVA_CLIENT_SECRET="+canvaTestClientSecret+"\ncanva client id: "+canvaTestClientID, canvaTestClientID, canvaTestClientSecret),
		rulebuilder.Match("secret alone", "CANVA_CLIENT_SECRET="+canvaTestClientSecret, canvaTestClientSecret),
		rulebuilder.NoMatch("too short", "CANVA_CLIENT_SECRET=cnvcav3RRFkl36rsXClN3-Dsygjl_oGT1-xMhXV70oxnGi6s811bfad"),
		rulebuilder.NoMatchComponent("too short", "CANVA_CLIENT_ID=OC-short"),
	},
}.Rules()...)
