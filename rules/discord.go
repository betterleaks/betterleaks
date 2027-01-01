package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "discord-api-token",
	Confidence:  "medium",
	Description: "Detected a Discord API key, potentially compromising communication channels and user data privacy on Discord.",
	Regex:       rulebuilder.ProviderAssignment([]string{"discord"}, `(?i)[a-f0-9]{64}`),
	Keywords:    []string{"discord"},
	FilterExpr:  `entropy(finding["secret"]) < 3.3 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `discordToken = "1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edc"`, "1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edc"),
	},
})

const (
	discordTestClientID     = "177918506041298415"
	discordTestClientSecret = "ki=bm50nvcz3-wjwuth1tchax6992fd-"
)

var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords:     []string{"discord"},
	ClientID:     rulebuilder.OAuthValue{ID: "discord-client-id", Pattern: `[0-9]{18,19}`},
	ClientSecret: rulebuilder.OAuthValue{ID: "discord-client-secret", Pattern: `(?i)[a-z0-9=_\-]{32}`},
	// Valid: 400, `{"error": "invalid_grant", "error_description": "Invalid \"code\" in request."}`
	// Invalid: 401, `{"error": "invalid_client"}` (bad client, bad secret, revoked secret)
	ValidateExpr: rulebuilder.OAuthTokenCheck(rulebuilder.ClientSecretBasic, "https://discord.com/api/oauth2/token"),
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "DISCORD_CLIENT_ID="+discordTestClientID+"\nDISCORD_CLIENT_SECRET="+discordTestClientSecret, discordTestClientID, discordTestClientSecret),
		rulebuilder.Pair("application ID", "DISCORD_APPLICATION_ID="+discordTestClientID+"\nDISCORD_CLIENT_SECRET="+discordTestClientSecret, discordTestClientID, discordTestClientSecret),
		rulebuilder.Match("secret alone", "DISCORD_CLIENT_SECRET="+discordTestClientSecret, discordTestClientSecret),
		rulebuilder.NoMatch("bot token field", `discordToken = "`+discordTestClientSecret+`"`),
		rulebuilder.NoMatch("low entropy", "DISCORD_CLIENT_SECRET=00000000000000000000000000000000"),
		rulebuilder.NoMatchComponent("low entropy", "DISCORD_CLIENT_ID=000000000000000000"),
	},
}.Rules()...)

var _ = rulebuilder.Add(config.Rule{
	ID:          "discord-webhook-url",
	Confidence:  "high",
	Description: "Detected a Discord webhook URL. Anyone who holds it can post messages to the channel it belongs to.",
	// Discord documents the route as /webhooks/{webhook.id}/{webhook.token}. The id is a snowflake of
	// 17 to 19 digits and the token is 68 characters of URL-safe base64, so it can contain _ and -.
	// The final group cannot be \b because a token may end in -. An http or https scheme is
	// required directly before the host so it cannot match inside another host or path, such as
	// evil-discord.com or example.com/discord.com. Protocol-relative URLs are not matched.
	Regex:      `(?i)https?://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api(?:/v[0-9]{1,2})?/webhooks/(?P<discord_webhook_id>[0-9]{17,19})/([a-z0-9_\-]{68})(?:[^a-z0-9_\-]|$)`,
	ValueGroup: 2,
	Keywords:   []string{"discord.com", "discordapp.com"},
	ValidateExpr: `let r = http.get("https://discord.com/api/webhooks/" + finding["captures"].discord_webhook_id + "/" + finding["secret"], {});
(r.status in [200]) ? {"result": "valid"} :
(r.status in [401, 404]) ? {"result": "invalid"} :
validate.unknown(r)`,
	FilterExpr: `entropy(finding["secret"]) <= 3.5`,
	Tests: []config.RuleTest{
		discordWebhookMatch("19-digit id", `webhook_url = "https://discord.com/api/webhooks/7754821787592703753/3SWhJgiJagHWFUYexNFJaxyX7AqyaXBF0w_r958YCsgU0ViWvqSXGNsPhep9_0HH0jDP"`, "7754821787592703753", "3SWhJgiJagHWFUYexNFJaxyX7AqyaXBF0w_r958YCsgU0ViWvqSXGNsPhep9_0HH0jDP"),
		discordWebhookMatch("18-digit id", `webhook_url = "https://discord.com/api/webhooks/146380105199732327/NCeO4be9PETyTD3LvIVtu9TvAp5pukHv2T1NpKBZzybaiZYtGQxnTJBi4nhlH9MxLYzF"`, "146380105199732327", "NCeO4be9PETyTD3LvIVtu9TvAp5pukHv2T1NpKBZzybaiZYtGQxnTJBi4nhlH9MxLYzF"),
		discordWebhookMatch("17-digit id", `webhook_url = "https://discord.com/api/webhooks/87604213258332716/WkOTM3xNMD3EhGbGxoxyDcuq-Tj0pvdX9wq7p7x7xtUpizL1TUMHqj0Wg7Y715GBig09"`, "87604213258332716", "WkOTM3xNMD3EhGbGxoxyDcuq-Tj0pvdX9wq7p7x7xtUpizL1TUMHqj0Wg7Y715GBig09"),
		discordWebhookMatch("token with underscore and hyphen", `webhook_url = "https://discord.com/api/webhooks/5551794740424459198/2HPiWA8Wo62at9ftfOU8iwWwvBOZ9_yjP4ZdsDyOdZ4MZItZTujrjf7-Ji7b4Qg_WxKY"`, "5551794740424459198", "2HPiWA8Wo62at9ftfOU8iwWwvBOZ9_yjP4ZdsDyOdZ4MZItZTujrjf7-Ji7b4Qg_WxKY"),
		discordWebhookMatch("token ending in hyphen", `webhook_url = "https://discord.com/api/webhooks/3447863450034276563/ClAWPOMhyFkkisL0F2f_B-9ieAluBbH_6Td1hDyR-Ppzqeqdha4-XOVXhwacqWpg2Mj-"`, "3447863450034276563", "ClAWPOMhyFkkisL0F2f_B-9ieAluBbH_6Td1hDyR-Ppzqeqdha4-XOVXhwacqWpg2Mj-"),
		discordWebhookMatch("discordapp host", `webhook_url = "https://discordapp.com/api/webhooks/146380105199732327/FwwDD1yOBHr0MRBr-_oFAVwp9B8syz0xNGSgoR5I47ZeLi3uAQp9Weju-1IFSRmk8isk"`, "146380105199732327", "FwwDD1yOBHr0MRBr-_oFAVwp9B8syz0xNGSgoR5I47ZeLi3uAQp9Weju-1IFSRmk8isk"),
		discordWebhookMatch("canary host with versioned path", `webhook_url = "https://canary.discord.com/api/v10/webhooks/7754821787592703753/3SWhJgiJagHWFUYexNFJaxyX7AqyaXBF0w_r958YCsgU0ViWvqSXGNsPhep9_0HH0jDP"`, "7754821787592703753", "3SWhJgiJagHWFUYexNFJaxyX7AqyaXBF0w_r958YCsgU0ViWvqSXGNsPhep9_0HH0jDP"),
		discordWebhookMatch("ptb host", `webhook_url = "https://ptb.discord.com/api/webhooks/5551794740424459198/WkOTM3xNMD3EhGbGxoxyDcuq-Tj0pvdX9wq7p7x7xtUpizL1TUMHqj0Wg7Y715GBig09"`, "5551794740424459198", "WkOTM3xNMD3EhGbGxoxyDcuq-Tj0pvdX9wq7p7x7xtUpizL1TUMHqj0Wg7Y715GBig09"),
		discordWebhookMatch("slack-compatible suffix", `webhook_url = "https://discord.com/api/webhooks/7754821787592703753/2HPiWA8Wo62at9ftfOU8iwWwvBOZ9_yjP4ZdsDyOdZ4MZItZTujrjf7-Ji7b4Qg_WxKY/slack"`, "7754821787592703753", "2HPiWA8Wo62at9ftfOU8iwWwvBOZ9_yjP4ZdsDyOdZ4MZItZTujrjf7-Ji7b4Qg_WxKY"),
		discordWebhookMatch("wait query", `webhook_url = "https://discord.com/api/v9/webhooks/7754821787592703753/3SWhJgiJagHWFUYexNFJaxyX7AqyaXBF0w_r958YCsgU0ViWvqSXGNsPhep9_0HH0jDP?wait=true"`, "7754821787592703753", "3SWhJgiJagHWFUYexNFJaxyX7AqyaXBF0w_r958YCsgU0ViWvqSXGNsPhep9_0HH0jDP"),
		discordWebhookMatch("http scheme", `webhook_url = "http://discord.com/api/webhooks/5551794740424459198/FwwDD1yOBHr0MRBr-_oFAVwp9B8syz0xNGSgoR5I47ZeLi3uAQp9Weju-1IFSRmk8isk"`, "5551794740424459198", "FwwDD1yOBHr0MRBr-_oFAVwp9B8syz0xNGSgoR5I47ZeLi3uAQp9Weju-1IFSRmk8isk"),
		rulebuilder.NoMatch("placeholder token", `https://discord.com/api/webhooks/123456789012345678/YOUR_WEBHOOK_TOKEN`),
		rulebuilder.NoMatch("angle bracket placeholder", `https://discord.com/api/webhooks/123456789012345678/<webhook_token>`),
		rulebuilder.NoMatch("template placeholder", `https://discord.com/api/webhooks/${id}/${token}`),
		rulebuilder.NoMatch("repeated character token", `https://discord.com/api/webhooks/123456789012345678/xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`),
		rulebuilder.NoMatch("short token", `https://discord.com/api/webhooks/7754821787592703753/3SWhJgiJagHWFUYexNFJaxyX7AqyaXBF0w_r958YCsgU0ViWvqSXGNsPhep9_0HH0jD`),
		rulebuilder.NoMatch("overlong token", `https://discord.com/api/webhooks/7754821787592703753/3SWhJgiJagHWFUYexNFJaxyX7AqyaXBF0w_r958YCsgU0ViWvqSXGNsPhep9_0HH0jDPa`),
		rulebuilder.NoMatch("missing token", `https://discord.com/api/webhooks/7754821787592703753`),
		rulebuilder.NoMatch("channel messages endpoint", `https://discord.com/api/v10/channels/7754821787592703753/messages`),
		rulebuilder.NoMatch("oauth token endpoint", `https://discord.com/api/oauth2/token`),
		rulebuilder.NoMatch("no scheme", `curl discord.com/api/webhooks/5551794740424459198/FwwDD1yOBHr0MRBr-_oFAVwp9B8syz0xNGSgoR5I47ZeLi3uAQp9Weju-1IFSRmk8isk`),
		rulebuilder.NoMatch("protocol-relative", `fetch("//discord.com/api/webhooks/7754821787592703753/3SWhJgiJagHWFUYexNFJaxyX7AqyaXBF0w_r958YCsgU0ViWvqSXGNsPhep9_0HH0jDP")`),
		rulebuilder.NoMatch("ftp scheme", `ftp://discord.com/api/webhooks/7754821787592703753/3SWhJgiJagHWFUYexNFJaxyX7AqyaXBF0w_r958YCsgU0ViWvqSXGNsPhep9_0HH0jDP`),
		rulebuilder.NoMatch("hyphenated lookalike host", `https://evil-discord.com/api/webhooks/7754821787592703753/3SWhJgiJagHWFUYexNFJaxyX7AqyaXBF0w_r958YCsgU0ViWvqSXGNsPhep9_0HH0jDP`),
		rulebuilder.NoMatch("prefixed lookalike host", `https://notdiscordapp.com/api/webhooks/7754821787592703753/3SWhJgiJagHWFUYexNFJaxyX7AqyaXBF0w_r958YCsgU0ViWvqSXGNsPhep9_0HH0jDP`),
		rulebuilder.NoMatch("unknown subdomain", `https://evil.discord.com/api/webhooks/7754821787592703753/3SWhJgiJagHWFUYexNFJaxyX7AqyaXBF0w_r958YCsgU0ViWvqSXGNsPhep9_0HH0jDP`),
		rulebuilder.NoMatch("path on another host", `https://example.com/discord.com/api/webhooks/7754821787592703753/3SWhJgiJagHWFUYexNFJaxyX7AqyaXBF0w_r958YCsgU0ViWvqSXGNsPhep9_0HH0jDP`),
	},
})

// discordWebhookMatch expects one finding whose secret is the token and whose id capture is the webhook id.
func discordWebhookMatch(name, input, id, token string) config.RuleTest {
	return config.RuleTest{Name: name, Input: input, Expect: []config.ExpectedFinding{
		{Secret: token, Captures: map[string]string{"discord_webhook_id": id}},
	}}
}
