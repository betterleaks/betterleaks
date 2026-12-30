package rulebuilder

// Framework conventions and traps for OAuth client pairs. Every OAuthApp is
// tested against both tables (rules/oauth_conventions_test.go), and so is a
// synthetic acme provider (oauth_test.go). Templates are lowercase, because
// identifier matching is case-insensitive; -D is the exception, which the
// engine matches case-sensitively. {p} is the first keyword in lowercase, and {id} and
// {secret} come from the provider's first Pair test.
//
// Adding a line here tests every provider against it. See
// .github/CONTRIBUTING.md#testing-the-pair.

// OAuthConventions are inputs that must report the secret, with the ID
// attached.
var OAuthConventions = map[string]string{
	"env":                 "{p}_client_id={id}\n{p}_client_secret={secret}",
	"env short":           "{p}_id={id}\n{p}_secret={secret}",
	"authjs env":          "auth_{p}_id={id}\nauth_{p}_secret={secret}",
	"qualified env":       "{p}_oauth_client_id={id}\n{p}_app_client_secret={secret}",
	"public env":          "next_public_{p}_client_id={id}\n{p}_client_secret={secret}",
	"compose env":         "environment:\n  - {p}_client_id={id}\n  - {p}_client_secret={secret}",
	"k8s env":             "- name: {p}_client_id\n  value: \"{id}\"\n- name: {p}_client_secret\n  value: \"{secret}\"",
	"passport":            "passport.use(new {p}strategy({\n  clientid: '{id}',\n  clientsecret: '{secret}',\n  callbackurl: '/cb',\n}))",
	"authjs provider":     "{p}({ clientid: \"{id}\", clientsecret: \"{secret}\" })",
	"spring properties":   "spring.security.oauth2.client.registration.{p}.client-id={id}\nspring.security.oauth2.client.registration.{p}.client-secret={secret}",
	"spring yaml":         "registration:\n  {p}:\n    client-id: {id}\n    client-secret: {secret}",
	"aspnet json":         "{\"authentication\": {\"{p}\": {\"clientid\": \"{id}\", \"clientsecret\": \"{secret}\"}}}",
	"aspnet user secrets": "authentication:{p}:clientid={id}\nauthentication:{p}:clientsecret={secret}",
	"aspnet env":          "authentication__{p}__clientid={id}\nauthentication__{p}__clientsecret={secret}",
	"aspnet code":         ".add{p}(o => {\n  o.clientid = \"{id}\";\n  o.clientsecret = \"{secret}\";\n});",
	"laravel socialite":   "'{p}' => [\n  'client_id' => '{id}',\n  'client_secret' => '{secret}',\n  'redirect' => '/cb',\n],",
	"grafana ini":         "[auth.{p}]\nenabled = true\nclient_id = {id}\nclient_secret = {secret}",
	"rclone ini":          "[{p}]\ntype = {p}\nclient_id = {id}\nclient_secret = {secret}",
	"terraform":           "provider \"{p}\" {\n  client_id     = \"{id}\"\n  client_secret = \"{secret}\"\n}",
	"dotnet xml":          "<add key=\"{p}:clientid\" value=\"{id}\" />\n<add key=\"{p}:clientsecret\" value=\"{secret}\" />",
	"jvm flags":           "java -D{p}.client.id={id} -D{p}.client.secret={secret} -jar app.jar",
	"cli flags":           "--{p}-client-id={id} --{p}-client-secret={secret}",
	"python sdk":          "{p}client(client_id=\"{id}\", client_secret=\"{secret}\")",
	"python bytes":        "{p}client(client_id=b\"{id}\", client_secret=rb'{secret}')",
	"js sdk":              "new {p}({ clientid: '{id}', clientsecret: '{secret}' })",
	"go struct":           "{p}.config{clientid: \"{id}\", clientsecret: \"{secret}\"}",
	"ruby block":          "{p}.configure { |config| config.client_id = \"{id}\"; config.client_secret = \"{secret}\" }",
	"http headers":        "{p}-client-id: {id}\n{p}-client-secret: {secret}",
}

// OAuthTraps are inputs where the rule holding a placeholder's value must
// not match it. A trap of the form {p}_field={secret} or {p}_field={id} also
// makes field a forbidden Fields entry for that value.
var OAuthTraps = map[string]string{
	"webhook secret":  "{p}_webhook_secret={secret}",
	"signing secret":  "{p}_signing_secret={secret}",
	"session secret":  "{p}_session_secret={secret}",
	"token secret":    "{p}_access_token_secret={secret}",
	"secret id":       "{p}_client_secret_id={secret}",
	"api key":         "{p}_api_key={secret}",
	"access token":    "{p}_access_token={secret}",
	"sso secret":      "{p}_sso_secret={secret}",
	"auth secret":     "{p}_auth_secret={secret}",
	"account id":      "{p}_account_id={id}",
	"login id":        "{p}_login_id={id}",
	"tenant id":       "{p}_tenant_id={id}",
	"project id":      "{p}_project_id={id}",
	"public key":      "{p}_public_key={id}",
	"provider id":     "{p}({ id: \"{id}\" })",
	"lookalike owner": "mock{p}client(client_id=\"{id}\", client_secret=\"{secret}\")",
	"foreign owner":   "otherstrategy({ clientid: '{id}', clientsecret: '{secret}' })",
	"no provider":     "client_id={id}\nclient_secret={secret}",
	"bare secret":     "client_secret={secret}",
}

// OAuthKnownGaps are inputs no OAuth rule is expected to match (section
// 11.4). They are negative cases, so a change in behavior is noticed.
var OAuthKnownGaps = map[string]string{
	"positional arguments":  "provider :{p}, \"{id}\", \"{secret}\"",
	"fluent builder":        "{p}.builder().clientid(\"{id}\").clientsecret(\"{secret}\")",
	"provider after fields": "oauth2.config{clientid: \"{id}\", clientsecret: \"{secret}\", endpoint: {p}.endpoint}",
	"ruby do block":         "{p}.configure do |config|\n  config.client_id = \"{id}\"\n  config.client_secret = \"{secret}\"\nend",
	"allauth bare secret":   "\"{p}\": {\"app\": {\"client_id\": \"{id}\", \"secret\": \"{secret}\"}}",
	"no provider at all":    "client_id={id}\nclient_secret={secret}",
}
