package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	dockerhubIdentifierRule      = "dockerhub-personal-access-token-identifier"
	dockerhubLoginIdentifierRule = "dockerhub-personal-access-token-login-identifier"

	// dockerhubLoginArgs is the text of one docker login command before its
	// username flag. It stops at a shell separator, a newline, or an escaped
	// newline in an encoded command, but follows up to three backslash
	// continuations.
	dockerhubLoginArgs = `(?:[^\n;&|\\]|\\[^nr\r\n])*?(?:\\\r?\n(?:[^\n;&|\\]|\\[^nr\r\n])*?){0,3}`

	// dockerhubLoginWithin is the login component's window. Proximity is
	// measured from where a component's match starts, which for this rule is
	// the docker login line, not the username it captures. dockerhubLoginArgs
	// lets the username sit up to four continuation lines below docker login,
	// and the token may be up to two lines from the username, as with the
	// assignment rule's 3L. So the window reaches six lines back (-7L) and two
	// forward (3L). Keep it in step with the continuation limit above.
	//
	// Tradeoff: a separate docker login up to six lines above a token is also
	// attached. Validation falls back to an assigned username on a 401, but
	// without one the token is checked against the wrong account.
	dockerhubLoginWithin = "-7L,3L"
)

// dockerhubAuthRequest exchanges the token and a username for a JWT, which
// Docker Hub grants only to that account's own tokens.
func dockerhubAuthRequest(identifier string) string {
	return `http.post("https://hub.docker.com/v2/auth/token", {"Content-Type": "application/json", "Accept": "application/json"}, "{\"identifier\": \"" + ` + identifier + ` + "\", \"secret\": \"" + finding["secret"] + "\"}")`
}

// Docker Hub answers 401 for a wrong username as for a dead token. Both kinds
// of username can be near a token, and component sets hold one of each, so a
// rejected login username falls back to the assigned one before the token is
// called invalid.
var dockerhubValidateExpr = `let login = components["` + dockerhubLoginIdentifierRule + `"]?.secret ?? "";
let assigned = components["` + dockerhubIdentifierRule + `"]?.secret ?? "";
let primaryUser = login != "" ? login : assigned;
let fallbackUser = login != "" && assigned != "" && lower(assigned) != lower(login) ? assigned : "";
primaryUser == "" ? {"result": "needs_validation", "reason": "validation needs the Docker Hub username set beside the token"} : (
let r = ` + dockerhubAuthRequest("primaryUser") + `;
r.status == 200 ? {"result": "valid"} :
r.status == 401 && fallbackUser != "" ? (
  let r2 = ` + dockerhubAuthRequest("fallbackUser") + `;
  r2.status == 200 ? {"result": "valid"} :
  r2.status == 401 ? {"result": "invalid", "reason": "Docker Hub rejected the token for usernames " + primaryUser + " and " + fallbackUser} :
  validate.unknown(r2)
) :
r.status == 401 ? {"result": "invalid", "reason": "Docker Hub rejected the token for username " + primaryUser} :
validate.unknown(r)
)`

var _ = rulebuilder.Add(config.Rule{
	ID:          "dockerhub-personal-access-token",
	Confidence:  "high",
	Description: "Detected a Docker Hub personal access token, which may expose Docker Hub account access.",
	Regex:       rulebuilder.Token(`dckr_pat_[A-Za-z0-9_-]{27}`),
	Keywords:    []string{"dckr_pat_"},
	FilterExpr:  rulebuilder.MinEntropy(3.5),
	Tests: []config.RuleTest{
		{
			Name:  "docker login short flag",
			Input: "docker login -u gemesa -p dckr_pat_hc8VxYclixyTr2rDFsa2rqzkP3Y",
			Expect: []config.ExpectedFinding{
				{Secret: "dckr_pat_hc8VxYclixyTr2rDFsa2rqzkP3Y", ComponentSets: []map[string]string{{dockerhubLoginIdentifierRule: "gemesa"}}},
			},
		},
		{
			Name:  "docker login long flag",
			Input: "docker login --username gemesa --password dckr_pat_tkzBYxjNNC3R_Yg6jd_O-G8FbrJ",
			Expect: []config.ExpectedFinding{
				{Secret: "dckr_pat_tkzBYxjNNC3R_Yg6jd_O-G8FbrJ", ComponentSets: []map[string]string{{dockerhubLoginIdentifierRule: "gemesa"}}},
			},
		},
		{
			Name:  "docker login with line continuations",
			Input: "docker login \\\n  --username=gemesa \\\n  --password dckr_pat_tkzBYxjNNC3R_Yg6jd_O-G8FbrJ",
			Expect: []config.ExpectedFinding{
				{Secret: "dckr_pat_tkzBYxjNNC3R_Yg6jd_O-G8FbrJ", ComponentSets: []map[string]string{{dockerhubLoginIdentifierRule: "gemesa"}}},
			},
		},
		{
			Name:  "long docker login continuation",
			Input: "docker login \\\n  --config /tmp/docker \\\n  --username gemesa \\\n  --password \\\n  dckr_pat_tkzBYxjNNC3R_Yg6jd_O-G8FbrJ",
			Expect: []config.ExpectedFinding{
				{Secret: "dckr_pat_tkzBYxjNNC3R_Yg6jd_O-G8FbrJ", ComponentSets: []map[string]string{{dockerhubLoginIdentifierRule: "gemesa"}}},
			},
		},
		{
			Name:  "login username after a command separator",
			Input: `docker login -u "$DOCKER_USER" -p dckr_pat_hc8VxYclixyTr2rDFsa2rqzkP3Y && sudo -u deployer true`,
			Expect: []config.ExpectedFinding{
				{Secret: "dckr_pat_hc8VxYclixyTr2rDFsa2rqzkP3Y"},
			},
		},
		{
			Name:  "assigned username beside another login",
			Input: "DOCKERHUB_USERNAME=gemesa\nDOCKERHUB_TOKEN=dckr_pat_hc8VxYclixyTr2rDFsa2rqzkP3Y\ndocker login ghcr.io -u anotheruser --password-stdin",
			Expect: []config.ExpectedFinding{
				{Secret: "dckr_pat_hc8VxYclixyTr2rDFsa2rqzkP3Y", ComponentSets: []map[string]string{{dockerhubIdentifierRule: "gemesa", dockerhubLoginIdentifierRule: "anotheruser"}}},
			},
		},
		{
			Name:  "env file username",
			Input: "DOCKERHUB_USERNAME=gemesa\nDOCKERHUB_TOKEN=dckr_pat_hc8VxYclixyTr2rDFsa2rqzkP3Y",
			Expect: []config.ExpectedFinding{
				{Secret: "dckr_pat_hc8VxYclixyTr2rDFsa2rqzkP3Y", ComponentSets: []map[string]string{{dockerhubIdentifierRule: "gemesa"}}},
			},
		},
		{
			Name:  "username outside window",
			Input: "DOCKER_USER=gemesa\n\n\nDOCKER_PASS=dckr_pat_hc8VxYclixyTr2rDFsa2rqzkP3Y",
			Expect: []config.ExpectedFinding{
				{Secret: "dckr_pat_hc8VxYclixyTr2rDFsa2rqzkP3Y"},
			},
		},
	},
	ValidateExpr: dockerhubValidateExpr,
	Components: []config.Component{
		{RuleID: dockerhubLoginIdentifierRule, Optional: true, Within: dockerhubLoginWithin},
		{RuleID: dockerhubIdentifierRule, Optional: true, Within: "3L"},
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "dockerhub-organization-access-token",
	Confidence:  "high",
	Description: "Detected a Docker Hub organization access token, which may expose organization repositories.",
	Regex:       rulebuilder.Token(`dckr_oat_[A-Za-z0-9_-]{32}`),
	Keywords:    []string{"dckr_oat_"},
	FilterExpr:  rulebuilder.MinEntropy(3.5),
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", "docker login -u docker-test -p dckr_oat_7bA9zRt5-JqX3vP0l_MnY8sK2wE-dF6h", "dckr_oat_7bA9zRt5-JqX3vP0l_MnY8sK2wE-dF6h"),
	},
})

// Docker IDs are 4 to 30 lowercase letters and digits.
var _ = rulebuilder.Add(config.Rule{
	ID:          dockerhubIdentifierRule,
	Confidence:  "medium",
	Description: "Docker Hub username, used as a component of Docker Hub token validation.",
	Regex: rulebuilder.ProviderAssignment(
		[]string{`docker[ _.-]?hub`, "docker"},
		`(?i)[a-z0-9]{4,30}`,
		rulebuilder.WithFields("username", "user name", "user", "login", "id", "identifier"),
	),
	Keywords:   []string{"docker"},
	SkipReport: true,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("env var", `DOCKERHUB_USERNAME=gemesa`, `gemesa`),
		rulebuilder.MatchComponent("docker hub env var", `DOCKER_HUB_USERNAME=gemesa`, `gemesa`),
		rulebuilder.MatchComponent("user env var", `DOCKER_USER=gemesa`, `gemesa`),
		rulebuilder.MatchComponent("camelCase", `dockerUsername = "gemesa"`, `gemesa`),
		rulebuilder.MatchComponent("dotted property", `docker.username=gemesa`, `gemesa`),
		rulebuilder.MatchComponent("docker id", `DOCKER_ID=gemesa`, `gemesa`),
		rulebuilder.MatchComponent("YAML block", "dockerhub:\n  username: gemesa\n", `gemesa`),
		rulebuilder.MatchComponent("constructor", `DockerHub(username="gemesa")`, `gemesa`),
		rulebuilder.NoMatchComponent("too short", `dockerhub_username = "gem"`),
		rulebuilder.NoMatchComponent("numeric id field", `docker_user_id = 123456`),
		rulebuilder.NoMatchComponent("secret name field", `docker_username_secret = "dockerhubuser"`),
		rulebuilder.NoMatchComponent("ansible docker users", `docker_users: ubuntu`),
		rulebuilder.NoMatchComponent("variable reference", `DOCKER_USERNAME=${DOCKER_USER}`),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          dockerhubLoginIdentifierRule,
	Confidence:  "medium",
	Description: "Docker Hub username passed to docker login, used as a component of Docker Hub token validation.",
	// No helper matches a command-line flag.
	Regex:      `(?i)\bdocker[ \t]+login\b` + dockerhubLoginArgs + `(?:[ \t]|\\\r?\n)(?:-u|--username)(?:=|[ \t]+)\\?["']?([a-z0-9]{4,30})(?:\\?['"\x60]|[\s;)&|]|\\[nr]|$)`,
	Keywords:   []string{"docker"},
	SkipReport: true,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("short flag", `docker login -u gemesa -p dckr_pat_hc8VxYclixyTr2rDFsa2rqzkP3Y`, `gemesa`),
		rulebuilder.MatchComponent("long flag", `docker login --username gemesa --password-stdin`, `gemesa`),
		rulebuilder.MatchComponent("equals", `docker login --username=gemesa`, `gemesa`),
		rulebuilder.MatchComponent("quoted", `docker login -u "gemesa" -p "$TOKEN"`, `gemesa`),
		rulebuilder.MatchComponent("registry argument", `docker login docker.io -u gemesa`, `gemesa`),
		rulebuilder.MatchComponent("line continuation", "docker login \\\n  -u gemesa \\\n  --password-stdin", `gemesa`),
		rulebuilder.NoMatchComponent("variable reference", `docker login -u $DOCKER_USER -p $DOCKER_PASS`),
		rulebuilder.NoMatchComponent("unrelated command", `docker run -u gemesa alpine`),
		rulebuilder.MatchComponent("unindented continuation", "docker login \\\n-u gemesa", `gemesa`),
		rulebuilder.MatchComponent("JSON-encoded command", `{"command":"docker login -u \"gemesa\" --password-stdin"}`, `gemesa`),
		rulebuilder.MatchComponent("before a pipe", `docker login -u gemesa --password-stdin < token.txt | tee log`, `gemesa`),
		rulebuilder.NoMatchComponent("next command", "docker login\nsudo -u gemesa true"),
		rulebuilder.NoMatchComponent("after semicolon", `docker login; echo --username attacker`),
		rulebuilder.NoMatchComponent("after and", `docker login -u "$DOCKER_USER" && sudo -u deployer true`),
		rulebuilder.NoMatchComponent("after or", `docker login || sudo -u deployer true`),
		rulebuilder.NoMatchComponent("after pipe", `docker login | sudo -u deployer tee`),
		rulebuilder.NoMatchComponent("after escaped newline", `{"command":"docker login x\nsudo -u deployer y"}`),
		rulebuilder.NoMatchComponent("too many continuations", "docker login \\\n  a \\\n  b \\\n  c \\\n  d \\\n  -u gemesa"),
	},
})
