package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// Reuse authenticated helper evidence; do not infer effective cloud policy grants.
const azureServicePrincipalAnalyzeExpr = `let input = validation.analysis;
{
  "identity": {
    "id": input["client_id"] ?? "",
    "account": {"id": input["tenant_id"] ?? ""}
  },
  "capabilities": []
}`

// Reuse authenticated helper evidence; do not infer effective cloud policy grants.
const azureStorageAnalyzeExpr = `let input = validation.analysis;
{
  "identity": {
    "account": {"name": input["account"] ?? ""}
  },
  "capabilities": ["read"]
}`

var _ = rulebuilder.Add(config.Rule{
	ID:          "azure-tenant-id",
	Confidence:  "medium",
	Description: "Detected an Azure tenant ID, used as a component of Azure service principal validation.",
	Regex:       `(?i)\b(?:tenant[_\s.-]*(?:id)?|AZURE_TENANT_ID)\b(?s:.{0,24}?)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`,
	Keywords:    []string{"tenant"},
	SkipReport:  true,
	FilterExpr:  `entropy(finding["secret"]) <= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("true positive 1", "azure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47", "72f988bf-86f1-41af-91ab-2d7cd011db47"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "azure-client-id",
	Confidence:  "medium",
	Description: "Detected an Azure client ID, used as a component of Azure service principal validation.",
	Regex:       `(?i)\b(?:client[_\s.-]*id|AZURE_CLIENT_ID)\b(?s:.{0,24}?)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`,
	Keywords:    []string{"client"},
	SkipReport:  true,
	FilterExpr:  `entropy(finding["secret"]) <= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("true positive 1", "azure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479", "f47ac10b-58cc-4372-a567-0e02b2c3d479"),
	},
})

// References:
// - https://learn.microsoft.com/en-us/microsoft-365/compliance/sit-defn-azure-ad-client-secret
// - https://learn.microsoft.com/en-us/azure/active-directory/develop/quickstart-register-app#add-credentials
var _ = rulebuilder.Add(config.Rule{
	ID:          "azure-ad-client-secret",
	Confidence:  "high",
	Description: "Azure AD Client Secret",
	// After inspecting dozens of secrets, I'm fairly confident that they start with `xxx\dQ~`.
	// However, this may not be (entirely) true, and this rule might need to be further refined in the future.
	// Furthermore, it's possible that secrets have a checksum that could be used to further constrain this pattern.
	Regex: `(?:^|[\\'"\x60\s>=:(,)])([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})(?:$|[\\'"\x60\s<),])`, // wtf, Go? https://github.com/golang/go/issues/18221
	// The regex requires a digit immediately before `Q~`, so enumerate
	// the ten digit-prefixed forms instead of the much looser `q~`.
	Keywords: []string{
		"0q~", "1q~", "2q~", "3q~", "4q~",
		"5q~", "6q~", "7q~", "8q~", "9q~",
	},
	Components: []config.Component{
		{RuleID: "azure-tenant-id", Within: "8L"},
		{RuleID: "azure-client-id", Within: "8L"},
	},
	ValidateExpr: `let r = azure.validateServicePrincipal((components["azure-tenant-id"]?.secret ?? ""), (components["azure-client-id"]?.secret ?? ""), finding["secret"]); r.status == 200 ? {
  "result": "valid",
  "analysis": {"client_id": r.client_id, "tenant_id": r.tenant_id}
} : r.status in [400, 401] ? {
  "result": "invalid",
  "metadata": {"error_code": r.error_code, "error_message": r.error_message}
} : validate.unknown(r)
`,
	FilterExpr:  `entropy(finding["secret"]) <= 3.0`,
	AnalyzeExpr: azureServicePrincipalAnalyzeExpr,
	Tests: []config.RuleTest{
		{
			Name:  "true positive 1",
			Input: "client_secret=bP88Q~rcBcYjzzOhg1Hnn76Wm3jGgakZiZ.8vMgR\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "bP88Q~rcBcYjzzOhg1Hnn76Wm3jGgakZiZ.8vMgR", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 2",
			Input: "client_secret=bP88Q~rcBcYjzzOhg1Hnn76Wm3jGgakZiZ.8vMgR\n\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "bP88Q~rcBcYjzzOhg1Hnn76Wm3jGgakZiZ.8vMgR", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 3",
			Input: "client_secret: .IQ8Q~79R7TOWOspFnWcEG-dYt4KXqFqxK16cxr\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: ".IQ8Q~79R7TOWOspFnWcEG-dYt4KXqFqxK16cxr", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 4",
			Input: "AUTH_CLIENTSECRET = _V28Q~IC8qxmlWNpHuDm34JlbKv9LXV5MvUR3a-P\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "_V28Q~IC8qxmlWNpHuDm34JlbKv9LXV5MvUR3a-P", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 5",
			Input: "<value xsi:type=\"xsd:string\">~Gg8Q~nVhlLi2vpg_nXBGqFsbGK-t~Hus1JmTa0y</value>\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "~Gg8Q~nVhlLi2vpg_nXBGqFsbGK-t~Hus1JmTa0y", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 6",
			Input: "\"CLIENT_SECRET\": \"YYz7Q~Sudoqwap1PnzEBA3zqBK~i5uesDIv.C\"\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "YYz7Q~Sudoqwap1PnzEBA3zqBK~i5uesDIv.C", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 7",
			Input: "Set-PSUAuthenticationMethod -Type 'OpenIDConnect' -CallbackPath '/auth/oidc' -ClientId 'fake' -ClientSecret '2Vq7Q~q5VgKljZ7cb3.0sp0Apz.vOjRIPyeTr'\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "2Vq7Q~q5VgKljZ7cb3.0sp0Apz.vOjRIPyeTr", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 8",
			Input: "client-secret: \"t028Q~-aLbmQuinnZtzbgtlEAYstnBWEmGPAoBm\"\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "t028Q~-aLbmQuinnZtzbgtlEAYstnBWEmGPAoBm", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 9",
			Input: "\"cas.authn.azure-active-directory.client-secret=qHF8Q~PCM5HhMoyTFc5TYEomnzR6Kim9UJhe8a.P\",\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "qHF8Q~PCM5HhMoyTFc5TYEomnzR6Kim9UJhe8a.P", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 10",
			Input: "\"line\": \"client_srt = \\\"qpF8Q~PCM5MhMoyTFc5TYEomnYRUKim9UJhe8a2P\\\";\",\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "qpF8Q~PCM5MhMoyTFc5TYEomnYRUKim9UJhe8a2P", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 11",
			Input: "\"client_secret\":       acctest.Representation{RepType: acctest.Required, Create: 'dO29Q~F5-VwnW.lZdd11xFF_t5NAXCaGwDl9NbT1'},\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "dO29Q~F5-VwnW.lZdd11xFF_t5NAXCaGwDl9NbT1", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 12",
			Input: "Example= GN.7Q~4AkLZBNEbz4Jxlm~O5G6SsyFxYg6zMR\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "GN.7Q~4AkLZBNEbz4Jxlm~O5G6SsyFxYg6zMR", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 13",
			Input: "\"the_value\": \"QtT8Q~9C-_Ij~RouHVpD2Tuf3oHWGh.DQ3kcjbAn\"\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "QtT8Q~9C-_Ij~RouHVpD2Tuf3oHWGh.DQ3kcjbAn", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 14",
			Input: "QtT8Q~9C-_Ij~RouHVpD2Tuf3oHWGh.DQ3kcjbAn\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "QtT8Q~9C-_Ij~RouHVpD2Tuf3oHWGh.DQ3kcjbAn", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 15",
			Input: "(use the client secret: QtT8Q~9C-_Ij~RouHVpD2Tuf3oHWGh.DQ3kcjbAn)\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "QtT8Q~9C-_Ij~RouHVpD2Tuf3oHWGh.DQ3kcjbAn", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 16",
			Input: "(QtT8Q~9C-_Ij~RouHVpD2Tuf3oHWGh.DQ3kcjbAn)\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "QtT8Q~9C-_Ij~RouHVpD2Tuf3oHWGh.DQ3kcjbAn", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		{
			Name:  "true positive 17",
			Input: "\\\"pass\\\": \\\"Zj_1Q~LgoiBj5lQ4Oqp9Wlm3c_c-U87qkQM7q\nazure_tenant_id=72f988bf-86f1-41af-91ab-2d7cd011db47\nazure_client_id=f47ac10b-58cc-4372-a567-0e02b2c3d479",
			Expect: []config.ExpectedFinding{
				{Secret: "Zj_1Q~LgoiBj5lQ4Oqp9Wlm3c_c-U87qkQM7q", ComponentSets: []map[string]string{{"azure-client-id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "azure-tenant-id": "72f988bf-86f1-41af-91ab-2d7cd011db47"}}},
			},
		},
		rulebuilder.NoMatch("false positive 1", "// CloudFront-Signature: Ixn4bF1LLrLcB8XG-t5bZbIB0vfwSF2s4gkef~PcNBdx73MVvZD3v8DZ5GzcqNrybMiqdYJY5KqK6vTsf5JXDgwFFz-h98wdsbV-izcuonPdzMHp4Ay4qyXM6Ed5jB9dUWYGwMkA6rsWXpftfX8xmk4tG1LwFuJV6nAsx4cfpuKwo4vU2Hyr2-fkA7MZG8AHkpDdVUnjm1q-Re9HdG0nCq-2lnBAdOchBpJt37narOj-Zg6cbx~6rzQLVQd8XIv-Bn7VTc1tkBAJVtGOHb0Q~PLzSRmtNGYTnpL0z~gp3tq8lhZc2HuvJW5-tZaYP9yufeIzk5bqsT6DT4iDuclKKw__, , , false"),
		rulebuilder.NoMatch("false positive 2", `+ "<Trust Comment=\"\" Identity=\"USK@u2vn3Lh6Kte2-TgBSNKorbsKkuAt34ckoLmgx0ndXO0,4~q8Q~3wIHjX9DT0yCNfQmr9oxmYrDZoQVLOdNg~yk0,AQACAAE/WebOfTrustRC2/2\" Value=\"100\"/>"`),
		rulebuilder.NoMatch("false positive 3", "client_secret=bP88Q~xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "azure-storage-account-name",
	Confidence:  "medium",
	Description: "Detected an Azure Storage account name, used as a component of Azure Storage key validation.",
	Regex:       `(?i)(?:\bAccountName\s*=\s*([a-z0-9]{3,24})\b|https://([a-z0-9]{3,24})\.blob\.core\.windows\.net\b|\b(?:azure[_\s.-]*storage[_\s.-]*(?:account[_\s.-]*)?name|storage[_\s.-]*account[_\s.-]*name)\b(?s:.{0,24}?)([a-z0-9]{3,24})\b)`,
	Keywords:    []string{"accountname", "blob.core.windows.net", "storage"},
	SkipReport:  true,
	FilterExpr:  `entropy(finding["secret"]) <= 1.5`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("true positive 1", "AccountName=mystorageaccount;AccountKey=VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxGBG81lHSYzNJ7pLcF6ubf1SxQeYd0TW9ceqba75woTt/R7f==", "mystorageaccount"),
		rulebuilder.MatchComponent("true positive 2", "https://prodlogs.blob.core.windows.net/container", "prodlogs"),
		rulebuilder.MatchComponent("true positive 3", "AZURE_STORAGE_ACCOUNT_NAME=prodblob2024", "prodblob2024"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "azure-storage-account-key",
	Confidence:  "high",
	Description: "Detected an Azure Storage account key.",
	Regex:       `(?i)\b(?:AccountKey|(?:azure[_\s.-]*)?(?:storage[_\s.-]*)?(?:account[_\s.-]*)?(?:access[_\s.-]*)?key)\b(?s:.{0,24}?)([A-Za-z0-9+/]{86}==)`,
	Keywords:    []string{"accountkey", "storage", "accesskey", "access_key", "access-key"},
	Components: []config.Component{
		{RuleID: "azure-storage-account-name", Within: "8L"},
	},
	ValidateExpr: `let r = azure.validateStorage((components["azure-storage-account-name"]?.secret ?? ""), finding["secret"]); r.status == 200 ? {
  "result": "valid",
  "analysis": {"account": r.account},
  "metadata": {"containers": r.containers}
} : r.status == 401 || (r.status == 403 && r.error_code == "AuthenticationFailed") ? {
  "result": "invalid",
  "metadata": {"error_code": r.error_code, "error_message": r.error_message}
} : validate.unknown(r)
`,
	FilterExpr:  `entropy(finding["secret"]) <= 4.0`,
	AnalyzeExpr: azureStorageAnalyzeExpr,
	Tests: []config.RuleTest{
		{
			Name:  "true positive 1",
			Input: "AccountName=mystorageaccount;AccountKey=VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxGBG81lHSYzNJ7pLcF6ubf1SxQeYd0TW9ceqba75woTt/R7f==",
			Expect: []config.ExpectedFinding{
				{Secret: "VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxGBG81lHSYzNJ7pLcF6ubf1SxQeYd0TW9ceqba75woTt/R7f==", ComponentSets: []map[string]string{{"azure-storage-account-name": "mystorageaccount"}}},
			},
		},
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "azure-app-configuration-connection-string",
	Confidence:  "high",
	Description: "Detected an Azure App Configuration connection string.",
	Regex:       `(?i)Endpoint=(?P<azure_appconfig_endpoint>https://[a-z0-9-]+\.azconfig\.io);Id=(?P<azure_appconfig_id>[^;\s'"]{4,80});Secret=([A-Za-z0-9+/]{36,100}={0,2})`,
	ValueGroup:  3,
	Keywords:    []string{"azconfig.io", "endpoint=", "secret="},
	ValidateExpr: `let r = azure.validateAppConfig(
  finding["captures"]?.azure_appconfig_endpoint ?? "",
  finding["captures"]?.azure_appconfig_id ?? "",
  finding["secret"]
); r.status == 200 ? {
  "result": "valid",
  "metadata": {"endpoint": r.endpoint, "id": r.id}
} : r.status in [400, 401, 403, 404] ? {
  "result": "invalid",
  "metadata": {"error_code": r.error_code, "error_message": r.error_message}
} : validate.unknown(r)
`,
	FilterExpr: `entropy(finding["secret"]) <= 3.5`,
	Tests: []config.RuleTest{
		{
			Name:  "true positive 1",
			Input: "Endpoint=https://foo-nonprod-appconfig.azconfig.io;Id=ABCD-E6-s0:tl6ABcdefGHi7kLMno/p;Secret=VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxGBG81=",
			Expect: []config.ExpectedFinding{
				{Secret: "VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxGBG81=", Captures: map[string]string{"azure_appconfig_endpoint": "https://foo-nonprod-appconfig.azconfig.io", "azure_appconfig_id": "ABCD-E6-s0:tl6ABcdefGHi7kLMno/p"}},
			},
		},
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "azure-servicebus-connection-string",
	Confidence:  "high",
	Description: "Detected an Azure Service Bus or Event Hub shared access connection string.",
	Regex:       `(?i)(Endpoint=sb://[a-z0-9-]+\.servicebus\.windows\.net/;SharedAccessKeyName=[^;=\s'"]{1,128};SharedAccessKey=[A-Za-z0-9+/]{32,100}={0,2}(?:;EntityPath=[^;\s'"]{1,128})?)`,
	Keywords:    []string{"endpoint=sb://", "sharedaccesskey"},
	ValidateExpr: `let r = azure.validateServiceBusSAS(finding["secret"]); r.status in [200, 201, 202, 204] ? {
  "result": "valid",
  "metadata": {"host": r.host, "entity_path": r.entity_path}
} : r.status in [400, 401, 403, 404] ? {
  "result": "invalid",
  "metadata": {"error_code": r.error_code, "error_message": r.error_message}
} : validate.unknown(r)
`,
	FilterExpr: `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("bare secret", "Endpoint=sb://orders-prod.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxGBG81lHSYzNJ7pLcF;EntityPath=orders", "Endpoint=sb://orders-prod.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxGBG81lHSYzNJ7pLcF;EntityPath=orders"),
	},
})

const (
	azureAIServicesInstance = "azure-ai-services-instance"
	// 4L includes the key's own line, so the instance can be three lines away.
	azureAIServicesWithin = "5L"
	azureResourceLabel    = `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`
	azureInstanceField    = `(?:(?:azure[_.-]?open[_.-]?ai|azure[_.-]?cognitive[_.-]?services)[_.-]?)?instance(?:[_.-]?(?:name|id))?`
	azureLegacyKeyField   = `(?:(?:azure(?:[_.-]?(?:open[_.-]?ai|cognitive[_.-]?services))?|open[_.-]?ai|key)[_.-]?)?(?:api[_.-]?)?key|authvalue|ocp-apim-subscription-key`
)

// https://learn.microsoft.com/en-us/rest/api/microsoft-foundry/azureopenai/models
const azureAIValidateExpr = `let instance = lower(components["` + azureAIServicesInstance + `"]?.secret ?? "");
let service = lower(components["` + azureAIServicesInstance + `"]?.captures?.azure_service ?? "openai");
if service == "cognitiveservices" {
  {"result": "unknown", "reason": "Azure Cognitive Services validation requires a service-specific API route"}
} else if instance matches "^` + azureResourceLabel + `$" && service in ["openai", "services.ai"] {
  let r = azure.listOpenAIModels(instance, service, finding["secret"]);
  r.dns_error == true ? {
    "result": "unknown", "reason": "DNS could not resolve the Azure endpoint"
  } : r.status == 200 && type(r.json) == "map" && r.json?.object == "list" && type(r.json?.data) == "array" ? {
    "result": "valid"
  } : r.status == 401 ? {
    "result": "invalid", "reason": "API key rejected by this Azure instance"
  } : validate.unknown(r)
} else {
  {"result": "needs_validation", "reason": "Validation requires an Azure OpenAI or AI Services instance"}
}`

var _ = rulebuilder.Add(config.Rule{
	ID:          azureAIServicesInstance,
	Confidence:  "medium",
	Description: "Detected an Azure AI resource hostname exposing a unique Microsoft Foundry / Azure OpenAI resource name.",
	Regex: `(?im)(?:^|[\t "'\x60=(:,<\[{])(?:(?:https?|wss?)://)?(` + azureResourceLabel + `)\.(?P<azure_service>openai|cognitiveservices|services\.ai)\.azure\.com(?::[0-9]{1,5})?(?:[/?#\s"'\x60,;)}\]>]|$)` +
		`|(?:^|[^\w.\r\n-])` + azureInstanceField + `["'\x60]?[ \t]*(?:=>|:=|=|:)[ \t]*["'\x60]?(` + azureResourceLabel + `)(?:["'\x60 \t\r,;)}\]#]|$)`,
	Keywords:   []string{"openai.azure.com", "cognitiveservices.azure.com", "services.ai.azure.com"},
	SkipReport: true,
	Tests: []config.RuleTest{
		{
			Name:   "WebSocket URL",
			Mode:   "match",
			Input:  `endpoint = "wss://example-ai.openai.azure.com/openai/realtime"`,
			Expect: []config.ExpectedFinding{{Secret: "example-ai", Captures: map[string]string{"azure_service": "openai"}}},
		},
		{
			Name:   "bare hostname",
			Mode:   "match",
			Input:  `endpoint: example-cog.cognitiveservices.azure.com`,
			Expect: []config.ExpectedFinding{{Secret: "example-cog", Captures: map[string]string{"azure_service": "cognitiveservices"}}},
		},
		{
			Name:   "Foundry project endpoint",
			Mode:   "match",
			Input:  `endpoint = "https://example-ai.services.ai.azure.com/api/projects/demo"`,
			Expect: []config.ExpectedFinding{{Secret: "example-ai", Captures: map[string]string{"azure_service": "services.ai"}}},
		},
		rulebuilder.NoMatchComponent("lookalike hostname", `endpoint = "https://example-ai.openai.azure.com.example.invalid"`),
		rulebuilder.NoMatchComponent("Foundry lookalike hostname", `endpoint = "https://example-ai.services.ai.azure.com.example.invalid"`),
	},
})

const (
	microsoftCASKKeyExample     = "Yox5NcIQwMmUTY24BVY5RZiFXilgnX93j1o2dfVo8p0yrbUzRfesJQQJampZ8SI0HzyG3Eipt6ahnzgjdOIe"
	microsoftCASKBase64Example  = "+nR5cbjFBcgWVq9L7LyVZFRBQxWk7W0JvJIUAyW2TMAt4KzDrstjJQQJ6oypBHzcBB6taEv8gShYZ9d4GVz/"
	azureLegacyOpenAIKeyExample = "9e0dc34a03ebc056fdd816149cb8e524"
)

// The 84-character format has 52 characters before the JQQJ marker.
// https://devblogs.microsoft.com/engineering-at-microsoft/common-annotated-security-keys/
var _ = rulebuilder.Add(config.Rule{
	ID:          "microsoft-cask-key",
	Confidence:  "high",
	Description: "Detected a Microsoft Common Annotated Security Key (CASK).",
	// Explicit Base64 boundaries handle keys that start or end with '+' or '/'.
	Regex:      `(?:^|[^A-Za-z0-9+/_-])([A-Za-z0-9+/]{52}JQQJ[A-Za-z0-9+/]{28})(?:[^A-Za-z0-9+/_=-]|$)`,
	Keywords:   []string{"jqqj"},
	Components: []config.Component{{RuleID: azureAIServicesInstance, Within: azureAIServicesWithin, Optional: true}},
	ValidateExpr: `finding["secret"] contains "ACOG" ? (
` + azureAIValidateExpr + `
) : {
  "result": "needs_validation",
  "reason": "Microsoft CASK key lacks the Azure Cognitive Services signature (ACOG)"
}`,
	Tests: []config.RuleTest{
		rulebuilder.Match("standalone key", microsoftCASKKeyExample, microsoftCASKKeyExample),
		rulebuilder.Match("unquoted Base64 value", "key="+microsoftCASKBase64Example, microsoftCASKBase64Example),
		{
			Name:  "attach nearby bare instance",
			Input: "api_key = '" + microsoftCASKKeyExample + "'\ninstance = 'example-ai'",
			Expect: []config.ExpectedFinding{{
				Secret:        microsoftCASKKeyExample,
				ComponentSets: []map[string]string{{azureAIServicesInstance: "example-ai"}},
			}},
		},
		{
			Name:  "attach nearby Foundry instance",
			Input: "api_key = '" + microsoftCASKKeyExample + "'\nendpoint = 'https://example-ai.services.ai.azure.com/openai/v1/'",
			Expect: []config.ExpectedFinding{{
				Secret:        microsoftCASKKeyExample,
				ComponentSets: []map[string]string{{azureAIServicesInstance: "example-ai"}},
			}},
		},
		rulebuilder.NoMatch("shorter key", microsoftCASKKeyExample[:83]),
		rulebuilder.NoMatch("longer Base64 value", microsoftCASKKeyExample+"+"),
		rulebuilder.NoMatch("marker in the wrong position", "a"+microsoftCASKKeyExample[:83]),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "microsoft-legacy-openai-azure-key",
	Confidence:  "medium",
	Description: "Detected a legacy Azure OpenAI or Cognitive Services API key alongside an Azure instance.",
	// Match exact assignment fields so unrelated names such as PRIMARY_KEY do not qualify.
	Regex:        `(?im)(?:^|[^\w.\r\n-])(?:` + azureLegacyKeyField + `)["'\x60]?[ \t]*(?:=>|:=|=|:)[ \t]*["'\x60]?([a-f0-9]{32})(?:\\?["'\x60]|[ \t\r,;)}\]]|$)`,
	Keywords:     []string{"openai.azure.com", "cognitiveservices.azure.com", "services.ai.azure.com", "azureopenai"},
	Components:   []config.Component{{RuleID: azureAIServicesInstance, Within: azureAIServicesWithin}},
	ValidateExpr: azureAIValidateExpr,
	Tests: []config.RuleTest{
		{
			Name:  "Azure endpoint three lines before an API key header",
			Input: "endpoint = \"wss://example-ai.openai.azure.com/openai/realtime\"\noptions = {}\nheaders = {\n  \"api-key\": `" + azureLegacyOpenAIKeyExample + "`,\n}",
			Expect: []config.ExpectedFinding{{
				Secret:        azureLegacyOpenAIKeyExample,
				ComponentSets: []map[string]string{{azureAIServicesInstance: "example-ai"}},
			}},
		},
		{
			Name:  "bare key with following AzureOpenAI instance assignment",
			Input: "key = '" + azureLegacyOpenAIKeyExample + "'\nAZUREOPENAI_INSTANCE = 'example-ai'",
			Expect: []config.ExpectedFinding{{
				Secret:        azureLegacyOpenAIKeyExample,
				ComponentSets: []map[string]string{{azureAIServicesInstance: "example-ai"}},
			}},
		},
		{
			Name:  "camelCase key with a Foundry endpoint",
			Input: "apiKey = '" + azureLegacyOpenAIKeyExample + "'\nendpoint = 'https://example-ai.services.ai.azure.com'",
			Expect: []config.ExpectedFinding{{
				Secret:        azureLegacyOpenAIKeyExample,
				ComponentSets: []map[string]string{{azureAIServicesInstance: "example-ai"}},
			}},
		},
		rulebuilder.NoMatch("AzureOpenAI marker without an instance", `client = AzureOpenAI(api_key="`+azureLegacyOpenAIKeyExample+`")`),
		rulebuilder.NoMatch("bare instance without an Azure keyword", "key = '"+azureLegacyOpenAIKeyExample+"'\ninstance = 'example-ai'"),
		rulebuilder.NoMatch("instance too far away", "AZUREOPENAI_INSTANCE = 'example-ai'\na: 1\nb: 2\nc: 3\nd: 4\napikey: "+azureLegacyOpenAIKeyExample),
		rulebuilder.NoMatch("longer hex value", "AZUREOPENAI_INSTANCE = 'example-ai'\napikey: "+azureLegacyOpenAIKeyExample+"b"),
		rulebuilder.NoMatch("unrelated assignment", "AZUREOPENAI_INSTANCE = 'example-ai'\nPRIMARY_KEY = "+azureLegacyOpenAIKeyExample),
	},
})
