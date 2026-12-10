package scan

import (
	"regexp/syntax"
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecomposeDefaultScopedRules(t *testing.T) {
	cfg, err := config.Default()
	require.NoError(t, err)

	rules, _, err := snapshotRules(cfg, re2.RE2{})
	require.NoError(t, err)

	scopedTotal := 0
	decomposed := 0
	assignGuards := 0
	for i := range rules {
		r := &rules[i]
		if _, ok := r.guard.(*assignmentGuard); ok {
			assignGuards++
		}
		if r.hasScopeFilter {
			scopedTotal++
			if r.scoped != nil {
				decomposed++
				assert.NotEmpty(t, r.scoped.owners, "rule %s should extract owners", r.rule.ID)
				assert.NotEmpty(t, r.scoped.fieldChecks, "rule %s should extract field checks", r.rule.ID)
				assert.Equal(t, 8, r.scoped.lineLimit, "rule %s lineLimit", r.rule.ID)
				// Ensure the scoped regex itself no longer carries the unrolled newline gap.
				assert.NotContains(t, r.scoped.regex.String(), scopedGapPrefix, "rule %s", r.rule.ID)
				assert.NotContains(t, r.regex.String(), scopedGapPrefix, "rule %s", r.rule.ID)
			}
		}
	}
	require.GreaterOrEqual(t, scopedTotal, 200)
	assert.Equal(t, scopedTotal, decomposed, "every default scoped rule should decompose cleanly")
	assert.GreaterOrEqual(t, assignGuards, 130, "direct branches should restore fast assignment guards")
}

func TestScopedMatcherEquivalenceWithFullRegex(t *testing.T) {
	cfg, err := config.Default()
	require.NoError(t, err)

	const (
		dgHex1 = "1f7b169c846f218ab552fa82fbf86758bf5c97d2"
		dgHex2 = "9a3c4e5f60718293a4b5c6d7e8f90123456789ab"
		boxTok = "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV"
	)

	inputs := []string{
		"DeepgramClient(\n  model=\"nova\",\n  api_key=\"" + dgHex1 + "\",\n)\n",
		"deepgram:\n  key: " + dgHex1 + "\n  token: " + dgHex2 + "\n",
		`{"deepgram":{"metadata":{"value":"` + dgHex1 + `"},"api_key":"` + dgHex2 + `"}}`,
		`<deepgram><string name="api_key">` + dgHex1 + `</string></deepgram>`,
		"resource \"deepgram\" \"main\" {\n  api_key = \"" + dgHex1 + "\"\n}\n",
		`{"name": "BOXCLIENT_ACCESS_TOKEN", "value": "` + boxTok + `"}`,
		strings.Repeat("ordinary code line\n", 40) + "[deepgram]\nmodel = \"nova\"\napi_key = \"" + dgHex1 + "\"\n",
	}

	for _, engine := range []regexp.Engine{regexp.Stdlib{}, re2.RE2{}} {
		t.Run(engine.Version(), func(t *testing.T) {
			fast := mustNew(t, cfg, WithRegexEngine(engine))
			full := mustNew(t, cfg, WithRegexEngine(engine))
			clearNarrowing(full)

			for _, in := range inputs {
				frag := sources.Fragment{Raw: in, StartLine: 1}
				got := fast.detectFragment(t.Context(), frag)
				want := full.detectFragment(t.Context(), frag)
				assert.Equal(t, want, got, "mismatch for input:\n%s", in)
			}

			// Preceding comment with provider keyword: decomposed direct branch
			// reports the actual assignment line cleanly without swallowing line 1.
			commentIn := "# deepgram\ndeepgram api_key = \"" + dgHex1 + "\"\n"
			got := fast.detectFragment(t.Context(), sources.Fragment{Raw: commentIn, StartLine: 1})
			require.Len(t, got, 1)
			assert.Equal(t, "deepgram-api-key", got[0].RuleID)
			assert.Equal(t, dgHex1, got[0].Match.Value)
			assert.Equal(t, 2, got[0].Location.StartLine)
		})
	}
}

func TestScopedMatcherPossibleSoundness(t *testing.T) {
	parsed, err := syntax.Parse(
		`(?i:(?:deepgram)(?:[ \t\w.-]{0,20}[\s'"]{0,3}(?:=|:)|[^\n]*?(?:\n[^\n]*?){0,8}?[^\w.-](?:(?:api[ _.-]?key|token|(?:secret[ _.-]?)?value)(?:[ \t]*[:=]|>)|string>)))[\x60'"\s=]{0,5}([a-f0-9]{40})`,
		syntax.Perl,
	)
	require.NoError(t, err)
	d := decomposeScopedRegex(parsed.String(), parsed.MaxCap())
	require.Nil(t, d, "syntax.Regexp.String() normalizes pattern; raw rulebuilder pattern decomposes directly")

	raw := `(?i:(?:deepgram)(?:[ \t\w.-]{0,20}[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)|[^\n]*?(?:\n[^\n]*?){0,8}?[^\w.-](?:(?:api[ _.-]?key|token|(?:secret[ _.-]?)?value)(?:(?:\\?["'\x60]|\*\*)?[ \t]*(?:=>|:=|[:=])(?:[ \t]*[|>][+-]?[ \t]*\r?\n[ \t]*|[ \t]*\\)?|(?:[ \t]+[^<>\n]*)?>(?:(?:\r?\n[ \t]*|[ \t]{0,5})<!\[CDATA\[)?(?:\r?\n[ \t]*)?)|string(?:[ \t]+[^<>\n]*)?>(?:(?:\r?\n[ \t]*|[ \t]{0,5})<!\[CDATA\[)?(?:\r?\n[ \t]*)?)))[\x60'"\s=]{0,5}((?i:[a-f0-9]{40}))(?:\\?['"\x60]|[\s;,)}\]<]|\\[nr]|$)`
	d = decomposeScopedRegex(raw, 1)
	require.NotNil(t, d)
	sm, err := compileScopedMatcher(d, re2.RE2{})
	require.NoError(t, err)

	assert.False(t, sm.possible("Client.transcribe(audio, model='nova')"))
	assert.False(t, sm.possible(`("nova-2", language="en", timeout=30)`))
	assert.True(t, sm.possible(`(api_key="1f7b169c846f218ab552fa82fbf86758bf5c97d2")`))
	assert.True(t, sm.possible(`(apiKey: "1f7b169c846f218ab552fa82fbf86758bf5c97d2")`))
	assert.True(t, sm.possible(`><string name="api_key">1f7b169c846f218ab552fa82fbf86758bf5c97d2</string>`))
	assert.True(t, sm.possible(`: {"value": "1f7b169c846f218ab552fa82fbf86758bf5c97d2"}`))
}
