package scan

import (
	// "encoding/json"
	"fmt"
	"math"
	"net/url"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scm"
	"github.com/betterleaks/betterleaks/v2/sources"
)

// linkCleaner escapes path characters that would otherwise end the path:
// "#" starts the fragment and "?" the query, so "src/C#/app.cs" would link to
// "src/C" with the rest of the path, and the line anchor, lost.
var linkCleaner = strings.NewReplacer(
	" ", "%20",
	"%", "%25",
	"#", "%23",
	"?", "%3F",
)

func createScmLink(platform, remoteURL string, finding report.Finding) string {
	p, _ := scm.PlatformFromString(platform)
	commitSha := finding.Attr(sources.AttrGitSHA)
	path := finding.Location.Path
	location := finding.Location
	if p == scm.UnknownPlatform || p == scm.NoPlatform {
		return ""
	}
	if finding.Attr(sources.AttrResource) == sources.ResourceGitTagMessage {
		tag, ok := strings.CutPrefix(finding.Attr(sources.AttrGitTagRef), "refs/tags/")
		if !ok || tag == "" {
			return ""
		}
		tag = url.PathEscape(tag)
		switch p {
		case scm.GitHubPlatform, scm.GiteaPlatform:
			return fmt.Sprintf("%s/releases/tag/%s", remoteURL, tag)
		case scm.GitLabPlatform:
			return fmt.Sprintf("%s/-/tags/%s", remoteURL, tag)
		default:
			return ""
		}
	}
	if commitSha == "" {
		return ""
	}
	if finding.Attr(sources.AttrResource) == sources.ResourceGitCommitMessage {
		switch p {
		case scm.GitHubPlatform, scm.AzureDevOpsPlatform, scm.GiteaPlatform:
			return fmt.Sprintf("%s/commit/%s", remoteURL, commitSha)
		case scm.GitLabPlatform:
			return fmt.Sprintf("%s/-/commit/%s", remoteURL, commitSha)
		case scm.BitbucketPlatform:
			return fmt.Sprintf("%s/commits/%s", remoteURL, commitSha)
		default:
			return ""
		}
	}
	if path == "" {
		return ""
	}

	// Clean the path.
	filePath, _, hasInnerPath := strings.Cut(path, sources.InnerPathSeparator)
	filePath = linkCleaner.Replace(filePath)

	switch p {
	case scm.GitHubPlatform:
		link := fmt.Sprintf("%s/blob/%s/%s", remoteURL, commitSha, filePath)
		if hasInnerPath {
			return link
		}
		ext := strings.ToLower(filepath.Ext(filePath))
		if ext == ".ipynb" || ext == ".md" {
			link += "?plain=1"
		}
		if location.StartLine != 0 {
			link += fmt.Sprintf("#L%d", location.StartLine)
		}
		if location.EndLine != location.StartLine {
			link += fmt.Sprintf("-L%d", location.EndLine)
		}
		return link
	case scm.GitLabPlatform:
		link := fmt.Sprintf("%s/blob/%s/%s", remoteURL, commitSha, filePath)
		if hasInnerPath {
			return link
		}
		if location.StartLine != 0 {
			link += fmt.Sprintf("#L%d", location.StartLine)
		}
		if location.EndLine != location.StartLine {
			link += fmt.Sprintf("-%d", location.EndLine)
		}
		return link
	case scm.AzureDevOpsPlatform:
		link := fmt.Sprintf("%s/commit/%s?path=/%s", remoteURL, commitSha, filePath)
		// Add line information if applicable
		if hasInnerPath {
			return link
		}
		if location.StartLine != 0 {
			link += fmt.Sprintf("&line=%d", location.StartLine)
		}
		if location.EndLine != location.StartLine {
			link += fmt.Sprintf("&lineEnd=%d", location.EndLine)
		}
		// This is a bit dirty, but Azure DevOps does not highlight the line when the lineStartColumn and lineEndColumn are not provided
		link += "&lineStartColumn=1&lineEndColumn=10000000&type=2&lineStyle=plain&_a=files"
		return link
	case scm.GiteaPlatform:
		link := fmt.Sprintf("%s/src/commit/%s/%s", remoteURL, commitSha, filePath)
		if hasInnerPath {
			return link
		}
		ext := strings.ToLower(filepath.Ext(filePath))
		if ext == ".ipynb" || ext == ".md" {
			link += "?display=source"
		}
		if location.StartLine != 0 {
			link += fmt.Sprintf("#L%d", location.StartLine)
		}
		if location.EndLine != location.StartLine {
			link += fmt.Sprintf("-L%d", location.EndLine)
		}
		return link
	case scm.BitbucketPlatform:
		link := fmt.Sprintf("%s/src/%s/%s", remoteURL, commitSha, filePath)
		if hasInnerPath {
			return link
		}
		if location.StartLine != 0 {
			link += fmt.Sprintf("#lines-%d", location.StartLine)
		}
		if location.EndLine != location.StartLine {
			link += fmt.Sprintf(":%d", location.EndLine)
		}
		return link
	default:
		// This should never happen.
		return ""
	}
}

// shannonEntropy calculates the entropy of data using the formula defined here:
// https://en.wiktionary.org/wiki/Shannon_entropy
// Another way to think about what this is doing is calculating the number of bits
// needed to on average encode the data. So, the higher the entropy, the more random the data, the
// more bits needed to encode that data.
func shannonEntropy(data string) (entropy float64) {
	if data == "" {
		return 0
	}

	var counts [utf8.RuneSelf]uint32
	var seen [utf8.RuneSelf]byte
	nSeen := 0
	for i := 0; i < len(data); i++ {
		b := data[i]
		if b >= utf8.RuneSelf {
			return shannonEntropyUnicode(data)
		}
		if counts[b] == 0 {
			seen[nSeen] = b
			nSeen++
		}
		counts[b]++
	}

	invLength := 1.0 / float64(len(data))
	for _, b := range seen[:nSeen] {
		freq := float64(counts[b]) * invLength
		entropy -= freq * math.Log2(freq)
	}

	return entropy
}

func shannonEntropyUnicode(data string) float64 {
	var entropy float64
	charCounts := make(map[rune]int)
	for _, char := range data {
		charCounts[char]++
	}

	invLength := 1.0 / float64(len(data))
	for _, count := range charCounts {
		freq := float64(count) * invLength
		entropy -= freq * math.Log2(freq)
	}

	return entropy
}

// Index short matches by line and long matches in 64-line blocks. Both lookups
// narrow the candidates; source-range overlap still decides whether they match.
const findingLineBlockSize = 64

type findingIndex struct {
	findings []report.Finding
	byLine   map[int][]int
	byBlock  map[int][]int
}

func newFindingIndex(findings []report.Finding) *findingIndex {
	index := &findingIndex{findings: findings}
	for i := range findings {
		index.add(i)
	}
	return index
}

func (index *findingIndex) add(i int) {
	if index.byLine == nil {
		index.byLine = make(map[int][]int)
	}
	addLocation := func(loc report.Location) {
		endLine := max(loc.StartLine, loc.EndLine)
		if endLine-loc.StartLine >= findingLineBlockSize {
			if index.byBlock == nil {
				index.byBlock = make(map[int][]int)
			}
			for block := loc.StartLine / findingLineBlockSize; block <= endLine/findingLineBlockSize; block++ {
				owners := index.byBlock[block]
				if len(owners) == 0 || owners[len(owners)-1] != i {
					index.byBlock[block] = append(owners, i)
				}
			}
			return
		}
		for line := loc.StartLine; line <= endLine; line++ {
			owners := index.byLine[line]
			// Several components may share a line. Index their owner once.
			if len(owners) == 0 || owners[len(owners)-1] != i {
				index.byLine[line] = append(owners, i)
			}
		}
	}
	f := &index.findings[i]
	addLocation(f.Location)
	for _, set := range f.ComponentSets {
		for _, component := range set.Components {
			addLocation(component.Location)
		}
	}
}

func (index *findingIndex) findSamePrimary(f report.Finding, limit int) int {
	candidates := index.byLine[f.Location.StartLine]
	if max(f.Location.StartLine, f.Location.EndLine)-f.Location.StartLine >= findingLineBlockSize {
		candidates = index.byBlock[f.Location.StartLine/findingLineBlockSize]
	}
	for _, i := range candidates {
		if i >= limit {
			continue
		}
		existing := &index.findings[i]
		if existing.RuleID == f.RuleID && existing.Location == f.Location && existing.Match.Value == f.Match.Value {
			return i
		}
	}
	return -1
}

// Locations describe full matches in the original source, including decoded
// findings. Byte columns are one-based and the ending column is inclusive.
func locationsOverlap(a, b report.Location) bool {
	return a.Path == b.Path && a.StartLine > 0 && b.StartLine > 0 &&
		(a.StartLine < b.EndLine || a.StartLine == b.EndLine && a.StartColumn <= b.EndColumn) &&
		(b.StartLine < a.EndLine || b.StartLine == a.EndLine && b.StartColumn <= a.EndColumn)
}

func (s *Scanner) containsAllowSignature(line string) bool {
	for _, signature := range s.allowSignatures {
		if strings.Contains(line, signature) {
			return true
		}
	}
	return false
}

// indexCRLF returns the index of the first '\r' or '\n' in s, or -1 if absent,
// using SIMD IndexByte rather than strings.IndexAny's scalar loop.
func indexCRLF(s string) int {
	nl := strings.IndexByte(s, '\n')
	if nl < 0 {
		return strings.IndexByte(s, '\r')
	}
	if cr := strings.IndexByte(s[:nl], '\r'); cr >= 0 {
		return cr
	}
	return nl
}

// lastIndexCRLF returns the index of the last '\r' or '\n' in s, or -1 if
// absent, using SIMD LastIndexByte rather than strings.LastIndexAny's scalar loop.
func lastIndexCRLF(s string) int {
	nl := strings.LastIndexByte(s, '\n')
	if cr := strings.LastIndexByte(s[nl+1:], '\r'); cr >= 0 {
		return nl + 1 + cr
	}
	return nl
}
