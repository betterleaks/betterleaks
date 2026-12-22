package bench_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/betterleaks/betterleaks/v2/sources"
)

const (
	fixtureSchemaVersion = "v2"

	smallFileDirs        = 64
	smallFilesPerDir     = 64 // 4,096 files total
	throughputFileCount  = 8
	throughputBytesTotal = 40 * 1_000_000

	mixedConfigFiles     = 512
	mixedRawFindings     = 32
	mixedEncodedFindings = 16
	mixedMultiFindings   = 16
	mixedArchiveFindings = 6

	gitCommitCount        = 2048
	gitIncrementalWindow  = 100
	gitSourceFileCount    = 48
	gitConfigFileCount    = 8
	gitBinaryFileCount    = 4
	gitPrefilterFileCount = 4
)

var (
	fixtureRootMu      sync.Mutex
	ownedFixtureRoot   string
	externalFixtureDir = os.Getenv("BETTERLEAKS_BENCH_FIXTURE_DIR")

	scanCleanOnce     sync.Once
	scanCleanVal      *scanCleanFixture
	scanNearMissOnce  sync.Once
	scanNearMissVal   *scanNearMissFixture
	scanDetectionOnce sync.Once
	scanDetectionVal  *scanDetectionFixture
	scanRedactOnce    sync.Once
	scanRedactVal     *scanRedactFixture

	fsSmallOnce sync.Once
	fsSmallVal  *fsSmallFixture
	fsSmallErr  error

	fsThroughputOnce sync.Once
	fsThroughputVal  *fsThroughputFixture
	fsThroughputErr  error

	fsMixedOnce sync.Once
	fsMixedVal  *fsMixedFixture
	fsMixedErr  error

	gitFixtureOnce sync.Once
	gitFixtureVal  *gitFixtures
	gitFixtureErr  error
)

func cleanupOwnedFixtures() {
	fixtureRootMu.Lock()
	root := ownedFixtureRoot
	ownedFixtureRoot = ""
	fixtureRootMu.Unlock()
	if root != "" {
		_ = os.RemoveAll(root)
	}
}

func fixtureRootDir() (string, error) {
	if externalFixtureDir != "" {
		if err := os.MkdirAll(externalFixtureDir, 0o755); err != nil {
			return "", err
		}
		return externalFixtureDir, nil
	}
	fixtureRootMu.Lock()
	defer fixtureRootMu.Unlock()
	if ownedFixtureRoot == "" {
		dir, err := os.MkdirTemp("", "betterleaks-bench-*")
		if err != nil {
			return "", err
		}
		ownedFixtureRoot = dir
	}
	return ownedFixtureRoot, nil
}

// ensureFixtureDir builds a deterministic on-disk fixture once under
// <root>/<name>-<schemaVersion>. When BETTERLEAKS_BENCH_FIXTURE_DIR is shared
// across interleaved comparison processes, subsequent processes reuse the
// identical directory with zero setup cost.
func ensureFixtureDir(name string, build func(dir string) error) (string, error) {
	root, err := fixtureRootDir()
	if err != nil {
		return "", err
	}
	target := filepath.Join(root, name+"-"+fixtureSchemaVersion)
	sentinel := filepath.Join(target, ".bench-ready")
	if _, err := os.Stat(sentinel); err == nil {
		return target, nil
	}
	staging, err := os.MkdirTemp(root, name+"-staging-*")
	if err != nil {
		return "", err
	}
	if err := build(staging); err != nil {
		_ = os.RemoveAll(staging)
		return "", err
	}
	if err := os.WriteFile(filepath.Join(staging, ".bench-ready"), []byte("ok\n"), 0o600); err != nil {
		_ = os.RemoveAll(staging)
		return "", err
	}
	if err := os.Rename(staging, target); err != nil {
		_ = os.RemoveAll(staging)
		if _, statErr := os.Stat(sentinel); statErr == nil {
			return target, nil
		}
		return "", err
	}
	return target, nil
}

// syntheticSecrets produces deterministic, high-entropy test credentials from a
// fixed PRNG seed so no static token literals exist in source code.
type syntheticSecrets struct {
	rng *rand.Rand
}

func newSyntheticSecrets(seed uint64) *syntheticSecrets {
	return &syntheticSecrets{rng: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))}
}

const (
	alnumAlphabet  = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	hexAlphabet    = "0123456789abcdef"
)

func (g *syntheticSecrets) randChars(alphabet string, n int) string {
	buf := make([]byte, n)
	for i := range buf {
		buf[i] = alphabet[g.rng.IntN(len(alphabet))]
	}
	return string(buf)
}

func (g *syntheticSecrets) githubPAT() string {
	return "ghp" + "_" + g.randChars(alnumAlphabet, 36)
}

func (g *syntheticSecrets) githubOAuth() string {
	return "gho" + "_" + g.randChars(alnumAlphabet, 36)
}

func (g *syntheticSecrets) stripeKey() string {
	// Prefix body with "51" to stay clear of Stripe rule's a2V5Xz exclusion.
	return "sk" + "_" + "live" + "_" + "51" + g.randChars(alnumAlphabet, 30)
}

func (g *syntheticSecrets) awsAccessKey() string {
	// Suffix with "Q7" so it never trips the `.+EXAMPLE$` filter.
	return "AK" + "IA" + g.randChars(base32Alphabet, 14) + "Q7"
}

func (g *syntheticSecrets) githubAppPair() (string, string) {
	clientID := "Iv" + "1." + g.randChars(hexAlphabet, 16)
	clientSecret := g.randChars(hexAlphabet, 40)
	return clientID, clientSecret
}

func makeCleanCodeBlock(index, lines int) string {
	var b strings.Builder
	b.Grow(lines * 64)
	fmt.Fprintf(&b, "package svc%02d\n\nimport \"context\"\n\n", index%32)
	fmt.Fprintf(&b, "func HandleRequest%04d(ctx context.Context, id int) int {\n", index)
	for i := range lines {
		fmt.Fprintf(&b, "\ttotal := (id + %d) * %d // steady business logic without credentials\n", i, (index%7)+3)
	}
	b.WriteString("\t_ = ctx\n\treturn id\n}\n")
	return b.String()
}

func makeCleanLogBytes(seed, totalBytes int) []byte {
	var b strings.Builder
	b.Grow(totalBytes + 128)
	line := 0
	for b.Len() < totalBytes {
		fmt.Fprintf(&b, "2026-12-21T09:%02d:%02d.%03dZ INFO worker=%02d req=%08d status=200 latency_ms=%d route=/v2/items/%d\n",
			(seed+line/60)%60, line%60, (seed*17+line)%1000, seed%16, seed*100000+line, (line*13)%97, line%1000)
		line++
	}
	data := []byte(b.String())
	if len(data) > totalBytes {
		data = data[:totalBytes]
		data[len(data)-1] = '\n'
	}
	return data
}

func makeNearMissBlock(index int) string {
	// Keyword-dense realistic config/code that triggers Aho-Corasick, regexes,
	// decode heuristics, and global/rule Expr filters while producing 0 findings.
	encodedSafe := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("service=billing-%04d region=us-east-1 mode=readonly", index)))
	var b strings.Builder
	b.Grow(2048)
	fmt.Fprintf(&b, "# service %04d configuration template\n", index)
	fmt.Fprintf(&b, "service_name = \"payments-worker-%04d\"\n", index)
	b.WriteString("github_token = \"ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"\n")
	b.WriteString("aws_access_key_id = \"AKIAIOSFODNN7EXAMPLE\"\n")
	b.WriteString("api_key = \"CHANGEME\"\n")
	b.WriteString("password = \"${DB_PASSWORD}\"\n")
	b.WriteString("bearer_token = \"{{ env.API_TOKEN }}\"\n")
	b.WriteString("secret_ref = \"/etc/secrets/service/credentials.json\"\n")
	b.WriteString("client_secret = \"0000000000000000000000000000000000000000\"\n")
	b.WriteString("stripe_placeholder = \"sk_live_a2V5XzAxS1BSWE1LTjBEWE1INlpBU0VEWjU2VFE3\"\n")
	fmt.Fprintf(&b, "metadata_b64 = %q\n", encodedSafe)
	fmt.Fprintf(&b, "commit_sha = \"%040x\"\n", uint64(index+1)*0x123456789abcdef)
	b.WriteString("auth_header = \"Authorization: Bearer ${AUTH_TOKEN}\"\n")
	b.WriteString("oauth_url = \"https://github.com/example/service/blob/main/README.md\"\n")
	b.WriteString("access_key_doc = \"Set secret_access_key and client_token in Vault before deploy.\"\n")
	return b.String()
}

func makeBinaryPayload(seed, size int) []byte {
	rng := rand.New(rand.NewPCG(uint64(seed)+1001, 0xabcdef1234567890))
	buf := make([]byte, size)
	// Non-archive binary header with embedded NUL bytes so archive probing
	// rejects it immediately and binary sniffing skips it cleanly.
	copy(buf, []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00})
	for i := 12; i < len(buf); i++ {
		if i%32 == 0 {
			buf[i] = 0x00
		} else {
			buf[i] = byte(rng.Uint32())
		}
	}
	return buf
}

// --- In-memory Scan fixtures (built independently so memory benchmarks never
// retain unrelated 40 MB fixtures in the process heap) ---

type scanCleanFixture struct {
	fragments []sources.Fragment
	bytes     int64
}

func getScanCleanFixture(b *testing.B) *scanCleanFixture {
	b.Helper()
	scanCleanOnce.Do(func() {
		const cleanFrags = 640
		const cleanFragBytes = throughputBytesTotal / cleanFrags
		frags := make([]sources.Fragment, cleanFrags)
		var total int64
		for i := range cleanFrags {
			raw := string(makeCleanLogBytes(i+1, cleanFragBytes))
			frags[i] = sources.Fragment{
				Raw:               raw,
				StartLine:         1,
				StartColumnOffset: 0,
				Attributes:        map[string]string{sources.AttrPath: fmt.Sprintf("logs/app-%03d.log", i)},
			}
			total += int64(len(raw))
		}
		scanCleanVal = &scanCleanFixture{fragments: frags, bytes: total}
	})
	return scanCleanVal
}

type scanNearMissFixture struct {
	fragments []sources.Fragment
	bytes     int64
}

func getScanNearMissFixture(b *testing.B) *scanNearMissFixture {
	b.Helper()
	scanNearMissOnce.Do(func() {
		const nearMissFrags = 16
		frags := make([]sources.Fragment, nearMissFrags)
		var total int64
		for i := range nearMissFrags {
			var sb strings.Builder
			sb.Grow(16 * 1024)
			for j := range 16 {
				sb.WriteString(makeNearMissBlock(i*16 + j))
				sb.WriteByte('\n')
			}
			raw := sb.String()
			frags[i] = sources.Fragment{
				Raw:               raw,
				StartLine:         1,
				StartColumnOffset: 0,
				Attributes:        map[string]string{sources.AttrPath: fmt.Sprintf("deploy/service-%02d.toml", i)},
			}
			total += int64(len(raw))
		}
		scanNearMissVal = &scanNearMissFixture{fragments: frags, bytes: total}
	})
	return scanNearMissVal
}

type scanDetectionFixture struct {
	fragments []sources.Fragment
	bytes     int64
	expected  int
	multipart int
}

func getScanDetectionFixture(b *testing.B) *scanDetectionFixture {
	b.Helper()
	scanDetectionOnce.Do(func() {
		gen := newSyntheticSecrets(42)
		const detFrags = 256
		frags := make([]sources.Fragment, detFrags)
		var total int64
		var expected, multipart int
		for i := range detFrags {
			var sb strings.Builder
			sb.Grow(4096)
			sb.WriteString(makeCleanCodeBlock(i, 24))
			sb.WriteString(makeNearMissBlock(i))
			switch {
			case i < 32:
				switch i % 3 {
				case 0:
					fmt.Fprintf(&sb, "GITHUB_TOKEN=%q\n", gen.githubPAT())
				case 1:
					fmt.Fprintf(&sb, "STRIPE_KEY=%q\n", gen.stripeKey())
				default:
					fmt.Fprintf(&sb, "AWS_ACCESS_KEY_ID=%q\n", gen.awsAccessKey())
				}
				expected++
			case i < 48:
				idx := i - 32
				switch idx % 3 {
				case 0:
					// Single base64 encoded token (neutral field name so only the decoded rule fires).
					enc := base64.StdEncoding.EncodeToString([]byte("value=" + gen.githubPAT()))
					fmt.Fprintf(&sb, "PAYLOAD_B64=%q\n", enc)
				case 1:
					// Double base64 encoded token (exercises recursive decode depth).
					inner := base64.StdEncoding.EncodeToString([]byte("value=" + gen.stripeKey()))
					outer := base64.StdEncoding.EncodeToString([]byte(inner))
					fmt.Fprintf(&sb, "PAYLOAD_NESTED=%q\n", outer)
				default:
					// Hex encoded token.
					enc := hex.EncodeToString([]byte("value=" + gen.githubOAuth()))
					fmt.Fprintf(&sb, "PAYLOAD_HEX=%q\n", enc)
				}
				expected++
			case i < 64:
				// Required multipart rule: github-app-client-secret + github-app-client-id.
				cid, csec := gen.githubAppPair()
				fmt.Fprintf(&sb, "github_client_id = %q\ngithub_client_secret = %q\n", cid, csec)
				expected++
				multipart++
			}
			raw := sb.String()
			frags[i] = sources.Fragment{
				Raw:               raw,
				StartLine:         1,
				StartColumnOffset: 0,
				Attributes:        map[string]string{sources.AttrPath: fmt.Sprintf("deploy/service-%03d.conf", i)},
			}
			total += int64(len(raw))
		}
		scanDetectionVal = &scanDetectionFixture{
			fragments: frags,
			bytes:     total,
			expected:  expected,
			multipart: multipart,
		}
	})
	return scanDetectionVal
}

type scanRedactFixture struct {
	input   string
	secrets []string
}

func getScanRedactFixture(b *testing.B) *scanRedactFixture {
	b.Helper()
	scanRedactOnce.Do(func() {
		redactGen := newSyntheticSecrets(99)
		var rb strings.Builder
		rb.Grow(512 * 1024)
		var secrets []string
		for i := range 32 {
			rb.Write(makeCleanLogBytes(i+500, 14*1024))
			var sec string
			switch i % 3 {
			case 0:
				sec = redactGen.githubPAT()
			case 1:
				sec = redactGen.stripeKey()
			default:
				sec = redactGen.githubOAuth()
			}
			secrets = append(secrets, sec)
			fmt.Fprintf(&rb, "2026-12-21T09:10:%02dZ WARN request failed auth=%s retry_auth=%s\n", i%60, sec, sec)
		}
		scanRedactVal = &scanRedactFixture{input: rb.String(), secrets: secrets}
	})
	return scanRedactVal
}

// --- Filesystem fixtures ---

type fsSmallFixture struct {
	dir        string
	totalBytes uint64
}

func getFSSmallFixture(b *testing.B) *fsSmallFixture {
	b.Helper()
	fsSmallOnce.Do(func() {
		var total uint64
		dir, err := ensureFixtureDir("fs-small", func(root string) error {
			dataDir := filepath.Join(root, "data")
			for d := range smallFileDirs {
				sub := filepath.Join(dataDir, fmt.Sprintf("pkg_%02d", d))
				if err := os.MkdirAll(sub, 0o755); err != nil {
					return err
				}
				for i := range smallFilesPerDir {
					content := makeCleanCodeBlock(d*smallFilesPerDir+i, 12)
					if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("file_%03d.go", i)), []byte(content), 0o600); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err != nil {
			fsSmallErr = err
			return
		}
		// Compute exact byte total deterministically (even when reusing cached dir).
		for d := range smallFileDirs {
			for i := range smallFilesPerDir {
				total += uint64(len(makeCleanCodeBlock(d*smallFilesPerDir+i, 12)))
			}
		}
		fsSmallVal = &fsSmallFixture{dir: filepath.Join(dir, "data"), totalBytes: total}
	})
	if fsSmallErr != nil {
		b.Fatal(fsSmallErr)
	}
	return fsSmallVal
}

type fsThroughputFixture struct {
	dir        string
	totalBytes uint64
}

func getFSThroughputFixture(b *testing.B) *fsThroughputFixture {
	b.Helper()
	fsThroughputOnce.Do(func() {
		perFile := throughputBytesTotal / throughputFileCount
		dir, err := ensureFixtureDir("fs-throughput", func(root string) error {
			dataDir := filepath.Join(root, "data")
			if err := os.MkdirAll(dataDir, 0o755); err != nil {
				return err
			}
			for i := range throughputFileCount {
				data := makeCleanLogBytes(i+1, perFile)
				if err := os.WriteFile(filepath.Join(dataDir, fmt.Sprintf("app_%02d.log", i)), data, 0o600); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			fsThroughputErr = err
			return
		}
		fsThroughputVal = &fsThroughputFixture{
			dir:        filepath.Join(dir, "data"),
			totalBytes: uint64(perFile * throughputFileCount),
		}
	})
	if fsThroughputErr != nil {
		b.Fatal(fsThroughputErr)
	}
	return fsThroughputVal
}

type fsMixedFixture struct {
	dir              string
	expectedFindings int
	expectedBytes    uint64
}

func getFSMixedFixture(b *testing.B) *fsMixedFixture {
	b.Helper()
	fsMixedOnce.Do(func() {
		var expectedBytes uint64
		dir, err := ensureFixtureDir("fs-mixed", func(root string) error {
			n, err := buildFSMixedTree(filepath.Join(root, "data"))
			if err != nil {
				return err
			}
			expectedBytes = n
			return os.WriteFile(filepath.Join(root, "bytes.txt"), []byte(strconv.FormatUint(n, 10)+"\n"), 0o600)
		})
		if err != nil {
			fsMixedErr = err
			return
		}
		if expectedBytes == 0 {
			raw, readErr := os.ReadFile(filepath.Join(dir, "bytes.txt"))
			if readErr != nil {
				fsMixedErr = readErr
				return
			}
			parsed, parseErr := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
			if parseErr != nil {
				fsMixedErr = parseErr
				return
			}
			expectedBytes = parsed
		}
		fsMixedVal = &fsMixedFixture{
			dir:              filepath.Join(dir, "data"),
			expectedFindings: mixedRawFindings + mixedEncodedFindings + mixedMultiFindings + mixedArchiveFindings,
			expectedBytes:    expectedBytes,
		}
	})
	if fsMixedErr != nil {
		b.Fatal(fsMixedErr)
	}
	return fsMixedVal
}

func buildFSMixedTree(root string) (uint64, error) {
	gen := newSyntheticSecrets(1337)
	var expectedTextBytes uint64

	// 1. 512 config/source files across subdirectories, with 64 findings + near-misses.
	for i := range mixedConfigFiles {
		sub := filepath.Join(root, "services", fmt.Sprintf("svc_%02d", i%16))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			return 0, err
		}
		var sb strings.Builder
		sb.Grow(2048)
		sb.WriteString(makeCleanCodeBlock(i, 16))
		if i%4 == 0 {
			sb.WriteString(makeNearMissBlock(i))
		}
		switch {
		case i < mixedRawFindings:
			switch i % 3 {
			case 0:
				fmt.Fprintf(&sb, "GITHUB_TOKEN=%q\n", gen.githubPAT())
			case 1:
				fmt.Fprintf(&sb, "STRIPE_SECRET=%q\n", gen.stripeKey())
			default:
				fmt.Fprintf(&sb, "AWS_KEY=%q\n", gen.awsAccessKey())
			}
		case i < mixedRawFindings+mixedEncodedFindings:
			idx := i - mixedRawFindings
			if idx%2 == 0 {
				enc := base64.StdEncoding.EncodeToString([]byte("value=" + gen.githubPAT()))
				fmt.Fprintf(&sb, "PAYLOAD_B64=%q\n", enc)
			} else {
				inner := base64.StdEncoding.EncodeToString([]byte("value=" + gen.stripeKey()))
				outer := base64.StdEncoding.EncodeToString([]byte(inner))
				fmt.Fprintf(&sb, "PAYLOAD_NESTED=%q\n", outer)
			}
		case i < mixedRawFindings+mixedEncodedFindings+mixedMultiFindings:
			cid, csec := gen.githubAppPair()
			fmt.Fprintf(&sb, "github_client_id = %q\ngithub_client_secret = %q\n", cid, csec)
		}
		data := []byte(sb.String())
		expectedTextBytes += uint64(len(data))
		if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("config_%03d.toml", i)), data, 0o600); err != nil {
			return 0, err
		}
	}

	// 2. Prefiltered directories & files (fastwalk + default prefilter must skip these).
	// Intentionally include tokens inside node_modules/package-lock.json so any
	// broken prefilter immediately fails the exact finding count assertion.
	for pkg := range 16 {
		nmDir := filepath.Join(root, "node_modules", fmt.Sprintf("dep-%02d", pkg))
		if err := os.MkdirAll(nmDir, 0o755); err != nil {
			return 0, err
		}
		for f := range 16 {
			body := fmt.Sprintf("// prefiltered dependency %d-%d\nconst ignored = %q;\n", pkg, f, gen.githubPAT())
			if err := os.WriteFile(filepath.Join(nmDir, fmt.Sprintf("mod_%02d.js", f)), []byte(body), 0o600); err != nil {
				return 0, err
			}
		}
	}
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(`{"ignored":"`+gen.githubPAT()+`"}`), 0o600); err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(root, "go.sum"), []byte("example.com/mod v1.0.0 h1:deadbeef\n"), 0o600); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0o755); err != nil {
		return 0, err
	}
	for i := range 8 {
		if err := os.WriteFile(filepath.Join(root, "assets", fmt.Sprintf("img_%02d.png", i)), makeBinaryPayload(i, 32*1024), 0o600); err != nil {
			return 0, err
		}
	}

	// 3. Non-archive binaries (not prefiltered by path; probed as non-archives and scanned raw).
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		return 0, err
	}
	for i := range 8 {
		blob := makeBinaryPayload(i+100, 256*1024)
		expectedTextBytes += uint64(len(blob))
		if err := os.WriteFile(filepath.Join(root, "bin", fmt.Sprintf("blob_%02d.dat", i)), blob, 0o600); err != nil {
			return 0, err
		}
	}

	// 4. Archives (.zip and nested .tar.gz containing .zip) with 6 synthetic findings.
	if err := os.MkdirAll(filepath.Join(root, "archives"), 0o755); err != nil {
		return 0, err
	}
	zipEntries := map[string][]byte{
		"clean.txt":    []byte(makeCleanCodeBlock(1, 20)),
		"secrets1.env": []byte("TOKEN_A=" + gen.githubPAT() + "\nTOKEN_B=" + gen.stripeKey() + "\n"),
		"secrets2.env": []byte("AWS_KEY=" + gen.awsAccessKey() + "\n"),
	}
	for _, data := range zipEntries {
		expectedTextBytes += uint64(len(data))
	}
	zipBytes, err := buildZipArchive(zipEntries)
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(root, "archives", "bundle.zip"), zipBytes, 0o600); err != nil {
		return 0, err
	}

	innerEntries := map[string][]byte{
		"nested/creds.env": []byte("NESTED_GH=" + gen.githubOAuth() + "\nNESTED_STRIPE=" + gen.stripeKey() + "\n"),
	}
	for _, data := range innerEntries {
		expectedTextBytes += uint64(len(data))
	}
	innerZip, err := buildZipArchive(innerEntries)
	if err != nil {
		return 0, err
	}
	tarEntries := map[string][]byte{
		"readme.txt": []byte(makeCleanCodeBlock(2, 16)),
		"top.env":    []byte("TOP_TOKEN=" + gen.githubPAT() + "\n"),
		"inner.zip":  innerZip,
	}
	expectedTextBytes += uint64(len(tarEntries["readme.txt"]) + len(tarEntries["top.env"]))
	targzBytes, err := buildTarGzArchive(tarEntries)
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(root, "archives", "release.tar.gz"), targzBytes, 0o600); err != nil {
		return 0, err
	}
	return expectedTextBytes, nil
}

func buildZipArchive(entries map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range sortedMapKeys(entries) {
		w, err := zw.Create(name)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(entries[name]); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildTarGzArchive(entries map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, name := range sortedMapKeys(entries) {
		data := entries[name]
		//nolint:exhaustruct // Standard tar header only needs core metadata.
		hdr := &tar.Header{
			Name: name,
			Mode: 0o600,
			Size: int64(len(data)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func sortedMapKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// Insertion sort keeps imports minimal for small archive maps.
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// --- Packed Git repository fixture ---

type gitFixtures struct {
	repoDir             string
	incrementalRevision string
	expectedFindings    int
	historyFrags        int64
	historyBytes        int64
	combinedBytes       uint64
	incrementalFrags    int64
	incrementalBytes    int64
	objectsBlobs        int64
	objectsBytes        int64
}

func getGitFixtures(b *testing.B) *gitFixtures {
	b.Helper()
	gitFixtureOnce.Do(func() {
		var meta gitFixtureMeta
		dir, err := ensureFixtureDir("git-packed", func(root string) error {
			m, err := buildPackedGitRepo(root)
			if err != nil {
				return err
			}
			meta = m
			return writeGitFixtureMeta(root, m)
		})
		if err != nil {
			gitFixtureErr = err
			return
		}
		if meta.ExpectedFindings == 0 {
			meta, err = readGitFixtureMeta(dir)
			if err != nil {
				gitFixtureErr = err
				return
			}
		}
		gitFixtureVal = &gitFixtures{
			repoDir:             filepath.Join(dir, "repo.git"),
			incrementalRevision: meta.IncrementalRevision,
			expectedFindings:    meta.ExpectedFindings,
			historyFrags:        meta.HistoryFrags,
			historyBytes:        meta.HistoryBytes,
			combinedBytes:       meta.CombinedBytes,
			incrementalFrags:    meta.IncrementalFrags,
			incrementalBytes:    meta.IncrementalBytes,
			objectsBlobs:        meta.ObjectsBlobs,
			objectsBytes:        meta.ObjectsBytes,
		}
	})
	if gitFixtureErr != nil {
		b.Fatal(gitFixtureErr)
	}
	return gitFixtureVal
}

type gitFixtureMeta struct {
	IncrementalRevision string `json:"incremental_revision"`
	ExpectedFindings    int    `json:"expected_findings"`
	HistoryFrags        int64  `json:"history_frags"`
	HistoryBytes        int64  `json:"history_bytes"`
	CombinedBytes       uint64 `json:"combined_bytes"`
	IncrementalFrags    int64  `json:"incremental_frags"`
	IncrementalBytes    int64  `json:"incremental_bytes"`
	ObjectsBlobs        int64  `json:"objects_blobs"`
	ObjectsBytes        int64  `json:"objects_bytes"`
}

func writeGitFixtureMeta(root string, meta gitFixtureMeta) error {
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(root, "meta.json"), raw, 0o600)
}

func readGitFixtureMeta(root string) (gitFixtureMeta, error) {
	raw, err := os.ReadFile(filepath.Join(root, "meta.json"))
	if err != nil {
		return gitFixtureMeta{}, err
	}
	var meta gitFixtureMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return gitFixtureMeta{}, err
	}
	return meta, nil
}

func buildPackedGitRepo(root string) (gitFixtureMeta, error) {
	repoDir := filepath.Join(root, "repo.git")
	if err := runGit("", "init", "--bare", "-q", "-b", "main", repoDir); err != nil {
		return gitFixtureMeta{}, fmt.Errorf("git init: %w", err)
	}

	var stream bytes.Buffer
	stream.Grow(16 << 20)

	writeCommitHeader := func(branch string, mark int, ts int64, msg string, fromMark, mergeMark int) {
		fmt.Fprintf(&stream, "commit refs/heads/%s\n", branch)
		fmt.Fprintf(&stream, "mark :%d\n", mark)
		fmt.Fprintf(&stream, "author Bench Bot <bench@example.invalid> %d +0000\n", ts)
		fmt.Fprintf(&stream, "committer Bench Bot <bench@example.invalid> %d +0000\n", ts)
		fmt.Fprintf(&stream, "data %d\n%s\n", len(msg), msg)
		if fromMark > 0 {
			fmt.Fprintf(&stream, "from :%d\n", fromMark)
		}
		if mergeMark > 0 {
			fmt.Fprintf(&stream, "merge :%d\n", mergeMark)
		}
	}
	// Track unique blobs independently (using Git's own blob SHA-1) so Objects
	// benchmarks assert exact ground truth rather than gogit's own output.
	uniqueBlobs := make(map[[sha1.Size]byte]int64)
	writeModify := func(path string, data []byte) {
		fmt.Fprintf(&stream, "M 100644 inline %s\n", path)
		fmt.Fprintf(&stream, "data %d\n", len(data))
		stream.Write(data)
		stream.WriteByte('\n')
		h := sha1.New()
		fmt.Fprintf(h, "blob %d\x00", len(data))
		_, _ = h.Write(data)
		var sum [sha1.Size]byte
		copy(sum[:], h.Sum(nil))
		uniqueBlobs[sum] = int64(len(data))
	}
	writeDelete := func(path string) {
		fmt.Fprintf(&stream, "D %s\n", path)
	}

	gen := newSyntheticSecrets(2026)
	baseTS := int64(1700000000)

	// Maintain live file contents so repeated edits produce deep OFS_DELTA chains
	// and realistic exact + inexact renames.
	sourcePaths := make([]string, gitSourceFileCount)
	sourceLines := make([][]string, gitSourceFileCount)
	for i := range gitSourceFileCount {
		sourcePaths[i] = fmt.Sprintf("pkg/mod%02d/service_%02d.go", i%8, i)
		sourceLines[i] = strings.Split(strings.TrimSuffix(makeCleanCodeBlock(i, 96), "\n"), "\n")
	}
	configPaths := make([]string, gitConfigFileCount)
	configLines := make([][]string, gitConfigFileCount)
	for i := range gitConfigFileCount {
		configPaths[i] = fmt.Sprintf("deploy/env_%02d.toml", i)
		configLines[i] = strings.Split(strings.TrimSuffix(makeNearMissBlock(i), "\n"), "\n")
	}
	binaryPaths := make([]string, gitBinaryFileCount)
	for i := range gitBinaryFileCount {
		binaryPaths[i] = fmt.Sprintf("assets/blob_%02d.bin", i)
	}
	joinLines := func(lines []string) []byte {
		return []byte(strings.Join(lines, "\n") + "\n")
	}

	// Commit 1: seed nested source trees, configs, binaries, and prefiltered paths.
	writeCommitHeader("main", 1, baseTS, "initial tree", 0, 0)
	for i := range gitSourceFileCount {
		writeModify(sourcePaths[i], joinLines(sourceLines[i]))
	}
	for i := range gitConfigFileCount {
		writeModify(configPaths[i], joinLines(configLines[i]))
	}
	for i := range gitBinaryFileCount {
		writeModify(binaryPaths[i], makeBinaryPayload(i+1, 24*1024))
	}
	for i := range gitPrefilterFileCount {
		writeModify(fmt.Sprintf("node_modules/pkg-%02d/index.js", i), []byte("// vendored\n"))
	}

	mark := 1
	mainHead := 1
	expectedFindings := 0
	secretSeq := 0
	renameSeq := 0
	sideCommits := 0

	// Build 2,048 total commits on main (plus periodic side-branch merges).
	for commitIdx := 2; commitIdx <= gitCommitCount; commitIdx++ {
		ts := baseTS + int64(commitIdx)*60
		mark++

		switch {
		case commitIdx%64 == 0:
			// Periodic merge commit from a 1-commit side branch.
			sideMark := mark
			sideFile := fmt.Sprintf("pkg/side/branch_%03d.go", sideCommits)
			sideCommits++
			writeCommitHeader("side", sideMark, ts-30, fmt.Sprintf("side branch %d", commitIdx), mainHead, 0)
			writeModify(sideFile, []byte(makeCleanCodeBlock(commitIdx, 20)))

			mark++
			mergeMark := mark
			writeCommitHeader("main", mergeMark, ts, fmt.Sprintf("merge branch %d", commitIdx), mainHead, sideMark)
			mainHead = mergeMark

		case commitIdx%32 == 0:
			// Synthetic secret introduced in a config diff (raw, encoded, or multipart).
			cfgIdx := secretSeq % gitConfigFileCount
			lines := append([]string(nil), configLines[cfgIdx]...)
			switch secretSeq % 3 {
			case 0:
				lines = append(lines, fmt.Sprintf("prod_token_%d = %q", commitIdx, gen.githubPAT()))
			case 1:
				enc := base64.StdEncoding.EncodeToString([]byte("value=" + gen.stripeKey()))
				lines = append(lines, fmt.Sprintf("payload_b64_%d = %q", commitIdx, enc))
			default:
				cid, csec := gen.githubAppPair()
				lines = append(lines,
					fmt.Sprintf("github_client_id = %q", cid),
					fmt.Sprintf("github_client_secret = %q", csec),
				)
			}
			configLines[cfgIdx] = lines
			secretSeq++
			expectedFindings++

			writeCommitHeader("main", mark, ts, fmt.Sprintf("update config %d", commitIdx), mainHead, 0)
			writeModify(configPaths[cfgIdx], joinLines(lines))
			mainHead = mark

		case commitIdx%25 == 0:
			// Binary blob churn (exercises early binary skip in pack/delta path).
			binIdx := (commitIdx / 25) % gitBinaryFileCount
			writeCommitHeader("main", mark, ts, fmt.Sprintf("update binary %d", commitIdx), mainHead, 0)
			writeModify(binaryPaths[binIdx], makeBinaryPayload(commitIdx+500, 24*1024))
			mainHead = mark

		case commitIdx%16 == 0:
			// Rename (alternating exact and inexact renames).
			srcIdx := (commitIdx / 16) % gitSourceFileCount
			oldPath := sourcePaths[srcIdx]
			renameSeq++
			newPath := fmt.Sprintf("pkg/mod%02d/service_%02d_r%03d.go", (srcIdx+renameSeq)%8, srcIdx, renameSeq)
			sourcePaths[srcIdx] = newPath
			if renameSeq%2 == 1 {
				// Inexact rename: modify ~5% of lines alongside the move.
				lines := sourceLines[srcIdx]
				for k := 0; k < 5 && 10+k*10 < len(lines); k++ {
					lines[10+k*10] = fmt.Sprintf("\ttotal := (id + %d) * %d // renamed rev %d", commitIdx, k+3, renameSeq)
				}
			}
			writeCommitHeader("main", mark, ts, fmt.Sprintf("rename %s -> %s", oldPath, newPath), mainHead, 0)
			writeDelete(oldPath)
			writeModify(newPath, joinLines(sourceLines[srcIdx]))
			mainHead = mark

		default:
			// Standard edit touching 1-2 multi-KB source files (builds deep delta chains).
			srcIdx := commitIdx % gitSourceFileCount
			lines := sourceLines[srcIdx]
			editLine := 6 + (commitIdx % (len(lines) - 10))
			lines[editLine] = fmt.Sprintf("\ttotal := (id + %d) * %d // revision %d", commitIdx, (commitIdx%11)+2, commitIdx)
			writeCommitHeader("main", mark, ts, fmt.Sprintf("edit %s rev %d", sourcePaths[srcIdx], commitIdx), mainHead, 0)
			writeModify(sourcePaths[srcIdx], joinLines(lines))
			if commitIdx%3 == 0 {
				secondIdx := (srcIdx + 7) % gitSourceFileCount
				secondLines := sourceLines[secondIdx]
				secondLine := 6 + ((commitIdx * 3) % (len(secondLines) - 10))
				secondLines[secondLine] = fmt.Sprintf("\ttotal := (id + %d) * %d // companion rev %d", commitIdx, (commitIdx%5)+2, commitIdx)
				writeModify(sourcePaths[secondIdx], joinLines(secondLines))
			}
			mainHead = mark
		}
	}

	// Delete the helper branch ref so only main exists (side commits remain reachable via merges).
	stream.WriteString("reset refs/heads/side\n")

	cmd := hermeticGitCmd("", "--git-dir", repoDir, "fast-import", "--quiet")
	cmd.Stdin = &stream
	if out, err := cmd.CombinedOutput(); err != nil {
		return gitFixtureMeta{}, fmt.Errorf("git fast-import: %w: %s", err, out)
	}
	// Remove temporary side ref if created.
	_ = runGit(repoDir, "update-ref", "-d", "refs/heads/side")

	// Repack into a single tightly delta-compressed packfile with zero loose objects.
	if err := runGit(repoDir, "repack", "-a", "-d", "-f", "-q", "--window=50", "--depth=50"); err != nil {
		return gitFixtureMeta{}, fmt.Errorf("git repack: %w", err)
	}

	// Resolve exact incremental range (first-parent last 100 commits) to full SHAs
	// so gogit never depends on ~N syntax ambiguity across merge commits.
	headSHA, err := gitOutput(repoDir, "rev-parse", "main")
	if err != nil {
		return gitFixtureMeta{}, err
	}
	baseSHA, err := gitOutput(repoDir, "rev-parse", fmt.Sprintf("main~%d", gitIncrementalWindow))
	if err != nil {
		return gitFixtureMeta{}, err
	}

	var objectsBytes int64
	for _, n := range uniqueBlobs {
		objectsBytes += n
	}

	incRev := baseSHA + ".." + headSHA
	histFrags, histBytes, combinedBytes, err := countGitDiffWorkload(repoDir, "main")
	if err != nil {
		return gitFixtureMeta{}, fmt.Errorf("measure git history ground truth: %w", err)
	}
	incFrags, incBytes, _, err := countGitDiffWorkload(repoDir, incRev)
	if err != nil {
		return gitFixtureMeta{}, fmt.Errorf("measure git incremental ground truth: %w", err)
	}

	return gitFixtureMeta{
		IncrementalRevision: incRev,
		ExpectedFindings:    expectedFindings,
		HistoryFrags:        histFrags,
		HistoryBytes:        histBytes,
		CombinedBytes:       combinedBytes,
		IncrementalFrags:    incFrags,
		IncrementalBytes:    incBytes,
		ObjectsBlobs:        int64(len(uniqueBlobs)),
		ObjectsBytes:        objectsBytes,
	}, nil
}

// countGitDiffWorkload computes independent expected fragment and added-line
// byte counts using `git log --no-merges -M -p -U0` so Git benchmarks never
// validate gogit against its own output.
func countGitDiffWorkload(repoDir, rev string) (int64, int64, uint64, error) {
	cmd := hermeticGitCmd(repoDir, "log", "--no-merges", "-M", "-p", "-U0", "--no-color", "--format=", rev)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return 0, 0, 0, fmt.Errorf("git log %s: %w: %s", rev, err, out)
	}

	var (
		frags         int64
		totalBytes    int64
		combinedBytes uint64
		currentPath   string
		inHunk        bool
		hunkBytes     int64
	)
	flushHunk := func() {
		if hunkBytes > 0 {
			frags++
			totalBytes += hunkBytes
			if !strings.HasPrefix(currentPath, "node_modules/") {
				combinedBytes += uint64(hunkBytes)
			}
			hunkBytes = 0
		}
	}

	for line := range strings.Lines(string(out)) {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			flushHunk()
			inHunk = false
			currentPath = ""
			if idx := strings.LastIndex(line, " b/"); idx >= 0 {
				currentPath = strings.TrimSpace(line[idx+3:])
			}
		case strings.HasPrefix(line, "Binary files "):
			flushHunk()
			inHunk = false
		case strings.HasPrefix(line, "@@ "):
			flushHunk()
			inHunk = true
		case inHunk && strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++ "):
			hunkBytes += int64(len(line) - 1)
		}
	}
	flushHunk()
	return frags, totalBytes, combinedBytes, nil
}

func hermeticGitCmd(gitDir string, args ...string) *exec.Cmd {
	fullArgs := args
	if gitDir != "" {
		fullArgs = append([]string{"--git-dir", gitDir}, args...)
	}
	cmd := exec.Command("git", fullArgs...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	return cmd
}

func runGit(gitDir string, args ...string) error {
	cmd := hermeticGitCmd(gitDir, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, out)
	}
	return nil
}

func gitOutput(gitDir string, args ...string) (string, error) {
	cmd := hermeticGitCmd(gitDir, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out)), nil
}
