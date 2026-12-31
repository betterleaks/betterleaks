// Command benchreal prepares, runs, and compares real-world CLI benchmarks for
// Betterleaks against pinned repositories, emitting Go benchmark output
// compatible with benchstat (wall time, throughput, user CPU, peak RSS, and
// exact finding parity verification).
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/betterleaks/betterleaks/v2/internal/bench/realcorpus"
)

type repoSpec = realcorpus.Repo

func main() {
	if len(os.Args) < 2 {
		printUsage(os.Stderr)
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "list":
		err = cmdList(os.Args[2:])
	case "prepare":
		err = cmdPrepare(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "compare":
		err = cmdCompare(os.Args[2:])
	case "refresh-pins":
		err = cmdRefreshPins(os.Args[2:])
	case "-h", "--help", "help":
		printUsage(os.Stdout)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		printUsage(os.Stderr)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "benchreal: %v\n", err)
		os.Exit(1)
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: benchreal <command> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  list          Show configured repositories, tiers, pins, and local cache state")
	fmt.Fprintln(w, "  prepare       Clone and pin repositories into the local benchmark cache")
	fmt.Fprintln(w, "  run           Run CLI benchmarks (fs/git) and emit Go benchmark format lines")
	fmt.Fprintln(w, "  compare       Interleaved comparison of BASE vs working tree via benchstat")
	fmt.Fprintln(w, "  refresh-pins  Resolve latest upstream HEAD SHAs and update repos.json")
}

func loadManifest() ([]repoSpec, error) {
	return realcorpus.Load()
}

func resolveCacheDir(override string) (string, error) {
	return realcorpus.ResolveCacheDir(override)
}

func selectRepos(all []repoSpec, tier, reposCSV string) ([]repoSpec, error) {
	return realcorpus.Select(all, tier, reposCSV)
}

func parseModes(csv string) ([]string, error) {
	return realcorpus.ParseModes(csv)
}

// --- list ---

func cmdList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	cacheFlag := fs.String("cache", "", "Benchmark repository cache directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	repos, err := loadManifest()
	if err != nil {
		return err
	}
	cacheDir, err := resolveCacheDir(*cacheFlag)
	if err != nil {
		return err
	}

	fmt.Printf("Cache: %s\n\n", cacheDir)
	fmt.Printf("%-12s %-7s %-12s %-18s %s\n", "REPO", "TIER", "PIN", "STATUS", "DESCRIPTION")
	for _, r := range repos {
		status := "missing"
		dir := filepath.Join(cacheDir, r.Name)
		if isGitRepo(dir) {
			actual, headErr := gitRevParse(dir, "HEAD")
			switch {
			case headErr != nil:
				status = "broken"
			case actual == r.Commit:
				status = "ready (pinned)"
			default:
				status = "ready (" + shortSHA(actual) + ")"
			}
		}
		fmt.Printf("%-12s %-7s %-12s %-18s %s\n", r.Name, r.Tier, shortSHA(r.Commit), status, r.Description)
	}
	return nil
}

// --- prepare ---

func cmdPrepare(args []string) error {
	fs := flag.NewFlagSet("prepare", flag.ContinueOnError)
	tierFlag := fs.String("tier", "small", "Repository tier(s): small, medium, big, or all")
	reposFlag := fs.String("repos", "", "Comma-separated repository names (overrides -tier)")
	cacheFlag := fs.String("cache", "", "Benchmark repository cache directory")
	forceFlag := fs.Bool("force", false, "Re-checkout and repack even if already pinned")
	if err := fs.Parse(args); err != nil {
		return err
	}

	all, err := loadManifest()
	if err != nil {
		return err
	}
	selected, err := selectRepos(all, *tierFlag, *reposFlag)
	if err != nil {
		return err
	}
	cacheDir, err := resolveCacheDir(*cacheFlag)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	pinsDir := filepath.Join(cacheDir, ".pins")
	if err := os.MkdirAll(pinsDir, 0o755); err != nil {
		return err
	}

	localRoot, _ := gitTopLevel(".")
	fmt.Fprintf(os.Stderr, "Cache directory: %s\n", cacheDir)
	for _, r := range selected {
		if err := prepareRepo(cacheDir, pinsDir, localRoot, r, *forceFlag); err != nil {
			return fmt.Errorf("prepare %s: %w", r.Name, err)
		}
	}
	return nil
}

func prepareRepo(cacheDir, pinsDir, localRoot string, spec repoSpec, force bool) error {
	target := filepath.Join(cacheDir, spec.Name)
	pinFile := filepath.Join(pinsDir, spec.Name)

	targetExists := false
	if _, err := os.Lstat(target); err == nil {
		targetExists = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	pinBytes, pinErr := os.ReadFile(pinFile)
	managed := pinErr == nil && strings.TrimSpace(string(pinBytes)) != ""
	if targetExists && !managed {
		return fmt.Errorf("refusing to modify unmanaged path %s (missing ownership marker %s); use a dedicated BENCH_CACHE directory or remove %s manually",
			target, pinFile, target)
	}

	if !force && managed && isGitRepo(target) {
		actual, headErr := gitRevParse(target, "HEAD")
		if headErr == nil && strings.TrimSpace(string(pinBytes)) == spec.Commit && actual == spec.Commit {
			fmt.Fprintf(os.Stderr, "  [cached] %s (%s)\n", spec.Name, shortSHA(spec.Commit))
			return nil
		}
	}

	if managed && isGitRepo(target) {
		fmt.Fprintf(os.Stderr, "  [update] %s -> %s\n", spec.Name, shortSHA(spec.Commit))
		if err := ensureCommitPresent(target, localRoot, spec); err != nil {
			return err
		}
		if err := pinAndCleanRepo(target, spec.Commit); err != nil {
			return err
		}
		return os.WriteFile(pinFile, []byte(spec.Commit+"\n"), 0o600)
	}

	staging, err := os.MkdirTemp(cacheDir, ".staging-"+spec.Name+"-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)

	cloneURL := spec.URL
	usedLocal := false
	if spec.Name == "betterleaks" && localRoot != "" && gitHasCommit(localRoot, spec.Commit) {
		cloneURL = localRoot
		usedLocal = true
		fmt.Fprintf(os.Stderr, "  [clone]  %s from local checkout (%s)\n", spec.Name, shortSHA(spec.Commit))
	} else {
		fmt.Fprintf(os.Stderr, "  [clone]  %s from %s (%s)\n", spec.Name, spec.URL, shortSHA(spec.Commit))
	}

	if err := runCommandStream(os.Stderr, "", "git", "clone", "--no-tags", "--single-branch", cloneURL, staging); err != nil {
		return fmt.Errorf("git clone: %w", err)
	}
	if usedLocal {
		_ = runCommandQuiet(staging, "git", "remote", "set-url", "origin", spec.URL)
	}
	if err := ensureCommitPresent(staging, localRoot, spec); err != nil {
		return err
	}
	if err := pinAndCleanRepo(staging, spec.Commit); err != nil {
		return err
	}
	if targetExists {
		if err := os.RemoveAll(target); err != nil {
			return err
		}
	}
	if err := os.Rename(staging, target); err != nil {
		return err
	}
	return os.WriteFile(pinFile, []byte(spec.Commit+"\n"), 0o600)
}

func ensureCommitPresent(repoDir, localRoot string, spec repoSpec) error {
	if gitHasCommit(repoDir, spec.Commit) {
		return nil
	}
	fetchSource := spec.URL
	if spec.Name == "betterleaks" && localRoot != "" && gitHasCommit(localRoot, spec.Commit) {
		fetchSource = localRoot
	}
	if err := runCommandStream(os.Stderr, repoDir, "git", "fetch", "--no-tags", fetchSource, spec.Commit); err == nil && gitHasCommit(repoDir, spec.Commit) {
		return nil
	}
	if err := runCommandStream(os.Stderr, repoDir, "git", "fetch", "--no-tags", fetchSource); err != nil {
		return fmt.Errorf("fetch %s: %w", spec.Commit, err)
	}
	if !gitHasCommit(repoDir, spec.Commit) {
		return fmt.Errorf("commit %s not found after fetch", spec.Commit)
	}
	return nil
}

// pinAndCleanRepo checks out commit, strips all refs other than a single
// branch pointing at commit, repacks cleanly, and removes untracked files so
// both `betterleaks git` and `betterleaks fs` observe a reproducible snapshot.
func pinAndCleanRepo(repoDir, commit string) error {
	if err := runCommandQuiet(repoDir, "git", "checkout", "--force", "--detach", commit); err != nil {
		return fmt.Errorf("checkout %s: %w", commit, err)
	}
	if err := runCommandQuiet(repoDir, "git", "update-ref", "refs/heads/bench-pin", commit); err != nil {
		return fmt.Errorf("update bench-pin ref: %w", err)
	}

	refsOut, err := gitCommandOutput(repoDir, "for-each-ref", "--format=%(refname)")
	if err != nil {
		return fmt.Errorf("list refs: %w", err)
	}
	for _, ref := range strings.Split(refsOut, "\n") {
		ref = strings.TrimSpace(ref)
		if ref == "" || ref == "refs/heads/bench-pin" {
			continue
		}
		if err := runCommandQuiet(repoDir, "git", "update-ref", "--no-deref", "-d", ref); err != nil {
			return fmt.Errorf("delete ref %s: %w", ref, err)
		}
	}

	if err := runCommandQuiet(repoDir, "git", "reflog", "expire", "--expire=all", "--all"); err != nil {
		return fmt.Errorf("expire reflog: %w", err)
	}
	if err := runCommandQuiet(repoDir, "git", "gc", "--prune=now", "--quiet"); err != nil {
		return fmt.Errorf("git gc: %w", err)
	}
	if err := runCommandQuiet(repoDir, "git", "clean", "-fdx", "-q"); err != nil {
		return fmt.Errorf("git clean: %w", err)
	}
	return nil
}

// --- run & compare ---

type runConfig struct {
	tier            string
	reposCSV        string
	modesCSV        string
	cacheDir        string
	engine          string
	count           int
	warmup          int
	jobs            int
	strictPin       bool
	allowParityDiff bool
	baseRef         string
	outDir          string
}

type sampleMetrics struct {
	wallDuration time.Duration
	userDuration time.Duration
	peakRSSBytes int64
	bytesScanned uint64
	numFindings  int
	parityDigest string
	ruleCounts   map[string]int
}

func cmdRun(args []string) error {
	var cfg runConfig
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.StringVar(&cfg.tier, "tier", "small", "Repository tier(s): small, medium, big, or all")
	fs.StringVar(&cfg.reposCSV, "repos", "", "Comma-separated repository names (overrides -tier)")
	fs.StringVar(&cfg.modesCSV, "modes", "fs,git", "Comma-separated scan modes: fs,git")
	fs.StringVar(&cfg.cacheDir, "cache", "", "Benchmark repository cache directory")
	fs.StringVar(&cfg.engine, "engine", "re2", "Regex engine: re2 or stdlib")
	fs.IntVar(&cfg.count, "count", 5, "Measured samples per benchmark")
	fs.IntVar(&cfg.warmup, "warmup", 1, "Unmeasured warmup runs per benchmark")
	fs.IntVar(&cfg.jobs, "jobs", 0, "Value for --jobs (0 = CLI default)")
	fs.BoolVar(&cfg.strictPin, "strict-pin", false, "Fail if a cached repo HEAD does not match its manifest pin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if cfg.count < 1 {
		return fmt.Errorf("count must be >= 1 (got %d)", cfg.count)
	}
	if cfg.warmup < 0 {
		return fmt.Errorf("warmup must be >= 0 (got %d)", cfg.warmup)
	}
	if cfg.engine != "re2" && cfg.engine != "stdlib" {
		return fmt.Errorf("unknown engine %q (expected re2 or stdlib)", cfg.engine)
	}

	all, err := loadManifest()
	if err != nil {
		return err
	}
	selected, err := selectRepos(all, cfg.tier, cfg.reposCSV)
	if err != nil {
		return err
	}
	modes, err := parseModes(cfg.modesCSV)
	if err != nil {
		return err
	}
	cacheDir, err := resolveCacheDir(cfg.cacheDir)
	if err != nil {
		return err
	}
	repoPaths, err := verifyPreparedRepos(cacheDir, selected, cfg.tier, cfg.strictPin)
	if err != nil {
		return err
	}

	repoRoot, err := gitTopLevel(".")
	if err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp("", "betterleaks-benchreal-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	binPath := filepath.Join(tmpDir, "betterleaks")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	fmt.Fprintf(os.Stderr, "Building betterleaks binary...\n")
	if err := buildBinary(repoRoot, binPath); err != nil {
		return err
	}

	writeBenchHeader(os.Stdout, cfg.engine)
	procs := runtime.GOMAXPROCS(0)
	for _, spec := range selected {
		targetDir := repoPaths[spec.Name]
		for _, mode := range modes {
			benchName := fmt.Sprintf("BenchmarkReal/%s/%s/%s-%d", spec.Tier, spec.Name, mode, procs)
			var baseline *sampleMetrics
			for w := range cfg.warmup {
				fmt.Fprintf(os.Stderr, "  [warmup %d/%d] %s/%s\n", w+1, cfg.warmup, spec.Name, mode)
				m, err := runCLISample(binPath, mode, targetDir, cfg.engine, cfg.jobs, tmpDir)
				if err != nil {
					return fmt.Errorf("%s (%s): %w", spec.Name, mode, err)
				}
				if baseline == nil {
					baseline = &m
				}
			}
			for i := range cfg.count {
				fmt.Fprintf(os.Stderr, "  [sample %d/%d] %s/%s\n", i+1, cfg.count, spec.Name, mode)
				m, err := runCLISample(binPath, mode, targetDir, cfg.engine, cfg.jobs, tmpDir)
				if err != nil {
					return fmt.Errorf("%s (%s): %w", spec.Name, mode, err)
				}
				if baseline == nil {
					baseline = &m
				} else if _, err := checkParity(spec.Name+"/"+mode, *baseline, m, cfg.allowParityDiff); err != nil {
					return err
				}
				writeBenchSample(os.Stdout, benchName, m)
			}
		}
	}
	return nil
}

func cmdCompare(args []string) error {
	var cfg runConfig
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.StringVar(&cfg.baseRef, "base", "main", "Baseline git ref to compare against working tree")
	fs.StringVar(&cfg.tier, "tier", "small", "Repository tier(s): small, medium, big, or all")
	fs.StringVar(&cfg.reposCSV, "repos", "", "Comma-separated repository names (overrides -tier)")
	fs.StringVar(&cfg.modesCSV, "modes", "fs,git", "Comma-separated scan modes: fs,git")
	fs.StringVar(&cfg.cacheDir, "cache", "", "Benchmark repository cache directory")
	fs.StringVar(&cfg.engine, "engine", "re2", "Regex engine: re2 or stdlib")
	fs.IntVar(&cfg.count, "count", 5, "Interleaved samples per benchmark")
	fs.IntVar(&cfg.warmup, "warmup", 1, "Unmeasured warmup runs per binary per benchmark")
	fs.IntVar(&cfg.jobs, "jobs", 0, "Value for --jobs (0 = CLI default)")
	fs.BoolVar(&cfg.strictPin, "strict-pin", false, "Fail if a cached repo HEAD does not match its manifest pin")
	fs.BoolVar(&cfg.allowParityDiff, "allow-parity-diff", false, "Warn instead of failing when finding parity differs between base and working tree")
	fs.StringVar(&cfg.outDir, "out", "", "Optional directory to preserve raw base.txt and head.txt benchmark files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if cfg.count < 1 {
		return fmt.Errorf("count must be >= 1 (got %d)", cfg.count)
	}
	if cfg.warmup < 0 {
		return fmt.Errorf("warmup must be >= 0 (got %d)", cfg.warmup)
	}
	if cfg.engine != "re2" && cfg.engine != "stdlib" {
		return fmt.Errorf("unknown engine %q (expected re2 or stdlib)", cfg.engine)
	}

	benchstatBin, err := findBenchstat()
	if err != nil {
		return err
	}
	all, err := loadManifest()
	if err != nil {
		return err
	}
	selected, err := selectRepos(all, cfg.tier, cfg.reposCSV)
	if err != nil {
		return err
	}
	modes, err := parseModes(cfg.modesCSV)
	if err != nil {
		return err
	}
	cacheDir, err := resolveCacheDir(cfg.cacheDir)
	if err != nil {
		return err
	}
	repoPaths, err := verifyPreparedRepos(cacheDir, selected, cfg.tier, cfg.strictPin)
	if err != nil {
		return err
	}

	repoRoot, err := gitTopLevel(".")
	if err != nil {
		return err
	}
	baseSHA, err := gitRevParse(repoRoot, cfg.baseRef+"^{commit}")
	if err != nil {
		return fmt.Errorf("resolve BASE ref %q: %w", cfg.baseRef, err)
	}
	baseShort := shortSHA(baseSHA)

	tmpDir, err := os.MkdirTemp("", "betterleaks-benchreal-compare-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	baseSrcDir := filepath.Join(tmpDir, "base-src")
	if err := os.MkdirAll(baseSrcDir, 0o755); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Exporting baseline snapshot for %s (%s)...\n", cfg.baseRef, baseShort)
	if err := exportGitSnapshot(repoRoot, baseSHA, baseSrcDir); err != nil {
		return err
	}

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	baseBin := filepath.Join(tmpDir, "betterleaks-base"+ext)
	headBin := filepath.Join(tmpDir, "betterleaks-head"+ext)
	fmt.Fprintf(os.Stderr, "Building baseline and working-tree binaries...\n")
	if err := buildBinary(baseSrcDir, baseBin); err != nil {
		return fmt.Errorf("build base (%s): %w", baseShort, err)
	}
	if err := buildBinary(repoRoot, headBin); err != nil {
		return fmt.Errorf("build working tree: %w", err)
	}

	outDir := filepath.Join(tmpDir, "out")
	if cfg.outDir != "" {
		outDir = cfg.outDir
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	baseOutPath := filepath.Join(outDir, "base.txt")
	headOutPath := filepath.Join(outDir, "head.txt")
	var baseBuf, headBuf bytes.Buffer
	writeBenchHeader(&baseBuf, cfg.engine)
	writeBenchHeader(&headBuf, cfg.engine)

	procs := runtime.GOMAXPROCS(0)
	for _, spec := range selected {
		targetDir := repoPaths[spec.Name]
		for _, mode := range modes {
			label := spec.Name + "/" + mode
			benchName := fmt.Sprintf("BenchmarkReal/%s/%s/%s-%d", spec.Tier, spec.Name, mode, procs)

			var refBase *sampleMetrics
			parityMatched := true
			for w := range cfg.warmup {
				fmt.Fprintf(os.Stderr, "  [warmup %d/%d] %s\n", w+1, cfg.warmup, label)
				bm, err := runCLISample(baseBin, mode, targetDir, cfg.engine, cfg.jobs, tmpDir)
				if err != nil {
					return fmt.Errorf("base %s: %w", label, err)
				}
				hm, err := runCLISample(headBin, mode, targetDir, cfg.engine, cfg.jobs, tmpDir)
				if err != nil {
					return fmt.Errorf("head %s: %w", label, err)
				}
				if refBase == nil {
					refBase = &bm
				}
				matched, err := checkParity(label, bm, hm, cfg.allowParityDiff)
				if err != nil {
					return err
				}
				parityMatched = parityMatched && matched
			}

			for round := 1; round <= cfg.count; round++ {
				fmt.Fprintf(os.Stderr, "  [round %d/%d]  %s\n", round, cfg.count, label)
				var bm, hm sampleMetrics
				if round%2 == 1 {
					bm, err = runCLISample(baseBin, mode, targetDir, cfg.engine, cfg.jobs, tmpDir)
					if err != nil {
						return fmt.Errorf("base %s: %w", label, err)
					}
					hm, err = runCLISample(headBin, mode, targetDir, cfg.engine, cfg.jobs, tmpDir)
					if err != nil {
						return fmt.Errorf("head %s: %w", label, err)
					}
				} else {
					hm, err = runCLISample(headBin, mode, targetDir, cfg.engine, cfg.jobs, tmpDir)
					if err != nil {
						return fmt.Errorf("head %s: %w", label, err)
					}
					bm, err = runCLISample(baseBin, mode, targetDir, cfg.engine, cfg.jobs, tmpDir)
					if err != nil {
						return fmt.Errorf("base %s: %w", label, err)
					}
				}
				if refBase == nil {
					refBase = &bm
				}
				matched, err := checkParity(label, bm, hm, cfg.allowParityDiff)
				if err != nil {
					return err
				}
				parityMatched = parityMatched && matched
				if _, err := checkParity(label+" (base stability)", *refBase, bm, cfg.allowParityDiff); err != nil {
					return err
				}
				writeBenchSample(&baseBuf, benchName, bm)
				writeBenchSample(&headBuf, benchName, hm)
			}
			if parityMatched {
				fmt.Fprintf(os.Stderr, "  [parity ok]   %s: %d findings (digest %s)\n", label, refBase.numFindings, refBase.parityDigest[:12])
			} else {
				fmt.Fprintf(os.Stderr, "  [parity diff] %s: allowed via -allow-parity-diff\n", label)
			}
		}
	}

	if err := os.WriteFile(baseOutPath, baseBuf.Bytes(), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(headOutPath, headBuf.Bytes(), 0o600); err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr)
	cmd := exec.Command(benchstatBin, fmt.Sprintf("%s@%s=%s", cfg.baseRef, baseShort, baseOutPath), "working-tree="+headOutPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("benchstat: %w", err)
	}
	if cfg.outDir != "" {
		fmt.Fprintf(os.Stderr, "Saved raw results to %s and %s\n", baseOutPath, headOutPath)
	}
	return nil
}

// --- refresh-pins ---

func cmdRefreshPins(args []string) error {
	fs := flag.NewFlagSet("refresh-pins", flag.ContinueOnError)
	manifestFlag := fs.String("manifest", "internal/bench/realcorpus/repos.json", "Path to repos.json to update")
	if err := fs.Parse(args); err != nil {
		return err
	}

	raw, err := os.ReadFile(*manifestFlag)
	if err != nil {
		return err
	}
	var repos []repoSpec
	if err := json.Unmarshal(raw, &repos); err != nil {
		return err
	}
	for i := range repos {
		out, err := gitCommandOutput("", "ls-remote", repos[i].URL, "HEAD")
		if err != nil {
			return fmt.Errorf("ls-remote %s: %w", repos[i].Name, err)
		}
		fields := strings.Fields(out)
		if len(fields) == 0 || len(fields[0]) != 40 {
			return fmt.Errorf("unexpected ls-remote output for %s: %q", repos[i].Name, out)
		}
		old := repos[i].Commit
		repos[i].Commit = fields[0]
		fmt.Fprintf(os.Stderr, "  %-12s %s -> %s\n", repos[i].Name, shortSHA(old), shortSHA(repos[i].Commit))
	}
	formatted, err := json.MarshalIndent(repos, "", "  ")
	if err != nil {
		return err
	}
	formatted = append(formatted, '\n')
	return os.WriteFile(*manifestFlag, formatted, 0o644)
}

// --- CLI execution & JSONL report parsing ---

func verifyPreparedRepos(cacheDir string, selected []repoSpec, tier string, strictPin bool) (map[string]string, error) {
	paths := make(map[string]string, len(selected))
	var missing []string
	for _, spec := range selected {
		dir := filepath.Join(cacheDir, spec.Name)
		if !isGitRepo(dir) {
			missing = append(missing, spec.Name)
			continue
		}
		actual, err := gitRevParse(dir, "HEAD")
		if err != nil {
			return nil, fmt.Errorf("inspect %s at %s: %w", spec.Name, dir, err)
		}
		if actual != spec.Commit {
			if strictPin {
				return nil, fmt.Errorf("%s is at %s, want pinned %s (run `make bench-real-prep TIER=%s`)",
					spec.Name, shortSHA(actual), shortSHA(spec.Commit), tier)
			}
			fmt.Fprintf(os.Stderr, "Note: %s is at %s (manifest pin is %s)\n", spec.Name, shortSHA(actual), shortSHA(spec.Commit))
		}
		paths[spec.Name] = dir
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("missing cached benchmark repo(s) in %s: %s\nprepare them with: make bench-real-prep TIER=%s",
			cacheDir, strings.Join(missing, ", "), tier)
	}
	return paths, nil
}

func runCLISample(binPath, mode, targetDir, engine string, jobs int, tmpDir string) (sampleMetrics, error) {
	reportFile, err := os.CreateTemp(tmpDir, "report-*.jsonl")
	if err != nil {
		return sampleMetrics{}, err
	}
	reportPath := reportFile.Name()
	_ = reportFile.Close()
	defer os.Remove(reportPath)

	args := []string{
		"--regex-engine=" + engine,
		"--log-level=error",
		"--no-color",
		mode,
		"--silent",
		"--exit-code=0",
		"--validate=false",
		"--analyze=false",
		"--redact",
		"--jsonl",
		"--output=" + reportPath,
	}
	if jobs > 0 {
		args = append(args, fmt.Sprintf("--jobs=%d", jobs))
	}
	args = append(args, targetDir)

	var stderr bytes.Buffer
	cmd := exec.Command(binPath, args...)
	cmd.Env = sanitizedCLIEnv(os.Environ())
	cmd.Stderr = &stderr

	start := time.Now()
	err = cmd.Run()
	wall := time.Since(start)
	if err != nil {
		return sampleMetrics{}, fmt.Errorf("betterleaks %s failed: %w\n%s", mode, err, strings.TrimSpace(stderr.String()))
	}

	usage := extractProcessUsage(cmd.ProcessState)
	parsed, err := parseJSONLReport(reportPath)
	if err != nil {
		return sampleMetrics{}, err
	}
	if parsed.state != "complete" {
		return sampleMetrics{}, fmt.Errorf("scan ended in state %q (expected complete)", parsed.state)
	}
	return sampleMetrics{
		wallDuration: wall,
		userDuration: usage.userTime,
		peakRSSBytes: usage.peakRSSBytes,
		bytesScanned: parsed.bytesScanned,
		numFindings:  parsed.numFindings,
		parityDigest: parsed.parityDigest,
		ruleCounts:   parsed.ruleCounts,
	}, nil
}

// sanitizedCLIEnv strips developer scan/config/git environment overrides so
// real-world benchmarks always measure Betterleaks' embedded default config
// without inherited validation, analysis, ignore files, or alternate Git dirs.
func sanitizedCLIEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "BETTERLEAKS_") {
			continue
		}
		switch upper {
		case "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES":
			continue
		}
		out = append(out, entry)
	}
	return out
}

type parsedReport struct {
	state        string
	bytesScanned uint64
	numFindings  int
	parityDigest string
	ruleCounts   map[string]int
}

type jsonlEnvelope struct {
	Finding *jsonlFinding `json:"finding"`
	Scan    *jsonlScan    `json:"scan"`
}

type jsonlScan struct {
	State        string `json:"state"`
	BytesScanned uint64 `json:"bytes_scanned"`
	NumFindings  int    `json:"num_findings"`
}

type jsonlFinding struct {
	RuleID        string              `json:"rule_id"`
	Match         jsonlMatch          `json:"match"`
	Location      jsonlLocation       `json:"location"`
	Attributes    map[string]string   `json:"attributes"`
	DecodeDepth   int                 `json:"decode_depth"`
	ComponentSets []jsonlComponentSet `json:"component_sets"`
}

type jsonlComponentSet struct {
	Components []jsonlComponentFinding `json:"components"`
}

type jsonlComponentFinding struct {
	RuleID      string        `json:"rule_id"`
	Optional    bool          `json:"optional"`
	Match       jsonlMatch    `json:"match"`
	Location    jsonlLocation `json:"location"`
	DecodeDepth int           `json:"decode_depth"`
}

type jsonlMatch struct {
	Fingerprint string `json:"fingerprint"`
}

type jsonlLocation struct {
	Path        string `json:"path"`
	StartLine   int    `json:"start_line"`
	EndLine     int    `json:"end_line"`
	StartColumn int    `json:"start_column"`
	EndColumn   int    `json:"end_column"`
}

func canonicalComponentSets(sets []jsonlComponentSet) string {
	if len(sets) == 0 {
		return ""
	}
	encodedSets := make([]string, len(sets))
	for i, set := range sets {
		comps := make([]string, len(set.Components))
		for j, c := range set.Components {
			comps[j] = fmt.Sprintf("%s\x1f%t\x1f%s\x1f%d:%d:%d:%d\x1f%s\x1f%d",
				c.RuleID,
				c.Optional,
				c.Location.Path,
				c.Location.StartLine, c.Location.EndLine, c.Location.StartColumn, c.Location.EndColumn,
				c.Match.Fingerprint,
				c.DecodeDepth,
			)
		}
		sort.Strings(comps)
		encodedSets[i] = strings.Join(comps, "\x1e")
	}
	sort.Strings(encodedSets)
	return strings.Join(encodedSets, "\x1d")
}

func parseJSONLReport(path string) (parsedReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return parsedReport{}, err
	}
	defer f.Close()

	dec := json.NewDecoder(bufio.NewReaderSize(f, 256*1024))
	var (
		scanMeta   *jsonlScan
		tuples     []string
		ruleCounts = make(map[string]int)
	)
	for {
		var env jsonlEnvelope
		err := dec.Decode(&env)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return parsedReport{}, fmt.Errorf("decode JSONL report: %w", err)
		}
		if env.Finding != nil {
			fi := env.Finding
			ruleCounts[fi.RuleID]++
			tuples = append(tuples, fmt.Sprintf("%s\x00%s\x00%d:%d:%d:%d\x00%s\x00%s\x00%s\x00%d\x00%s",
				fi.RuleID,
				fi.Location.Path,
				fi.Location.StartLine, fi.Location.EndLine, fi.Location.StartColumn, fi.Location.EndColumn,
				fi.Match.Fingerprint,
				fi.Attributes["git.sha"],
				fi.Attributes["resource"],
				fi.DecodeDepth,
				canonicalComponentSets(fi.ComponentSets),
			))
		}
		if env.Scan != nil {
			scanMeta = env.Scan
		}
	}
	if scanMeta == nil {
		return parsedReport{}, errors.New("JSONL report missing final scan summary record")
	}
	if len(tuples) != scanMeta.NumFindings {
		return parsedReport{}, fmt.Errorf("JSONL finding count %d does not match scan.num_findings %d", len(tuples), scanMeta.NumFindings)
	}

	sort.Strings(tuples)
	h := sha256.New()
	for _, t := range tuples {
		_, _ = io.WriteString(h, t)
		_, _ = io.WriteString(h, "\n")
	}

	return parsedReport{
		state:        scanMeta.State,
		bytesScanned: scanMeta.BytesScanned,
		numFindings:  scanMeta.NumFindings,
		parityDigest: hex.EncodeToString(h.Sum(nil)),
		ruleCounts:   ruleCounts,
	}, nil
}

func checkParity(label string, base, head sampleMetrics, allowDiff bool) (bool, error) {
	if base.numFindings == head.numFindings && base.parityDigest == head.parityDigest {
		return true, nil
	}
	diff := formatRuleDiff(base.ruleCounts, head.ruleCounts)
	msg := fmt.Sprintf("finding parity mismatch on %s: base=%d (%s) vs head=%d (%s)%s",
		label, base.numFindings, shortSHA(base.parityDigest), head.numFindings, shortSHA(head.parityDigest), diff)
	if allowDiff {
		fmt.Fprintf(os.Stderr, "WARNING: %s\n", msg)
		return false, nil
	}
	return false, errors.New(msg)
}

func formatRuleDiff(base, head map[string]int) string {
	keys := make([]string, 0, len(base)+len(head))
	seen := make(map[string]bool)
	for k := range base {
		seen[k] = true
		keys = append(keys, k)
	}
	for k := range head {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	var parts []string
	for _, k := range keys {
		if base[k] != head[k] {
			parts = append(parts, fmt.Sprintf("%s:%d->%d", k, base[k], head[k]))
		}
	}
	if len(parts) == 0 {
		return " (same per-rule counts; coordinates or fingerprints differ)"
	}
	return " [rules: " + strings.Join(parts, ", ") + "]"
}

func writeBenchHeader(w io.Writer, engine string) {
	fmt.Fprintf(w, "goos: %s\n", runtime.GOOS)
	fmt.Fprintf(w, "goarch: %s\n", runtime.GOARCH)
	fmt.Fprintln(w, "pkg: github.com/betterleaks/betterleaks/v2/internal/bench/real")
	fmt.Fprintf(w, "engine: %s\n", engine)
}

func writeBenchSample(w io.Writer, name string, m sampleMetrics) {
	secs := m.wallDuration.Seconds()
	var mbPerSec float64
	if secs > 0 && m.bytesScanned > 0 {
		mbPerSec = float64(m.bytesScanned) / 1e6 / secs
	}
	fmt.Fprintf(w, "%-42s\t1\t%d ns/op", name, m.wallDuration.Nanoseconds())
	if mbPerSec > 0 {
		fmt.Fprintf(w, "\t%.2f MB/s", mbPerSec)
	}
	if m.peakRSSBytes > 0 {
		fmt.Fprintf(w, "\t%d peak-rss-B", m.peakRSSBytes)
	}
	if m.userDuration > 0 {
		fmt.Fprintf(w, "\t%d user-ns/op", m.userDuration.Nanoseconds())
	}
	fmt.Fprintln(w)
}

// --- Build & Git helpers ---

func buildBinary(srcDir, outPath string) error {
	cmd := exec.Command("go", "build", "-buildvcs=false", "-o", outPath, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build in %s: %w\n%s", srcDir, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func exportGitSnapshot(repoRoot, sha, destDir string) error {
	archive := exec.Command("git", "-C", repoRoot, "archive", sha)
	extract := exec.Command("tar", "-x", "-C", destDir)
	pipe, err := archive.StdoutPipe()
	if err != nil {
		return err
	}
	extract.Stdin = pipe
	var archiveErr, extractErr bytes.Buffer
	archive.Stderr = &archiveErr
	extract.Stderr = &extractErr
	if err := extract.Start(); err != nil {
		return err
	}
	if err := archive.Start(); err != nil {
		_ = extract.Process.Kill()
		return err
	}
	aErr := archive.Wait()
	eErr := extract.Wait()
	if aErr != nil {
		return fmt.Errorf("git archive %s: %w: %s", sha, aErr, strings.TrimSpace(archiveErr.String()))
	}
	if eErr != nil {
		return fmt.Errorf("tar extract: %w: %s", eErr, strings.TrimSpace(extractErr.String()))
	}
	return nil
}

func findBenchstat() (string, error) {
	if path, err := exec.LookPath("benchstat"); err == nil {
		return path, nil
	}
	out, err := exec.Command("go", "env", "GOPATH").Output()
	if err == nil {
		candidate := filepath.Join(strings.TrimSpace(string(out)), "bin", "benchstat")
		if runtime.GOOS == "windows" {
			candidate += ".exe"
		}
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return "", errors.New("benchstat not found on PATH or in $(go env GOPATH)/bin; install with: go install golang.org/x/perf/cmd/benchstat@latest")
}

func isGitRepo(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, ".git"))
	return err == nil
}

func gitTopLevel(dir string) (string, error) {
	return gitCommandOutput(dir, "rev-parse", "--show-toplevel")
}

func gitRevParse(dir, rev string) (string, error) {
	return gitCommandOutput(dir, "rev-parse", "--verify", rev)
}

func gitHasCommit(dir, sha string) bool {
	return runCommandQuiet(dir, "git", "cat-file", "-e", sha+"^{commit}") == nil
}

func gitCommandOutput(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func runCommandQuiet(dir, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runCommandStream(stderr io.Writer, dir, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Stdout = stderr
	cmd.Stderr = stderr
	return cmd.Run()
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}
