package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/bits"
	"regexp/syntax"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/fingerprint"
	"github.com/betterleaks/betterleaks/v2/internal/ahocorasick"
	"github.com/betterleaks/betterleaks/v2/internal/chunkpool"
	"github.com/betterleaks/betterleaks/v2/internal/codec"
	"github.com/betterleaks/betterleaks/v2/internal/confidence"
	"github.com/betterleaks/betterleaks/v2/internal/contextwindow"
	"github.com/betterleaks/betterleaks/v2/internal/exprruntime"
	"github.com/betterleaks/betterleaks/v2/internal/limits"
	"github.com/betterleaks/betterleaks/v2/internal/logging"
	"github.com/betterleaks/betterleaks/v2/internal/ownedsource"
	"github.com/betterleaks/betterleaks/v2/internal/regexspan"
	"github.com/betterleaks/betterleaks/v2/internal/ruletiming"
	"github.com/betterleaks/betterleaks/v2/internal/tokenizer"
	blregexp "github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/sources"
)

var errStopScan = errors.New("scanner: stop scan")

const (
	levelTrace = slog.LevelDebug - 4

	// maxComponentSets caps the Cartesian product of component-finding combinations
	// to prevent excessive memory use with large multi-part rules.
	maxComponentSets = limits.ComponentSets
)

func logTrace(logger *slog.Logger, msg string, args ...any) {
	logger.Log(context.Background(), levelTrace, msg, args...)
}

const maxRetainedLineOffsets = 2048

type ruleCandidates struct {
	// Indexes match rulesBySpecificity, preserving rule order without building
	// a map and sorted slice for every fragment and decode pass.
	marked      []uint64
	windows     []regexspan.Windows
	usedWindows []int
	lineOffsets []int
}

func (c *ruleCandidates) mark(index int) {
	c.marked[index/64] |= 1 << uint(index%64)
}

// Yield in specificity order, visiting only set bits in each word.
func (c *ruleCandidates) indexes(yield func(int) bool) {
	for i, word := range c.marked {
		for word != 0 {
			if !yield(i*64 + bits.TrailingZeros64(word)) {
				return
			}
			word &= word - 1
		}
	}
}

func (c *ruleCandidates) addWindow(index int, raw string, start, end int, plan *regexspan.Plan) {
	w := &c.windows[index]
	if len(w.Spans) == 0 {
		c.usedWindows = append(c.usedWindows, index)
	}
	w.Add(raw, start, end, plan)
}

func (c *ruleCandidates) reset() {
	clear(c.marked)
	for _, i := range c.usedWindows {
		c.windows[i].Reset()
	}
	c.usedWindows = c.usedWindows[:0]
	if cap(c.lineOffsets) > maxRetainedLineOffsets {
		c.lineOffsets = nil
	}
}

// fastSem is a counting semaphore with a lock-free atomic fast path.
type fastSem struct {
	avail   atomic.Int64
	waiters atomic.Int64
	mu      sync.Mutex
	waitCh  chan struct{}
}

func newFastSem(n int) *fastSem {
	s := new(fastSem)
	s.avail.Store(int64(n))
	return s
}

func (s *fastSem) tryAcquire() bool {
	for {
		cur := s.avail.Load()
		if cur <= 0 {
			return false
		}
		if s.avail.CompareAndSwap(cur, cur-1) {
			return true
		}
	}
}

func (s *fastSem) Acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.tryAcquire() {
		return nil
	}
	s.waiters.Add(1)
	defer s.waiters.Add(-1)
	for {
		s.mu.Lock()
		if err := ctx.Err(); err != nil {
			s.mu.Unlock()
			return err
		}
		if s.tryAcquire() {
			s.mu.Unlock()
			return nil
		}
		ch := s.waitCh
		if ch == nil {
			ch = make(chan struct{})
			s.waitCh = ch
		}
		s.mu.Unlock()
		select {
		case <-ch:
			if s.tryAcquire() {
				return nil
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s *fastSem) Release() {
	s.avail.Add(1)
	if s.waiters.Load() > 0 {
		s.mu.Lock()
		if s.waitCh != nil {
			close(s.waitCh)
			s.waitCh = nil
		}
		s.mu.Unlock()
	}
}

// Scanner is an immutable rule engine with thread-safe lazy regex compilation. A
// Scanner may be reused concurrently with independent sources. Each scan
// owns its execution state and shares the Scanner's detection worker limit.
// A Scanner must be constructed with New; its zero value is not usable.
type Scanner struct {
	ignoredFingerprints map[fingerprint.Hash]struct{}
	fingerprintKey      []byte
	maxSpanMatches      int
	maxDecodeDepth      int
	matchContext        contextwindow.Spec
	minimumConfidence   string
	allowSignatures     []string
	redact              uint
	redactMetadata      bool
	workers             int
	workerSlots         *fastSem
	logger              *slog.Logger

	keywordMatcher *ahocorasick.Matcher

	tokenCounter     *tokenizer.Counter
	tokenCounterOnce sync.Once

	exprRuntime *exprruntime.LocalRuntime

	globalFilter exprruntime.Program

	// rulesBySpecificity contains an immutable snapshot of every configured rule in descending
	// specificity order. Its positions are the shared index space used by the
	// candidate slices below, so it must not change after scanner construction.
	rulesBySpecificity []compiledRule
	ruleIndexByID      map[string]int

	// keywordRuleIndexes maps each Aho-Corasick pattern ID to the positions in
	// rulesBySpecificity of rules that use that keyword. Precomputing this avoids
	// keyword strings and map lookups while scanning each fragment.
	keywordRuleIndexes [][]int
	// anchorRuleIndexes locates windows without making a rule eligible.
	anchorRuleIndexes [][]int

	// noKeywordIndexes contains positions in rulesBySpecificity for rules without
	// keywords. These rules are candidates on every scan and decode pass.
	noKeywordIndexes []int

	// candidatePool reuses bitmaps across scanner workers and repeated scans. A
	// set bit means the rule at the same rulesBySpecificity position should run.
	// Bitmaps must be cleared before they are returned.
	candidatePool sync.Pool
}

// New creates a Scanner from cfg and compiles all finding filters, returning an
// error for invalid expressions. Rule regexes compile lazily unless
// [WithPrecompile] is supplied. Sources own prefilter evaluation; cfg.PrefilterExpr
// is not used by the Scanner.
func New(cfg *config.Config, options ...Option) (*Scanner, error) {
	if cfg == nil {
		return nil, errors.New("config is required to create scanner")
	}
	settings := scannerOptions{allowSignatures: []string{"betterleaks:allow", "gitleaks:allow"}}
	for _, option := range options {
		if option.apply == nil {
			return nil, errors.New("scanner option is invalid")
		}
		if err := option.apply(&settings); err != nil {
			return nil, err
		}
	}
	for _, hash := range settings.ignoredFingerprints {
		if hash.IsHMAC() && len(settings.fingerprintKey) == 0 {
			return nil, errors.New("HMAC ignore fingerprints require a fingerprint key")
		}
		if !hash.IsHMAC() && len(settings.fingerprintKey) > 0 {
			return nil, errors.New("SHA-256 ignore fingerprints cannot be used with a fingerprint key; regenerate them using the key")
		}
	}
	settings.workers = limits.DetectionWorkers(settings.workers)
	rulesBySpecificity, ruleIndexByID, snapshotErr := snapshotRules(cfg, settings.regexEngine)
	if snapshotErr != nil {
		return nil, fmt.Errorf("invalid config: %w", snapshotErr)
	}

	exprRuntime := exprruntime.NewLocal(settings.regexEngine)

	keywordToRuleIndexes := make(map[string][]int)
	anchorToRuleIndexes := make(map[string][]int)
	noKeywordIndexes := make([]int, 0)
	for ruleIndex, rule := range rulesBySpecificity {
		// Component-only rules never run via top-level keyword/no-keyword
		// dispatch; processComponents invokes them directly by ruleIndex.
		if rule.rule.SkipReport {
			continue
		}
		if len(rule.rule.Keywords) == 0 {
			noKeywordIndexes = append(noKeywordIndexes, ruleIndex)
			continue
		}
		for _, anchor := range rule.searchAnchors {
			anchor = strings.ToLower(anchor)
			indexes := anchorToRuleIndexes[anchor]
			if len(indexes) == 0 || indexes[len(indexes)-1] != ruleIndex {
				anchorToRuleIndexes[anchor] = append(indexes, ruleIndex)
			}
			if _, ok := keywordToRuleIndexes[anchor]; !ok {
				keywordToRuleIndexes[anchor] = nil
			}
		}
		for _, keyword := range rule.rule.Keywords {
			keyword = strings.ToLower(keyword)
			indexes := keywordToRuleIndexes[keyword]
			// A rule may repeat a keyword with different casing. Dispatch it once.
			if len(indexes) == 0 || indexes[len(indexes)-1] != ruleIndex {
				keywordToRuleIndexes[keyword] = append(indexes, ruleIndex)
			}
		}
	}
	keywords := make([]string, 0, len(keywordToRuleIndexes))
	for keyword := range keywordToRuleIndexes {
		keywords = append(keywords, keyword)
	}
	sort.Strings(keywords)
	keywordRuleIndexes := make([][]int, len(keywords))
	anchorRuleIndexes := make([][]int, len(keywords))
	patternIDForWord := make(map[string]int, len(keywords))
	for patternID, keyword := range keywords {
		keywordRuleIndexes[patternID] = keywordToRuleIndexes[keyword]
		anchorRuleIndexes[patternID] = anchorToRuleIndexes[keyword]
		patternIDForWord[keyword] = patternID
	}
	for i := range rulesBySpecificity {
		rule := &rulesBySpecificity[i]
		if cg, ok := rule.guard.(*contextGuard); ok {
			cg.bindPatterns(patternIDForWord)
		}
		if rule.anchorGuard != nil {
			rule.anchorGuard.bindPatterns(patternIDForWord)
		}
	}
	s := &Scanner{
		maxDecodeDepth:     settings.maxDecodeDepth,
		maxSpanMatches:     settings.maxSpanMatches,
		fingerprintKey:     settings.fingerprintKey,
		matchContext:       settings.matchContext,
		minimumConfidence:  settings.minimumConfidence,
		allowSignatures:    settings.allowSignatures,
		redact:             settings.redact,
		redactMetadata:     settings.redactMetadata,
		workers:            settings.workers,
		workerSlots:        newFastSem(settings.workers),
		logger:             logging.OrDiscard(settings.logger),
		keywordMatcher:     ahocorasick.Compile(keywords, true),
		exprRuntime:        exprRuntime,
		rulesBySpecificity: rulesBySpecificity,
		ruleIndexByID:      ruleIndexByID,
		keywordRuleIndexes: keywordRuleIndexes,
		anchorRuleIndexes:  anchorRuleIndexes,
		noKeywordIndexes:   noKeywordIndexes,
	}
	if len(settings.ignoredFingerprints) > 0 {
		s.ignoredFingerprints = make(map[fingerprint.Hash]struct{}, len(settings.ignoredFingerprints))
		for _, hash := range settings.ignoredFingerprints {
			s.ignoredFingerprints[hash] = struct{}{}
		}
	}
	s.candidatePool.New = func() any {
		return &ruleCandidates{
			marked:  make([]uint64, (len(s.rulesBySpecificity)+63)/64),
			windows: make([]regexspan.Windows, len(s.rulesBySpecificity)),
		}
	}
	exprRuntime.SetTokenCounterProvider(s.tokenCounterInstance)
	if err := s.compileFilters(cfg.FilterExpr); err != nil {
		return nil, err
	}

	if settings.precompile {
		if err := s.compileRegexes(); err != nil {
			return nil, err
		}
	}

	return s, nil
}

func (s *Scanner) compileRegexes() error {
	for i := range s.rulesBySpecificity {
		rule := &s.rulesBySpecificity[i]
		if rule.regex != nil {
			if err := rule.regex.Compile(); err != nil {
				return fmt.Errorf("compile rule %q regex: %w", rule.rule.ID, err)
			}
		}
		if rule.path != nil {
			if err := rule.path.Compile(); err != nil {
				return fmt.Errorf("compile rule %q path regex: %w", rule.rule.ID, err)
			}
		}
	}
	return nil
}

func (s *Scanner) tokenCounterInstance() *tokenizer.Counter {
	s.tokenCounterOnce.Do(func() {
		counter, err := tokenizer.Default()
		if err != nil {
			s.logger.Warn("could not initialize cl100k_base tokenizer", "error", err)
			return
		}
		s.tokenCounter = counter
	})
	return s.tokenCounter
}

// ScanSummary describes the work completed by one scan.
type ScanSummary struct {
	// BytesInspected counts fragment bytes after source and path exclusions.
	BytesInspected uint64
	// Findings is the number of findings that passed local detection filters.
	Findings int
	// Metadata holds optional source-reported summary information for this scan.
	Metadata map[string]any
}

// Handler consumes one finding. Scan invokes handlers synchronously and never
// concurrently. Returning an error stops the scan. Handlers may start another
// scan with an independent source.
type Handler func(report.Finding) error

// Scan scans the source, passes each finding to handler, and returns a
// per-call summary. Recoverable source errors are joined. Returning an error
// from handler stops the scan. A nil handler discards findings. Finding order
// is not guaranteed. Concurrent calls are safe with independent sources.
// Detection regex compilation failures stop the scan and are returned as errors.
// A nil or zero-value Scanner returns an error.
func (s *Scanner) Scan(ctx context.Context, source sources.Source, handler Handler) (ScanSummary, error) {
	if s == nil || s.workerSlots == nil {
		return ScanSummary{}, errors.New("scanner must be constructed with New")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var scanErr error
	summary := s.run(ctx, source, func(result scanResult) bool {
		if result.err != nil {
			scanErr = errors.Join(scanErr, result.err)
			return true
		}
		if handler != nil {
			if err := handler(result.finding); err != nil {
				scanErr = errors.Join(scanErr, fmt.Errorf("handle finding: %w", err))
				return false
			}
		}
		return true
	})
	if err := ctx.Err(); err != nil && !errors.Is(scanErr, err) {
		scanErr = errors.Join(scanErr, err)
	}
	return summary, scanErr
}

type scanResult struct {
	finding report.Finding
	err     error
}

type scanState struct {
	components  componentCache
	bytes       atomic.Uint64
	summary     ScanSummary
	ruleTimings *ruletiming.Collector
}

type fragmentResult struct {
	findings []report.Finding
	err      error
	// Detection failures stop the scan; yielded source errors can be accumulated.
	fatal bool
}

//nolint:nonamedreturns // Deferred cleanup joins workers before collecting the final byte count.
func (s *Scanner) run(ctx context.Context, source sources.Source, yield func(scanResult) bool) (summary ScanSummary) {
	state := scanState{}
	if source == nil {
		_ = yield(scanResult{err: errors.New("scanner: nil source")})
		return state.summary
	}
	if ctx == nil {
		ctx = context.Background()
	}
	state.ruleTimings = ruletiming.FromContext(ctx)

	runCtx, cancel := context.WithCancel(ctx)
	runCtx, collectMeta := sources.WithMetadata(runCtx)
	resultsCh := make(chan fragmentResult, s.workers)
	// Reserve output capacity before acquiring a worker slot. Every worker can
	// then publish its entire fragment without blocking on a handler, including
	// handlers that start another scan on this Scanner. The reservations also
	// bound queued and in-flight fragments when a consumer is slow.
	resultSlots := newFastSem(s.workers)
	defer func() {
		cancel()
		for range resultsCh {
			resultSlots.Release()
		}
		state.summary.BytesInspected = state.bytes.Load()
		state.summary.Metadata = collectMeta()
		summary = state.summary
	}()

	reserveResult := func() error {
		if err := resultSlots.Acquire(runCtx); err != nil {
			return errStopScan
		}
		return nil
	}
	emitError := func(err error) error {
		if reserveErr := reserveResult(); reserveErr != nil {
			return reserveErr
		}
		resultsCh <- fragmentResult{err: err}
		return nil
	}
	type detectionJob struct {
		fragment sources.Fragment
		ownedBuf *[]byte
	}
	const inlineFragmentThreshold = 8192

	go func() {
		defer close(resultsCh)

		var (
			workers           sync.WaitGroup
			spawnMu           sync.Mutex
			workersSpawned    atomic.Int32
			idleWorkers       atomic.Int32
			activeDispatchers atomic.Int32
			multiProducer     atomic.Bool
		)
		jobsCh := make(chan detectionJob, s.workers)
		// Bound simultaneously queued large pooled buffers to avoid retaining
		// 4*GOMAXPROCS x 125 KB buffers in flight on fast sequential reads.
		ownedSlots := newFastSem(min(s.workers, max(2*runtime.GOMAXPROCS(0), 2)))

		runJob := func(job detectionJob, candidates *ruleCandidates) {
			state.bytes.Add(uint64(len(job.fragment.Raw)))
			findings, err := s.detectWithScratch(runCtx, job.fragment, state.ruleTimings, nil, candidates, &candidates.lineOffsets, &state.components)
			if job.ownedBuf != nil {
				chunkpool.Put(job.ownedBuf)
				ownedSlots.Release()
			}
			if cap(candidates.lineOffsets) > maxRetainedLineOffsets {
				candidates.lineOffsets = nil
			}
			s.workerSlots.Release()
			if len(findings) == 0 && err == nil {
				// An empty fragment result needs no handler or consumer wakeup.
				resultSlots.Release()
				return
			}
			resultsCh <- fragmentResult{findings: findings, err: err, fatal: err != nil}
		}

		spawnWorker := func() {
			workers.Go(func() {
				candidates := s.candidatePool.Get().(*ruleCandidates)
				defer func() {
					candidates.reset()
					s.candidatePool.Put(candidates)
				}()
				for {
					idleWorkers.Add(1)
					job, ok := <-jobsCh
					idleWorkers.Add(-1)
					if !ok {
						return
					}
					runJob(job, candidates)
				}
			})
		}

		dispatch := func(fragment sources.Fragment, ownedBuf *[]byte, fragmentErr error) error {
			if activeDispatchers.Add(1) >= 2 {
				multiProducer.Store(true)
			}
			defer activeDispatchers.Add(-1)

			if fragmentErr != nil {
				chunkpool.Put(ownedBuf)
				if isPipelineStop(fragmentErr) {
					return errStopScan
				}
				return emitError(fragmentErr)
			}
			if len(fragment.Raw) == 0 && fragment.Attr(sources.AttrPath) == "" {
				chunkpool.Put(ownedBuf)
				return nil
			}
			if ownedBuf != nil {
				if err := ownedSlots.Acquire(runCtx); err != nil {
					chunkpool.Put(ownedBuf)
					return errStopScan
				}
			}
			if err := reserveResult(); err != nil {
				if ownedBuf != nil {
					chunkpool.Put(ownedBuf)
					ownedSlots.Release()
				}
				return err
			}
			// Acquire before dispatching so concurrent scans share the global
			// worker cap without creating idle pools for tiny scans.
			if err := s.workerSlots.Acquire(runCtx); err != nil {
				resultSlots.Release()
				if ownedBuf != nil {
					chunkpool.Put(ownedBuf)
					ownedSlots.Release()
				}
				return err
			}
			// Concurrent sources (such as git commit workers or filesystem
			// readers) already saturate cores; run small unowned fragments
			// inline to avoid channel and scheduler contention on millions of
			// tiny diff hunks and small files.
			if ownedBuf == nil && len(fragment.Raw) <= inlineFragmentThreshold && multiProducer.Load() {
				candidates := s.candidatePool.Get().(*ruleCandidates)
				state.bytes.Add(uint64(len(fragment.Raw)))
				findings, err := s.detectWithScratch(runCtx, fragment, state.ruleTimings, nil, candidates, &candidates.lineOffsets, &state.components)
				candidates.reset()
				s.candidatePool.Put(candidates)
				s.workerSlots.Release()
				if len(findings) == 0 && err == nil {
					resultSlots.Release()
					return nil
				}
				resultsCh <- fragmentResult{findings: findings, err: err, fatal: err != nil}
				return nil
			}
			// jobsCh has capacity s.workers and we hold a resultSlot, so send
			// never blocks. Spawn a persistent worker only when none are idle.
			jobsCh <- detectionJob{fragment: fragment, ownedBuf: ownedBuf}
			if int(workersSpawned.Load()) < s.workers {
				if idle := int(idleWorkers.Load()); idle == 0 || len(jobsCh) > idle {
					spawnMu.Lock()
					if int(workersSpawned.Load()) < s.workers {
						workersSpawned.Add(1)
						spawnWorker()
					}
					spawnMu.Unlock()
				}
			}
			return nil
		}

		// Exact-type opt-in: only built-in concrete sources registered with
		// ownedsource transfer pooled buffers directly to Scanner.run.
		// External sources and decorators (including struct-embedding
		// decorators) always fall through to source.Fragments.
		var sourceErr error
		if runOwned := ownedsource.Lookup(source); runOwned != nil {
			sourceErr = runOwned(runCtx, source, dispatch)
		} else {
			sourceErr = source.Fragments(runCtx, func(fragment sources.Fragment, fragmentErr error) error {
				return dispatch(fragment, nil, fragmentErr)
			})
		}
		close(jobsCh)
		workers.Wait()

		if sourceErr != nil && !isPipelineStop(sourceErr) {
			_ = emitError(sourceErr)
		}
	}()

	for result := range resultsCh {
		resultSlots.Release()
		if !result.fatal && isPipelineStop(result.err) {
			continue
		}
		for _, finding := range result.findings {
			if runCtx.Err() != nil {
				return state.summary
			}
			state.summary.Findings++
			if !yield(scanResult{finding: finding}) {
				return state.summary
			}
		}
		if result.err != nil {
			if !yield(scanResult{err: result.err}) || result.fatal {
				return state.summary
			}
		}
	}
	return state.summary
}

func isPipelineStop(err error) bool {
	return errors.Is(err, errStopScan) || errors.Is(err, context.Canceled)
}

func rulePathMatchesFragment(rule *compiledRule, fragment sources.Fragment) (bool, error) {
	path := fragment.Attr(sources.AttrPath)
	if path == "" || rule.path == nil || !pathSuffixPossible(path, rule.pathSuffixes) {
		return false, nil
	}
	if err := rule.path.Compile(); err != nil {
		return false, fmt.Errorf("compile rule %q path regex: %w", rule.rule.ID, err)
	}
	return rule.path.MatchString(path), nil
}

func newPathOnlyFinding(r *compiledRule, fragment sources.Fragment) report.Finding {
	path := fragment.Attr(sources.AttrPath)
	finding := report.Finding{
		RuleID:      r.rule.ID,
		RuleHash:    r.hash,
		Description: r.rule.Description,
		Match:       report.Match{Full: "file detected: " + path},
		Tags:        append([]string{}, r.rule.Tags...),
	}
	finding.SetAttributes(fragment.Attributes)
	if r.rule.Confidence != "" {
		finding.Confidence = r.rule.Confidence
	}
	return finding
}

// promoteConfidence moves the value written by setConfidence from the
// mutable expression attributes into Finding's typed field.
func promoteConfidence(finding *report.Finding, findingMap map[string]any, attributes map[string]string) {
	value, ok := attributes[confidence.Attribute]
	if !ok {
		return
	}
	finding.Confidence = value
	delete(attributes, confidence.Attribute)
	findingMap["confidence"] = value
}

// ScanString scans content and returns its findings. It is a convenience for
// callers that do not need source errors or a scan summary.
// Backend compilation failures are logged through the configured logger;
// findings collected before the failure are returned. Use Scan to receive errors.
// If the Scanner is nil or was not constructed with New, it logs a warning
// through slog's default logger and returns no findings.
func (s *Scanner) ScanString(content string) []report.Finding {
	if s == nil || s.workerSlots == nil {
		slog.Warn("scanner must be constructed with New")
		return nil
	}
	return s.detectFragment(context.Background(), sources.Fragment{
		Raw: content,
	})
}

func (s *Scanner) detectFragment(ctx context.Context, fragment sources.Fragment) []report.Finding {
	if err := s.workerSlots.Acquire(ctx); err != nil {
		return nil
	}
	defer s.workerSlots.Release()
	findings, err := s.detect(ctx, fragment, nil, nil)
	if err != nil {
		s.logger.Error("could not scan fragment", "error", err)
	}
	return findings
}

func (s *Scanner) detect(ctx context.Context, fragment sources.Fragment, ruleTimings *ruletiming.Collector, values *spanCollector) ([]report.Finding, error) {
	candidates := s.candidatePool.Get().(*ruleCandidates)
	defer func() {
		candidates.reset()
		s.candidatePool.Put(candidates)
	}()
	return s.detectWithScratch(ctx, fragment, ruleTimings, values, candidates, nil, nil)
}

func (s *Scanner) detectWithScratch(ctx context.Context, fragment sources.Fragment, ruleTimings *ruletiming.Collector, values *spanCollector, candidates *ruleCandidates, lineOffsetsBuf *[]int, cache *componentCache) ([]report.Finding, error) {
	// Ensure default fields are properly set
	fragment.SetDefaults()

	detection := detectionState{values: values, cache: cache}
	if lineOffsetsBuf != nil {
		detection.lineOffsetsBuf = *lineOffsetsBuf
	}

	var findings []report.Finding
	var priorFindings findingIndex

	// setup variables to handle different decoding passes
	currentRaw := fragment.Raw
	var encodedSegments []*codec.EncodedSegment
	var decodeBufs [4]*[]byte
	var extraDecodeBufs []*[]byte
	defer func() {
		for i := range decodeBufs {
			chunkpool.Put(decodeBufs[i])
		}
		for _, b := range extraDecodeBufs {
			chunkpool.Put(b)
		}
	}()
	currentDecodeDepth := 0
	var detectionErr error

ScanLoop:
	for {
		select {
		case <-ctx.Done():
			break ScanLoop
		default:
			// Keywords select rules; guards reject hits no match could use.
			// Keep every eligible location for merging conservative search windows.
			s.keywordMatcher.Visit(currentRaw, func(patternID, start, end int) bool {
				for _, ruleIndex := range s.keywordRuleIndexes[patternID] {
					rule := &s.rulesBySpecificity[ruleIndex]
					if cg, ok := rule.guard.(*contextGuard); ok && rule.searchAnchors == nil {
						if cg.addWindows(patternID, currentRaw, start, end, candidates, ruleIndex, rule.span) {
							candidates.mark(ruleIndex)
						}
						continue
					}
					if rule.guard == nil || rule.guard.possible(currentRaw, start, end) {
						candidates.mark(ruleIndex)
					} else if rule.guard.narrowsWindows() {
						continue
					}
					if rule.span != nil && rule.searchAnchors == nil {
						candidates.addWindow(ruleIndex, currentRaw, start, end, rule.span)
					}
				}
				// Additional anchors locate matches but never admit a rule.
				for _, ruleIndex := range s.anchorRuleIndexes[patternID] {
					rule := &s.rulesBySpecificity[ruleIndex]
					if rule.anchorGuard != nil {
						rule.anchorGuard.addWindows(patternID, currentRaw, start, end, candidates, ruleIndex, rule.span)
					} else {
						candidates.addWindow(ruleIndex, currentRaw, start, end, rule.span)
					}
				}
				return true
			})
			// Always include rules that have no keywords.
			for _, ruleIndex := range s.noKeywordIndexes {
				candidates.mark(ruleIndex)
			}

			lastSpecificity := 0
			firstSpan := 0
			passFindingsStart := len(findings)
			if values != nil {
				// Specificity order starts over for each decoding pass.
				firstSpan = len(values.spans)
				detection.higherSpans = detection.higherSpans[:0]
			}
			mergedCount := firstSpan
		RulesLoop:
			for ruleIndex := range candidates.indexes {
				rule := &s.rulesBySpecificity[ruleIndex]
				select {
				case <-ctx.Done():
					candidates.reset()
					break ScanLoop
				default:
					if values != nil {
						if rule.rule.Specificity < lastSpecificity && len(values.spans) > mergedCount {
							detection.higherSpans = mergeSpans(detection.higherSpans, values.spans[mergedCount:])
							mergedCount = len(values.spans)
						}
						lastSpecificity = rule.rule.Specificity
					}
					// A path-only rule cannot produce a new result after decoding content
					// or for later chunks of the same file. Keep missing attributes eligible
					// so fragments from sources other than File retain their existing behavior.
					if rule.regex == nil && (values != nil || currentDecodeDepth > 0 || fragment.Attr(sources.AttrFSFirstFragment) == "false") {
						continue
					}
					if len(rule.searchAnchors) > 0 && len(candidates.windows[ruleIndex].Spans) == 0 {
						continue
					}
					detection.spans = candidates.windows[ruleIndex].Spans
					ruleFindings, err := s.detectFragmentWithRuleTimed(ruleTimings, fragment, currentRaw, rule, encodedSegments, &priorFindings, &detection)
					if err != nil {
						detectionErr = err
						break RulesLoop
					}
					for _, m := range ruleFindings {
						finding := m.Finding
						if !confidence.Meets(finding.Confidence, s.minimumConfidence) {
							if s.redact > 0 {
								detection.suppressedSecrets = append(detection.suppressedSecrets, finding.CredentialValues()...)
							}
							continue
						}
						// Components are checked during assembly; an ignored primary
						// suppresses every combination that remains.
						hash := s.valueFingerprint(finding.Match.Value)
						if _, ignored := s.ignoredFingerprints[hash]; ignored {
							if s.redact > 0 {
								detection.suppressedSecrets = append(detection.suppressedSecrets, finding.CredentialValues()...)
							}
							continue
						}
						if finding.Match.Value != "" {
							finding.Match.Fingerprint = fingerprint.Format(hash)
						}
						if currentDecodeDepth > 0 && len(rule.components) > 0 {
							if idx := priorFindings.findSamePrimary(finding, passFindingsStart); idx >= 0 {
								findings[idx].ComponentSets = finding.ComponentSets
								findings[idx].ComponentSetsTruncated = finding.ComponentSetsTruncated
								priorFindings.add(idx)
								continue
							}
						}
						findings = append(findings, finding)
						priorFindings.findings = findings
						priorFindings.add(len(findings) - 1)
					}
				}
			}
			// Reset candidates before the next decode pass or fragment.
			candidates.reset()
			if detectionErr != nil {
				break ScanLoop
			}
			if values != nil {
				values.finishPass(firstSpan, currentRaw, encodedSegments)
			}

			// increment the depth by 1 as we start our decoding pass
			currentDecodeDepth++

			// stop the loop if we've hit our max decoding depth
			if currentDecodeDepth > s.maxDecodeDepth {
				break ScanLoop
			}

			// Decode currentRaw for the next pass. Only borrow a pooled 125 KB
			// buffer when encoded segments are found and the decoded output is
			// large enough to justify pooling.
			var decodeBuf *[]byte
			var decodedSlice []byte
			currentRaw, encodedSegments, decodedSlice = codec.DecodeInto(currentRaw, encodedSegments, func(size int) []byte {
				if size >= 8192 && size <= chunkpool.BufferSize+chunkpool.MaxPeekSize {
					decodeBuf = chunkpool.Get()
					return *decodeBuf
				}
				return nil
			})
			if len(encodedSegments) == 0 {
				chunkpool.Put(decodeBuf)
				break ScanLoop
			}
			// Keep decodeBuf alive until detachFindingText runs on exit.
			if decodeBuf != nil {
				*decodeBuf = decodedSlice
				slot := currentDecodeDepth - 1
				if slot < len(decodeBufs) {
					decodeBufs[slot] = decodeBuf
				} else {
					extraDecodeBufs = append(extraDecodeBufs, decodeBuf)
				}
			}
		}
	}
	if lineOffsetsBuf != nil {
		*lineOffsetsBuf = detection.lineOffsetsBuf
	}
	if len(detection.originalComponents) != 0 {
		seen := make(map[SpanValue]bool)
		for _, sv := range values.values {
			seen[sv] = true
		}
		for _, span := range values.spans {
			seen[SpanValue{Span: span}] = true
		}
		for _, sv := range detection.originalComponents {
			if seen[sv] {
				continue
			}
			seen[sv] = true
			if values.withValues {
				values.values = append(values.values, sv)
			} else {
				values.add(sv.Span)
			}
		}
	}
	if values != nil || len(findings) == 0 {
		return nil, detectionErr
	}
	findings = s.filterIndexed(findings, &priorFindings)
	detachFindingText(findings)
	if s.redact > 0 {
		report.RedactSourceText(findings, s.redact, detection.suppressedSecrets...)
		if s.redactMetadata {
			report.RedactSourceMetadata(findings, s.redact, detection.suppressedSecrets...)
		}
	}
	return findings, detectionErr
}

// Copy text after filtering so returned findings don't keep entire source or
// decoded buffers alive. Findings and components covering the same source lines
// share one copy of those lines.
func detachFindingText(findings []report.Finding) {
	lines := make(map[[2]int]string)
	ownMatch := func(match *report.Match, location report.Location) {
		if match.Value == match.Full {
			match.Full = strings.Clone(match.Full)
			match.Value = match.Full
		} else {
			match.Full = strings.Clone(match.Full)
			match.Value = strings.Clone(match.Value)
		}
		for name, value := range match.Captures {
			match.Captures[name] = strings.Clone(value)
		}
		if match.Line != "" {
			key := [2]int{location.StartLine, location.EndLine}
			line, ok := lines[key]
			if !ok {
				line = strings.Clone(match.Line)
				lines[key] = line
			}
			match.Line = line
		}
		match.Context = strings.Clone(match.Context)
	}
	for i := range findings {
		finding := &findings[i]
		ownMatch(&finding.Match, finding.Location)
		for _, set := range finding.ComponentSets {
			for j := range set.Components {
				component := &set.Components[j]
				ownMatch(&component.Match, component.Location)
			}
		}
	}
}

// detectionState belongs to one fragment, never to source metadata or a Scanner.
// Line offsets refer to the original bytes and are shared across rules and
// decoding passes, whose match locations are remapped to those bytes.
// Component matches may use skipReport rules, but do not expand components again.
// The zero value describes a normal top-level match.
type detectionState struct {
	cache              *componentCache
	originalComponents []SpanValue
	values             *spanCollector
	higherSpans        []Span
	spans              []regexspan.Span
	component          bool
	lineOffsets        []int
	lineOffsetsBuf     []int
	suppressedSecrets  []string
}

func (s *Scanner) detectFragmentWithRuleTimed(ruleTimings *ruletiming.Collector,
	fragment sources.Fragment,
	currentRaw string,
	r *compiledRule,
	encodedSegments []*codec.EncodedSegment,
	priorFindings *findingIndex,
	state *detectionState) ([]ruleMatch, error) {
	if ruleTimings == nil {
		return s.detectFragmentWithRule(nil, fragment, currentRaw, r, encodedSegments, priorFindings, state)
	}

	start := time.Now()
	findings, err := s.detectFragmentWithRule(ruleTimings, fragment, currentRaw, r, encodedSegments, priorFindings, state)
	ruleTimings.Record(r.rule.ID, time.Since(start))
	return findings, err
}

func snapshotRules(cfg *config.Config, engine blregexp.Engine) ([]compiledRule, map[string]int, error) {
	rules := make([]compiledRule, len(cfg.Rules))
	// Validation parses each regex once, and the rule is compiled from that tree.
	hashes, err := cfg.RuleHashesFunc(func(i int, parsed *syntax.Regexp) error {
		var err error
		rules[i], err = compileRule(cfg.Rules[i], parsed, engine)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	for i := range rules {
		rules[i].hash = hashes[rules[i].rule.ID]
	}
	sort.SliceStable(rules, func(i, j int) bool {
		return rules[i].rule.Specificity > rules[j].rule.Specificity
	})
	indexes := make(map[string]int, len(rules))
	for i, rule := range rules {
		indexes[rule.rule.ID] = i
	}
	// Resolve against the final specificity order. Validate has checked every
	// reference and window; retain only their compiled representation.
	for i := range rules {
		r := &rules[i]
		for _, component := range r.rule.Components {
			window, _ := contextwindow.Parse(component.Within)
			r.components = append(r.components, compiledComponent{
				ruleIndex: indexes[component.RuleID], window: window, optional: component.Optional,
			})
		}
		r.rule.Components = nil
	}
	return rules, indexes, nil
}

// compileRule shares one syntax tree across the internal analyses without
// retaining it.
func compileRule(source config.Rule, parsed *syntax.Regexp, engine blregexp.Engine) (compiledRule, error) {
	rule := source
	rule.Keywords = slices.Clone(source.Keywords)
	rule.Tags = slices.Clone(source.Tags)
	compiled := compiledRule{rule: rule}
	if parsed != nil {
		if guard := inferAssignmentGuard(parsed, rule.Keywords); guard != nil {
			compiled.guard = guard
		} else if guard := inferContextGuard(parsed, rule.Keywords); guard != nil {
			compiled.guard = guard
		}
		compiled.span = regexspan.Compile(parsed, rule.Keywords)
		if compiled.span == nil {
			compiled.span, compiled.searchAnchors = compilePrefixWindows(parsed, rule.Keywords)
		}
		if compiled.span == nil {
			compiled.span, compiled.searchAnchors = compileLiteralWindows(parsed, rule.Keywords)
		}
		if len(compiled.searchAnchors) > 0 {
			compiled.anchorGuard = inferContextGuard(parsed, compiled.searchAnchors)
		}
		if compiled.span != nil && !rule.SkipReport {
			compiled.requiredByte = compiled.span.RequiredByte
			compiled.requiredExact = compiled.span.RequiredExact
			compiled.requiredFolded = compiled.span.RequiredFolded
		} else {
			var req regexspan.Plan
			regexspan.PopulateRequirements(&req, parsed, nil)
			compiled.requiredByte = req.RequiredByte
			compiled.requiredExact = req.RequiredExact
			compiled.requiredFolded = req.RequiredFolded
		}
		if compiled.span == nil {
			compiled.literalGuard = inferLiteralGuard(parsed)
		}
		compiled.regex = blregexp.CompileParsed(rule.Regex, parsed, engine)
	}
	if rule.Path != "" {
		var err error
		compiled.pathSuffixes = compilePathSuffixes(rule.Path)
		compiled.path, err = blregexp.CompileWithEngine(rule.Path, engine)
		if err != nil {
			return compiledRule{}, fmt.Errorf("compile rule %q path regex: %w", rule.ID, err)
		}
	}
	return compiled, nil
}

// Detection borrows match text until detachFindingText detaches accepted results.
// Filters and component selection must finish before that ownership boundary.
func (s *Scanner) detectFragmentWithRule(ruleTimings *ruletiming.Collector,
	fragment sources.Fragment,
	currentRaw string,
	r *compiledRule,
	encodedSegments []*codec.EncodedSegment,
	priorFindings *findingIndex,
	state *detectionState) ([]ruleMatch, error) {
	var (
		findings []ruleMatch
		logger   = s.logger
	)

	if r.rule.SkipReport && !state.component {
		return findings, nil
	}

	// Ensure default fields are properly set
	fragment.SetDefaults()

	if r.regex == nil {
		// Decoding content cannot change a path-only result.
		if state.values != nil || len(encodedSegments) > 0 {
			return findings, nil
		}
		matched, err := rulePathMatchesFragment(r, fragment)
		if err != nil {
			return nil, err
		}
		if matched {
			finding := newPathOnlyFinding(r, fragment)
			if !s.filterPathFinding(r, &finding) {
				return append(findings, ruleMatch{Finding: finding}), nil
			}
		}
		return findings, nil
	}

	if r.path != nil {
		// If a rule defines both `path` and `regex`, the normalized fragment path
		// must match before we spend time checking the content regex.
		matched, err := rulePathMatchesFragment(r, fragment)
		if err != nil || !matched {
			return nil, err
		}
	}

	var matches [][]int
	hasRequirements := func(raw string) bool {
		if r.requiredByte != 0 && strings.IndexByte(raw, r.requiredByte) < 0 {
			return false
		}
		for _, lit := range r.requiredExact {
			if !strings.Contains(raw, lit) {
				return false
			}
		}
		for _, lit := range r.requiredFolded {
			if !regexspan.ContainsFoldASCII(raw, lit) {
				return false
			}
		}
		return true
	}
	findRegex := func(raw string) ([][]int, error) {
		if err := r.regex.Compile(); err != nil {
			return nil, fmt.Errorf("compile rule %q regex: %w", r.rule.ID, err)
		}
		return state.values.find(r.regex, raw, r.regex.NumSubexp() > 0)
	}
	spans := state.spans
	var localWindows regexspan.Windows
	if len(spans) == 0 {
		if !hasRequirements(currentRaw) {
			return findings, nil
		}
		if r.literalGuard != nil {
			if r.literalGuard.plan != nil {
				r.literalGuard.collectWindows(currentRaw, &localWindows)
				if len(localWindows.Spans) == 0 {
					return findings, nil
				}
				spans = localWindows.Spans
			} else if !r.literalGuard.possible(currentRaw) {
				return findings, nil
			}
		}
	}
	if len(spans) == 0 {
		var err error
		matches, err = findRegex(currentRaw)
		if err != nil {
			return nil, err
		}
	} else {
		skipUnchanged := len(encodedSegments) > 0 && len(r.components) == 0 && !state.component
		for _, span := range spans {
			if skipUnchanged && len(codec.SegmentsWithDecodedOverlap(encodedSegments, span.Start, span.End)) == 0 {
				continue
			}
			seg := currentRaw[span.Start:span.End]
			if !hasRequirements(seg) {
				continue
			}
			part, err := findRegex(seg)
			if err != nil {
				return nil, err
			}
			// Translate every participating capture, keeping currentRaw intact
			// for decoded mappings, filter context, and finding construction.
			for _, indexes := range part {
				for i, index := range indexes {
					if index >= 0 {
						indexes[i] += span.Start
					}
				}
			}
			matches = append(matches, part...)
		}
	}
	if len(matches) == 0 {
		return findings, nil
	}
	var names []string
	if r.regex.NumSubexp() > 0 {
		names = r.regex.SubexpNames()
	}

	spansOnly := state.values != nil && len(r.components) == 0 && !state.component
	keepUnchanged := state.component
	unchangedChecked := false
	for _, indexes := range matches {
		matchIndex := indexes[:2]
		full := currentRaw[matchIndex[0]:matchIndex[1]]
		trimmed := strings.TrimLeft(full, "\n")
		valueStart := matchIndex[0] + len(full) - len(trimmed)
		secret := strings.TrimRight(trimmed, "\n")
		value := captureSpan(indexes, r.rule.ValueGroup, Span{valueStart, valueStart + len(secret)})
		var segments []*codec.EncodedSegment
		if len(encodedSegments) > 0 {
			segments = codec.SegmentsWithDecodedOverlap(encodedSegments, matchIndex[0], matchIndex[1])
			if len(segments) == 0 {
				if !keepUnchanged && len(r.components) > 0 && !unchangedChecked {
					unchangedChecked = true
					if fragment.ComponentContext == "" {
						var err error
						keepUnchanged, err = s.hasDecodedComponent(fragment, currentRaw, r, encodedSegments, state.values)
						if err != nil {
							return nil, err
						}
					}
				}
				if !keepUnchanged {
					continue // Already considered on a previous pass.
				}
			}
		}
		if spansOnly {
			if spanCovered(state.higherSpans, value) {
				continue
			}
			if r.filter == nil && s.globalFilter == nil && len(s.allowSignatures) == 0 {
				if confidence.Meets(r.rule.Confidence, s.minimumConfidence) {
					state.values.add(value)
				}
				continue
			}
		}
		filterMatchStartIdx, filterMatchEndIdx := matchIndex[0], matchIndex[1]

		var encodings []string
		var decodeDepth int
		currentLine := ""

		if len(segments) > 0 {
			matchIndex[0], matchIndex[1] = codec.OriginalRange(encodedSegments, matchIndex[0], matchIndex[1])
			encodings, decodeDepth = codec.Decoding(segments)
			currentLine = codec.CurrentLine(segments, currentRaw)
		} else {
			// Fixes: https://github.com/gitleaks/gitleaks/issues/1352
			// removes the incorrectly following line that was detected by regex expression '\n'
			matchIndex[1] = matchIndex[0] + len(secret)
			if len(encodedSegments) > 0 {
				if earlier := codec.EarlierSegments(encodedSegments, matchIndex[0], matchIndex[1]); len(earlier) > 0 {
					encodings, decodeDepth = codec.Decoding(earlier)
					lineStart := strings.LastIndexByte(currentRaw[:matchIndex[0]], '\n') + 1
					lineEnd := len(currentRaw)
					if nl := strings.IndexByte(currentRaw[matchIndex[1]:], '\n'); nl >= 0 {
						lineEnd = matchIndex[1] + nl
					}
					currentLine = currentRaw[lineStart:lineEnd]
				}
				matchIndex[0], matchIndex[1] = codec.OriginalRange(encodedSegments, matchIndex[0], matchIndex[1])
			}
		}

		// Locations describe the full match even when ValueGroup extracts
		// a smaller value from it.
		if state.lineOffsets == nil {
			state.lineOffsets = appendLineOffsets(state.lineOffsetsBuf, fragment.Raw)
			state.lineOffsetsBuf = state.lineOffsets
		}

		loc := location(state.lineOffsets, fragment.Raw, matchIndex)
		if loc.startLine == 1 {
			loc.startColumn += fragment.StartColumnOffset
		}
		if loc.endLine == 1 {
			loc.endColumn += fragment.StartColumnOffset
		}

		tags := append([]string{}, r.rule.Tags...)

		prevFragmentEndLine := fragment.StartLine - 1
		finding := report.Finding{
			RuleID:      r.rule.ID,
			RuleHash:    r.hash,
			Description: r.rule.Description,
			Encodings:   encodings,
			DecodeDepth: decodeDepth,
			Match: report.Match{
				Full:  secret,
				Value: currentRaw[value.Start:value.End],
				Line:  fragment.Raw[loc.startLineIndex:loc.endLineIndex],
			},
			Tags: tags,
			Location: report.Location{
				StartLine:   prevFragmentEndLine + loc.startLine,
				EndLine:     prevFragmentEndLine + loc.endLine,
				StartColumn: loc.startColumn,
				EndColumn:   loc.endColumn,
			},
		}
		if loc.startLine == 1 {
			finding.Match.LineColumnOffset = fragment.StartColumnOffset
		}
		if s.redact > 0 && len(encodedSegments) == 0 && value.End > value.Start && value.Start >= loc.startLineIndex && value.End <= loc.endLineIndex {
			finding.Match.ValueOffset = value.Start - loc.startLineIndex + 1
		}
		finding.SetAttributes(fragment.Attributes)
		if r.rule.Confidence != "" {
			finding.Confidence = r.rule.Confidence
		}

		// TODO eventually move this git specific bit into somewhere... better?
		platform := finding.Attr(sources.AttrGitPlatform)
		remoteURL := finding.Attr(sources.AttrGitRemoteURL)
		if platform != "" && remoteURL != "" {
			if link := createScmLink(platform, remoteURL, finding); link != "" {
				finding.SetAttr(sources.AttrURL, link)
			}
		}

		// move to filter?
		if s.containsAllowSignature(finding.Match.Line) {
			logTrace(logger, "skipping finding: allow signature found", "rule_id", finding.RuleID)
			continue
		}
		if currentLine == "" {
			currentLine = finding.Match.Line
		}

		// Subgroup offsets stay in currentRaw even when the whole-match location
		// is trimmed or mapped back to encoded source bytes. Rematching the
		// extracted text would change anchor and boundary semantics.
		for i, name := range names {
			if i == 0 || name == "" {
				continue
			}
			start, end := indexes[2*i], indexes[2*i+1]
			if start >= 0 && end > start {
				if finding.Match.Captures == nil {
					finding.Match.Captures = make(map[string]string)
				}
				finding.Match.Captures[name] = currentRaw[start:end]
			}
		}

		if s.isSuppressedByHigherSpecificityFinding(finding, priorFindings) {
			continue
		}

		hasGlobalFilter := s.globalFilter != nil
		hasRuleFilter := r.filter != nil
		// Context is opt-in. Filters can slice fragment_raw using match offsets
		// without retaining an additional context window on every finding.
		if !s.matchContext.IsZero() {
			finding.Match.Context = contextwindow.Extract(fragment.Raw, matchIndex, s.matchContext)
		}

		// Build finding map once, only when at least one filter program is compiled.
		var findingMap map[string]any
		var filterAttributes map[string]string
		if hasGlobalFilter || hasRuleFilter {
			filterAttributes = exprAttributes(finding)
			line := finding.Match.Line
			// For decoded segments, currentLine carries the decoded line text
			// (via codec.CurrentLine). The old checkFindingAllowed used this for
			// regexTarget="line". Preserve that behaviour in the Expr path.
			if currentLine != "" {
				line = currentLine
			}
			lineStartIdx := 0
			if nl := lastIndexCRLF(currentRaw[:filterMatchStartIdx]); nl >= 0 {
				lineStartIdx = nl + 1
			}
			lineEndIdx := len(currentRaw)
			if nl := indexCRLF(currentRaw[filterMatchEndIdx:]); nl >= 0 {
				lineEndIdx = filterMatchEndIdx + nl
			}
			findingMap = map[string]any{
				"secret":               finding.Match.Value,
				"match":                finding.Match.Full,
				"line":                 line,
				"rule_id":              finding.RuleID,
				"description":          finding.Description,
				"confidence":           finding.Confidence,
				"context":              finding.Match.Context,
				"captures":             finding.Match.Captures,
				"entropy":              strconv.FormatFloat(shannonEntropy(finding.Match.Value), 'g', -1, 64),
				"fragment_raw":         currentRaw,
				"match_start_idx":      filterMatchStartIdx,
				"match_end_idx":        filterMatchEndIdx,
				"match_line_start_idx": lineStartIdx,
				"match_line_end_idx":   lineEndIdx,
			}
		}
		// Global filter: Expr path (attributes + finding).
		if prg := s.globalFilter; prg != nil {
			skip, err := s.exprRuntime.EvalFilter(prg, findingMap, filterAttributes)
			promoteConfidence(&finding, findingMap, filterAttributes)
			if err != nil {
				if state.values != nil {
					// Omit err deliberately: Expr errors may embed raw candidate secret text.
					return nil, fmt.Errorf("evaluate global filter for rule %q", r.rule.ID)
				}
				logger.Warn("global filter eval error", "error", err)
			} else if skip {
				logTrace(logger, "skipping finding: global filter", "rule_id", finding.RuleID)
				continue
			}
		}

		// Rule filter: Expr path (includes entropy and token-efficiency checks).
		if prg := r.filter; prg != nil {
			skip, err := s.exprRuntime.EvalFilter(prg, findingMap, filterAttributes)
			promoteConfidence(&finding, findingMap, filterAttributes)
			if err != nil {
				if state.values != nil {
					// Omit err deliberately: Expr errors may embed raw candidate secret text.
					return nil, fmt.Errorf("evaluate rule filter for rule %q", r.rule.ID)
				}
				logger.Warn("rule filter eval error", "error", err)
			} else if skip {
				logTrace(logger, "skipping finding: rule filter", "rule_id", finding.RuleID)
				continue
			}
		}

		if spansOnly {
			if confidence.Meets(finding.Confidence, s.minimumConfidence) {
				state.values.add(value)
			}
			continue
		}
		if state.values == nil && finding.Match.Value != "" {
			finding.Match.Entropy = json.Number(fmt.Sprintf("%#.3g", exprruntime.ShannonEntropy(finding.Match.Value)))
		}
		findings = append(findings, ruleMatch{Finding: finding, value: value, decoded: len(segments) > 0})
	}

	// Handle component rules (multi-part rules).
	if state.component || len(r.components) == 0 {
		return findings, nil
	}

	return s.processComponents(ruleTimings, fragment, currentRaw, r, encodedSegments, findings, state)
}

// Keep the unkeyed conversion separate: passing it through HMAC would make
// the value bytes escape to the heap even when no key is configured.
func (s *Scanner) valueFingerprint(value string) fingerprint.Hash {
	if len(s.fingerprintKey) == 0 {
		return fingerprint.Sum([]byte(value))
	}
	return fingerprint.SumWithKey([]byte(value), s.fingerprintKey)
}

// hasDecodedComponent reports whether any component of r has a regex match
// overlapping encodedSegments in currentRaw. When false, unchanged primary
// matches on this decode pass cannot produce a new composite finding.
// Component assembly scans component rules directly without keyword/window
// filtering, so this check matches that behavior.
func (s *Scanner) hasDecodedComponent(fragment sources.Fragment, currentRaw string, r *compiledRule, encodedSegments []*codec.EncodedSegment, values *spanCollector) (bool, error) {
	for _, component := range r.components {
		comp := &s.rulesBySpecificity[component.ruleIndex]
		if comp.regex == nil {
			continue
		}
		if comp.path != nil {
			matched, err := rulePathMatchesFragment(comp, fragment)
			if err != nil {
				return false, err
			}
			if !matched {
				continue
			}
		}
		if err := comp.regex.Compile(); err != nil {
			return false, fmt.Errorf("compile rule %q regex: %w", comp.rule.ID, err)
		}
		matches, err := values.find(comp.regex, currentRaw, false)
		if err != nil {
			return false, err
		}
		for _, m := range matches {
			if len(codec.SegmentsWithDecodedOverlap(encodedSegments, m[0], m[1])) > 0 {
				return true, nil
			}
		}
	}
	return false, nil
}

// componentCache belongs to one Scan. Keep a small working set for concurrent
// Git workers. Matching hunks share the immutable file and source attributes;
// neither the path nor the commit alone identifies the input to filters.
type componentCache struct {
	mu    sync.Mutex
	files [4]*componentFile
	next  int
}

// Bound retained inputs and results separately. An oversized search still
// runs to completion; it just cannot populate the cache.
const (
	maxComponentFileBytes     = 16 << 20
	maxComponentLineOffsets   = 1 << 20
	maxCachedComponentRules   = 32
	maxCachedComponentMatches = 256
)

type componentPass struct {
	raw      string
	segments []*codec.EncodedSegment
}

type componentFile struct {
	passes       []componentPass
	decodedBytes int
	raw          string
	attrs        map[string]string
	mu           sync.Mutex
	lines        []int
	matches      map[int][]ruleMatch
}

func (c *componentCache) file(f sources.Fragment) *componentFile {
	// Standalone span calls must always search against their own remaining budget.
	if c == nil || len(f.ComponentContext) > maxComponentFileBytes || f.Attr(sources.AttrPath) == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, file := range c.files {
		if file != nil && maps.Equal(file.attrs, f.Attributes) && file.raw == f.ComponentContext {
			return file
		}
	}
	file := &componentFile{raw: f.ComponentContext, attrs: f.Attributes, matches: make(map[int][]ruleMatch)}
	c.files[c.next] = file
	c.next = (c.next + 1) % len(c.files)
	return file
}

// collectComponentMatches runs each component rule of r. When the fragment
// carries ComponentContext (for example, the full post-change blob of a Git
// diff hunk), components are resolved against that wider text (including its
// own decode passes up to s.maxDecodeDepth) while primary matching remains
// scoped to fragment.Raw.
func (s *Scanner) collectComponentMatches(ruleTimings *ruletiming.Collector, fragment sources.Fragment, currentRaw string, r *compiledRule, encodedSegments []*codec.EncodedSegment, state *detectionState) ([][]ruleMatch, string, []int, int, int, error) {
	allComponentFindings := make([][]ruleMatch, len(r.components))
	if fragment.ComponentContext == "" {
		componentState := detectionState{component: true, values: state.values, lineOffsets: state.lineOffsets}
		for i, component := range r.components {
			rule := &s.rulesBySpecificity[component.ruleIndex]
			var err error
			allComponentFindings[i], err = s.detectFragmentWithRuleTimed(ruleTimings, fragment, currentRaw, rule, encodedSegments, nil, &componentState)
			if err != nil {
				return nil, "", nil, 0, 0, err
			}
		}
		return allComponentFindings, fragment.Raw, state.lineOffsets, fragment.StartLine, fragment.StartColumnOffset, nil
	}

	compFragment := sources.Fragment{
		Raw:        fragment.ComponentContext,
		StartLine:  1,
		Attributes: fragment.Attributes,
	}
	// Share the regex budget, but only emit accepted, hunk-local captures.
	compState := detectionState{component: true, values: state.values}
	// Coordinate concurrent hunks of one file; never hold the cache lock
	// during detection. Returned matches are read-only through assembly.
	file := state.cache.file(fragment)
	if file != nil {
		file.mu.Lock()
		defer file.mu.Unlock()
		compState.lineOffsets = file.lines
		missing := false
		for i, component := range r.components {
			found, ok := file.matches[component.ruleIndex]
			allComponentFindings[i] = found
			missing = missing || !ok
		}
		if !missing {
			return allComponentFindings, compFragment.Raw, file.lines, 1, 0, nil
		}
	}
	cacheable := file != nil
	compRaw := compFragment.Raw
	var compEncoded []*codec.EncodedSegment
	for depth := 0; ; depth++ {
		for i, component := range r.components {
			if file != nil {
				if _, ok := file.matches[component.ruleIndex]; ok {
					continue
				}
			}
			rule := &s.rulesBySpecificity[component.ruleIndex]
			found, err := s.detectFragmentWithRuleTimed(ruleTimings, compFragment, compRaw, rule, compEncoded, nil, &compState)
			if err != nil {
				return nil, "", nil, 0, 0, err
			}
			if depth == 0 {
				allComponentFindings[i] = found
			} else {
				for _, m := range found {
					if m.decoded {
						m.value.Start, m.value.End = codec.OriginalRange(compEncoded, m.value.Start, m.value.End)
						allComponentFindings[i] = append(allComponentFindings[i], m)
					}
				}
			}
		}
		if depth >= s.maxDecodeDepth {
			break
		}
		if file != nil && depth < len(file.passes) {
			pass := file.passes[depth]
			compRaw, compEncoded = pass.raw, pass.segments
		} else {
			compRaw, compEncoded, _ = codec.DecodeInto(compRaw, compEncoded, nil)
			if cacheable {
				// Cached matches can also keep the decoded text alive. Don't
				// store results if we cannot retain this pass within budget.
				if len(compEncoded) == 0 {
					compRaw = ""
				}
				cost := len(compRaw) + 128*len(compEncoded)
				if cost > maxComponentFileBytes-file.decodedBytes {
					cacheable = false
				} else {
					file.decodedBytes += cost
					file.passes = append(file.passes, componentPass{compRaw, compEncoded})
				}
			}
		}
		if len(compEncoded) == 0 {
			break
		}
	}
	proxLineOffsets := compState.lineOffsets
	if proxLineOffsets == nil {
		for _, found := range allComponentFindings {
			if len(found) > 0 {
				proxLineOffsets = appendLineOffsets(nil, compFragment.Raw)
				break
			}
		}
	}
	if cacheable && cap(proxLineOffsets) <= maxComponentLineOffsets {
		file.lines = proxLineOffsets
		for i, component := range r.components {
			if len(file.matches) < maxCachedComponentRules && cap(allComponentFindings[i]) <= maxCachedComponentMatches {
				file.matches[component.ruleIndex] = allComponentFindings[i]
			}
		}
	}
	return allComponentFindings, compFragment.Raw, proxLineOffsets, 1, 0, nil
}

// componentOffset locates Raw in the original file, not a decoded pass.
// A mismatched context can still establish proximity but cannot supply spans.
func componentOffset(f sources.Fragment, lines []int) int {
	if f.StartLine < 1 || f.StartLine > len(lines) || f.StartColumnOffset < 0 {
		return -1
	}
	start := lines[f.StartLine-1]
	end := len(f.ComponentContext)
	if f.StartLine < len(lines) {
		end = lines[f.StartLine] - 1
	}
	if f.StartColumnOffset > end-start {
		return -1
	}
	start += f.StartColumnOffset
	if !strings.HasPrefix(f.ComponentContext[start:], f.Raw) {
		return -1
	}
	return start
}

// processComponents attaches nearby component matches and enforces required components.
func (s *Scanner) processComponents(ruleTimings *ruletiming.Collector, fragment sources.Fragment, currentRaw string, r *compiledRule, encodedSegments []*codec.EncodedSegment, primaryFindings []ruleMatch, state *detectionState) ([]ruleMatch, error) {
	if len(primaryFindings) == 0 {
		return primaryFindings, nil
	}

	allComponentFindings, proxRaw, proxLineOffsets, proxStartLine, proxColOffset, err := s.collectComponentMatches(ruleTimings, fragment, currentRaw, r, encodedSegments, state)
	if err != nil {
		return nil, err
	}

	if state.values != nil {
		offset := 0
		if fragment.ComponentContext != "" {
			offset = componentOffset(fragment, proxLineOffsets)
		}
		emitComponent := func(found ruleMatch) {
			if fragment.ComponentContext == "" {
				state.values.add(found.value)
				return
			}
			if offset < 0 {
				return
			}
			span := Span{found.value.Start - offset, found.value.End - offset}
			if span.Start < 0 || span.End > len(fragment.Raw) || span.Start >= span.End {
				return
			}
			if !found.decoded && len(encodedSegments) == 0 {
				state.values.add(span)
				return
			}
			// These offsets already refer to the original bytes, not the
			// primary's decode pass. Don't remap them in finishPass.
			sv := SpanValue{Span: span}
			if state.values.withValues {
				sv.Value = strings.Clone(found.Match.Value)
			}
			state.originalComponents = append(state.originalComponents, sv)
		}
		wideHasNew := false
		if len(encodedSegments) > 0 && fragment.ComponentContext == "" {
			for i, component := range r.components {
				if component.window.IsZero() {
					for _, found := range allComponentFindings[i] {
						if found.decoded {
							wideHasNew = true
							break
						}
					}
				}
			}
		}
		type compRef struct{ comp, idx int }
		emitted := make([][]bool, len(r.components))
		emittedAll := make([]bool, len(r.components))
		var pending []compRef
	nextSpanPrimary:
		for _, primary := range primaryFindings {
			if !confidence.Meets(primary.Confidence, s.minimumConfidence) {
				continue
			}
			pending = pending[:0]
			hasNew := len(encodedSegments) == 0 || primary.decoded || wideHasNew
			for i, component := range r.components {
				comps := allComponentFindings[i]
				if component.window.IsZero() {
					if !component.optional && len(comps) == 0 {
						continue nextSpanPrimary
					}
					continue
				}
				matched := false
				for j, found := range comps {
					if withinProximity(proxRaw, proxLineOffsets, proxStartLine, proxColOffset, primary.Finding, found.Finding, component.window) {
						matched = true
						if found.decoded {
							hasNew = true
						}
						if emitted[i] == nil || !emitted[i][j] {
							pending = append(pending, compRef{i, j})
						}
					}
				}
				if !component.optional && !matched {
					continue nextSpanPrimary
				}
			}
			if !hasNew {
				continue
			}
			state.values.add(primary.value)
			for i, component := range r.components {
				if component.window.IsZero() && !emittedAll[i] {
					emittedAll[i] = true
					for _, found := range allComponentFindings[i] {
						emitComponent(found)
					}
				}
			}
			for _, ref := range pending {
				if emitted[ref.comp] == nil {
					emitted[ref.comp] = make([]bool, len(allComponentFindings[ref.comp]))
				}
				if !emitted[ref.comp][ref.idx] {
					emitted[ref.comp][ref.idx] = true
					emitComponent(allComponentFindings[ref.comp][ref.idx])
				}
			}
		}
		return nil, nil
	}

	var finalFindings []ruleMatch
	for _, primaryFinding := range primaryFindings {
		var componentFindings []report.ComponentFinding
		hasNew := len(encodedSegments) == 0 || primaryFinding.decoded
		missingRequired := false
		ignoredRequired := false
		for i, component := range r.components {
			before := len(componentFindings)
			ignoredMatch := false
			for _, found := range allComponentFindings[i] {
				if withinProximity(proxRaw, proxLineOffsets, proxStartLine, proxColOffset, primaryFinding.Finding, found.Finding, component.window) {
					hash := s.valueFingerprint(found.Match.Value)
					if _, ignored := s.ignoredFingerprints[hash]; ignored {
						ignoredMatch = true
						if s.redact > 0 {
							state.suppressedSecrets = append(state.suppressedSecrets, found.CredentialValues()...)
						}
						continue
					}
					if found.decoded {
						hasNew = true
					}
					if found.Match.Value != "" {
						found.Match.Fingerprint = fingerprint.Format(hash)
					}
					componentFindings = append(componentFindings, report.ComponentFinding{
						RuleID:      found.RuleID,
						RuleHash:    found.RuleHash,
						Optional:    component.optional,
						Match:       found.Match,
						Location:    found.Location,
						Encodings:   found.Encodings,
						DecodeDepth: found.DecodeDepth,
					})
				}
			}
			if !component.optional && len(componentFindings) == before {
				if ignoredMatch {
					ignoredRequired = true
				} else {
					missingRequired = true
					break
				}
				if s.redact == 0 {
					break
				}
			}
		}
		if missingRequired || ignoredRequired {
			if s.redact > 0 && ignoredRequired && !missingRequired {
				state.suppressedSecrets = append(state.suppressedSecrets, primaryFinding.CredentialValues()...)
				for _, comp := range componentFindings {
					state.suppressedSecrets = append(state.suppressedSecrets, comp.Match.Value)
					for _, v := range comp.Match.Captures {
						state.suppressedSecrets = append(state.suppressedSecrets, v)
					}
				}
			}
			continue
		}
		if !hasNew {
			continue
		}

		primaryFinding.ComponentSets, primaryFinding.ComponentSetsTruncated = buildComponentSets(componentFindings, maxComponentSets)
		finalFindings = append(finalFindings, primaryFinding)
	}
	return finalFindings, nil
}

func withinProximity(raw string, lineOffsets []int, fragmentStartLine, fragmentColumnOffset int, primary, component report.Finding, window contextwindow.Spec) bool {
	if window.IsZero() {
		return true
	}

	switch window.Mode {
	case contextwindow.ModeCols:
		primaryStart, ok := findingStartOffset(lineOffsets, fragmentStartLine, fragmentColumnOffset, primary)
		if !ok {
			return false
		}
		primaryEnd, ok := findingEndOffset(lineOffsets, fragmentStartLine, fragmentColumnOffset, primary)
		if !ok {
			return false
		}
		componentStart, ok := findingStartOffset(lineOffsets, fragmentStartLine, fragmentColumnOffset, component)
		if !ok {
			return false
		}
		return componentStart >= max(primaryStart-window.ColsBefore, 0) &&
			componentStart < min(primaryEnd+window.ColsAfter, len(raw))

	case contextwindow.ModeBox:
		if component.Location.StartLine < primary.Location.StartLine-window.LinesBefore ||
			component.Location.StartLine > primary.Location.EndLine+window.LinesAfter {
			return false
		}
		if primary.Location.StartLine == primary.Location.EndLine && (window.ColsBefore > 0 || window.ColsAfter > 0) {
			componentColumn := component.Location.StartColumn - 1
			windowStart := max(primary.Location.StartColumn-1-window.ColsBefore, 0)
			windowEnd := primary.Location.EndColumn + window.ColsAfter
			return componentColumn >= windowStart && componentColumn < windowEnd
		}
		return true

	default:
		return false
	}
}

func findingStartOffset(lineOffsets []int, fragmentStartLine, fragmentColumnOffset int, finding report.Finding) (int, bool) {
	line := finding.Location.StartLine - fragmentStartLine
	if line < 0 || line >= len(lineOffsets) || finding.Location.StartColumn < 1 {
		return 0, false
	}
	column := finding.Location.StartColumn - 1
	if line == 0 {
		column -= fragmentColumnOffset
	}
	return lineOffsets[line] + column, column >= 0
}

func findingEndOffset(lineOffsets []int, fragmentStartLine, fragmentColumnOffset int, finding report.Finding) (int, bool) {
	line := finding.Location.EndLine - fragmentStartLine
	if line < 0 || line >= len(lineOffsets) || finding.Location.EndColumn < 0 {
		return 0, false
	}
	column := finding.Location.EndColumn
	if line == 0 {
		column -= fragmentColumnOffset
	}
	return lineOffsets[line] + column, column >= 0
}

// Path findings have metadata but no content match. They still obey local
// filters; content offsets and fragment text are explicitly empty.
func (s *Scanner) filterPathFinding(r *compiledRule, finding *report.Finding) bool {
	if s.globalFilter == nil && r.filter == nil {
		return false
	}
	attrs := exprAttributes(*finding)
	values := make(map[string]any, 15)
	for key, value := range exprFinding(*finding) {
		values[key] = value
	}
	values["captures"] = map[string]string{}
	values["entropy"] = "0"
	values["fragment_raw"] = ""
	for _, key := range []string{"match_start_idx", "match_end_idx", "match_line_start_idx", "match_line_end_idx"} {
		values[key] = 0
	}
	for _, prg := range []exprruntime.Program{s.globalFilter, r.filter} {
		if prg == nil {
			continue
		}
		skip, err := s.exprRuntime.EvalFilter(prg, values, attrs)
		promoteConfidence(finding, values, attrs)
		if err != nil {
			s.logger.Warn("path filter eval error", "error", err)
		} else if skip {
			return true
		}
	}
	return false
}

// filter will dedupe and redact findings
func (s *Scanner) filter(findings []report.Finding) []report.Finding {
	return s.filterIndexed(findings, newFindingIndex(findings))
}

func (s *Scanner) filterIndexed(findings []report.Finding, index *findingIndex) []report.Finding {
	// Collect every component finding's (rule, line, secret) identity so the
	// corresponding top-level finding can be suppressed.
	componentSet := make(map[string]struct{})
	for _, f := range findings {
		for _, set := range f.ComponentSets {
			for _, comp := range set.Components {
				componentSet[fmt.Sprintf("%s:%d:%d:%d:%d:%s", comp.RuleID, comp.Location.StartLine, comp.Location.StartColumn, comp.Location.EndLine, comp.Location.EndColumn, comp.Match.Value)] = struct{}{}
			}
		}
	}

	var retFindings []report.Finding
	for _, f := range findings {
		include := true

		// Skip findings already surfaced as the same rule's component of a
		// composite finding in this batch.
		_, isComponent := componentSet[fmt.Sprintf("%s:%d:%d:%d:%d:%s", f.RuleID, f.Location.StartLine, f.Location.StartColumn, f.Location.EndLine, f.Location.EndColumn, f.Match.Value)]
		if isComponent {
			logTrace(s.logger, "skipping finding already used as a component", "rule_id", f.RuleID)
			include = false
		} else if s.isSuppressedByHigherSpecificityFinding(f, index) {
			include = false
		}

		if include {
			retFindings = append(retFindings, f)
		}
	}
	return retFindings
}

func (s *Scanner) isSuppressedByHigherSpecificityFinding(f report.Finding, index *findingIndex) bool {
	if index == nil {
		return false
	}
	endLine := max(f.Location.StartLine, f.Location.EndLine)
	if len(index.byLine) > 0 {
		for line := f.Location.StartLine; line <= endLine; line++ {
			for _, i := range index.byLine[line] {
				if s.isSuppressedByOwner(f, &index.findings[i]) {
					return true
				}
			}
		}
	}
	if len(index.byBlock) > 0 {
		for block := f.Location.StartLine / findingLineBlockSize; block <= endLine/findingLineBlockSize; block++ {
			for _, i := range index.byBlock[block] {
				if s.isSuppressedByOwner(f, &index.findings[i]) {
					return true
				}
			}
		}
	}
	return false
}

func (s *Scanner) isSuppressedByOwner(f report.Finding, owner *report.Finding) bool {
	if f.RuleID == owner.RuleID || f.Attributes[sources.AttrGitSHA] != owner.Attributes[sources.AttrGitSHA] {
		return false
	}
	if locationsOverlap(f.Location, owner.Location) &&
		strings.Contains(owner.Match.Value, f.Match.Value) &&
		s.ruleSpecificity(owner.RuleID) > s.ruleSpecificity(f.RuleID) {
		logTrace(s.logger, "skipping finding because a more specific rule takes precedence",
			"rule_id", f.RuleID, "precedence_rule_id", owner.RuleID)
		return true
	}
	for _, set := range owner.ComponentSets {
		for _, comp := range set.Components {
			if f.RuleID != comp.RuleID && locationsOverlap(f.Location, comp.Location) &&
				strings.Contains(comp.Match.Value, f.Match.Value) &&
				s.ruleSpecificity(comp.RuleID) > s.ruleSpecificity(f.RuleID) {
				logTrace(s.logger, "skipping finding because a more specific component takes precedence",
					"rule_id", f.RuleID, "precedence_rule_id", comp.RuleID)
				return true
			}
		}
	}
	return false
}

// Specificity is immutable rule configuration, not finding data.
func (s *Scanner) ruleSpecificity(id string) int {
	return s.rulesBySpecificity[s.ruleIndexByID[id]].rule.Specificity
}
