---
name: benchmark
description: Measure, profile, or compare Betterleaks scanner, Git, memory, rule, or real-repository performance with benchstat and finding parity verification.
---

## Rules

- Never claim a speedup from a single run—use interleaved `benchstat` comparisons and report `p`-values (including `~`) honestly.
- Always verify finding parity; never silently drop or alter findings for speed.
- Report `B/op`, `allocs/op`, and peak heap/RSS alongside timing (`ns/op` or `MB/s`).
- Check both `ENGINE=re2` (CLI default) and `ENGINE=stdlib` (Go SDK default) when touching `scan/`, `regexp/`, `rules/`, or `sources/prefilter/`.

## Targets

- Offline suite: `make bench` (`bench-scan`, `bench-fs`, `bench-git`; `ENGINE=re2|stdlib|both`)
- Memory (peak & retained heap): `make bench-mem`
- Package microbenchmarks: `make bench-micro` or `go test -run='^$' -bench=<regex> -benchmem -count=6 ./<pkg>`
- Rule profiler: `make bench-rules` (`RULE=`, `CONFIG=`, `TIER=`, `TARGET=`)
- Real-world CLI suite: `make bench-real-list` → `make bench-real-prep TIER=small` → `make bench-real TIER=small` (`REPOS=`, `MODES=fs,git`)

## Before/after comparisons

- Offline: `make bench-compare BASE=main` (pass `OVERLAY_BENCH=1` if the branch modifies `internal/bench/`).
- Real repos: `make bench-real-compare BASE=main TIER=small` (pass `ALLOW_PARITY_DIFF=1` only when finding changes are intentional and inspected).
- Install `benchstat` if needed: `go install golang.org/x/perf/cmd/benchstat@latest`.

Include the exact command, `BASE` commit, engine, parity status, and `benchstat` summary in results; keep scratch logs out of the git diff.
