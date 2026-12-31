#!/usr/bin/env bash
# Compare Go benchmarks between BASE (git ref) and the current working tree
# using an isolated read-only git export, shared on-disk fixtures, interleaved
# rounds, and benchstat.
set -euo pipefail

BASE="${BASE:-main}"
PKG="${PKG:-./internal/bench}"
if [[ -z "${BENCH:-}" ]]; then
	if [[ "$PKG" == "./internal/bench" ]]; then
		BENCH='^(BenchmarkStartup|BenchmarkScan|BenchmarkFS|BenchmarkGit)'
	else
		BENCH='.'
	fi
fi
COUNT="${COUNT:-6}"
BENCHTIME="${BENCHTIME:-200ms}"
ENGINE="${ENGINE:-re2}"
OVERLAY_BENCH="${OVERLAY_BENCH:-0}"
BENCH_OUT="${BENCH_OUT:-}"

if ! [[ "$COUNT" =~ ^[1-9][0-9]*$ ]]; then
	echo "error: COUNT must be a positive integer (got: $COUNT)" >&2
	exit 2
fi

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

if ! base_sha="$(git rev-parse --verify "${BASE}^{commit}" 2>/dev/null)"; then
	echo "error: cannot resolve BASE ref '$BASE'" >&2
	exit 2
fi
base_short="$(git rev-parse --short "$base_sha")"

benchstat_bin=""
if command -v benchstat >/dev/null 2>&1; then
	benchstat_bin="$(command -v benchstat)"
else
	gopath_bin="$(go env GOPATH)/bin/benchstat"
	if [[ -x "$gopath_bin" ]]; then
		benchstat_bin="$gopath_bin"
	fi
fi
if [[ -z "$benchstat_bin" ]]; then
	echo "error: benchstat not found on PATH or in \$(go env GOPATH)/bin" >&2
	echo "install it with: go install golang.org/x/perf/cmd/benchstat@latest" >&2
	exit 1
fi

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/betterleaks-bench-compare.XXXXXX")"
baseline_dir="$tmp_dir/base-src"
fixture_dir="$tmp_dir/fixtures"
out_dir="$tmp_dir/out"
mkdir -p "$baseline_dir"
if [[ -n "$BENCH_OUT" ]]; then
	mkdir -p "$BENCH_OUT"
	out_dir="$BENCH_OUT"
else
	mkdir -p "$out_dir"
fi

cleanup() {
	rm -rf "$tmp_dir"
}
trap cleanup EXIT INT TERM

echo "Exporting baseline snapshot for $BASE ($base_short)..." >&2
git archive "$base_sha" | tar -x -C "$baseline_dir"

pkg_rel="${PKG#./}"
if [[ "$pkg_rel" == "internal/bench" ]] && { [[ ! -d "$baseline_dir/internal/bench" ]] || [[ "$OVERLAY_BENCH" == "1" ]]; }; then
	if [[ ! -d "$baseline_dir/internal/bench" ]]; then
		echo "Note: $BASE ($base_short) has no internal/bench; overlaying current internal/bench into baseline snapshot." >&2
	else
		echo "Note: OVERLAY_BENCH=1; overlaying current internal/bench into baseline snapshot." >&2
	fi
	rm -rf "$baseline_dir/internal/bench"
	cp -R "$repo_root/internal/bench" "$baseline_dir/internal/bench"
elif [[ ! -d "$baseline_dir/$pkg_rel" ]]; then
	echo "error: package '$PKG' does not exist in $BASE ($base_short)" >&2
	exit 1
fi

echo "Compiling benchmark binaries (pkg=$PKG engine=$ENGINE)..." >&2
(cd "$baseline_dir" && go test -buildvcs=false -c -o "$tmp_dir/base.test" "$PKG")
go test -buildvcs=false -c -o "$tmp_dir/head.test" "$PKG"

base_out="$out_dir/base.txt"
head_out="$out_dir/head.txt"
: > "$base_out"
: > "$head_out"

run_sample() {
	local bin="$1"
	local dest="$2"
	local round="$3"
	local raw="$tmp_dir/sample.txt"

	BETTERLEAKS_BENCH_ENGINE="$ENGINE" \
	BETTERLEAKS_BENCH_FIXTURE_DIR="$fixture_dir" \
		"$bin" \
		-test.run='^$' \
		-test.bench="$BENCH" \
		-test.benchmem \
		-test.count=1 \
		-test.benchtime="$BENCHTIME" > "$raw"

	if [[ "$round" -eq 1 ]]; then
		grep -v -E '^(PASS|ok[[:space:]])' "$raw" >> "$dest"
	else
		grep -E '^Benchmark' "$raw" >> "$dest"
	fi
}

echo "Running $COUNT interleaved rounds (bench=$BENCH benchtime=$BENCHTIME engine=$ENGINE)..." >&2
for ((round = 1; round <= COUNT; round++)); do
	printf '  round %d/%d\n' "$round" "$COUNT" >&2
	if (( round % 2 == 1 )); then
		run_sample "$tmp_dir/base.test" "$base_out" "$round"
		run_sample "$tmp_dir/head.test" "$head_out" "$round"
	else
		run_sample "$tmp_dir/head.test" "$head_out" "$round"
		run_sample "$tmp_dir/base.test" "$base_out" "$round"
	fi
done

echo >&2
"$benchstat_bin" "${BASE}@${base_short}=${base_out}" "working-tree=${head_out}"
if [[ -n "$BENCH_OUT" ]]; then
	echo "Saved raw results to $base_out and $head_out" >&2
fi
