#!/usr/bin/env bash
# Runs the Go test suite with sources/gogit sharded across processes beside the
# remaining packages.
#
# sources/gogit starts thousands of git processes one at a time, which is slow
# on Windows (and unsharded under -race on Linux). Its tests need t.Setenv,
# which rules out t.Parallel, so split them across processes.
set -euo pipefail

race=0
if [[ ${1:-} == --race ]]; then
	race=1
	shift
fi

out=${1:?usage: ci-test.sh [--race] <output-dir>}
shards=${GOGIT_SHARDS:-4}
mkdir -p "$out"
out=$(cd "$out" && pwd)

bin="$out/gogit.test$(go env GOEXE)"
if ((race)); then
	go test -race -c -o "$bin" ./sources/gogit
else
	go test -c -o "$bin" ./sources/gogit
fi
(cd sources/gogit && "$bin" -test.list '^(Test|Fuzz|Example)') >"$out/gogit.list"
[[ -s "$out/gogit.list" ]] || { echo "no sources/gogit tests found" >&2; exit 1; }

names=() pids=()
start() {
	local name=$1
	shift
	"$@" >"$out/$name.log" 2>&1 &
	names+=("$name") pids+=("$!")
}

shard() {
	local pattern
	pattern=$(awk -v n="$shards" -v i="$1" 'NR % n == i' "$out/gogit.list" | paste -sd '|' -)
	[[ -n "$pattern" ]] || return 0
	cd sources/gogit
	if ((race)); then
		"$bin" -test.paniconexit0 -test.timeout=10m -test.run "^($pattern)\$"
	else
		gotestsum --jsonfile "$out/gogit-$1.jsonl" --raw-command -- \
			go tool test2json -t -p github.com/betterleaks/betterleaks/v2/sources/gogit \
			"$bin" -test.v=test2json -test.paniconexit0 -test.timeout=10m -test.run "^($pattern)\$"
	fi
}

others() {
	local heavy packages
	if ((race)); then
		# The race detector makes regex-heavy tests about 20 times slower. Leave
		# out packages and tests that check generated rules or regex narrowing
		# and start no goroutines; the test job still runs them on both platforms.
		heavy=(./cmd ./sources/container ./scan ./internal/bench/cmd/benchrules)
		packages=$(go list ./... | grep -vE '/(sources/gogit|cmd|sources/container|scan|internal/bench/cmd/benchrules|rules|rules/generic|internal/regexspan|internal/rulebuilder)$')
		# shellcheck disable=SC2086 # One argument per package.
		go test -race \
			-skip '^(TestDefaultCaptureSpans|TestAllRuleNarrowingPreservesGeneratedMatches|TestContextGuardsPreserveGeneratedMatches|TestStructuredRuleWindowsPreserveFindings|TestConfigCheckBuiltin)$' \
			"${heavy[@]}" $packages
	else
		# Start the slowest packages first so none straggle at the end.
		heavy=(./cmd ./sources/container ./rules ./scan ./internal/gitclone ./internal/regexspan)
		packages=$(go list ./... | grep -vE '/(sources/gogit|cmd|sources/container|rules|scan|internal/gitclone|internal/regexspan)$')
		# shellcheck disable=SC2086 # One argument per package.
		gotestsum --jsonfile "$out/others.jsonl" -- "${heavy[@]}" $packages
	fi
}

start others others
for ((i = 0; i < shards; i++)); do
	start "gogit-$i" shard "$i"
done

status=0
for i in "${!pids[@]}"; do
	wait "${pids[$i]}" || status=1
	echo "=== ${names[$i]}"
	cat "$out/${names[$i]}.log"
done
exit "$status"
