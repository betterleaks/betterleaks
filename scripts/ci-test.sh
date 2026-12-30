#!/usr/bin/env bash
# Runs every test once, without -race, for CI.
#
# sources/gogit starts thousands of git processes one at a time, which is slow
# on Windows. Its tests need t.Setenv, which rules out t.Parallel, so split them
# across processes and run them beside the other packages.
set -euo pipefail

shards=4
out=${1:?usage: ci-test.sh <output-dir>}
mkdir -p "$out"
out=$(cd "$out" && pwd)
bin="$out/gogit.test$(go env GOEXE)"

go test -c -o "$bin" ./sources/gogit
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
	cd sources/gogit
	gotestsum --jsonfile "$out/gogit-$1.jsonl" --raw-command -- \
		go tool test2json -t -p github.com/betterleaks/betterleaks/v2/sources/gogit \
		"$bin" -test.v=test2json -test.paniconexit0 -test.timeout=10m -test.run "^($pattern)\$"
}

others() {
	local packages
	packages=$(go list ./... | grep -v '/sources/gogit$')
	# shellcheck disable=SC2086 # One argument per package.
	gotestsum --jsonfile "$out/others.jsonl" -- $packages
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
