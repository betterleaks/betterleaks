#!/usr/bin/env bash
# Prepare pinned real-world benchmark repositories in the local cache directory
# (default: ~/Library/Caches/betterleaks/bench-repos on macOS,
# $XDG_CACHE_HOME/betterleaks/bench-repos or ~/.cache/betterleaks/bench-repos on Linux).
#
# Examples:
#   ./scripts/bench-real-prep.sh                       # Small tier (betterleaks, flask, curl)
#   ./scripts/bench-real-prep.sh -tier medium          # Medium tier (django, rails, ruby, prometheus)
#   ./scripts/bench-real-prep.sh -tier big             # Big tier (gitlab, linux)
#   ./scripts/bench-real-prep.sh -repos django,rails   # Specific repositories
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

exec go run ./internal/bench/cmd/benchreal prepare "$@"
