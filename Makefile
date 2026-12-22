.PHONY: test test-cover failfast profile clean format build config newrule \
	bench bench-scan bench-fs bench-git bench-mem bench-micro bench-compare bench-rules \
	bench-real-list bench-real-prep bench-real bench-real-compare

PKG=github.com/betterleaks/betterleaks/v2
VERSION ?= $(shell tag=$$(git describe --tags --exact-match --match 'v2.*' 2>/dev/null); if [ -n "$$tag" ] && [ -z "$$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then printf '%s\n' "$$tag" | sed 's/^v//'; else echo dev; fi)
LDFLAGS=-ldflags "-X=github.com/betterleaks/betterleaks/v2/version.Version=$(VERSION)"
COVER=--cover --coverprofile=cover.out
BENCH ?= ^(BenchmarkStartup|BenchmarkScan|BenchmarkFS|BenchmarkGit)
BENCH_COUNT ?= 6
BENCH_TIME ?= 200ms
BENCH_ENGINE ?= re2
BASE ?= main
TIER ?= small
MODES ?= fs,git
WARMUP ?= 1
JOBS ?= 0

test-cover:
	go test -v ./... --race $(COVER) $(PKG)
	go tool cover -html=cover.out

format:
	go fmt ./...

test: config/betterleaks.toml format
	go test -v --race ./... $(PKG)

failfast: format
	go test -failfast ./...

build:
	go build $(LDFLAGS) -o betterleaks .

lint:
	golangci-lint run

clean:
	rm -rf profile
	find . -type f -name '*.got.*' -delete
	find . -type f -name '*.out' -delete

profile: build
	./scripts/profile.sh './betterleaks' '.'

# The config package embeds config/betterleaks.toml, so nothing that imports
# it, the generator included, builds while the file is missing. Bootstrap it
# from an empty placeholder, and remove the placeholder if generation fails so
# a build can't silently embed an empty default config.
BOOTSTRAP_CONFIG = test -f config/betterleaks.toml || { touch config/betterleaks.toml && go generate ./rules || { rm -f config/betterleaks.toml; exit 1; }; }

# Test every rule, then regenerate the default config from rules/.
config:
	@$(BOOTSTRAP_CONFIG)
	go test ./rules/... ./internal/rulebuilder
	go generate ./rules

# Scaffold a provider's rule file: make newrule NAME=acme
# For an OAuth client ID and secret pair: make newrule NAME=acme KIND=oauth
newrule:
	@case "$(NAME)" in ''|*[!abcdefghijklmnopqrstuvwxyz0123456789]*) echo 'usage: make newrule NAME=acme [KIND=oauth] (lowercase letters and digits)' >&2; exit 2;; esac
	@case "$(KIND)" in ''|oauth) ;; *) echo 'KIND must be empty or oauth' >&2; exit 2;; esac
	@test ! -e rules/$(NAME).go || { echo 'rules/$(NAME).go already exists; add the rule to it' >&2; exit 1; }
	@sed 's/{{name}}/$(NAME)/g' rules/gen/newrule$(if $(KIND),_$(KIND)).go.tmpl > rules/$(NAME).go
	@gofmt -w rules/$(NAME).go
	@echo 'Created rules/$(NAME).go. Replace its TODOs, then run:'
	@echo '  go test ./rules -run TestRules/$(NAME)'
	@echo '  make config'

config/betterleaks.toml: $(wildcard rules/*.go rules/generic/*.go rules/gen/*.go rules/gen/config.tmpl internal/rulebuilder/*.go)
	@$(BOOTSTRAP_CONFIG)
	go generate ./rules
	@touch $@ # the generator leaves an unchanged file alone; mark it current

# Offline macro benchmark suite (override with BENCH=, COUNT=, BENCHTIME=, ENGINE=re2|stdlib|both).
BENCH_PKG ?= ./internal/bench
MICRO_BENCH ?= $(if $(filter command line environment,$(origin BENCH)),$(BENCH),.)
COUNT ?= $(BENCH_COUNT)
BENCHTIME ?= $(BENCH_TIME)
ENGINE ?= $(BENCH_ENGINE)
REAL_COUNT ?= $(if $(filter command line environment,$(origin COUNT)),$(COUNT),5)
PARITY_FLAG = $(if $(filter 1 true yes,$(ALLOW_PARITY_DIFF)),-allow-parity-diff,)
FORCE_FLAG = $(if $(filter 1 true yes,$(FORCE)),-force,)

bench:
	@$(BOOTSTRAP_CONFIG)
	BETTERLEAKS_BENCH_ENGINE=$(ENGINE) go test -run='^$$' -bench='$(BENCH)' -benchmem -count=$(COUNT) -benchtime=$(BENCHTIME) ./internal/bench

bench-scan:
	@$(MAKE) --no-print-directory bench BENCH='^(BenchmarkStartup|BenchmarkScan)'

bench-fs:
	@$(MAKE) --no-print-directory bench BENCH='^BenchmarkFS'

bench-git:
	@$(MAKE) --no-print-directory bench BENCH='^BenchmarkGit'

bench-mem:
	@$(BOOTSTRAP_CONFIG)
	BETTERLEAKS_BENCH_ENGINE=$(ENGINE) go test -run='^$$' -bench='^BenchmarkMemory' -benchmem -count=$(COUNT) -benchtime=1x ./internal/bench

bench-micro:
	@$(BOOTSTRAP_CONFIG)
	go test -run='^$$' -bench='$(MICRO_BENCH)' -benchmem -count=$(COUNT) -benchtime=$(BENCHTIME) $$(go list ./... | grep -v '/internal/bench\(/\|$$\)')

bench-compare:
	@$(BOOTSTRAP_CONFIG)
	BASE='$(BASE)' PKG='$(BENCH_PKG)' BENCH='$(BENCH)' COUNT='$(COUNT)' BENCHTIME='$(BENCHTIME)' ENGINE='$(ENGINE)' OVERLAY_BENCH='$(OVERLAY_BENCH)' BENCH_OUT='$(BENCH_OUT)' ./scripts/bench-compare.sh

TOP ?= 20
PROBE_ALL_FLAG = $(if $(filter 1 true yes,$(PROBE_ALL)),-probe-all,)
RULES_TIER ?= $(if $(filter command line environment,$(origin TIER)),$(TIER),)
RULES_MODES ?= $(if $(filter command line environment,$(origin MODES)),$(MODES),fs)
RULES_JOBS ?= $(if $(filter command line environment,$(origin JOBS)),$(JOBS),1)

# Profile rules (static narrowing + adversarial 64KB re2/stdlib probe + corpus timings).
# Defaults to live rules/ against the offline corpus and auto-spotlights rules changed vs BASE.
# Override with RULE=acme*, CONFIG=custom.toml, TIER=small, REPOS=django, TARGET=/path, TOP=20, PROBE_ALL=1.
bench-rules:
	@$(BOOTSTRAP_CONFIG)
	@go run ./internal/bench/cmd/benchrules \
		-rule '$(RULE)' \
		-base '$(BASE)' \
		-config '$(CONFIG)' \
		-engine '$(ENGINE)' \
		-top '$(TOP)' \
		-tier '$(RULES_TIER)' \
		-repos '$(REPOS)' \
		-target '$(TARGET)' \
		-modes '$(RULES_MODES)' \
		-cache '$(BENCH_CACHE)' \
		-jobs '$(RULES_JOBS)' \
		$(PROBE_ALL_FLAG)

# Real-world CLI benchmark suite against pinned cached repositories
# (override with TIER=small|medium|big|all, REPOS=django,rails, MODES=fs,git, BENCH_CACHE=, COUNT=).
bench-real-list:
	@go run ./internal/bench/cmd/benchreal list -cache '$(BENCH_CACHE)'

bench-real-prep:
	@./scripts/bench-real-prep.sh -tier '$(TIER)' -repos '$(REPOS)' -cache '$(BENCH_CACHE)' $(FORCE_FLAG)

bench-real:
	@$(BOOTSTRAP_CONFIG)
	go run ./internal/bench/cmd/benchreal run -tier '$(TIER)' -repos '$(REPOS)' -modes '$(MODES)' -cache '$(BENCH_CACHE)' -engine '$(ENGINE)' -count '$(REAL_COUNT)' -warmup '$(WARMUP)' -jobs '$(JOBS)'

bench-real-compare:
	@$(BOOTSTRAP_CONFIG)
	go run ./internal/bench/cmd/benchreal compare -base '$(BASE)' -tier '$(TIER)' -repos '$(REPOS)' -modes '$(MODES)' -cache '$(BENCH_CACHE)' -engine '$(ENGINE)' -count '$(REAL_COUNT)' -warmup '$(WARMUP)' -jobs '$(JOBS)' -out '$(BENCH_OUT)' $(PARITY_FLAG)
