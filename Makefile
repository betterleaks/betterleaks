.PHONY: test test-cover failfast profile clean format build config newrule

PKG=github.com/betterleaks/betterleaks/v2
VERSION ?= $(shell tag=$$(git describe --tags --exact-match --match 'v2.*' 2>/dev/null); if [ -n "$$tag" ] && [ -z "$$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then printf '%s\n' "$$tag" | sed 's/^v//'; else echo dev; fi)
LDFLAGS=-ldflags "-X=github.com/betterleaks/betterleaks/v2/version.Version=$(VERSION)"
COVER=--cover --coverprofile=cover.out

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
