GO ?= go

GOLANGCI_LINT_VERSION = 2.16.0
ZEITGEIST_VERSION = 0.11.0
SHFMT_VERSION = v3.15.0
SHELLCHECK_VERSION = v0.12.0
KUBERNIX_VERSION = 1.0.0
MDTOC_VERSION = v1.4.0
COSIGN_VERSION = 3.1.6
CRANE_VERSION = 0.22.1
GOVULNCHECK_VERSION = v1.10.0
PRETTIER_VERSION = 3.10.2
MARKDOWNLINT_VERSION = 0.24.2
DASHBOARD_LINTER_VERSION = 0.5.2
HELM_VERSION = 4.3.3
KUBECONFORM_VERSION = 0.8.0
GORELEASER_VERSION = 2.20.5

# SHA-256 checksums for downloaded tools, named <TOOL>_SHA256_<os>_<arch>.
# Downloads fail when no checksum is pinned for the current platform.
GOLANGCI_LINT_SHA256_linux_amd64 = 9bb2f6f4a1d527a30f4dbf185efcb6435e86578f3bef62eb0a476467ca15e758
GOLANGCI_LINT_SHA256_linux_arm64 = 528fd13315d32c624407cbd1f8e0193cbb469c3911ff5c998fbc5a40091e1066
GOLANGCI_LINT_SHA256_darwin_amd64 = 7710ab59de86192b35ec8426689c2f872a76ee4bd9bb32d1b5250a46bcdbe073
GOLANGCI_LINT_SHA256_darwin_arm64 = 8f3104e0d219eab74e020263cc3b7a19f5b8868bbf4778ccce2eaaa86bfe5bcf

ZEITGEIST_SHA256_linux_amd64 = ebad20e594b6b85dbf189a7fbaeca679d3ad20b2d584a44b4f233d550678b06c
ZEITGEIST_SHA256_linux_arm64 = a68cae2815362b58940b7cca907f5002fa5dfeb6134eeae87d18db0ea3662f56
ZEITGEIST_SHA256_darwin_amd64 = b8a05f123560aff1dac139633e06d8d3f1582047ead17bf6f2ccb4cb60b0cc6c
ZEITGEIST_SHA256_darwin_arm64 = fa7a210a93b46d9df56e8d4cc3fe3edf6740553649947a9eda6d002c0a367a1d

SHFMT_SHA256_linux_amd64 = f2492d84c0608cccadabf7b1f94f0b669352f17c5d19ecac5f1418b6835f5e41
SHFMT_SHA256_linux_arm64 = 80d76b688845a088c186a33842ab92678de473535e8c4a52a8777d0c69bd435a
SHFMT_SHA256_darwin_amd64 = 443074cbeda9421d3733e33f2600f918f92a0e3386dfd012379a7c933f06e89d
SHFMT_SHA256_darwin_arm64 = f47c095e05b61181986ae2043ff5025b6b7232ac194a75f519ab3f8e364653a9

SHELLCHECK_SHA256_linux_amd64 = 28827970d4166f58329182a0593f506ea54b40e34f18414ff43392baff9dc754
SHELLCHECK_SHA256_linux_arm64 = ce1d8583a588c1065afc6808ee2d80746d463228323281e625300b3c5df35491
SHELLCHECK_SHA256_darwin_amd64 = 31b90f7479ff233e612e5a30b8120bd16194bc7453e9dfdbec40328ad791850a
SHELLCHECK_SHA256_darwin_arm64 = 4ea9ce683eb2a3350fb87940161b0c2c15e5d98dff3f410860401c9c9664c11a

# kubernix only ships Linux binaries.
KUBERNIX_SHA256_linux_amd64 = f49601e95b2326a9833478644b102efa7550011c3854665fa5f993767b0d296c
KUBERNIX_SHA256_linux_arm64 = 2253813bc8714d395555c96c35de797ce63beb7093daf3c44bb5ce376f479ba4

COSIGN_SHA256_linux_amd64 = 318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
COSIGN_SHA256_linux_arm64 = bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334
COSIGN_SHA256_darwin_amd64 = a91eebd5824c1d40a2f3fb730a65f470ec0acf99e5c63dc7b79c322eeb9b5549
COSIGN_SHA256_darwin_arm64 = 0ce6045c42e9f21427b3a8b70d54b130ca35cdd88a38358cc303fc6fec7366ba

CRANE_SHA256_linux_amd64 = 0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0
CRANE_SHA256_linux_arm64 = 898c0cff975f898a33e8c4580bdafb0e7c02c7faa33374e946762f97c4ab7110
CRANE_SHA256_darwin_amd64 = 6fedd06a648c11335f0e8b9547e4783002c30e9336047fec292942cd518bb799
CRANE_SHA256_darwin_arm64 = 2231fc8df8806d20d680ff1225db44e095a55dd6ac1ae8eced4faf4b278b78fb

DASHBOARD_LINTER_SHA256_linux_amd64 = 108004b1020eac3f578752d3245def9180ea08667fe25d54a09a422039b13aab
DASHBOARD_LINTER_SHA256_linux_arm64 = 7dae2f1882dc1dcedd9d65a54115b4d9a579579d8f7a4667b169fcb8508487b3
DASHBOARD_LINTER_SHA256_darwin_amd64 = 8b9f8e243ceadbab57f324044f160a2465dca661a20c69d4ffbd4c39783271d9
DASHBOARD_LINTER_SHA256_darwin_arm64 = 5650f91773b0fa96a0f9ad7cd778853f0848b63cfd80f30e467dcc22cc468af7

HELM_SHA256_linux_amd64 = 6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656
HELM_SHA256_linux_arm64 = 4df87b2eb63600185b960efb3eb16524e4cc50a0165555943639fae4ca462637
HELM_SHA256_darwin_amd64 = 5507653dc84c6df03802241446486777b421737ea15cf16f5bc59db8b31244fe
HELM_SHA256_darwin_arm64 = f9159afca8952e25e7fd4f9b74b07cb402b11a6c38c5366f930cfd2ef27f5462

KUBECONFORM_SHA256_linux_amd64 = 9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883
KUBECONFORM_SHA256_linux_arm64 = 1f53fc8e81258197a35e8603054162a5af1de8c5af13746c71ab680d9534ed87
KUBECONFORM_SHA256_darwin_amd64 = 71dbc87ac9f24099a62b93570e65aa06312ba6ac8aea63b7f86e9d999edf5a92
KUBECONFORM_SHA256_darwin_arm64 = f84f4dfbebf4a6b0b230385fa065a39ea35e02608c2b50d025dcf64775a69d67

GORELEASER_SHA256_linux_amd64 = ec0820f23721d75a7ab89286ef21d5bcc4693c499c8a4e2872de34bc7289fa7f
GORELEASER_SHA256_linux_arm64 = c2abfb9d843cf9883274678ad169633c3c27889c531d72c814241b1032026eb3
GORELEASER_SHA256_darwin_amd64 = d2d2e8431681a97f9ea4fa6d260c090f24e3ffb7b332ab06460b49ee69cf9dd0
GORELEASER_SHA256_darwin_arm64 = 9e7f980b6d09e98d257570f2404232c4dfbec734d3812eabff6bf0d99277a3cf

# verify_checksum verifies a downloaded file against the SHA-256 checksum
# pinned for the current OS and architecture. It fails closed and removes the
# file when no checksum is pinned or when the checksum does not match. It uses
# sha256sum on Linux and falls back to "shasum -a 256" on macOS.
# Usage: $(call verify_checksum,file,TOOL)
define verify_checksum
	expected="$($(2)_SHA256_$(OS)_$(ARCH))"; \
	if [ -z "$$expected" ]; then \
		echo "ERROR: no pinned SHA-256 checksum for $(2) on $(OS)/$(ARCH)" >&2; \
		rm -f "$(1)"; \
		exit 1; \
	fi; \
	if command -v sha256sum >/dev/null 2>&1; then \
		actual="$$(sha256sum "$(1)" | cut -d ' ' -f 1)"; \
	else \
		actual="$$(shasum -a 256 "$(1)" | cut -d ' ' -f 1)"; \
	fi; \
	if [ "$$actual" != "$$expected" ]; then \
		echo "ERROR: SHA-256 mismatch for $(1): expected $$expected, got $$actual" >&2; \
		rm -f "$(1)"; \
		exit 1; \
	fi
endef

VERSION ?= $(shell (git describe --tags --always --dirty 2>/dev/null || sed -n 's/^var version = "\(.*\)"/\1/p' cmd/nri-supply-chain/main.go) | sed 's/^v//')
BUILD_DIR := build
GOLANGCI_LINT := $(BUILD_DIR)/golangci-lint
ZEITGEIST := $(BUILD_DIR)/zeitgeist
SHFMT := $(BUILD_DIR)/shfmt
SHELLCHECK := $(BUILD_DIR)/shellcheck
KUBERNIX := $(BUILD_DIR)/kubernix
MDTOC := $(BUILD_DIR)/mdtoc
COSIGN := $(BUILD_DIR)/cosign
CRANE := $(BUILD_DIR)/crane
GOVULNCHECK := $(BUILD_DIR)/govulncheck
DASHBOARD_LINTER := $(BUILD_DIR)/dashboard-linter
HELM := $(BUILD_DIR)/helm
KUBECONFORM := $(BUILD_DIR)/kubeconform
GORELEASER := $(BUILD_DIR)/goreleaser

# Each downloaded tool depends on a stamp named after its version, so changing
# a *_VERSION downloads the tool again instead of reusing the binary in build/.
# Creating a stamp removes the other stamps of the same tool, which also covers
# switching back to a version that was used before.
STAMP_DIR := $(BUILD_DIR)/.stamps
stamp = $(STAMP_DIR)/$(1)@$(2)

$(STAMP_DIR)/%:
	@mkdir -p $(STAMP_DIR)
	@rm -f $(STAMP_DIR)/$(firstword $(subst @, ,$*))@*
	@touch $@

ARCH ?= $(shell uname -m | \
	sed 's/x86_64/amd64/' | \
	sed 's/aarch64/arm64/')

OS ?= $(shell uname -s | tr '[:upper:]' '[:lower:]')

# Architecture and OS spellings used by upstream release assets.
UNAME_ARCH = $(if $(filter arm64,$(ARCH)),aarch64,x86_64)
SHELLCHECK_ARCH ?= $(UNAME_ARCH)
CRANE_OS ?= $(if $(filter darwin,$(OS)),Darwin,Linux)
CRANE_ARCH ?= $(if $(filter arm64,$(ARCH)),arm64,x86_64)

COLOR := \033[36m
NOCOLOR := \033[0m

.PHONY: all
all: build ## Build the project

.PHONY: help
help: ## Display this help
	@awk \
		-v "col=$(COLOR)" -v "nocol=$(NOCOLOR)" \
		' \
			BEGIN { \
				FS = ":.*##" ; \
				printf "\nUsage:\n  make %s<target>%s\n\n", col, nocol; \
			} \
			/^[a-zA-Z0-9_-]+:.*?##/ { \
				printf "  %s%-25s%s %s\n", col, $$1, nocol, $$2 \
			} \
			/^##@/ { \
				printf "\n%s%s%s\n", col, substr($$0, 5), nocol \
			} \
		' $(MAKEFILE_LIST)

##@ Build

.PHONY: build
build: ## Build the nri-supply-chain binary (static)
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 $(GO) build -mod=vendor -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BUILD_DIR)/nri-supply-chain ./cmd/nri-supply-chain/

PREFIX ?= /usr/local

.PHONY: install
install: build ## Install the binary to $(PREFIX)/bin
	install -D -m 0755 $(BUILD_DIR)/nri-supply-chain $(PREFIX)/bin/nri-supply-chain

.PHONY: docker-build
docker-build: ## Build the container image locally
	docker build -t nri-supply-chain:$(VERSION) --build-arg VERSION=$(VERSION) .

##@ Development

.PHONY: test
test: ## Run tests with race detection and coverage report
	@mkdir -p $(BUILD_DIR)
	$(GO) test -v -race -count=1 -coverprofile=$(BUILD_DIR)/coverage.out -covermode=atomic -coverpkg=./... ./...
	$(GO) tool cover -html=$(BUILD_DIR)/coverage.out -o $(BUILD_DIR)/coverage.html

FUZZTIME ?= 30s

.PHONY: fuzz
fuzz: ## Run all fuzz tests (use FUZZTIME to adjust, default 30s)
	@for pkg in $$($(GO) list ./...); do \
		for target in $$($(GO) test -list 'Fuzz.*' $$pkg 2>/dev/null | grep '^Fuzz'); do \
			echo "fuzzing $$pkg $$target"; \
			$(GO) test -fuzz=$$target -fuzztime=$(FUZZTIME) $$pkg || exit 1; \
		done; \
	done

.PHONY: bench
bench: ## Run benchmark tests
	$(GO) test -bench=. -benchmem -count=1 -run=^$$ ./...

##@ Test

.PHONY: integration
integration: build ## Run bats integration tests
	bats --jobs $(shell nproc 2>/dev/null || sysctl -n hw.ncpu) test/integration/

.PHONY: e2e
e2e: build $(KUBERNIX) $(COSIGN) $(CRANE) $(HELM) ## Run bats e2e tests (requires root and Nix)
	bats test/e2e/

##@ Release

.PHONY: snapshot
snapshot: $(GORELEASER) ## Run goreleaser snapshot build
	$(GORELEASER) release --snapshot --skip=sign --clean

##@ Verification

.PHONY: verify-all
verify-all: lint verify-shfmt verify-shellcheck verify-mdtoc verify-jsonschema verify-helm verify-manifests verify-tidy verify-mod verify-vendor verify-no-test-deps verify-dependencies govulncheck verify-prettier verify-markdownlint verify-typos verify-dashboard ## Run all verification targets

.PHONY: lint
lint: $(GOLANGCI_LINT) ## Run golangci-lint
	$(GOLANGCI_LINT) run

$(GOLANGCI_LINT): $(call stamp,golangci-lint,$(GOLANGCI_LINT_VERSION))
	@mkdir -p $(BUILD_DIR)
	curl -sSfL -o $(BUILD_DIR)/golangci-lint.tar.gz \
		https://github.com/golangci/golangci-lint/releases/download/v$(GOLANGCI_LINT_VERSION)/golangci-lint-$(GOLANGCI_LINT_VERSION)-$(OS)-$(ARCH).tar.gz
	$(call verify_checksum,$(BUILD_DIR)/golangci-lint.tar.gz,GOLANGCI_LINT)
	tar xmfz $(BUILD_DIR)/golangci-lint.tar.gz -C $(BUILD_DIR) --strip-components=1 \
		golangci-lint-$(GOLANGCI_LINT_VERSION)-$(OS)-$(ARCH)/golangci-lint
	rm $(BUILD_DIR)/golangci-lint.tar.gz

SHELL_FILES = $(eval SHELL_FILES := $(shell find . -not -path './build/*' -not -path './dist/*' -not -path './vendor/*' -not -path './.claude/*' \( -name '*.sh' -o -name '*.bash' -o -name '*.bats' \) | sort))$(SHELL_FILES)

.PHONY: verify-shfmt
verify-shfmt: $(SHFMT) ## Verify shell script formatting
	$(SHFMT) -d $(SHELL_FILES)

.PHONY: verify-shellcheck
verify-shellcheck: $(SHELLCHECK) ## Run shellcheck on shell scripts
	$(SHELLCHECK) $(SHELL_FILES)

.PHONY: verify-mdtoc
verify-mdtoc: $(MDTOC) ## Verify table of contents in docs
	@fail=0; for f in README.md docs/*.md; do $(MDTOC) --inplace --dryrun "$$f" || fail=1; done; exit $$fail

.PHONY: verify-jsonschema
verify-jsonschema: build ## Verify JSON Schemas in docs match CLI output
	@command -v jq >/dev/null 2>&1 || { echo "ERROR: jq is required for verify-jsonschema"; exit 1; }
	@generated=$$($(BUILD_DIR)/nri-supply-chain json-schema policy | jq -S .); \
	[ -n "$$generated" ] || { echo "ERROR: empty policy schema output"; exit 1; }; \
	embedded=$$(sed -n '/<!-- jsonschema-start -->/,/<!-- jsonschema-end -->/p' docs/policy.md \
		| sed -n '/^```json$$/,/^```$$/p' | sed '1d;$$d' | jq -S .); \
	[ -n "$$embedded" ] || { echo "ERROR: no schema found in docs/policy.md"; exit 1; }; \
	if [ "$$generated" != "$$embedded" ]; then \
		echo "ERROR: JSON Schema in docs/policy.md is out of date."; \
		echo "Run 'nri-supply-chain json-schema policy' and update the schema section."; \
		exit 1; \
	fi
	@generated=$$($(BUILD_DIR)/nri-supply-chain json-schema result | jq -S .); \
	[ -n "$$generated" ] || { echo "ERROR: empty result schema output"; exit 1; }; \
	embedded=$$(sed -n '/<!-- verify-jsonschema-start -->/,/<!-- verify-jsonschema-end -->/p' docs/config.md \
		| sed -n '/^```json$$/,/^```$$/p' | sed '1d;$$d' | jq -S .); \
	[ -n "$$embedded" ] || { echo "ERROR: no schema found in docs/config.md"; exit 1; }; \
	if [ "$$generated" != "$$embedded" ]; then \
		echo "ERROR: JSON Schema in docs/config.md is out of date."; \
		echo "Run 'nri-supply-chain json-schema result' and update the schema section."; \
		exit 1; \
	fi

.PHONY: verify-helm
verify-helm: $(HELM) ## Lint and render the Helm chart
	$(HELM) lint --strict deploy/helm/nri-supply-chain
	$(HELM) template nri-supply-chain deploy/helm/nri-supply-chain --namespace nri-supply-chain > /dev/null

.PHONY: verify-manifests
verify-manifests: build $(HELM) $(KUBECONFORM) ## Validate raw and Helm manifests, their embedded config, and drift
	BINARY=$(BUILD_DIR)/nri-supply-chain HELM=$(HELM) KUBECONFORM=$(KUBECONFORM) \
		hack/verify-manifests.sh

.PHONY: verify-tidy
verify-tidy: ## Verify go.mod is tidy
	$(GO) mod tidy
	git diff --exit-code go.mod go.sum

.PHONY: verify-mod
verify-mod: ## Verify module dependencies match go.sum
	$(GO) mod verify

.PHONY: vendor
vendor: ## Update vendor directory
	$(GO) mod vendor

.PHONY: verify-vendor
verify-vendor: ## Verify vendor directory is in sync
	$(GO) mod vendor
	git diff --exit-code vendor/
	@untracked=$$(git ls-files --others vendor/); \
	if [ -n "$$untracked" ]; then \
		echo "ERROR: go mod vendor created files that are not committed:"; \
		echo "$$untracked"; \
		exit 1; \
	fi

# Test-only packages that must never be linked into the plugin binary.
TEST_ONLY_PACKAGES = github.com/sigstore/sigstore-go/pkg/testing/ca

.PHONY: verify-no-test-deps
verify-no-test-deps: ## Verify test-only packages are not linked into the binary
	@deps=$$($(GO) list -mod=vendor -deps ./cmd/...) || exit 1; \
	fail=0; for pkg in $(TEST_ONLY_PACKAGES); do \
		if printf '%s\n' "$$deps" | grep -qx "$$pkg"; then \
			echo "ERROR: test-only package $$pkg is linked into ./cmd/..."; fail=1; \
		fi; \
	done; exit $$fail

.PHONY: verify-dependencies
verify-dependencies: $(ZEITGEIST) ## Verify external dependencies
	$(ZEITGEIST) validate --local-only --base-path . --config dependencies.yaml

.PHONY: verify-typos
verify-typos: ## Check for typos in source files
	typos

.PHONY: verify-prettier
verify-prettier: ## Verify file formatting with prettier
	npx prettier@$(PRETTIER_VERSION) --check .

.PHONY: verify-markdownlint
verify-markdownlint: ## Lint Markdown files with markdownlint-cli2
	npx markdownlint-cli2@$(MARKDOWNLINT_VERSION) "**/*.md" "#vendor" "#build" "#dist" "#node_modules" "#.claude"

.PHONY: verify-dashboard
verify-dashboard: $(DASHBOARD_LINTER) ## Lint Grafana dashboard JSON
	$(DASHBOARD_LINTER) lint deploy/grafana/dashboard.json
	diff deploy/grafana/dashboard.json deploy/helm/nri-supply-chain/files/dashboard.json

$(ZEITGEIST): $(call stamp,zeitgeist,$(ZEITGEIST_VERSION))
	@mkdir -p $(BUILD_DIR)
	curl -sSfL -o $(ZEITGEIST) \
		https://github.com/kubernetes-sigs/zeitgeist/releases/download/v$(ZEITGEIST_VERSION)/zeitgeist-$(ARCH)-$(OS)
	$(call verify_checksum,$(ZEITGEIST),ZEITGEIST)
	chmod +x $(ZEITGEIST)

$(SHFMT): $(call stamp,shfmt,$(SHFMT_VERSION))
	@mkdir -p $(BUILD_DIR)
	curl -sSfL -o $(SHFMT) \
		https://github.com/mvdan/sh/releases/download/$(SHFMT_VERSION)/shfmt_$(SHFMT_VERSION)_$(OS)_$(ARCH)
	$(call verify_checksum,$(SHFMT),SHFMT)
	chmod +x $(SHFMT)

$(SHELLCHECK): $(call stamp,shellcheck,$(SHELLCHECK_VERSION))
	@mkdir -p $(BUILD_DIR)
	curl -sSfL -o $(BUILD_DIR)/shellcheck.tar.xz \
		https://github.com/koalaman/shellcheck/releases/download/$(SHELLCHECK_VERSION)/shellcheck-$(SHELLCHECK_VERSION).$(OS).$(SHELLCHECK_ARCH).tar.xz
	$(call verify_checksum,$(BUILD_DIR)/shellcheck.tar.xz,SHELLCHECK)
	tar xmfJ $(BUILD_DIR)/shellcheck.tar.xz -C $(BUILD_DIR) --strip-components=1 shellcheck-$(SHELLCHECK_VERSION)/shellcheck
	rm $(BUILD_DIR)/shellcheck.tar.xz

$(MDTOC): $(call stamp,mdtoc,$(MDTOC_VERSION))
	@mkdir -p $(BUILD_DIR)
	GOBIN=$(abspath $(BUILD_DIR)) $(GO) install sigs.k8s.io/mdtoc@$(MDTOC_VERSION)
	touch $@

$(KUBERNIX): $(call stamp,kubernix,$(KUBERNIX_VERSION))
	@mkdir -p $(BUILD_DIR)
	curl -sSfL -o $(KUBERNIX) \
		https://github.com/saschagrunert/kubernix/releases/download/v$(KUBERNIX_VERSION)/kubernix-$(UNAME_ARCH)
	$(call verify_checksum,$(KUBERNIX),KUBERNIX)
	chmod +x $(KUBERNIX)

$(COSIGN): $(call stamp,cosign,$(COSIGN_VERSION))
	@mkdir -p $(BUILD_DIR)
	curl -sSfL -o $(COSIGN) \
		https://github.com/sigstore/cosign/releases/download/v$(COSIGN_VERSION)/cosign-$(OS)-$(ARCH)
	$(call verify_checksum,$(COSIGN),COSIGN)
	chmod +x $(COSIGN)

$(CRANE): $(call stamp,crane,$(CRANE_VERSION))
	@mkdir -p $(BUILD_DIR)
	curl -sSfL -o $(BUILD_DIR)/crane.tar.gz \
		https://github.com/google/go-containerregistry/releases/download/v$(CRANE_VERSION)/go-containerregistry_$(CRANE_OS)_$(CRANE_ARCH).tar.gz
	$(call verify_checksum,$(BUILD_DIR)/crane.tar.gz,CRANE)
	tar xmfz $(BUILD_DIR)/crane.tar.gz -C $(BUILD_DIR) crane
	rm $(BUILD_DIR)/crane.tar.gz

$(DASHBOARD_LINTER): $(call stamp,dashboard-linter,$(DASHBOARD_LINTER_VERSION))
	@mkdir -p $(BUILD_DIR)
	curl -sSfL -o $(BUILD_DIR)/dashboard-linter.tar.gz \
		https://github.com/grafana/dashboard-linter/releases/download/v$(DASHBOARD_LINTER_VERSION)/dashboard-linter_$(DASHBOARD_LINTER_VERSION)_$(OS)_$(ARCH).tar.gz
	$(call verify_checksum,$(BUILD_DIR)/dashboard-linter.tar.gz,DASHBOARD_LINTER)
	tar xmfz $(BUILD_DIR)/dashboard-linter.tar.gz -C $(BUILD_DIR) dashboard-linter
	rm $(BUILD_DIR)/dashboard-linter.tar.gz

$(HELM): $(call stamp,helm,$(HELM_VERSION))
	@mkdir -p $(BUILD_DIR)
	curl -sSfL -o $(BUILD_DIR)/helm.tar.gz \
		https://get.helm.sh/helm-v$(HELM_VERSION)-$(OS)-$(ARCH).tar.gz
	$(call verify_checksum,$(BUILD_DIR)/helm.tar.gz,HELM)
	tar xmfz $(BUILD_DIR)/helm.tar.gz -C $(BUILD_DIR) --strip-components=1 $(OS)-$(ARCH)/helm
	rm $(BUILD_DIR)/helm.tar.gz

$(KUBECONFORM): $(call stamp,kubeconform,$(KUBECONFORM_VERSION))
	@mkdir -p $(BUILD_DIR)
	curl -sSfL -o $(BUILD_DIR)/kubeconform.tar.gz \
		https://github.com/yannh/kubeconform/releases/download/v$(KUBECONFORM_VERSION)/kubeconform-$(OS)-$(ARCH).tar.gz
	$(call verify_checksum,$(BUILD_DIR)/kubeconform.tar.gz,KUBECONFORM)
	tar xmfz $(BUILD_DIR)/kubeconform.tar.gz -C $(BUILD_DIR) kubeconform
	rm $(BUILD_DIR)/kubeconform.tar.gz

$(GORELEASER): $(call stamp,goreleaser,$(GORELEASER_VERSION))
	@mkdir -p $(BUILD_DIR)
	curl -sSfL -o $(BUILD_DIR)/goreleaser.tar.gz \
		https://github.com/goreleaser/goreleaser/releases/download/v$(GORELEASER_VERSION)/goreleaser_$(CRANE_OS)_$(CRANE_ARCH).tar.gz
	$(call verify_checksum,$(BUILD_DIR)/goreleaser.tar.gz,GORELEASER)
	tar xmfz $(BUILD_DIR)/goreleaser.tar.gz -C $(BUILD_DIR) goreleaser
	rm $(BUILD_DIR)/goreleaser.tar.gz

$(GOVULNCHECK): $(call stamp,govulncheck,$(GOVULNCHECK_VERSION))
	@mkdir -p $(BUILD_DIR)
	GOBIN=$(abspath $(BUILD_DIR)) $(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	touch $@

.PHONY: govulncheck
govulncheck: $(GOVULNCHECK) ## Run govulncheck
	$(GOVULNCHECK) ./cmd/...

##@ Maintenance

.PHONY: tidy
tidy: ## Run go mod tidy
	$(GO) mod tidy

.PHONY: clean
clean: ## Remove build and release artifacts
	rm -rf $(BUILD_DIR) dist
