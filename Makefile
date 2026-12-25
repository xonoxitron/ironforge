.PHONY: all check test fmt fmt-check clippy doc audit build release verify-nostd docker clean help

CARGO ?= cargo
IMAGE ?= ironforge:local

all: fmt-check clippy test doc

help: ## Show available make targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[38;5;202m%-16s\033[0m %s\n", $$1, $$2}'

check: ## Run cargo check across all workspace crates
	$(CARGO) check --workspace --all-targets

test: ## Run all unit and integration tests
	$(CARGO) test --workspace

fmt: ## Format all Rust sources
	$(CARGO) fmt --all

fmt-check: ## Verify formatting without modifying files
	$(CARGO) fmt --all -- --check

clippy: ## Run strict Clippy lints (-D warnings)
	$(CARGO) clippy --workspace --all-targets -- -D warnings

doc: ## Build workspace documentation with warnings denied
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace --no-deps

verify-nostd: ## Verify intentseal-verify builds and passes tests without default std features
	$(CARGO) check -p intentseal-verify --no-default-features
	$(CARGO) test -p intentseal-verify --no-default-features

audit: ## Run cargo-audit and cargo-deny supply-chain checks
	$(CARGO) audit
	$(CARGO) deny check

build: ## Build debug binary
	$(CARGO) build --workspace

release: ## Build optimized release binary (target/release/ironforge)
	$(CARGO) build --release --bin ironforge

docker: ## Build multi-stage minimal IRONFORGE container image
	docker build -t $(IMAGE) .

clean: ## Remove build artifacts
	$(CARGO) clean
