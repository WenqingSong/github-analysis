SHELL := /bin/bash
COMPOSE := docker compose
SERVICE := api

.DEFAULT_GOAL := help

.PHONY: help build up down test test-integration test-assembly smoke-live lint fmt fmt-check shell logs check verify

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

build: ## Build the api image (gitleaks + python deps)
	$(COMPOSE) build $(SERVICE)

up: ## Start the api container in the background
	$(COMPOSE) up -d $(SERVICE)

down: ## Stop and remove containers (volumes are kept)
	$(COMPOSE) down

test: ## Run the backend test suite inside the container
	$(COMPOSE) run --rm -e AI_MODE=mock $(SERVICE) pytest

test-integration: ## Run only the integration suites (api + persistence + assembly)
	$(COMPOSE) run --rm $(SERVICE) pytest tests/integration -q

test-assembly: ## Run only the BE-09 cross-module assembly tests
	$(COMPOSE) run --rm $(SERVICE) pytest tests/integration/assembly -q

smoke-live: ## Real public GitHub end-to-end scan (requires network access)
	$(COMPOSE) run --rm -e REPOLENS_LIVE_GITHUB=1 -e AI_MODE=mock $(SERVICE) \
		pytest tests/integration/assembly/test_github_live_e2e.py -v

lint: ## Static checks (ruff) inside the container
	$(COMPOSE) run --rm $(SERVICE) ruff check app tests

fmt: ## Format and auto-fix inside the container
	$(COMPOSE) run --rm $(SERVICE) ruff format app tests
	$(COMPOSE) run --rm $(SERVICE) ruff check --fix app tests

fmt-check: ## Verify formatting without changing files
	$(COMPOSE) run --rm $(SERVICE) ruff format --check app tests

shell: ## Interactive shell in a throwaway container
	$(COMPOSE) run --rm $(SERVICE) bash

logs: ## Follow api logs
	$(COMPOSE) logs -f --tail=100 $(SERVICE)

check: lint test ## lint + test

verify: lint fmt-check test ## lint + format check + test (release gate)
