COMPOSE ?= docker compose

-include .env
export

.PHONY: setup format lint typecheck test audit schemas schemas-check check \
	compose-up compose-down migrate go-test

setup:
	uv sync --all-packages
	uv run pre-commit install

format:
	uv run ruff format .
	uv run ruff check --fix .

lint:
	uv run ruff format --check .
	uv run ruff check .

typecheck:
	uv run pyright

test:
	uv run pytest

# The npm sandbox's Go extractor and trace collector. Needs Go; not part of check.
go-test:
	cd modules/dast/runtime/npm/analysis/extractor && go test ./...
	cd modules/dast/runtime/npm/sandbox/trace-collector && go test ./...

audit:
	uv run pip-audit

schemas:
	uv run hyena-contracts export --output schemas

schemas-check:
	@tmp=$$(mktemp -d); \
	uv run hyena-contracts export --output $$tmp; \
	diff -ru schemas $$tmp; status=$$?; \
	rm -rf $$tmp; \
	exit $$status

check: lint typecheck schemas-check test audit

compose-up:
	$(COMPOSE) -f infra/compose.yaml up -d postgres

compose-down:
	$(COMPOSE) -f infra/compose.yaml down

migrate:
	uv run alembic upgrade head
