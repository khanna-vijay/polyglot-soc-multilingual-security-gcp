# Polyglot SOC reference kit. Every target here runs offline.
.PHONY: help sync test lint fmt demo eval clean

help:   ## list targets
	@grep -hE '^[a-z]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-8s %s\n", $$1, $$2}'

sync:   ## install the project and dev tools into .venv
	uv sync

test:   ## run the test suite
	uv run pytest

lint:   ## ruff
	uv run ruff check .

fmt:    ## ruff autofix
	uv run ruff check --fix .

demo:   ## mask → pivot → localize → ThreatGraph → evaluation, with offline engines
	uv run polyglot demo

eval:   ## evaluation harness on the sample corpus; prints the routing table
	uv run polyglot eval

clean:  ## remove caches
	rm -rf .pytest_cache .ruff_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
