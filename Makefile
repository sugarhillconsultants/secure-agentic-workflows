.PHONY: install check docs test lint sbom scan

install:
	pip install -e '.[dev]'

docs:
	python -m saw.docs_checks

test:
	pytest

lint:
	ruff check .
	ruff format --check .

check: docs test lint

# Local equivalents of the CI security job (need syft and trivy installed: brew install syft trivy)
sbom:
	syft dir:. -o spdx-json=sbom.spdx.json

scan:
	trivy fs --scanners vuln,secret,misconfig --exit-code 1 --severity HIGH,CRITICAL .
