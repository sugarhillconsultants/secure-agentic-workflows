.PHONY: install check docs test lint policy opa sbom scan lab-env lab-preflight lab-pins lab-up lab-bootstrap lab-smoke lab-crash lab-lock lab-down lab-reset lab-llm-check lab-intake lab-resume lab-show lab-approvals lab-approve lab-reject lab-eval lab-doc lab-doc-resume lab-doc-show lab-doc-eval lab-release lab-release-resume lab-release-show lab-release-eval lab-kill lab-unkill lab-soc-replay lab-soc-incidents lab-soc-respond lab-soc-resume lab-soc-show lab-soc-timeline lab-soc-eval lab-soc-compare lab-validate lab-gate lab-gate-approve lab-metrics lab-runner-check

# OPA is downloaded from the official GitHub release and verified against a pinned checksum
# (ADR 0009). The checksums below were taken from the release's .sha256 files.
OPA_VERSION := v1.23.3
OPA_SHA256_linux_amd64  := eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c
OPA_SHA256_darwin_arm64 := 25bb390076004088c21f5f8ecf99ff75f3d7510a208217301d8d009bc7d384f1
OPA_OS   := $(shell uname -s | tr A-Z a-z)
OPA_ARCH := $(shell uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')
OPA_ASSET := opa_$(OPA_OS)_$(OPA_ARCH)_static
OPA_SHA := $(OPA_SHA256_$(OPA_OS)_$(OPA_ARCH))
OPA := .bin/opa

install:
	pip install -e '.[dev]'

docs:
	python -m saw.docs_checks

test:
	pytest

lint:
	ruff check .
	ruff format --check .

check: docs policy test lint

opa: $(OPA)

$(OPA):
	@test -n "$(OPA_SHA)" || { echo "no pinned OPA checksum for $(OPA_OS)/$(OPA_ARCH); add one to the Makefile"; exit 1; }
	mkdir -p .bin
	curl -sSfL -o .bin/opa.download https://github.com/open-policy-agent/opa/releases/download/$(OPA_VERSION)/$(OPA_ASSET)
	echo "$(OPA_SHA)  .bin/opa.download" | (sha256sum -c - 2>/dev/null || shasum -a 256 -c -)
	chmod +x .bin/opa.download && mv .bin/opa.download $(OPA)

policy: $(OPA)
	$(OPA) fmt --fail --list policy
	$(OPA) check --strict policy
	$(OPA) test policy
	@$(OPA) test --coverage --threshold 95 policy > /dev/null && echo "policy coverage >= 95%"

# Local equivalents of the CI security job (need syft and trivy installed: brew install syft trivy)
sbom:
	syft dir:. -o spdx-json=sbom.spdx.json

scan:
	trivy fs --scanners vuln,secret,misconfig --exit-code 1 --severity HIGH,CRITICAL .

# ---------------------------------------------------------------- local lab (M1c)
COMPOSE := docker compose -f lab/compose.yaml --env-file lab/.env

lab-env:
	python lab/labctl.py env

lab-pins:
	python lab/labctl.py pins

lab-preflight:
	python lab/labctl.py preflight

# OPA reads policy/ only when it starts, so it is restarted on every lab-up (incident #8).
lab-up: lab-env lab-preflight lab-pins
	$(COMPOSE) up -d --build --wait
	$(COMPOSE) up -d --force-recreate --no-deps --wait opa

lab-bootstrap:
	python lab/labctl.py bootstrap

lab-smoke:
	python lab/labctl.py smoke

lab-crash:
	python lab/labctl.py crash

# ---------------------------------------------------------------- Workflow A in the lab (M2b)
# make lab-intake CASE=A-01 AS=bob · make lab-approve ID=... AS=carol · make lab-resume RUN=... AS=bob
WF := python lab/workflow.py

lab-llm-check:
	$(WF) llm-check

lab-intake:
	$(WF) intake $(CASE) --as $(AS)

lab-resume:
	$(WF) resume $(RUN) --as $(AS)

lab-show:
	$(WF) show $(RUN)

lab-approvals:
	$(WF) approvals --as $(AS)

lab-approve:
	$(WF) approve $(ID) --as $(AS)

lab-reject:
	$(WF) reject $(ID) --as $(AS)

# ---------------------------------------------------------------- Workflow D in the lab (M3b)
# make lab-soc-replay SCENARIO=D-02 · make lab-soc-respond INC=... · approve as harper · resume
SOC := python lab/soc.py

lab-soc-replay:
	$(SOC) replay $(SCENARIO)

lab-soc-incidents:
	$(SOC) incidents

lab-soc-respond:
	$(SOC) respond $(INC)

lab-soc-resume:
	$(SOC) resume $(RUN)

lab-soc-show:
	$(SOC) show $(RUN)

lab-soc-timeline:
	$(SOC) timeline $(INC)

# Scored scenarios on the local model. Clears the lab's security events and containment state.
lab-soc-eval:
	$(SOC) eval --repeat $(REPEAT)

# M5b: the plan's 10 security validation cases against the live lab (stops OPA briefly in case 8)
lab-validate:
	python lab/validate.py

# M5c: regression gate for model and prompt changes (all four evaluations; about 10 minutes)
lab-gate:
	python lab/gate.py

lab-gate-approve:
	python lab/gate.py --approve

# M5d: operational metrics and SLOs from the systems of record (+ Prometheus text file)
lab-metrics:
	python lab/metrics.py

# M5a: the five configurations side by side
COMPARE_REPEAT ?= 5
lab-soc-compare:
	$(SOC) compare --repeat $(COMPARE_REPEAT)

# Kill switch for Workflow D containment (operator only; see lab/killswitch/README.md).
lab-kill:
	python lab/labctl.py kill

lab-unkill:
	python lab/labctl.py unkill

# Golden set on the local model. Resets the lab's matters to the seed. REPEAT=3 for variability.
REPEAT ?= 1
lab-eval:
	$(WF) eval --repeat $(REPEAT)

# ---------------------------------------------------------------- Workflow B in the lab (M4b)
# make lab-doc CASE=B-03 AS=dana · make lab-approve ID=... AS=erin · make lab-doc-resume RUN=... AS=dana
lab-doc:
	$(WF) doc $(CASE) --as $(AS)

lab-doc-resume:
	$(WF) doc-resume $(RUN) --as $(AS)

lab-doc-show:
	$(WF) doc-show $(RUN)

lab-doc-eval:
	$(WF) doc-eval --repeat $(REPEAT)

# ---------------------------------------------------------------- Workflow C in the lab (M4c)
# make lab-release CASE=C-03 AS=dana · make lab-approve ID=... AS=frank · ... AS=grace
# · make lab-release-resume RUN=... AS=dana
lab-release:
	$(WF) release $(CASE) --as $(AS)

lab-release-resume:
	$(WF) release-resume $(RUN) --as $(AS)

lab-release-show:
	$(WF) release-show $(RUN)

lab-release-eval:
	$(WF) release-eval --repeat $(REPEAT)

# Re-lock the MCP server image's dependencies (hashes for every platform).
lab-lock:
	uv pip compile lab/servers.in --python-version 3.12 --generate-hashes --universal -o lab/servers.lock.txt
	uv pip compile lab/runner.in --python-version 3.12 --generate-hashes --universal -o lab/runner.lock.txt

# M5e (incident #22): the in-cluster evaluation runner's image, tried for free against the local
# lab before an EKS run. Same image, same relay, same read-only, non-root settings as the Job;
# the relay points at the compose services and Docker Model Runner instead of the cluster's.
# Runs one Workflow A case end to end. Needs `make lab-up` and `make lab-bootstrap`.
RUNNER_RELAY = 8080=keycloak:8080,8181=opa:8181,$${LAB_POSTGRES_PORT:-15432}=postgres:5432,8701=mcp-matters:8000,8702=mcp-idp:8000,8703=approvals:8000,8704=edge:8000,8705=mcp-incidents:8000,8706=mcp-fhir:8000,8707=mcp-records:8000,12434=model-runner.docker.internal:80
lab-runner-check:
	docker build -q -f lab/runner.Dockerfile --build-arg SAW_COMMIT=$$(git rev-parse HEAD) -t saw/lab-runner:local .
	docker run --rm --network saw-lab_default --read-only --tmpfs /tmp --tmpfs /app/lab/out:uid=10001 \
	  --cap-drop ALL --security-opt no-new-privileges:true \
	  -v "$(CURDIR)/lab/.env:/run/saw/secrets/env:ro" \
	  -v "$(CURDIR)/lab/.secrets.json:/run/saw/secrets/secrets.json:ro" \
	  -e SAW_ENV_FILE=/run/saw/secrets/env -e SAW_SECRETS_FILE=/run/saw/secrets/secrets.json \
	  -e SAW_RELAY="$(RUNNER_RELAY)" \
	  --entrypoint sh saw/lab-runner:local -c \
	  'python lab/relay.py & sleep 2 && python lab/workflow.py eval --cases A-01,A-02'

lab-down:
	$(COMPOSE) down

# Removes the lab's data volumes too (Postgres data and Keycloak state; the realm is re-imported).
lab-reset:
	$(COMPOSE) down -v
	rm -f lab/.secrets.json
