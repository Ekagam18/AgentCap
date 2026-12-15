# AgentCap developer entry points (Ubuntu). See README.md.
PY ?= python3
OPA ?= opa

.PHONY: install smoke llm-check evaluate-llm evaluate demo-ai release-agent venv test test-attacks opa-test lint bpf images kind-up deploy demo attacks live-attacks teardown local-up validate-manifests secrets

venv:
	$(PY) -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt

test:
	$(PY) -m pytest -q

test-attacks:
	$(PY) -m pytest -v tests/attacks --ignore=tests/attacks/live

opa-test:
	$(OPA) test policy/rego -v

lint:
	ruff check .

bpf:
	$(MAKE) -C enforcer

secrets:
	$(PY) scripts/gen_secrets.py

validate-manifests:
	kubectl kustomize deploy/k8s/overlays/kind | kubeconform -strict -summary -ignore-missing-schemas
	kubectl kustomize deploy/k8s/overlays/eks | kubeconform -strict -summary -ignore-missing-schemas

images:
	./scripts/build_images.sh

kind-up:
	./scripts/kind_up.sh

deploy:
	OVERLAY=kind ./scripts/deploy.sh

demo:
	./scripts/demo.sh

attacks:
	./scripts/run_attacks.sh

live-attacks:
	LIVE_ONLY=1 ./scripts/run_attacks.sh

install:             ## one-command install (venv, deps, secrets, .env, OPA)
	./scripts/install.sh --with-opa

smoke:               ## start the real local stack, run the end-to-end checks, stop it
	./scripts/smoke_test.sh

llm-check:           ## show the detected LLM provider and chosen models, and test them live
	$(PY) -m agent llm-check --live

# AI Risk Engine
evaluate-llm:        ## evaluation with the LLM judge (needs a configured provider) -> evaluation/results/llm/
	$(PY) scripts/evaluate_ai.py --llm

evaluate:            ## policy-only vs policy+AI on the scenario dataset -> evaluation/results/report.html
	$(PY) scripts/evaluate_ai.py

demo-ai:             ## live demo against ./scripts/local_up.sh (needs the agent env it prints)
	$(PY) -m agent demo-ai

release-agent:       ## release a quarantined agent: make release-agent AGENT=agent-1
	curl -s -X POST -H "X-Admin-Key: $$(cat deploy/.secrets/admin-api-key)" \
	  http://127.0.0.1:$$(cat /tmp/agentcap-broker-port 2>/dev/null || echo 8000)/risk/quarantines/$${AGENT:-agent-1}/release; echo

local-up:
	./scripts/local_up.sh

teardown:
	./scripts/teardown.sh

# Everything on a fresh Ubuntu box with docker, kind and kubectl installed:
all-kind: kind-up images deploy demo attacks
