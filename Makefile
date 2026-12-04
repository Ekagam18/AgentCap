# AgentCap developer entry points (Ubuntu). See README.md.
PY ?= python3
OPA ?= opa

.PHONY: venv test test-attacks opa-test lint bpf images kind-up deploy demo attacks live-attacks teardown local-up validate-manifests secrets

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

local-up:
	./scripts/local_up.sh

teardown:
	./scripts/teardown.sh

# Everything on a fresh Ubuntu box with docker, kind and kubectl installed:
all-kind: kind-up images deploy demo attacks
