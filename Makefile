SHELL := /bin/bash
PYTHON ?= python3.11
PY := .venv/bin/python
PIP := .venv/bin/pip
RUFF := .venv/bin/ruff
PYTEST := .venv/bin/pytest
ANSIBLE := .venv/bin/ansible-playbook

.PHONY: setup versions fmt lint test ks-validate tf pki up down e2e bench ci ci-lint ci-unit ci-iac ci-e2e ci-bench clean

setup:
	$(PYTHON) -m venv .venv
	$(PIP) install --quiet --upgrade pip
	$(PIP) install --quiet -e ".[dev]"
	$(ANSIBLE) --version | head -1
	.venv/bin/ansible-galaxy collection install -r ansible/requirements.yml

versions:
	@echo "terraform $$(terraform --version | head -1 | awk '{print $$2}')"
	@echo "python $$(python3.11 --version | awk '{print $$2}')"
	@echo "rustc $$(rustc --version | awk '{print $$2}')"
	@echo "docker $$(docker --version | awk '{print $$3}' | tr -d ,)"

fmt:
	$(RUFF) format control_plane bench tests node_bootstrap scripts
	terraform fmt -recursive terraform
	cd agent && cargo fmt

lint:
	$(RUFF) check control_plane bench tests node_bootstrap scripts
	.venv/bin/ansible-lint ansible/site.yml
	terraform fmt -check -recursive terraform
	$(MAKE) ks-validate
	cd agent && cargo clippy --all-targets -- -D warnings

ks-validate:
	$(PY) scripts/render_kickstart.py
	.venv/bin/ksvalidator -v F40 runtime/onprem/kickstart-validation.ks

test:
	mkdir -p reports
	$(PYTEST) -m "not integration" --cov=control_plane --cov-report=term-missing

TF_DIRS := terraform terraform/modules/network terraform/modules/node terraform/modules/ca_host terraform/modules/onprem_target terraform/envs/dev terraform/envs/onprem

tf:
	terraform fmt -check -recursive terraform
	@for d in $(TF_DIRS); do \
		echo "== init/validate $$d"; \
		terraform -chdir=$$d init -backend=false -input=false >/dev/null || exit 1; \
		terraform -chdir=$$d validate || exit 1; \
	done
	terraform -chdir=terraform test

tf-onprem-apply:
	mkdir -p runtime/onprem
	terraform -chdir=terraform/envs/onprem init -input=false
	terraform -chdir=terraform/envs/onprem apply -auto-approve

pki:
	mkdir -p pki/state
	docker build -f docker/Dockerfile.ca -t trustfleet/ca:0.1.0 .
	docker run --rm -v "$(PWD)/pki/state:/pki" trustfleet/ca:0.1.0 /app/pki/bootstrap_ca.sh /pki

up: pki
	test -s pki/state/offline/root.crt
	docker compose build
	docker build -f docker/Dockerfile.node-ubuntu -t trustfleet/node-ubuntu:0.1.0 .
	docker build -f docker/Dockerfile.node-fedora -t trustfleet/node-fedora:0.1.0 .
	mkdir -p runtime/onprem
	terraform -chdir=terraform/envs/onprem init -input=false >/dev/null
	terraform -chdir=terraform/envs/onprem apply -auto-approve
	docker compose up -d ca control-plane edge radius idp
	@for i in $$(seq 1 60); do curl -fsS http://localhost:8000/healthz >/dev/null 2>&1 && break; sleep 2; done
	@for i in $$(seq 1 90); do curl -fsS http://localhost:8081/realms/trustfleet/.well-known/openid-configuration >/dev/null 2>&1 && break; sleep 2; done

down:
	docker compose down --remove-orphans
	terraform -chdir=terraform/envs/onprem destroy -auto-approve || true
	docker network rm trustfleet >/dev/null 2>&1 || true

e2e: up
	.venv/bin/python scripts/e2e_enroll.py
	$(PYTEST) -m integration -s -q
	.venv/bin/python scripts/sso_flow.py

bench: up
	$(PY) bench/enroll_bench.py --n 50 --concurrency 1,10
	$(PY) bench/collect_metrics.py
	$(PY) bench/report.py

ci-bench:
	$(PY) bench/enroll_bench.py --n 50 --concurrency 1,10
	$(PY) bench/collect_metrics.py
	$(PY) bench/report.py

ci-lint: lint
ci-unit:
	mkdir -p reports
	$(PYTEST) -m "not integration" --cov=control_plane --cov-report=term-missing --cov-report=xml:coverage.xml --junitxml=reports/junit.xml
	cd agent && cargo test
ci-iac: tf
ci-e2e: e2e

ci:
	$(PY) scripts/ci_local.py

clean:
	rm -rf .venv runtime pki/state terraform/envs/*/.terraform agent/target
