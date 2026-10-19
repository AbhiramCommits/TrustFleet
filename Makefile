SHELL := /bin/bash
PY := .venv/bin/python
PIP := .venv/bin/pip
RUFF := .venv/bin/ruff
PYTEST := .venv/bin/pytest
ANSIBLE := .venv/bin/ansible-playbook

.PHONY: setup versions fmt lint test tf up down e2e bench ci clean

setup:
	python3.11 -m venv .venv
	$(PIP) install --quiet --upgrade pip
	$(PIP) install --quiet -e ".[dev]"
	$(ANSIBLE) --version | head -1

versions:
	@echo "terraform $$(terraform --version | head -1 | awk '{print $$2}')"
	@echo "python $$(python3.11 --version | awk '{print $$2}')"
	@echo "rustc $$(rustc --version | awk '{print $$2}')"
	@echo "docker $$(docker --version | awk '{print $$3}' | tr -d ,)"

fmt:
	$(RUFF) format control_plane bench tests node_bootstrap
	terraform fmt -recursive terraform
	cd agent && cargo fmt

lint:
	$(RUFF) check control_plane bench tests node_bootstrap
	terraform fmt -check -recursive terraform
	cd agent && cargo clippy --all-targets -- -D warnings

test:
	$(PYTEST) -m "not integration"

tf:
	@echo "terraform target lands in step 2"

up:
	docker compose up -d --build

down:
	docker compose down -v --remove-orphans

e2e:
	@echo "e2e target lands in step 3"

bench:
	@echo "bench target lands in step 6"

ci:
	@echo "ci target lands in step 6"

clean:
	rm -rf .venv runtime pki/state terraform/envs/*/.terraform agent/target
