# Targets for the leaked-secrets lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make scan REPO=path      history and HEAD scan of a repository, with the triage (default: this repo)
#   make hook                install the pre-commit hook in the repository you are in
LESSON := security/secrets/01-finding-leaked-secrets
ROOT := ../../..
PYTHON ?= python3
REPO ?= $(ROOT)

.PHONY: test unit integration regression golden java scan hook

test:
	cd $(ROOT) && $(PYTHON) -m pytest $(LESSON)

unit:
	cd $(ROOT) && $(PYTHON) -m pytest -m unit $(LESSON)

integration:
	cd $(ROOT) && $(PYTHON) -m pytest -m integration $(LESSON)

regression:
	cd $(ROOT) && $(PYTHON) -m pytest -m regression $(LESSON)

golden:
	cd $(ROOT) && UPDATE_GOLDEN=1 $(PYTHON) -m pytest -m regression $(LESSON)

java:
	$(MAKE) -C $(ROOT) java-parent
	mvn -B -q -f java/pom.xml verify

scan:
	PYTHONPATH=python $(PYTHON) -m secrets_leak_scan $(REPO) --config .gitleaks.toml

hook:
	pre-commit install --config $(CURDIR)/.pre-commit-config.yaml
