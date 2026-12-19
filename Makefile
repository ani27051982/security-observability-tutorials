# Repository-wide targets. Each lesson also has its own Makefile.
# Author: Animesh Kumar Dubey
#
#   make setup                         Python packages for the tests, the lessons and the diagrams
#   make java-parent                   install the shared Maven parent (once, before any Java lesson)
#   make test SECTION=security/jwt     every Python test of one folder (default: everything)
#   make unit | integration | regression
#   make java SECTION=security/jwt     build and test every Java lesson in a folder, 90% coverage gate
#   make coverage SECTION=security/jwt Python unit and regression tests with the 90% coverage gate
#   make diagrams | diagrams-check     render or validate every docs/architecture.yaml

SECTION ?= .
PYTHON ?= python3

.PHONY: setup java-parent test unit integration regression java coverage diagrams diagrams-check

setup:
	$(PYTHON) -m pip install -r requirements-dev.txt -r requirements-lessons.txt

java-parent:
	mvn -B -q -f java-parent/pom.xml install

test:
	$(PYTHON) -m pytest $(SECTION)

unit:
	$(PYTHON) -m pytest -m unit $(SECTION)

integration:
	$(PYTHON) -m pytest -m integration $(SECTION)

regression:
	$(PYTHON) -m pytest -m regression $(SECTION)

java:
	tools/java_section.sh $(SECTION)

coverage:
	$(PYTHON) -m pytest -m "unit or regression" --cov=$(SECTION) --cov-report=xml --cov-report=term --cov-fail-under=90 $(SECTION)

diagrams:
	$(PYTHON) tools/render_diagrams.py

diagrams-check:
	$(PYTHON) tools/render_diagrams.py --check
