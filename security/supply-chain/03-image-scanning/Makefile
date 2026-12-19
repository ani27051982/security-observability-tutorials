# Targets for the image-scanning lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden
#   make image       build the scan target (generated context) as secobs-supply-chain/scan-target:03
#   make scan        every finding, then the gate: CRITICAL fails unless accepted in .trivyignore.yaml
#   make record      re-record the Trivy report the regression test replays (review the diff)
LESSON := security/supply-chain/03-image-scanning
ROOT := ../../..
PYTHON ?= python3
IMAGE := secobs-supply-chain/scan-target:03
CTX := $(CURDIR)/.build

.PHONY: test unit integration regression golden image scan record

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

image:
	PYTHONPATH=python $(PYTHON) -c "from pathlib import Path; from supplychain_imagescan.target import write_context; \
	  write_context(Path('$(CTX)'), Path('image/Dockerfile'))"
	docker build -t $(IMAGE) $(CTX)

scan: image
	trivy image --scanners vuln $(IMAGE)
	trivy image --scanners vuln --severity CRITICAL --exit-code 1 --ignorefile .trivyignore.yaml $(IMAGE)

record:
	$(PYTHON) tests/regression/record_trivy.py
