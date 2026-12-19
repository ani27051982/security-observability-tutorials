# Targets for the signing and provenance lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden
#   make registry     a local registry:3 on localhost:5000
#   make keys         a cosign key pair in .keys/ (you choose the password at the prompt)
#   make release      build and push orders:1.0.0, sign it by digest, verify it
#   make tamper       push different content under the same tag and watch verification fail
#   make registry-down
LESSON := security/supply-chain/04-signing-and-provenance
ROOT := ../../..
PYTHON ?= python3
REGISTRY ?= localhost:5000
IMAGE := $(REGISTRY)/orders
OFFLINE_SIGN := --use-signing-config=false --tlog-upload=false --yes
OFFLINE_VERIFY := --insecure-ignore-tlog=true
DIGEST = $$(docker push $(IMAGE):1.0.0 | sed -n 's/.*digest: \(sha256:[0-9a-f]*\).*/\1/p' | tail -1)

.PHONY: test unit integration regression golden registry keys release tamper registry-down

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

registry:
	docker run -d --name secobs-supply-chain-registry -p 127.0.0.1:5000:5000 registry:3

keys:
	mkdir -p .keys && cd .keys && cosign generate-key-pair

release:
	docker build -t $(IMAGE):1.0.0 --build-arg RELEASE=1.0.0 image
	d=$(DIGEST); echo "signing $(IMAGE)@$$d"; \
	  cosign sign --key .keys/cosign.key $(OFFLINE_SIGN) $(IMAGE)@$$d && \
	  cosign verify --key .keys/cosign.pub $(OFFLINE_VERIFY) $(IMAGE)@$$d

tamper:
	docker build -t $(IMAGE):1.0.0 --build-arg RELEASE=1.0.0-backdoored image
	docker push $(IMAGE):1.0.0
	-cosign verify --key .keys/cosign.pub $(OFFLINE_VERIFY) $(IMAGE):1.0.0

registry-down:
	-docker container rm --force secobs-supply-chain-registry
