# Targets for the SBOM lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make sboms       Syft and cyclonedx-py SBOMs for the Python pins, the Maven SBOM and Syft for the jar, in out/
#   make diff        what changed between release v1 and v2 of the Python app
LESSON := security/supply-chain/02-sboms
ROOT := ../../..
PYTHON ?= python3
export SYFT_CHECK_FOR_APP_UPDATE := false

.PHONY: test unit integration regression golden java sboms diff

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

sboms:
	mkdir -p out
	syft scan dir:apps/orders-py/v1 -o cyclonedx-json=out/py-v1.syft.cdx.json -q
	cyclonedx-py requirements apps/orders-py/v1/requirements.txt --of JSON --output-reproducible -o out/py-v1.cyclonedx-py.cdx.json
	$(MAKE) -C $(ROOT) java-parent
	mvn -B -q -f java/pom.xml package -DskipTests
	unzip -p java/target/supplychain-sbom-app-1.0.0.jar META-INF/sbom/application.cdx.json > out/java.maven.cdx.json
	syft scan file:java/target/supplychain-sbom-app-1.0.0.jar -o cyclonedx-json=out/java.syft.cdx.json -q

diff:
	PYTHONPATH=python $(PYTHON) -c "import json; from supplychain_sbom import generate as g, sbom as s; \
	  c = lambda v: s.components(g.run(g.syft_command('dir:apps/orders-py/' + v))); \
	  print(json.dumps(s.diff(c('v1'), c('v2')), indent=2))"
