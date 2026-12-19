"""The Spring Boot app's SBOM two ways: from Maven's resolution (embedded in the jar) and from Syft reading
the built jar. Where they differ is the lesson.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import json
import zipfile

import pytest
from testkit import ROOT, need, sh

from supplychain_sbom import generate, sbom


@pytest.fixture(scope="module")
def jar(lesson):
    need("mvn")
    sh(["mvn", "-B", "-q", "-ntp", "-f", str(ROOT / "java-parent" / "pom.xml"), "install"], timeout=900)
    sh(["mvn", "-B", "-q", "-ntp", "-f", str(lesson / "java" / "pom.xml"), "package", "-DskipTests"], timeout=900)
    return next((lesson / "java" / "target").glob("supplychain-sbom-app-*.jar"))


def test_maven_sbom_ships_inside_the_jar(jar):
    with zipfile.ZipFile(jar) as z:
        doc = json.loads(z.read("META-INF/sbom/application.cdx.json"))
    assert sbom.problems(doc) == [] and doc["specVersion"] == "1.6" and "serialNumber" not in doc
    assert any(c["name"] == "spring-webmvc" for c in doc["components"])


def test_syft_on_the_jar_vs_maven(jar):
    need("syft")
    with zipfile.ZipFile(jar) as z:
        maven = sbom.components(json.loads(z.read("META-INF/sbom/application.cdx.json")))
        shipped = {n.split("/")[-1] for n in z.namelist() if n.startswith("BOOT-INF/lib/") and n.endswith(".jar")}
    syft = sbom.components(generate.run(generate.syft_command(f"file:{jar}")))
    exact = sbom.compare(maven, syft)
    loose = sbom.compare(maven, syft, by_artifact=True)
    assert exact["version_differs"] == []
    # Starters are dependency-only POM artifacts: Maven lists them, they ship no code, Syft cannot see them.
    assert any("spring-boot-starter-webmvc" in c for c in exact["only_first"])
    # Spring Boot's own jars carry no pom.properties, so Syft guesses the groupId and the purl is wrong:
    assert any(c.startswith("maven/spring-boot-webmvc:spring-boot-webmvc@") for c in exact["only_second"])
    # Ignoring groups, the views agree: Maven adds only the starters, Syft only the app itself and the
    # jarmode tools the Boot repackager puts in the jar.
    assert all(":spring-boot-starter" in c for c in loose["only_first"])
    assert {c.split("@")[0] for c in loose["only_second"]} <= {"maven/dev.animesh.secobs:supplychain-sbom-app",
                                                             "maven/spring-boot-jarmode-tools:spring-boot-jarmode-tools"}
    assert len(loose["both"]) == len(shipped) - 1  # every jar in BOOT-INF/lib but jarmode-tools
    assert loose["version_differs"] == []
