"""Syft and cyclonedx-py on the orders app's pins: they agree on a lock, both miss what a requirements
file does not list, and the release-to-release diff, vs golden files.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

from testkit import golden, need

from supplychain_sbom import generate, sbom


def test_tools_agree_and_direct_pins_are_incomplete(pins):
    need("syft")
    need("cyclonedx-py")
    syft = {}
    for release in ("v1", "v2", "direct"):
        doc = generate.run(generate.syft_command(f"dir:{pins / release}"))
        assert sbom.problems(doc) == []
        syft[release] = sbom.components(doc)
    cdx_v1 = sbom.components(generate.run(generate.cyclonedx_py_command(pins / "v1" / "requirements.txt")))
    golden(__file__, "python_sboms.json", {
        "syft_vs_cyclonedx_py_v1": sbom.compare(syft["v1"], cdx_v1),
        "components": {k: len(v) for k, v in syft.items()},
        "missing_from_direct_pins": sbom.compare(syft["v1"], syft["direct"])["only_first"],
        "v1_to_v2": sbom.diff(syft["v1"], syft["v2"]),
    })
