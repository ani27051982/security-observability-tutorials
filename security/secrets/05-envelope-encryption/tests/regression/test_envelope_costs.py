"""What a KEK rotation costs, for a fixed data set, and the envelope's shape, vs golden files.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import json
from dataclasses import asdict

from testkit import golden

from secrets_envelope.kek import LocalKeyRing
from secrets_envelope.store import RecordStore


def test_rotation_cost_and_shape():
    ring = LocalKeyRing()
    store = RecordStore(ring)
    sizes = [100, 1_000, 10_000, 100_000, 1_000_000]
    for i, n in enumerate(sizes):
        store.put(f"r{i}", b"\0" * n)
    ring.rotate()
    stats = store.rewrap_all()
    shape = {k: (v if k in ("v", "kek") else f"base64 of {len(__import__('base64').b64decode(v))} bytes")
             for k, v in json.loads(store.rows["r0"]).items()}
    golden(__file__, "rotation_cost.json", {
        "records": len(sizes), "plaintext_bytes": sum(sizes), "rewrap": asdict(stats),
        "share_of_bytes_rewritten": round(stats.bytes_rewritten / (stats.bytes_rewritten + stats.data_bytes_untouched), 6),
        "envelope_of_100_byte_record": shape, "records_by_kek_version": store.kek_versions()})
