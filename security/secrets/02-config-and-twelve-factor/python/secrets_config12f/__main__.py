"""``python -m secrets_config12f``: load the settings and print where each value came from (never the value).

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import sys

from .app import default_sources
from .settings import SECRET_FIELDS, MissingSecrets, load_settings


def main() -> int:
    sources = default_sources()
    try:
        load_settings(sources)
    except MissingSecrets as e:
        print(e, file=sys.stderr)
        return 78  # EX_CONFIG from sysexits.h: a configuration error, do not restart in a loop
    for name in SECRET_FIELDS:
        src = next(s for s in sources if s.get(name) is not None)
        print(f"{name}: {src.describe(name)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
