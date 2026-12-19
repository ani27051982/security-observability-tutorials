"""Write dashboards/red-overview.json: ``python -m metrics_dashboards`` from the python/ folder.

Author: Animesh Kumar Dubey
"""

from pathlib import Path

from .builder import red_overview

OUT = Path(__file__).resolve().parents[2] / "dashboards" / "red-overview.json"


def main() -> Path:
    OUT.write_text(red_overview().to_json())
    return OUT


if __name__ == "__main__":
    print(main())
