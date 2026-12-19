"""ASGI entry point for uvicorn (``owasp_a02_fixed.main:app``); refuses to start when misconfigured.

Author: Animesh Kumar Dubey
"""

from owasp_a02_fixed.app import create_app

app = create_app()
