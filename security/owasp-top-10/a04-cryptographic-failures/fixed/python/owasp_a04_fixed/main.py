"""ASGI entry point for uvicorn (``owasp_a04_fixed.main:app``); needs OWASP_A04_PROFILE_KEY.

Author: Animesh Kumar Dubey
"""

from owasp_a04_fixed.app import create_app

app = create_app()
