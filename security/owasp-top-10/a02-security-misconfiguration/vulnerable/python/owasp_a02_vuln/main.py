"""ASGI entry point for uvicorn (``owasp_a02_vuln.main:app``). Author: Animesh Kumar Dubey"""

from owasp_a02_vuln.app import create_app

app = create_app()
