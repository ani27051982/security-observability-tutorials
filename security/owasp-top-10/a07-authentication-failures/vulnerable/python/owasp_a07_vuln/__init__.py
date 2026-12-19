"""OWASP A07:2025 Authentication Failures, the vulnerable login service. Only tests run it.

Author: Animesh Kumar Dubey
"""

from owasp_a07_vuln.app import create_app, totp

__all__ = ["create_app", "totp"]
