"""OWASP A07:2025 Authentication Failures, the fixed login service.

Author: Animesh Kumar Dubey
"""

from owasp_a07_fixed.app import create_app, totp

__all__ = ["create_app", "totp"]
