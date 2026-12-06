"""
Flash512-Vanguard - Authenticated encryption layer (AES-256-GCM + Argon2id).
"""

import sys

# Disable core dumps on Linux so secrets are not written to disk on crash.
# sys.platform (not platform.system()) so that mypy understands the guard.
if sys.platform.startswith("linux"):
    import resource

    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except Exception:
        pass
from .engine import Flash512Vanguard
from .secure_memory import SecureBuffer, secure_open

try:
    from importlib.metadata import version as _pkg_version, PackageNotFoundError

    try:
        __version__ = _pkg_version("flash512-vanguard")
    except PackageNotFoundError:  # running from a source checkout
        __version__ = "3.0.3"
except ImportError:  # pragma: no cover
    __version__ = "3.0.3"
__all__ = ["Flash512Vanguard", "SecureBuffer", "secure_open"]
