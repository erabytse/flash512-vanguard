"""
Anti-DoS tests: KDF parameters read from a token must be bounded.

A forged token must be rejected *before* any key derivation runs, so an
attacker cannot make open() allocate gigabytes of memory or loop for minutes.
"""

import os
from base64 import b64decode, b64encode
from unittest import mock

import pytest

from flash512 import Flash512Vanguard

os.environ.setdefault("FLASH512_VANGUARD_CORE", "A" * 64)


def _forge(token: str, new_params: str) -> str:
    """Return a copy of a v3 token with its KDF parameter field replaced."""
    parts = token.split(".")
    parts[2] = b64encode(new_params.encode()).decode("ascii")
    return ".".join(parts)


@pytest.fixture(scope="module")
def argon2_token() -> str:
    return Flash512Vanguard.protect(b"payload", "Password123!", use_argon2=True)


@pytest.fixture(scope="module")
def pbkdf2_token() -> str:
    return Flash512Vanguard.protect(b"payload", "Password123!", use_argon2=False)


class TestArgon2Bounds:
    def test_legit_token_still_opens(self, argon2_token):
        assert Flash512Vanguard.open(argon2_token, "Password123!") == b"payload"

    @pytest.mark.parametrize(
        "params",
        [
            "mem=4000000000,time=4,parallel=2",  # ~4 TB of memory
            "mem=102400,time=100000,parallel=2",  # endless CPU
            "mem=102400,time=4,parallel=100000",  # thread bomb
            "mem=0,time=4,parallel=2",
            "mem=102400,time=0,parallel=2",
        ],
    )
    def test_out_of_bounds_params_rejected_before_derivation(self, argon2_token, params):
        forged = _forge(argon2_token, params)
        with mock.patch.object(Flash512Vanguard, "_derive_key_argon2id") as derive:
            with pytest.raises(ValueError):
                Flash512Vanguard.open(forged, "Password123!")
            derive.assert_not_called()

    @pytest.mark.parametrize(
        "params",
        [
            "mem=102400,time=4",  # missing key
            "mem=102400,time=4,parallel=2,extra=1",  # unknown key
            "mem=102400,mem=1,time=4,parallel=2",  # duplicated key
            "mem=-5,time=4,parallel=2",  # negative
            "mem=abc,time=4,parallel=2",  # not a number
            "garbage",
        ],
    )
    def test_malformed_params_rejected(self, argon2_token, params):
        with pytest.raises(ValueError):
            Flash512Vanguard.open(_forge(argon2_token, params), "Password123!")


class TestPbkdf2Bounds:
    def test_legit_token_still_opens(self, pbkdf2_token):
        assert Flash512Vanguard.open(pbkdf2_token, "Password123!") == b"payload"

    @pytest.mark.parametrize("params", ["iter=999999999999", "iter=1", "iter=0"])
    def test_out_of_bounds_iterations_rejected(self, pbkdf2_token, params):
        forged = _forge(pbkdf2_token, params)
        with mock.patch.object(Flash512Vanguard, "_derive_key_pbkdf2") as derive:
            with pytest.raises(ValueError):
                Flash512Vanguard.open(forged, "Password123!")
            derive.assert_not_called()


def test_oversized_token_rejected():
    with pytest.raises(ValueError):
        Flash512Vanguard.open("A" * (Flash512Vanguard.MAX_TOKEN_LENGTH + 1), "Password123!")


def test_configured_costs_above_default_bounds_still_open():
    """A deployment that raised its own Argon2 costs keeps opening its tokens."""
    # The real derivation is stubbed: 2 GB of Argon2 memory would be too heavy for CI.
    fake_key = lambda *args, **kwargs: b"k" * 32  # noqa: E731
    with mock.patch.object(Flash512Vanguard, "ARGON2_MEMORY_COST", 2_000_000), mock.patch.object(
        Flash512Vanguard, "_derive_key_argon2id", side_effect=fake_key
    ):
        token = Flash512Vanguard.protect(b"payload", "Password123!", use_argon2=True)
        params = b64decode(token.split(".")[2]).decode()
        assert "mem=2000000" in params
        assert Flash512Vanguard.open(token, "Password123!") == b"payload"
