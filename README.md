<p align="center"><img width="170" height="177" alt="flash512-vanguard" src="https://github.com/user-attachments/assets/6175788a-e3e9-4c13-ba38-0356feab17ff" /></p>

<h1 align="center">flash512-vanguard</h1>

<p align="center"><strong>Encrypt data with a password in two lines, without having to get the cryptography right yourself.</strong></p>

<p align="center">
<a href="https://github.com/erabytse/flash512-vanguard/actions/workflows/tests.yml"><img src="https://github.com/erabytse/flash512-vanguard/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
<a href="https://pypi.org/project/flash512-vanguard/"><img src="https://img.shields.io/pypi/v/flash512-vanguard.svg" alt="PyPI"></a>
<a href="https://pypi.org/project/flash512-vanguard/"><img src="https://img.shields.io/pypi/pyversions/flash512-vanguard.svg" alt="Python versions"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="MIT License"></a>
</p>

```python
from flash512 import Flash512Vanguard

token = Flash512Vanguard.protect(b"medical record #4521", "user-password")  # needs FLASH512_VANGUARD_CORE
data = Flash512Vanguard.open(token, "user-password")
```

> **Status: Beta, not independently audited.** flash512-vanguard is a thin layer over
> [`cryptography`](https://cryptography.io) (AES-256-GCM) and [`argon2-cffi`](https://argon2-cffi.readthedocs.io)
> (Argon2id). The primitives are standard; the layer itself has not had a third-party review yet.

---

## Why use it

Calling AES-GCM is easy. Using it safely is not: you must derive a key from the password with a
memory-hard function, choose and store a random salt, never reuse a nonce, store the KDF parameters
so that old data still opens after you raise them, reject tampered data, and avoid leaking details
in error messages. Each of these is a classic source of bugs.

flash512-vanguard does all of it behind two calls, and packs everything needed to decrypt into one
self-describing string that you can store in any text column.

| You get | How |
| ------- | --- |
| Confidentiality and tamper detection | AES-256-GCM, random 96-bit nonce per token |
| Slow, memory-hard password guessing | Argon2id (100 MB, 4 passes by default), PBKDF2 as a fallback |
| Data that still opens after you change settings | KDF parameters stored in each token (format `v3`) |
| Protection against malicious tokens | KDF parameters read from a token are bounded before use (since 3.0.2) |
| Fewer secrets left in memory | `secure_open()` decrypts into a locked buffer that is wiped after use |

**Use it** to encrypt user data at rest with a key derived from a password or secret: vault entries,
notes, documents, API tokens stored for a user.

**Do not use it** to store passwords for login (use a password hash such as Argon2id directly, or
passwordless login with [CryptoLogin](https://github.com/erabytse/CryptoLogin)), for large files or
streams (each token is encrypted in memory), or when you need a key management service.

---

## Install

```bash
pip install flash512-vanguard
```

Python 3.8 or later. Tested on Linux, Windows and macOS with Python 3.10 to 3.13.

## Quick start

```python
import os
from flash512 import Flash512Vanguard, secure_open

# Once per deployment: a server-side value of at least 64 characters.
# Generate one with: python -c "import secrets; print(secrets.token_hex(32))"
os.environ["FLASH512_VANGUARD_CORE"] = "replace-me-with-64+-random-characters-from-a-secret-store-0000000"

token = Flash512Vanguard.protect(b"Sensitive user data", "UserPassword123!")
print(token[:10])  # djM=.QQ==  (base64 of "v3" and "A")

assert Flash512Vanguard.open(token, "UserPassword123!") == b"Sensitive user data"
assert Flash512Vanguard.verify(token, "wrong password") is False

# Change the user's password without exposing the data elsewhere
token = Flash512Vanguard.rotate_secret(token, "UserPassword123!", "NewPassword456!")

# Decrypt into a buffer that is locked in RAM and wiped when the block ends
with secure_open(token, "NewPassword456!") as buffer:
    plaintext = buffer.data
```

---

## How it works

Six base64 parts joined by dots:

```text
base64("v3") . base64("A") . base64("mem=102400,time=4,parallel=2") . base64(salt) . base64(nonce) . base64(ciphertext+tag)
     │              │                │
     │              │                └── KDF parameters, so old tokens still open after you raise them
     │              └── KDF type: A = Argon2id, P = PBKDF2-HMAC-SHA512
     └── token format version
```

1. A 256-bit key is derived from the password and a random 32-byte salt (Argon2id by default).
2. The data is encrypted with AES-256-GCM and a random 12-byte nonce.
3. The Core Secret (`FLASH512_VANGUARD_CORE`) is bound as GCM *associated data*.

**About the Core Secret.** It ties tokens to your deployment: a token created elsewhere, or modified,
fails to open. It is **not** an encryption key. Someone who knows the user's password can recover the
data without it, so do not count it as a second factor.

---

## Configuration

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `FLASH512_VANGUARD_CORE` | (required) | Server-side value, at least 64 characters |
| `ARGON2_MEMORY_COST` | `102400` | Argon2id memory in KiB (100 MB) |
| `ARGON2_TIME_COST` | `4` | Argon2id passes |
| `ARGON2_PARALLELISM` | `2` | Argon2id lanes |
| `FLASH512_MAX_ARGON2_MEMORY_COST` | `1048576` | Largest memory cost accepted from a token (1 GiB) |
| `FLASH512_MAX_ARGON2_TIME_COST` | `16` | Largest time cost accepted from a token |
| `FLASH512_MAX_ARGON2_PARALLELISM` | `16` | Largest parallelism accepted from a token |
| `FLASH512_MAX_PBKDF2_ITERATIONS` | `5000000` | Largest PBKDF2 iteration count accepted from a token |
| `FLASH512_MAX_TOKEN_LENGTH` | `16777216` | Largest token accepted (16 MiB) |

Raising the Argon2 costs only affects new tokens: existing tokens carry their own parameters.
Tokens created with your own configured costs are always accepted, even above the `MAX` bounds.
For constrained environments, `protect(..., use_argon2=False)` uses PBKDF2 instead.

---

## API

| Call | Returns | Notes |
| ---- | ------- | ----- |
| `Flash512Vanguard.protect(plaintext: bytes, user_secret: str, use_argon2=True)` | `str` token | `plaintext` must be non-empty bytes; secret of 6+ characters |
| `Flash512Vanguard.open(token: str, user_secret: str)` | `bytes` | Raises `ValueError` if the token is invalid, tampered or the secret is wrong |
| `Flash512Vanguard.verify(token, user_secret)` | `bool` | `True` if the token opens with this secret |
| `Flash512Vanguard.rotate_secret(token, old_secret, new_secret)` | `str` token | Re-encrypts under a new secret |
| `secure_open(token, user_secret)` | context manager → `SecureBuffer` | `buffer.data` inside the block; wiped on exit |

---

## Security model

**Protected**

- A copy of your database: each password guess costs a full Argon2id derivation.
- Tampering: any change to a token makes `open()` fail (GCM authentication).
- Forged tokens that try to exhaust memory or CPU (bounded KDF parameters).
- Swap: `SecureBuffer` uses `mlock` where the OS allows it.

**Not protected**

- Weak user passwords. The cost per guess helps, it does not save "password123".
- An attacker who controls your server process or its environment.
- Malware on the user's device.

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

---

## Part of the CryptoLogin ecosystem

| Package | Role |
| ------- | ---- |
| **flash512-vanguard** | Encrypt data at rest with a password (this package) |
| [cryptologin](https://github.com/erabytse/CryptoLogin) | Passwordless login server for FastAPI: stores public keys only |
| [cryptologin-client](https://github.com/erabytse/cryptologin-client) | Browser SDK for CryptoLogin: derives keys and signs challenges with Web Crypto |

Live demo: <https://erabytse.github.io/cryptologin-website/>

---

## Development

```bash
pip install -e ".[dev]"
pytest
black --check flash512/ tests/
mypy flash512/
```

See [CHANGELOG.md](CHANGELOG.md) for release notes. Issues and pull requests are welcome.
Commercial support: [COMMERCIAL.md](COMMERCIAL.md).

## License

MIT © [erabytse](https://github.com/erabytse)
