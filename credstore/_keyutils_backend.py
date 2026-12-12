"""KeyutilsBackend — Linux kernel keyring via ctypes.

credstore's Linux keyring backend, desktop and headless alike.  Calls
``add_key`` and ``keyctl`` syscalls directly through libc — zero Python
dependencies beyond stdlib.  Where the kernel keyring is unusable (keyctl
blocked by seccomp or container policy), credstore degrades to env mode.

Keys are stored in the **persistent keyring** (``@p``, per-UID, survives
logouts).  Each credential is a ``"user"`` key with description
``"credstore:<service>/<key>"``.

Reference: ``man 2 add_key``, ``man 2 keyctl``, ``man 7 keyrings``.
"""

from __future__ import annotations

import ctypes
import logging
import os
import platform

from jaraco.classes import properties
from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError, PasswordSetError

logger = logging.getLogger("credstore.keyutils")

# ── libc bindings ──────────────────────────────────────────────────────────

_libc: ctypes.CDLL | None = None

if platform.system() == "Linux":
    try:
        _libc = ctypes.CDLL("libc.so.6", use_errno=True)

        # long syscall(long number, ...)
        _libc.syscall.argtypes = [
            ctypes.c_long,
            ctypes.c_long,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        _libc.syscall.restype = ctypes.c_long
    except (OSError, FileNotFoundError):
        _libc = None

# ── syscall / keyctl constants ──────────────────────────────────────────────

# Architecture-specific syscall numbers for add_key(2) and keyctl(2).
# Both are called via syscall() to avoid glibc wrapper availability issues.
# An unsupported machine must NOT default to a foreign table — guessing
# x86_64 numbers on ARM would address the wrong kernel interfaces.
# ``_check_viable`` rejects these architectures so credstore degrades to
# env mode instead.

#: ``platform.machine()`` spellings that name the same instruction set on
#: non-Linux platforms (macOS/Windows report "AMD64"/"arm64").  Same Linux
#: syscall numbers — a real alias, not a guess.
_ARCH_ALIASES = {
    "amd64": "x86_64",
    "arm64": "aarch64",
}


def _machine_key() -> str:
    """Canonical architecture name for the current machine ("x86_64", …)."""
    machine = platform.machine().lower()
    return _ARCH_ALIASES.get(machine, machine)


#: Syscall numbers per architecture, read from the kernel's own tables
#: (``arch/*/kernel/syscalls/syscall*.tbl``, and
#: ``include/uapi/asm-generic/unistd.h`` for the generic-ABI architectures —
#: arm64 and riscv64 have no table of their own).  The two numbers differ by 2
#: because ``request_key`` sits between them.
#:
#: Getting one wrong does not fail loudly: the call lands on ``request_key``
#: (the neighbour) or on an unrelated syscall entirely, so ``set`` breaks on a
#: machine whose keyring is perfectly usable — and a bad keyctl number makes
#: the ``_check_viable`` probe fail, silently degrading the whole platform to
#: env mode.  Verify against the kernel table before adding an entry.
_ADD_KEY_BY_ARCH = {
    "x86_64": 248,
    "aarch64": 217,
    "armv7l": 309,
    "i686": 286,
    "ppc64le": 269,  # nospu ABI
    "s390x": 278,
    "riscv64": 217,
}

_KEYCTL_BY_ARCH = {
    "x86_64": 250,
    "aarch64": 219,
    "armv7l": 311,
    "i686": 288,
    "ppc64le": 271,  # nospu ABI
    "s390x": 280,
    "riscv64": 219,
}

_SYS_add_key: int | None = _ADD_KEY_BY_ARCH.get(_machine_key())

_SYS_KEYCTL: int | None = _KEYCTL_BY_ARCH.get(_machine_key())

# keyctl(2) operation codes
KEYCTL_READ = 11
KEYCTL_SEARCH = 4
KEYCTL_INVALIDATE = 2

# ENOKEY — "Required key not available" (Linux-specific, not in Windows errno)
_ENOKEY = 126

# special keyring IDs
KEY_SPEC_PERSISTENT_KEYRING = -11

# key type
KEY_TYPE = b"user"

# ── helpers ────────────────────────────────────────────────────────────────

from credstore._platform import is_wsl


def _check_viable() -> str | None:
    """Verify kernel keyring is usable.  Returns error message or None."""
    if platform.system() != "Linux":
        return "KeyutilsBackend requires Linux"
    if is_wsl():
        return "WSL detected — prefer keyring-wincred"
    if _SYS_add_key is None or _SYS_KEYCTL is None:
        return (
            f"Unsupported CPU architecture {platform.machine()!r} — no "
            "keyutils syscall table for this machine; using env mode instead"
        )
    assert _libc is not None  # guaranteed by platform check above
    # Probe: can we access the persistent keyring?
    result = _libc.syscall(
        _SYS_KEYCTL, KEYCTL_READ, KEY_SPEC_PERSISTENT_KEYRING, 0, 0, 0
    )
    if result < 0:
        err = -result
        return f"Persistent keyring unavailable (errno={err}: {os.strerror(err)})"
    return None


def _search(desc: bytes) -> int:
    """Search persistent keyring for a key by description.
    Returns key ID on success, negative errno on failure.
    """
    assert _libc is not None  # only called on Linux after _check_viable
    type_buf = ctypes.create_string_buffer(KEY_TYPE)
    desc_buf = ctypes.create_string_buffer(desc)
    return _libc.syscall(
        _SYS_KEYCTL,
        KEYCTL_SEARCH,
        KEY_SPEC_PERSISTENT_KEYRING,
        ctypes.addressof(type_buf),
        ctypes.addressof(desc_buf),
        0,
    )


# ── backend ────────────────────────────────────────────────────────────────


class KeyutilsBackend(KeyringBackend):
    """Headless-Linux keyring backend backed by the kernel keyutils.

    **Priority**: 1.5 (above fail 0, below OS-native 5.0 and keyring-wincred 9.0).
    Raises ``RuntimeError`` in ``priority`` when not on non-WSL Linux
    or when persistent keyring support is unavailable.
    """

    @properties.classproperty
    def priority(cls) -> float:  # type: ignore[override]
        err = _check_viable()
        if err is not None:
            raise RuntimeError(err)
        return 1.5

    # ── helpers ───────────────────────────────────────────────────────

    @staticmethod
    def _desc(service: str, username: str) -> bytes:
        return f"credstore:{service}/{username}".encode()

    # ── get_password ──────────────────────────────────────────────────

    def get_password(self, service: str, username: str) -> str | None:
        assert _libc is not None  # only called on Linux after _check_viable
        kid = _search(self._desc(service, username))
        if kid < 0:
            return None

        # first call: determine payload size
        size = _libc.syscall(_SYS_KEYCTL, KEYCTL_READ, kid, 0, 0, 0)
        if size <= 0:
            return None

        buf = ctypes.create_string_buffer(size)
        n = _libc.syscall(_SYS_KEYCTL, KEYCTL_READ, kid, ctypes.addressof(buf), size, 0)
        if n <= 0:
            return None
        try:
            return buf.raw[:n].decode("utf-8")
        except UnicodeDecodeError:
            logger.debug("keyutils payload is not valid UTF-8")
            return None

    # ── set_password ──────────────────────────────────────────────────

    def set_password(self, service: str, username: str, password: str) -> None:
        assert _libc is not None  # only called on Linux after _check_viable
        desc = self._desc(service, username)
        payload = password.encode("utf-8")

        # remove existing key with the same description (idempotent)
        old = _search(desc)
        if old >= 0:
            _libc.syscall(_SYS_KEYCTL, KEYCTL_INVALIDATE, old, 0, 0, 0)

        # Bind each buffer to a local name BEFORE taking its address.  An
        # unnamed ``create_string_buffer(...)`` temporary is freed the moment
        # its ``addressof()`` argument evaluates (refcount drops to zero), so
        # the old one-liner passed three dangling pointers — the kernel read
        # freed heap memory and stored a corrupted credential.
        type_buf = ctypes.create_string_buffer(KEY_TYPE)
        desc_buf = ctypes.create_string_buffer(desc)
        payload_buf = ctypes.create_string_buffer(payload)
        kid = _libc.syscall(
            _SYS_add_key,
            ctypes.addressof(type_buf),
            ctypes.addressof(desc_buf),
            ctypes.addressof(payload_buf),
            ctypes.c_size_t(len(payload)),
            ctypes.c_int32(KEY_SPEC_PERSISTENT_KEYRING),
        )
        if kid < 0:
            raise PasswordSetError(
                f"Cannot store credential '{service}/{username}' "
                f"(errno={-kid}: {os.strerror(-kid)})"
            )
        logger.debug(
            "keyutils credential_stored key=%s/%s kid=%s", service, username, kid
        )

    # ── delete_password ───────────────────────────────────────────────

    def delete_password(self, service: str, username: str) -> None:
        assert _libc is not None  # only called on Linux after _check_viable
        kid = _search(self._desc(service, username))
        if kid < 0:
            if -kid == _ENOKEY:
                raise PasswordDeleteError(
                    f"Credential '{service}/{username}' not found in kernel keyring"
                )
            raise PasswordDeleteError(f"Cannot search for credential (errno={-kid})")
        result = _libc.syscall(_SYS_KEYCTL, KEYCTL_INVALIDATE, kid, 0, 0, 0)
        if result < 0:
            raise PasswordDeleteError(f"Cannot invalidate key {kid} (errno={-result})")
        logger.debug(
            "keyutils credential_deleted key=%s/%s kid=%s", service, username, kid
        )
