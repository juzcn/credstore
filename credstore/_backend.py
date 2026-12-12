"""Dual-write backend for credstore.

Architecture:
  - Live mechanism: the keyring (deterministic per-platform:
    WinBackend / WslBackend / macOS Keychain / KeyutilsBackend), or env
    where no keyring is usable
  - `file`: the keyrings.cryptfile AES-encrypted file (survives OS
    password changes)

When a supported platform has no usable keyring backend, env takes the
keyring's place (see ``_envstore``): ``set`` dual-writes ``file`` + ``env``,
and reads need no master password.

On set(): write to BOTH file and the live mechanism.
On get(): read the live mechanism only.
On delete(): delete from BOTH.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

logger = logging.getLogger("credstore")

# Singleton instances
_system_keyring = None
_cryptfile = None


def get_system_keyring():
    """Get or init the keyring backend."""
    global _system_keyring
    if _system_keyring is not None:
        return _system_keyring
    _system_keyring = _init_system()
    return _system_keyring


def get_cryptfile():
    """Get the cryptfile backend, or None if not configured."""
    return _cryptfile


@contextmanager
def unlocked_cryptfile(password: str):
    """Context manager that temporarily unlocks the cryptfile.

    Sets ``keyring_key`` on entry, deletes it on exit.
    Raises ``RuntimeError`` if the cryptfile backend is not available — either
    it is not installed, or no master password has been set yet.

    The second case has to be checked here: ``keyrings.cryptfile``'s
    ``keyring_key`` setter *creates* the file under the password it is given
    when none exists (``_init_keyring`` → ``_init_file``).  Without this
    guard, a read-side command that asks for the master password —
    ``remove``, ``get -p``, ``inject`` with no keyring — planted a
    file for a credential store that had none, locked to whatever the
    user happened to type; ``status`` then reported dual-write as active and a
    real ``set-password``/``set`` was refused with "Incorrect Password".

    Usage::

        with unlocked_cryptfile(master_pw) as cf:
            cf.set_password(DEFAULT_SERVICE, key, secret)
    """
    cf = get_cryptfile()
    if cf is None:
        raise RuntimeError("Cryptfile backend not available")
    if not has_master_key():
        raise RuntimeError(
            "Cryptfile not available — run 'credstore set-password' first"
        )
    cf.keyring_key = password
    try:
        yield cf
    finally:
        del cf.keyring_key


def has_master_key() -> bool:
    """Check if master key has been set (the encrypted file exists).

    Does NOT attempt to unlock — just verifies the user ran
    ``credstore set-password`` at least once.
    """
    if _cryptfile is not None and hasattr(_cryptfile, "file_path"):
        return os.path.exists(_cryptfile.file_path)
    return False


def init_backend(password: str | None = None) -> None:
    """Initialize both backends.  Call once at module load.

    *password* is only used when setting/changing the encrypted-file master
    password (from ``credstore set-password``).
    """
    global _system_keyring

    # Init the keyring once. Platform detection is expensive (WSL
    # PowerShell probe, macOS keychain creation) and must not re-run on
    # every call — check_backend()/get_backend_info() call here repeatedly.
    if _system_keyring is None:
        _system_keyring = _init_system()

    # Init cryptfile (may need password).  An already-constructed cryptfile
    # object is kept: re-creating it on every diagnostic call is wasted work,
    # and it silently LOCKED a store the caller had unlocked (a fresh
    # CryptFileKeyring starts with keyring_key unset).  A password still
    # re-initialises it, which is how `_cmd_list` unlocks the file.
    if _cryptfile is None or password is not None:
        _init_cryptfile(password)

    # Report status
    if has_master_key():
        logger.info(
            "backend=dual live=%s file=%s",
            (type(_system_keyring).__name__ if _system_keyring else "env"),
            "ready",
        )
    elif _cryptfile is not None:
        logger.warning("file needs master password — run 'credstore set-password'")
    elif _system_keyring is None:
        logger.warning("env only — no encrypted file")
    else:
        logger.warning("file unavailable — secrets in the keyring only")


def reinit_cryptfile(password: str, *, replace_existing: bool = False) -> None:
    """Re-initialize cryptfile with a new master password.

    ``replace_existing`` is the CHANGE path (``credstore set-password`` on a
    store that already has one).  ``keyrings.cryptfile``'s ``keyring_key``
    setter only UNLOCKS: pointing it at a file encrypted with the OLD password
    raises "Incorrect Password", and ``_init_cryptfile``'s blanket handler
    turns that into ``_cryptfile = None`` — so the caller saw only "could not
    initialize cryptfile backend" and changing the password could never
    succeed.

    A new master password means a NEW file (the library's own conversion path
    re-encrypts from one keyring to another).  The existing file is moved to
    ``<path>.bak`` rather than replaced: it is the only copy of the
    credentials if re-encryption fails part-way, and the caller has already
    read its contents into memory.
    """
    if replace_existing:
        from credstore._config import get_cryptfile_path

        path = Path(get_cryptfile_path())
        if path.exists():
            moved_aside = path.with_name(path.name + ".bak")
            path.replace(moved_aside)
            logger.info("cryptfile_moved_aside aside=%s", moved_aside)
    try:
        _init_cryptfile(password)
    except ValueError as exc:
        # This path creates a NEW file, so an unlock failure means something
        # else is wrong with the store.  The caller reports it through
        # ``has_master_key()`` — the same verdict the set-password command
        # already has a message for.
        logger.warning("cryptfile_reinit_failed: %s", exc)
    if has_master_key():
        logger.info("cryptfile reinitialized with new password")


from credstore._platform import is_wsl


def _init_system():
    """Initialize the keyring backend.

    Deterministic platform → backend dispatch.  No keyring auto-discovery:
    the mapping below is the single source of truth.  On each platform the
    exact backend is known up front, so behavior never depends on which
    third-party backends happen to be installed or their priority.

    Backend matrix (only these platforms are supported):

      Windows            WinBackend           (Credential Manager, service:key)
      WSL                WslBackend           (PowerShell bridge → CredMan, same layout)
      macOS (GUI)        macOS.Keyring        (login keychain)
      macOS (headless)   macOS.Keyring +      (isolated keychain file via
                           with_properties      CREDSTORE_KEYCHAIN)
      Linux (native)     KeyutilsBackend      (kernel persistent keyring @p)

    Any other platform raises — credstore supports exactly these five.

    If a *supported* platform's backend is unavailable (e.g. Linux where
    keyctl is blocked by seccomp/policy), returns ``None`` so the caller
    continues in **env** mode instead of failing every command.
    The reason is logged; ``kind`` in ``get_backend_info()`` reports why.
    """

    # ── WSL: direct backend, no auto-discovery ──────────────────────
    # The PowerShell bridge shares Windows Credential Manager, so WSL and
    # native Windows credentials are the same store.  A transient probe
    # failure (e.g. PowerShell cold-start) is logged but tolerated — it
    # doesn't mean the backend is broken.
    if is_wsl():
        from credstore._wsl_backend import WslBackend

        kr = WslBackend()
        try:
            kr.get_password("credstore", "__probe__")
        except Exception as exc:  # noqa: BLE001 — any probe failure is tolerated
            # The bridge can fail in many ways (PowerShell cold-start,
            # transient CredMan errors); none of them mean the backend is
            # unusable, so the backend is used regardless.
            logger.warning(
                "keyring probe failed: %s — using WslBackend anyway",
                exc,
            )
        logger.debug("keyring: WslBackend (direct)")
        _activate_system_keyring(kr)
        return kr

    # ── Platform → backend factory (each may return None) ───────────
    if os.name == "nt":
        kr = _init_windows_backend()
    elif sys.platform == "darwin":
        kr = _init_macos_backend()
    elif sys.platform.startswith("linux"):
        kr = _init_linux_backend()
    else:
        raise RuntimeError(
            f"credstore does not support platform '{sys.platform}' (os.name={os.name}).\n"
            "Supported: Windows, WSL, macOS, Linux. "
            "See https://github.com/juzcn/credstore"
        )

    if kr is None:
        logger.warning("keyring unavailable — using env")
        return None
    _activate_system_keyring(kr)
    return kr


def _activate_system_keyring(kr) -> None:
    """Register the selected backend so every keyring caller shares it."""
    import keyring

    keyring.set_keyring(kr)


def _init_windows_backend():
    """Windows Credential Manager via credstore's single-target backend.

    ``WinVaultKeyring`` is deliberately not used: its bare-service target plus
    ``{username}@{service}`` overflow exists only to keep legacy stores
    readable, while credstore writes one ``{service}:{username}`` target on
    both Windows and WSL (see ``credstore._target``).

    Returns None if the Windows bindings are unavailable, which enables env
    mode.
    """
    try:
        from credstore._win_backend import WinBackend

        kr = WinBackend()
    except Exception as exc:  # noqa: BLE001 — any failure enables env mode
        logger.warning("Windows keyring unavailable: %s", exc)
        return None
    logger.debug("keyring: WinBackend (deterministic)")
    return kr


def _init_macos_backend():
    """macOS Keychain — login keychain, or isolated file on headless.

    Returns None if the Keychain layer is unavailable.
    """
    try:
        from keyring.backends.macOS import Keyring as MacKeyring

        keychain = _resolve_macos_keychain()
        if keychain is not None:
            ensure_macos_keychain(keychain)
        kr = (
            MacKeyring()
            if keychain is None
            else MacKeyring().with_properties(keychain=keychain)
        )
    except Exception as exc:  # noqa: BLE001 — any failure enables env mode
        logger.warning("macOS keyring unavailable: %s", exc)
        return None
    logger.debug("keyring: macOS Keychain (keychain=%s)", keychain or "login")
    return kr


def _init_linux_backend():
    """Linux (incl. headless): kernel persistent keyring.

    Returns None if the kernel keyring is unavailable (e.g. keyctl blocked
    by seccomp or container policy — common on HPC login nodes) so the
    caller falls back to env storage.
    """
    try:
        from credstore._keyutils_backend import KeyutilsBackend

        err = _check_keyutils_viable()
        if err is not None:
            logger.warning("Linux keyring unavailable: %s", err)
            return None
        kr = KeyutilsBackend()
    except Exception as exc:  # noqa: BLE001 — any failure enables env mode
        logger.warning("Linux keyring unavailable: %s", exc)
        return None
    logger.debug("keyring: KeyutilsBackend (deterministic)")
    return kr


def _check_keyutils_viable() -> str | None:
    """Return an error string if the kernel keyring is unusable, else None."""
    from credstore._keyutils_backend import _check_viable

    return _check_viable()


def _resolve_macos_keychain() -> str | None:
    """Resolve the keychain path for macOS.

    Returns None → use the default (login) keychain.  Returns a path →
    use an isolated keychain file.  The path comes from
    ``CREDSTORE_KEYCHAIN``, falling back to ``~/.credstore/credentials.keychain-db``
    when the file already exists (headless setup via ``security create-keychain``).
    """
    env_path = os.environ.get("CREDSTORE_KEYCHAIN")
    if env_path:
        return os.path.expanduser(env_path)

    default = os.path.join(
        os.path.expanduser("~"), ".credstore", "credentials.keychain-db"
    )
    if os.path.exists(default):
        return default
    return None


def ensure_macos_keychain(keychain: str) -> None:
    """Create an isolated macOS keychain file if it does not exist.

    Headless macOS (CI, servers) has no login-keychain interaction, so
    ``SecItem*`` writes fail with ``errSecInteractionNotAllowed``.  An
    isolated keychain file created with ``security create-keychain`` is
    the supported escape.  The caller passes the *keychain* path that
    ``_resolve_macos_keychain`` already chose.
    """
    if os.path.exists(keychain):
        return
    parent = os.path.dirname(keychain)
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)
    # -h/-U keep it unlocked, non-interactive; -p '' avoids a prompt
    subprocess.run(
        [
            "security",
            "create-keychain",
            "-p",
            "",
            "-h",
            "-U",
            keychain,
        ],
        check=True,
        capture_output=True,
        text=True,
    )


def _init_cryptfile(password: str | None = None):
    """Initialize the cryptfile backend."""
    global _cryptfile

    try:
        from keyrings.cryptfile.cryptfile import CryptFileKeyring
    except ImportError:
        logger.debug("keyrings.cryptfile not installed")
        _cryptfile = None
        return

    try:
        kr = CryptFileKeyring()
        from credstore._config import get_cryptfile_path

        crypt_path = get_cryptfile_path()
        kr.file_path = crypt_path  # type: ignore[assignment]
        _ensure_dir(Path(crypt_path).parent)

        if password:
            kr.keyring_key = password

        _cryptfile = kr
    except ValueError as exc:
        # ``keyrings.cryptfile`` raises ValueError("Incorrect Password") when
        # the key does not decrypt the file's password reference.  That is a
        # user error to REPORT, not a backend to degrade from: swallowing it
        # left ``_cryptfile`` None, which the caller cannot tell apart from
        # "cryptfile not installed", so `credstore` (list) printed a
        # wrong-password file as EMPTY and pointed the user at
        # `update-file` — i.e. at overwriting the file they could not read.
        logger.warning("cryptfile_unlock_failed: %s", exc)
        _cryptfile = None
        raise
    except Exception as exc:  # noqa: BLE001 — cryptfile is optional; never fatal
        logger.debug("cryptfile init failed: %s", exc)
        _cryptfile = None


def _ensure_dir(path: Path) -> None:
    if path.exists():
        return
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        path.chmod(0o700)


def get_backend_info() -> dict:
    """Return diagnostic info. Triggers lazy init if needed."""
    # Ensure init has run
    init_backend()

    info: dict = {
        "available": _system_keyring is not None,
        "env_fallback": _system_keyring is None,
        "backend": get_active_backend_name(),
        "cryptfile_ready": has_master_key(),
    }
    if _system_keyring is None:
        from credstore._config import get_env_file_path

        info["env_file"] = get_env_file_path()
    if _cryptfile is not None:
        from credstore._config import get_cryptfile_path

        info["cryptfile_path"] = get_cryptfile_path()
        info["cryptfile_locked"] = getattr(_cryptfile, "_keyring_key", None) is None
    return info


def get_active_backend_name() -> str:
    """Human-readable backend description."""
    if _system_keyring is not None and has_master_key():
        return "keyring + file (dual-write)"
    elif _system_keyring is not None:
        return "keyring only (file not configured)"
    elif has_master_key():
        return "env + file (dual-write)"
    elif _cryptfile is not None:
        return "env only (file not configured)"
    return "none"


def read_cryptfile_entry(
    key: str, master_password: str, service: str = "credstore"
) -> str | None:
    """Read a single credential from the cryptfile.

    Returns the secret value, or None if not found.
    Raises ``ValueError`` if the master password is wrong, or if the entry is
    sealed under a spelling none of the candidates reproduce.

    The lookup uses ``_store.resolve_cryptfile_entry``, so a key that differs
    from the sealed spelling only in case (the file folds option names to
    lower case) is still found — the same recovery ``sync`` and the listing
    perform.  Without it, callers such as ``inject`` and ``get -p`` failed on
    exactly the entries the file cannot name verbatim.

    Caller is responsible for ``del``-ing the returned secret.
    """
    cf = get_cryptfile()
    if cf is None:
        return None

    # Imported lazily: _store imports this module at import time.
    from credstore._store import resolve_cryptfile_entry

    with unlocked_cryptfile(master_password) as cf_ctx:
        entry = resolve_cryptfile_entry(cf_ctx, key, service)
        return None if entry is None else entry[1]
