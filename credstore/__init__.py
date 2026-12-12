"""credstore — secure credential storage across three mechanisms.

credstore manages credentials through three mechanisms: the encrypted
``file`` (``keyrings.cryptfile``), the OS ``keyring``, and ``env``
(environment variables).  The CLI (``credstore set``) reads secrets from
masked stdin and dual-writes ``file`` + ``keyring`` where a keyring is
usable, or ``file`` + ``env`` where it is not; the Python API's
``set_credential()`` writes the live mechanism only (keyring or env),
never the file.

Password-free reads (``get_credential()``) consult the live mechanism, so
startup resolution works without a master password.

Modules::

    _store.py             CredentialStore + module-level API
    _shell.py             Shell formatting / environment persistence
    _backend.py           Dual-write backends (file + keyring/env)
    _envstore.py          env mechanism (no OS keyring)
    _enumerate.py         Platform-specific credential enumeration
    _config.py            Credential/env file path resolution
    _platform.py          WSL detection
    _target.py            Credential Manager target-name format
    _blob.py              Credential Manager blob decoding
    _win_backend.py       Windows Credential Manager backend
    _wsl_backend.py       WSL → Credential Manager PowerShell bridge
    _keyutils_backend.py  Linux kernel persistent-keyring backend
    _resolver.py          keyring: URI resolution
    _tty.py               Masked terminal input
    __main__.py           CLI (entry point)

Usage::

    import credstore

    # Retrieve a secret
    value = credstore.get_credential("myapp/api_key")

    # Resolve keyring: URIs in config values
    resolved = credstore.resolve_uri("keyring:myapp/api_key")

    # Delete
    credstore.delete_credential("myapp/api_key")

    # Shell formatting
    credstore.format_export("KEY", "value", "bash")  # → export statement

    # Persist to the system environment (registry on Windows / shell
    # profile on Unix) — the programmatic form of ``credstore inject``.
    credstore.persist_key("KEY", "value", "bash")
    credstore.unpersist_key("KEY", "bash")

    # Check backend
    info = credstore.check_backend()
"""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _version

from credstore._resolver import (
    is_keyring_uri,
    parse_keyring_uri,
    resolve_uri,
)
from credstore._shell import (
    format_export,
    format_unset,
    persist_key,
    unpersist_key,
)
from credstore._store import (
    check_backend,
    delete_credential,
    exists_credential,
    get_backend_name,
    get_credential,
    init_store,
    list_credential_keys,
    set_credential,
)

try:
    __version__ = _version("credstore")
except PackageNotFoundError:
    # Running from a source tree that was never installed.
    __version__ = "0.0.0"

__all__ = [  # noqa: RUF022 — grouped by purpose, not alphabetically
    # Read / write / delete
    "get_credential",
    "exists_credential",
    "list_credential_keys",
    "set_credential",
    "delete_credential",
    # URI resolution
    "is_keyring_uri",
    "parse_keyring_uri",
    "resolve_uri",
    # Shell formatting / environment persistence
    "format_export",
    "format_unset",
    "persist_key",
    "unpersist_key",
    # Diagnostics
    "get_backend_name",
    "check_backend",
    "init_store",
]
