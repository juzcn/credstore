"""credstore CLI — terminal commands for credential management.

credstore manages credentials through three mechanisms: the encrypted
``file``, the OS ``keyring``, and ``env`` (environment variables).  Every
write is a dual-write: ``file`` + ``keyring`` where a keyring is usable,
otherwise ``file`` + ``env``.

All secret input uses masked_input() — each keystroke echoes ``*``,
paste works, but the actual value is never visible or logged.

Commands::

    credstore set-password        Set/change the encrypted-file master password
    credstore status              Show backend status
    credstore set <key>           Store a credential (file + keyring, or file + env)
    credstore get <key>           Retrieve (keyring or env only, masked)
    credstore remove <key>        Remove a credential
    credstore copy <src> <dst>    Copy a credential to a new key
    credstore (no command)       List credentials and compare every copy with the file
    credstore sync [KEY]         Restore all (or one) from the file to the keyring/env
    credstore update-file [KEY]   Update the file from the keyring (default)
                                  or env (--env)
    credstore inject KEY...       Print shell export commands (for eval)
    credstore uninject KEY...     Print shell unset commands (cleanup)

Module layout::

    _store.py             CredentialStore + module-level API
    _shell.py             Shell formatting (format_export / format_unset)
    _backend.py           Dual-write backends + unlocked_cryptfile
    _envstore.py          env mechanism (no OS keyring)
    _enumerate.py         Platform-specific credential enumeration
    _config.py            Config path resolution
    _platform.py          WSL detection
    _target.py            Credential Manager target-name format
    _blob.py              Credential Manager blob decoding
    _win_backend.py       Windows Credential Manager backend
    _wsl_backend.py       WSL → Credential Manager PowerShell bridge
    _keyutils_backend.py  Linux kernel persistent-keyring backend
    _resolver.py          keyring: URI resolution
    _tty.py               Masked terminal input (cross-platform)
"""

from __future__ import annotations

import argparse
import functools
import os
import sys

from credstore import _backend as backend_mod
from credstore import _config as config_mod
from credstore import _envstore
from credstore import _store as store_mod
from credstore._enumerate import enumerate_system_keyring as _enumerate_system_keyring
from credstore._enumerate import enumeration_supported
from credstore._shell import (
    format_export,
    format_unset,
    is_injected,
    persist_key,
    resolve_shell,
    unpersist_key,
)
from credstore._tty import masked_input

# ── Helpers ────────────────────────────────────────────────────────────


def _err(msg: str) -> None:
    """Print an error message to stderr."""
    print(f"Error: {msg}", file=sys.stderr)


def requires_tty(func):
    """Decorator: require an interactive terminal for CLI commands."""

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        if not sys.stdin.isatty():
            # Subcommand names are dashed on the command line ("set-password"),
            # but the handler's suffix is underscored ("_cmd_set_password") —
            # without the second replace the user was told to run the
            # non-existent "credstore set_password".
            cmd = func.__name__.replace("_cmd_", "").replace("_", "-")
            # _cmd_list is the bare-command default — no subcommand to name.
            shown = "credstore" if cmd == "list" else f"credstore {cmd}"
            _err(f"'{shown}' requires an interactive terminal.")
            return 1
        return func(*args, **kwargs)

    return wrapper


# ── Command dispatch table ─────────────────────────────────────────────


def _build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for credstore CLI."""
    parser = argparse.ArgumentParser(
        prog="credstore",
        description="Secure credential storage: file + keyring, or file + env "
        "where no keyring is available.",
        epilog="Run 'credstore' with no subcommand to list credentials from "
        "the keyring, the encrypted file, and the environment.",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser(
        "set-password",
        help="Set or change the encrypted-file master password (interactive)",
        description="Create or change the master password that encrypts the "
        "encrypted credential file. Requires an interactive terminal.",
    )
    sub.add_parser(
        "status",
        help="Show backend status",
        description="Show the active live mechanism (keyring or env), whether "
        "the encrypted file is ready, and where the env store is kept.",
    )

    set_p = sub.add_parser(
        "set",
        help="Store a credential (file + keyring, or file + env)",
        description="Store a secret in the live mechanism (the keyring, or "
        "env when no keyring is available) and in the encrypted file. "
        "Prompts for the secret and the master password.",
    )
    set_p.add_argument("key", help="Credential key, e.g. 'myapp/provider/deepseek'")

    get_p = sub.add_parser(
        "get",
        help="Retrieve a credential from the keyring or env (masked output)",
        description="Retrieve a credential from the live mechanism (keyring "
        "or env). The output is masked by default; --password prints the "
        "plaintext after checking it against the encrypted file.",
    )
    get_p.add_argument("key", help="Credential key to retrieve")
    get_p.add_argument(
        "--password",
        "-p",
        action="store_true",
        help="Dual-query keyring/env + file, output plaintext; fail on mismatch",
    )

    del_p = sub.add_parser(
        "remove",
        help="Remove a credential from the keyring/env and file",
        description="Remove a credential from the live mechanism (keyring or "
        "env) and the encrypted file. Both removals are best effort.",
    )
    del_p.add_argument("key", help="Credential key to delete")

    copy_p = sub.add_parser(
        "copy",
        help="Copy a credential to a new key (keyring/env + file)",
        description="Copy a credential to a new key in both mechanisms. "
        "Idempotent: a destination that already matches in both is a no-op.",
    )
    copy_p.add_argument("source", help="Source credential key")
    copy_p.add_argument("dest", help="Destination credential key")

    sync_p = sub.add_parser(
        "sync",
        help="Restore credentials from the file to the keyring or env",
        description="Restore all credentials (or just KEY) from the encrypted "
        "file into the live mechanism — the keyring when one is available, "
        "otherwise env. Requires the master password.",
    )
    sync_p.add_argument(
        "key",
        nargs="?",
        help="Credential key to restore (omit to restore every credential)",
    )
    update_p = sub.add_parser(
        "update-file",
        help="Update the file from the keyring (default) or env",
        description="Update the encrypted file with credentials from the "
        "keyring (the default) or env (--env). With KEY, update just that "
        "entry. Without KEY, update every credential the source holds (the "
        "keyring must be enumerable on this platform). Requires the master "
        "password.",
    )
    update_p.add_argument(
        "key",
        nargs="?",
        metavar="KEY",
        help="Credential key to update (omit to update every credential)",
    )
    # The keyring is the default source: it is the live mechanism on the
    # platforms where one exists.  --env selects env explicitly; the two
    # remain mutually exclusive.
    update_source = update_p.add_mutually_exclusive_group()
    update_source.add_argument(
        "--keyring",
        dest="source",
        action="store_const",
        const="keyring",
        help="Read the value(s) from the keyring (default)",
    )
    update_source.add_argument(
        "--env",
        dest="source",
        action="store_const",
        const="env",
        help="Read the value(s) from env",
    )
    update_p.set_defaults(source="keyring")

    inject_p = sub.add_parser(
        "inject",
        help="Persist credentials to system environment",
        description="Read credentials from the live mechanism (keyring or "
        "env) and persist them to the system environment (registry on "
        "Windows, shell profile on Unix). Prints the shell export command for "
        "the current session.",
    )
    inject_p.add_argument(
        "keys", nargs="+", metavar="KEY", help="Credential keys to export as env vars"
    )
    inject_p.add_argument(
        "--shell",
        choices=["auto", "bash", "powershell", "cmd"],
        default="auto",
        help="Shell format (default: auto-detect)",
    )

    uninject_p = sub.add_parser(
        "uninject",
        help="Remove credentials from system environment",
        description="Remove credentials from the system environment and, in "
        "env mode, from the persisted env store.",
    )
    uninject_p.add_argument(
        "keys",
        nargs="+",
        metavar="KEY",
        help="Credential keys to remove from the environment",
    )
    uninject_p.add_argument(
        "--shell",
        choices=["auto", "bash", "powershell", "cmd"],
        default="auto",
        help="Shell format (default: auto-detect)",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns exit code."""
    if argv is None:
        argv = sys.argv[1:]

    parser = _build_parser()
    args = parser.parse_args(argv)

    # Dispatch via explicit routing (clearer than dict for argument-passing)
    try:
        # Gate: 'set' / 'copy' / 'sync' / 'update-file' require the file to exist.
        # Inside the try block so a backend-init failure (an unsupported
        # platform, a broken cryptfile install) is reported like every other
        # command error instead of escaping as a traceback.
        if args.command in ("set", "copy", "sync", "update-file"):
            store_mod.init_store()
            if backend_mod.get_cryptfile() is None:
                _err("encrypted-file backend not available.")
                print("Install: pip install keyrings.cryptfile", file=sys.stderr)
                return 1
            if not backend_mod.has_master_key():
                _err("master key not set.")
                print("Run 'credstore set-password' first.", file=sys.stderr)
                return 1

        if args.command is None:
            return _cmd_list()
        elif args.command == "set-password":
            return _cmd_set_password()
        elif args.command == "status":
            return _cmd_status()
        elif args.command == "set":
            return _cmd_set(args.key)
        elif args.command == "get":
            return _cmd_get(args.key, password_mode=args.password)
        elif args.command == "remove":
            return _cmd_remove(args.key)
        elif args.command == "copy":
            return _cmd_copy(args.source, args.dest)
        elif args.command == "sync":
            return _cmd_sync(args.key)
        elif args.command == "update-file":
            return _cmd_update_file(args.key, args.source)
        elif args.command == "inject":
            return _cmd_inject(args.keys, args.shell)
        elif args.command == "uninject":
            return _cmd_uninject(args.keys, args.shell)
        # Every subcommand added to _build_parser() is handled above; argparse
        # rejects an unknown name before dispatch, so there is no fallthrough.
        raise AssertionError(f"unhandled command: {args.command!r}")
    except KeyboardInterrupt:
        print("\nCancelled.")
        return 130
    except Exception as exc:  # noqa: BLE001 — top-level guard: report, not traceback
        _err(str(exc))
        return 1


# ── Command implementations ──────────────────────────────────────


# ── set-password helpers ──────────────────────────────────────────


def _read_old_cryptfile_data() -> dict[str, str]:
    """Unlock the existing encrypted file with the user's old password.

    Reads all stored credentials into a dict, keyed by the spelling each
    entry is sealed with (so re-encrypting under the new password keeps
    them readable).  Returns empty dict if the file exists but has no
    entries.  Raises ``ValueError`` on wrong password; raises
    ``RuntimeError`` if the encrypted-file backend is not available.

    An entry that cannot be read back is reported on stderr as it is
    skipped — dropping it silently would quietly shrink the file.
    """
    backend_mod.init_backend()
    cf = backend_mod.get_cryptfile()
    if cf is None:
        raise RuntimeError("encrypted-file backend not available")

    spellings = store_mod.keyring_key_spellings(store_mod.DEFAULT_SERVICE)
    old_pw = masked_input("Current master password: ")
    skipped: list[str] = []
    try:
        with backend_mod.unlocked_cryptfile(old_pw) as cf_ctx:
            keys = store_mod._read_cryptfile_keys(cf_ctx)
            data: dict[str, str] = {}
            for key in keys:
                try:
                    entry = store_mod.resolve_cryptfile_entry(
                        cf_ctx, key, store_mod.DEFAULT_SERVICE, spellings
                    )
                except Exception:  # noqa: BLE001 — unreadable key, skip it
                    # Any failure reading one key means it simply is not
                    # carried over; the rest still are.
                    skipped.append(key)
                    continue
                if entry is not None:
                    name, value = entry
                    data[name] = value
    except Exception:  # noqa: BLE001 — normalize any failure to "bad password"
        del old_pw
        raise ValueError("incorrect password or corrupted file")
    del old_pw

    if skipped:
        print(
            f"Warning: {len(skipped)} credential(s) could not be read back "
            f"from the existing file: {', '.join(skipped)}",
            file=sys.stderr,
        )
        print(
            "  The file folds key names to lower case, so an entry that does "
            "not decrypt under the spellings that could have produced it "
            "cannot be read back — it is NOT carried into the new file.",
            file=sys.stderr,
        )
        print(
            f"  The old file is kept as {config_mod.get_cryptfile_path()}.bak — "
            + (
                "run 'credstore update-file KEY --keyring' once the new "
                "password is set to put them back from the keyring."
                if enumeration_supported()
                else "it still opens with the old password, so re-run "
                "'credstore set <KEY>' for these keys under the spelling they "
                "were stored with."
            ),
            file=sys.stderr,
        )
    return data


def _re_encrypt_old_data(cf_new, old_data: dict[str, str]) -> int:
    """Re-encrypt old credentials into the new encrypted file.

    Returns the number of successfully re-encrypted credentials.
    Cleans up *old_data* after processing.
    """
    synced = 0
    for key, value in old_data.items():
        try:
            cf_new.set_password(store_mod.DEFAULT_SERVICE, key, value)
            synced += 1
        except Exception:  # noqa: BLE001, S112 — unwritable key, skip it
            # One key that cannot be written must not abort re-encryption
            # of all the others; ``synced`` reports what made it across.
            continue
    del old_data
    return synced


@requires_tty
def _cmd_set_password() -> int:
    """Interactively set or change the encrypted-file master password."""
    print("Set master password for the encrypted credential file.")
    print()

    crypt_path = config_mod.get_cryptfile_path()
    is_change = os.path.exists(crypt_path)

    # ── Read existing data (change mode only) ──
    old_data: dict[str, str] = {}
    if is_change:
        print("Changing existing master password.")
        try:
            old_data = _read_old_cryptfile_data()
        except RuntimeError as exc:
            _err(str(exc))
            return 1
        except ValueError as exc:
            del old_data
            _err(str(exc))
            return 1
        print(f"  Read {len(old_data)} credential(s) from the existing file.")
        print()

    # ── Prompt for new password ──
    pw1 = masked_input("New master password: ")
    if len(pw1) < 8:
        del pw1
        del old_data
        _err("password must be at least 8 characters.")
        return 1

    pw2 = masked_input("Confirm password: ")
    if pw1 != pw2:
        del pw2
        del pw1
        del old_data
        _err("passwords do not match.")
        return 1
    del pw2

    # ── Write the new encrypted file ──
    # ``replace_existing`` on the change path: the current file is encrypted
    # with the OLD password, and the keyring key setter only unlocks — a new
    # password needs a new file.
    backend_mod.reinit_cryptfile(pw1, replace_existing=is_change)
    del pw1

    if not backend_mod.has_master_key():
        del old_data
        _err("could not initialize the encrypted-file backend.")
        if is_change:
            print(
                f"The old file is kept at {crypt_path}.bak and still opens "
                "with the old password.",
                file=sys.stderr,
            )
        return 1

    cf_new = backend_mod.get_cryptfile()
    if cf_new is None:
        del old_data
        _err("encrypted-file backend lost after init — aborting.")
        return 1

    if is_change and old_data:
        synced = _re_encrypt_old_data(cf_new, old_data)
        print(f"Master password changed. {synced} credential(s) re-encrypted.")
    else:
        print("Master password set.")

    return 0


def _cmd_status() -> int:
    """Show backend diagnostic info."""
    info = store_mod.check_backend()
    print(f"Backend: {info.get('backend', 'unknown')}")
    print(f"Available: {info.get('available', False)}")

    if info.get("cryptfile_ready"):
        if info.get("env_fallback"):
            print("File: ready (env mode, file + env dual-write active)")
            if "cryptfile_path" in info:
                print(f"  File: {info['cryptfile_path']}")
            if "env_file" in info:
                print(f"  Env:  {info['env_file']}")
            print()
            print("No keyring available — env is the live mechanism.")
            print("Secrets are written to env and the encrypted file;")
            print("'credstore get KEY' needs no master password.")
            print("WARNING: environment variables are plaintext. The encrypted file is")
            print("the encrypted copy; keep its master password safe.")
        else:
            print("File: ready (file + keyring dual-write active)")
            if "cryptfile_path" in info:
                print(f"  File: {info['cryptfile_path']}")
            print()
            print("Dual-write: keyring + encrypted file.")
            print("Safe from OS password changes — data auto-restores from the file.")
    elif info.get("cryptfile_locked") is not None:
        print("File: LOCKED (master password not set)")
        if "cryptfile_path" in info:
            print(f"  File: {info['cryptfile_path']}")
        print()
        if info.get("env_fallback"):
            print("No keyring available — env is the live mechanism.")
            print("Run 'credstore set-password' to enable file + env dual-write.")
        else:
            print("Secrets are stored in the keyring only.")
            print("WARNING: Changing your OS login password may erase all secrets.")
            print("Run 'credstore set-password' to enable the encrypted file.")
    else:
        print("File: not installed")
        print()
        if info.get("env_fallback"):
            print("No keyring available — env is the live mechanism.")
        else:
            print("Secrets are stored in the keyring only.")
        print(
            "Install keyrings.cryptfile for the encrypted file: "
            "pip install keyrings.cryptfile"
        )
    return 0


@requires_tty
def _cmd_set(key: str) -> int:
    """Store a credential: file + keyring/env (atomic dual-write).

    The live mechanism is the keyring, or env when the OS has no usable
    keyring.  Writes the file FIRST, then the live mechanism.  If that write
    fails, rolls back the file entry so both mechanisms stay consistent.

    A key that was previously injected into the system environment
    (``credstore inject``) is re-injected with the new value.  Without that,
    the keyring and the file would hold the new secret while every new
    process still exported the old one — an environment variable is what a
    child process reads, not the keyring.  In env mode the live write above
    already updates the env store.

    The cryptfile backend's presence is guaranteed by the ``main()`` gate.
    """
    print(f"Enter secret for '{key}' (paste then press Enter):")
    try:
        secret = masked_input("")
    except KeyboardInterrupt:
        print("\nCancelled.")
        return 130

    if not secret.strip():
        del secret
        _err("secret cannot be empty.")
        return 1

    master_pw = masked_input("Master password (for the encrypted file): ")

    # 1. Write the file first (the durable half of the dual-write)
    try:
        with backend_mod.unlocked_cryptfile(master_pw) as cf:
            cf.set_password(store_mod.DEFAULT_SERVICE, key, secret)
    except ValueError as exc:
        del secret
        del master_pw
        _err(str(exc))
        return 1

    # 2. Write the live mechanism — keyring, or env when the OS has no
    #    usable keyring.
    keyring_available = backend_mod.get_system_keyring() is not None
    try:
        store_mod.set_credential(key, secret)
    except Exception as exc:  # noqa: BLE001 — report any write failure to the user
        _remove_file_entry(master_pw, key)
        del secret
        del master_pw
        _err(str(exc))
        return 1

    # 3. Keep a previously injected environment copy in sync.  The keyring
    #    and the file are not what a child process reads — without this, a
    #    new secret would keep losing to the stale exported variable.  A
    #    failure here must not undo the stored credential; it is reported.
    was_injected = keyring_available and is_injected(key)
    if was_injected:
        try:
            persist_key(key, secret)
        except Exception as exc:  # noqa: BLE001 — auxiliary copy
            was_injected = False
            print(
                f"Warning: '{key}' is injected into the environment but its "
                f"copy could not be updated ({exc}); the variable still holds "
                f"the previous value. Re-run 'credstore inject {key}' to retry.",
                file=sys.stderr,
            )

    del secret
    del master_pw
    print(f"Stored: {key}")
    if was_injected:
        print("  (re-injected to the environment)")
        # The persisted variable is new, but the shell running this command
        # still holds the old one — and so would anything it starts.
        _print_inject_activation("auto", key)
    if not keyring_available:
        print(
            "  (no keyring — stored in file + env)",
            file=sys.stderr,
        )
        _print_inject_activation("auto", key)
    return 0


@requires_tty
def _cmd_get(key: str, password_mode: bool = False) -> int:
    """Retrieve a credential.

    Default mode: live mechanism only (keyring, or env), masked output.
    --password mode: dual-query the live mechanism + file, plaintext,
    fail on mismatch.
    """
    # -- Default mode: live mechanism only, masked --
    if not password_mode:
        value = store_mod.get_credential(key)
        if value is None:
            where = "keyring" if backend_mod.get_system_keyring() is not None else "env"
            _err(f"Not found in {where}: {key}")
            return 1
        print(f"{key}: {store_mod.CredentialStore.mask(value)}")
        del value
        return 0

    # -- Password mode: dual-query with consistency check --
    # **Initialise before asking the backend whether a file exists.**
    # `has_master_key()` reads `_cryptfile`, which is None until
    # `init_backend()` has run.  Initialising on module import is deliberately
    # not done (the platform probe is expensive), and the default `get` path
    # reached here without it — so a store whose `credentials.crypt` was
    # present still answered "no encrypted file yet" and refused to read it.
    backend_mod.init_backend()
    # No file to compare against.  Checked before prompting: the master
    # password would be asked for nothing, and unlocking a missing file
    # creates it (see _backend.unlocked_cryptfile).
    if not backend_mod.has_master_key():
        _err("no encrypted file yet — there is nothing to compare against.")
        print("Run 'credstore set-password' first.", file=sys.stderr)
        return 1

    master_pw = masked_input("Master password: ")
    if not master_pw.strip():
        del master_pw
        _err("master password is required in --password mode.")
        return 1

    value_primary = store_mod.get_credential(key)

    value_cf = None
    cf_error: str | None = None
    try:
        value_cf = backend_mod.read_cryptfile_entry(
            key, master_pw, store_mod.DEFAULT_SERVICE
        )
    except Exception as exc:  # noqa: BLE001 — surfaced to the user as cf_error
        cf_error = str(exc)

    # Env mode: env takes the keyring's place as the live mechanism, so the
    # same consistency check applies.  The file is still authoritative when
    # the env copy is missing (the profile may not have been loaded yet) —
    # that preserves a file-only workflow of printing the file's value.
    fallback = backend_mod.get_system_keyring() is None
    where = "env" if fallback else "keyring"

    if fallback and value_primary is None and value_cf is not None:
        del master_pw
        print(
            f"{key} — found in the file but missing from env. "
            f"Run 'credstore sync {key}' to restore it.",
            file=sys.stderr,
        )
        print(value_cf)
        del value_cf
        return 0

    # Guard clauses — each branch returns early
    if value_primary is None and value_cf is None:
        del master_pw
        detail = f" ({cf_error})" if cf_error else ""
        _err(f"Not found in either mechanism: {key}{detail}")
        return 1

    if value_primary is None:
        del value_cf
        del master_pw
        _err(f"{key} — found in the file but missing from {where}.")
        print(
            f"Run 'credstore sync {key}' to restore it from the file.",
            file=sys.stderr,
        )
        return 1

    if value_cf is None:
        del value_primary
        del master_pw
        msg = (
            f"file read failed: {cf_error}"
            if cf_error
            else f"{key} — found in {where} but missing from the encrypted file."
        )
        _err(msg)
        print(
            f"Run 'credstore update-file {key} --keyring' to sync it into the file."
            if not fallback
            else f"Run 'credstore update-file {key} --env' to sync it into the file.",
            file=sys.stderr,
        )
        return 1

    if value_primary != value_cf:
        del value_cf
        del value_primary
        del master_pw
        _err(f"{key} — value mismatch between {where} and the file.")
        print(
            "The two mechanisms have diverged. Determine the correct value, then:",
            file=sys.stderr,
        )
        if fallback:
            print(
                f"  credstore sync {key}    to take the file's value",
                file=sys.stderr,
            )
            print(
                f"  credstore set {key}     to write the current value to both",
                file=sys.stderr,
            )
        else:
            print(
                f"  credstore update-file {key} --keyring    if keyring is authoritative",
                file=sys.stderr,
            )
            print(
                f"  credstore sync {key}      if the file is authoritative",
                file=sys.stderr,
            )
        return 1

    # Match — output plaintext
    del value_cf
    del master_pw
    print(value_primary)
    del value_primary
    return 0


# ── inject / uninject ──────────────────────────────────────────


def _cmd_inject(keys: list[str], shell: str) -> int:
    """Persist credentials to system environment + print export for current shell.

    For each KEY:
      1. Read the secret from the live mechanism — the keyring, or env when
         no keyring is available.  If the live mechanism has no copy but the
         encrypted file does (file-only recovery), read the file, prompting
         once for the master password.
      2. Persist: registry (Windows) or shell profile (Unix) — in env mode
         the env store itself gains the value.
      3. Print the export command for immediate eval.
      4. ``del`` the secret immediately.

    Not gated on a TTY: keyring and env modes need no input, so injection
    works from scripts and shell profiles. Only the file recovery path (which
    prompts for the master password) needs a terminal.
    """
    for key in keys:
        keyring_available = backend_mod.get_system_keyring() is not None
        where = "keyring" if keyring_available else "env"
        value = store_mod.get_credential(key)

        if value is None and backend_mod.has_master_key():
            # File-only recovery: the live mechanism has no copy, but the
            # encrypted file does.  Check the file's option names first (they
            # are readable without the master password) so a typo does not
            # prompt for a password that can only fail.
            cf = backend_mod.get_cryptfile()
            try:
                in_file = cf is not None and key.upper() in {
                    known.upper() for known in store_mod._read_cryptfile_keys(cf)
                }
            except Exception:  # noqa: BLE001 — unreadable file: not found
                in_file = False
            if in_file:
                if not sys.stdin.isatty():
                    _err(
                        f"'{key}' is only in the encrypted file; reading it "
                        "requires an interactive terminal."
                    )
                    return 1
                master_pw = masked_input("Master password (for the encrypted file): ")
                try:
                    value = backend_mod.read_cryptfile_entry(
                        key, master_pw, store_mod.DEFAULT_SERVICE
                    )
                except ValueError:
                    # The file exists and holds the entry; the password did not
                    # unlock it.  Reported as a password error, not as "missing".
                    del master_pw
                    _err("incorrect master password.")
                    return 1
                except Exception as exc:  # noqa: BLE001 — reported to the user
                    del master_pw
                    _err(f"could not read '{key}' from the encrypted file: {exc}")
                    return 1
                del master_pw

        if value is None:
            _err(
                f"'{key}' is not stored in the {where}.\n"
                f"Store it first: credstore set {key}"
            )
            return 1

        # Persist and print the same variable name.  A key with characters
        # that no shell accepts in a variable name (`myapp/foo`) is stored
        # under the env store's reversible CREDSTORE_KEY_* encoding; printing
        # the raw key produced an export line that could not be eval'd.
        name = _envstore.env_var_name(key)
        if not keyring_available:
            # env is the live mechanism here.  Persisting the value makes
            # the next read password-free; the profile-source line that
            # `persist_key` would add is already managed by _envstore.
            _envstore.store_secret(key, value)
        else:
            persist_key(key, value, shell)

        if name != key:
            print(
                f"# stored as {name} (the key is not a valid environment "
                "variable name)",
                file=sys.stderr,
            )
        if sys.stdout.isatty():
            _print_inject_activation(shell, key)
        else:
            print(format_export(name, value, shell))
        del value

    return 0


def _cmd_uninject(keys: list[str], shell: str) -> int:
    """Remove from system environment + print unset for current shell."""
    fallback = backend_mod.get_system_keyring() is None
    for key in keys:
        # Match the name `inject` persisted and printed.
        name = _envstore.env_var_name(key)
        if fallback:
            # In env mode the variable is the credential's live copy; remove
            # it from the persisted store too, not just from the shell
            # profile reference.
            _envstore.delete_secret(key)
        else:
            unpersist_key(key, shell)
        print(format_unset(name, shell))

    return 0


def _print_inject_activation(shell: str, key: str) -> None:
    """Tell the user how to activate the key in their current shell."""
    fmt = resolve_shell(shell)
    if fmt == "powershell":
        print(
            f"# Restart PowerShell, or: Invoke-Expression (credstore inject {key})",
            file=sys.stderr,
        )
    elif fmt == "cmd" and os.name == "nt":
        print(
            f"# Restart cmd, or:"
            f" FOR /F \"delims=\" %i IN ('credstore inject {key}') DO %i",
            file=sys.stderr,
        )
    else:
        # bash/zsh — on Unix the detected shell, on Windows an explicit
        # --shell bash (e.g. Git Bash).
        print(f'# Run: eval "$(credstore inject {key})"', file=sys.stderr)


# ── encrypted-file helpers (CLI layer — master key is only typed here) ───


def _remove_file_entry(master_pw: str, key: str) -> None:
    """Best-effort rollback: delete *key* from the encrypted file.

    Used when the file write succeeded but the live-mechanism write failed.
    The caller reports the original error; a failed rollback must not mask it.
    """
    try:
        with backend_mod.unlocked_cryptfile(master_pw) as cf:
            cf.delete_password(store_mod.DEFAULT_SERVICE, key)
    except Exception:  # noqa: BLE001, S110 — rollback is best effort
        pass


def _cryptfile_holds(cf, key: str, secret: str) -> bool:
    """Whether the unlocked file already stores *secret* under *key*.

    An entry sealed under a different spelling of the key cannot be read back
    under this one — the AEAD associated data binds the original name — and
    that counts as "no usable copy", so the caller rewrites it instead of
    skipping the write.
    """
    try:
        stored = cf.get_password(store_mod.DEFAULT_SERVICE, key)
    except ValueError:
        return False
    matched = stored is not None and stored == secret
    del stored
    return matched


def _delete_from_cryptfile(key: str) -> str:
    """Remove a single credential from the encrypted file.

    Prompts for the master password, then verifies the file no longer
    contains *key* — deleting it if present.  Returns ``"removed"`` when a
    copy was deleted, ``"absent"`` when the file had no copy (nothing to
    do), ``"unavailable"`` when there is no file to clean up (none
    configured, or no master password set yet), ``"skipped"`` when the
    terminal is non-interactive (so the master password cannot be read), and
    ``"failed"`` when the master password was wrong or the file could
    not be read.
    """
    cf = backend_mod.get_cryptfile()
    if cf is None:
        return "unavailable"

    # Nothing to clean up — and asking for a master password here would be
    # worse than pointless: unlocking a missing file creates it (see
    # _backend.unlocked_cryptfile), keyed to whatever the user typed.
    if not backend_mod.has_master_key():
        return "unavailable"

    if not sys.stdin.isatty():
        print(
            "(non-interactive — file cleanup skipped,"
            " re-run 'credstore remove' in a terminal to clean up)",
            file=sys.stderr,
        )
        return "skipped"

    master_pw = masked_input("Master password (to remove from the encrypted file): ")

    try:
        try:
            result = "absent"  # nothing found to remove — a no-op, not an error
            with backend_mod.unlocked_cryptfile(master_pw) as cf:
                # Presence is decided from the INI option names, not by
                # decrypting the entry: the file folds option names to lower
                # case, so a key whose sealed spelling differs in case raises
                # a MAC error on get_password() even though the entry is
                # there.  Deletion itself only needs the option name, which
                # the same folding makes case-insensitive — so this removes
                # the entry instead of reporting a bogus cleanup failure.
                if key.upper() in {
                    known.upper() for known in store_mod._read_cryptfile_keys(cf)
                }:
                    cf.delete_password(store_mod.DEFAULT_SERVICE, key)
                    result = "removed"
            return result
        except ValueError as exc:
            print(f"Warning: {exc}", file=sys.stderr)
            print(
                "File cleanup skipped (incorrect master password).",
                file=sys.stderr,
            )
            return "failed"
        except Exception:  # noqa: BLE001 — cleanup is best effort, never fatal
            return "failed"
    finally:
        # Scrub the master password from memory on every exit path.
        del master_pw


def _cmd_remove(key: str) -> int:
    """Remove a credential from the live mechanism + file.

    Not gated on a TTY: the live copy (keyring, or env) is removed
    regardless, and the file copy only needs the master password — a piped
    shell gets the live removal plus a notice that the file copy still needs
    a terminal.  Both removals are best-effort and independent; when only one
    copy could be removed the remaining copy is reported explicitly so the
    user is not left believing the credential is fully gone.
    """
    keyring_available = backend_mod.get_system_keyring() is not None
    live = "keyring" if keyring_available else "env"
    deleted_sk = store_mod.delete_credential(key)
    # removed|absent|unavailable|skipped|failed
    cf_state = _delete_from_cryptfile(key)

    if deleted_sk:
        if cf_state in ("removed", "absent"):
            print(f"Deleted: {key}")
        elif cf_state == "unavailable":
            print(f"Deleted from {live}: {key}")
            print(
                "  (no encrypted file to clean up — run 'credstore "
                "set-password' to create one)",
                file=sys.stderr,
            )
        else:
            print(f"Deleted from {live}: {key}")
            reason = (
                "file cleanup needs an interactive terminal"
                if cf_state == "skipped"
                else "missing or incorrect master password"
            )
            print(
                f"Warning: '{key}' remains in the encrypted file ({reason}). "
                "Re-run 'credstore remove' in a terminal to finish.",
                file=sys.stderr,
            )
        return 0
    if cf_state == "removed":
        print(f"Deleted from the encrypted file: {key}")
        # Only warn about a leftover keyring copy when there IS a keyring.
        # In env mode (no keyring at all) the warning was false twice over:
        # the live copy was already removed, and 'update-file' would find
        # nothing to read back into the file.
        if keyring_available:
            print(
                f"Warning: '{key}' remains in the keyring and could "
                "not be removed. Use 'credstore update-file "
                f"{key} --keyring' to sync it back into the file.",
                file=sys.stderr,
            )
        return 0
    print(f"Not found: {key}")
    return 1


@requires_tty
def _cmd_copy(source: str, dest: str) -> int:
    """Copy a credential from *source* to *dest* (dual-write, idempotent).

    Idempotent: if *dest* already holds the same value as *source* in
    **both** mechanisms, the operation is a no-op and returns success — the
    master password is still needed to establish that, since only the file
    can say whether it has a usable copy.

    If *dest* was previously injected into the system environment
    (``credstore inject``), the new value is re-injected so all three
    mechanisms stay consistent: keyring == file == env.

    The cryptfile backend's presence is guaranteed by the ``main()`` gate.
    """
    if source == dest:
        _err("source and destination are the same.")
        return 1

    # 1. Read source (live mechanism first; file recovery in env mode, where
    #    env is the only live copy and the file may still hold the secret).
    secret = store_mod.get_credential(source)
    fallback = backend_mod.get_system_keyring() is None
    where = "env" if fallback else "keyring"
    master_pw: str | None = None
    if secret is None:
        if not fallback:
            _err(f"source credential '{source}' not found in {where}.")
            return 1
        master_pw = masked_input("Master password (for the encrypted file): ")
        try:
            secret = backend_mod.read_cryptfile_entry(
                source, master_pw, store_mod.DEFAULT_SERVICE
            )
        except ValueError:
            del master_pw
            _err("incorrect master password.")
            return 1
        except Exception as exc:  # noqa: BLE001 — reported to the user
            del master_pw
            _err(f"source credential '{source}' could not be read from the file: {exc}")
            return 1
        if secret is None:
            del master_pw
            _err(f"source credential '{source}' not found in {where} or the file.")
            return 1

    print(f"Copying '{source}' → '{dest}'")
    if master_pw is None:
        master_pw = masked_input("Master password (for the encrypted file): ")

    # 2 + 3. Write the file first, and decide idempotency from BOTH
    # mechanisms.  The keyring alone is not enough: a credential can be
    # present in the keyring and absent from the file (a `set` whose
    # file entry was later lost, or one the file cannot read back), and
    # answering "Already synced" then would silently skip the encrypted copy
    # this command exists to create.
    already_synced = False
    try:
        with backend_mod.unlocked_cryptfile(master_pw) as cf:
            dest_in_keyring = store_mod.get_credential(dest)
            if dest_in_keyring is not None and dest_in_keyring == secret:
                already_synced = _cryptfile_holds(cf, dest, secret)
            del dest_in_keyring

            if not already_synced:
                cf.set_password(store_mod.DEFAULT_SERVICE, dest, secret)
    except ValueError as exc:
        del secret
        del master_pw
        _err(str(exc))
        return 1

    if already_synced:
        del secret
        del master_pw
        print(f"Already synced: '{dest}' matches '{source}' in both mechanisms.")
        return 0

    # 4. Write the live mechanism — keyring, or env when the OS has no
    #    usable keyring.
    try:
        store_mod.set_credential(dest, secret)
    except Exception as exc:  # noqa: BLE001 — report any write failure to the user
        _remove_file_entry(master_pw, dest)
        del secret
        del master_pw
        _err(str(exc))
        return 1

    # 5. Re-inject to env if dest was previously injected (keep all three
    #    mechanisms equal).  In env mode step 4 already persisted it, and
    #    `is_injected` would just read the value back out of our own store.
    #    A failure here must not undo the copy or report it as failed — the
    #    two primary mechanisms were written successfully; the stale
    #    environment copy is reported so the user can retry it.
    was_injected = not fallback and is_injected(dest)
    if was_injected:
        try:
            persist_key(dest, secret)
        except Exception as exc:  # noqa: BLE001 — auxiliary copy
            was_injected = False
            print(
                f"Warning: '{dest}' is injected into the environment but its "
                f"copy could not be updated ({exc}); the variable still holds "
                f"the previous value. Re-run 'credstore inject {dest}' to retry.",
                file=sys.stderr,
            )

    del secret
    del master_pw

    if fallback:
        print(f"Copied to: {dest} (env + file).")
    elif was_injected:
        print(f"Copied to: {dest} (re-injected to environment).")
    else:
        print(f"Copied to: {dest}")
    return 0


@requires_tty
def _cmd_list() -> int:
    """List credentials from the keyring, the file, and env vars.

    Triple-read: checks the live mechanism (keyring, or env when no keyring is
    available), the encrypted file, and the environment for each known
    credential key.  The file is the reference — or the live mechanism when
    the key has no readable file copy — and the keyring and ENV columns show
    whether their copy matches it (``✔``), differs from it (``≠``), or is
    absent (``—``).

    Where the keyring cannot be enumerated (macOS, Linux) the keyring column
    is reported as unknown — the keys then come from the file and env, and no
    verdict about the pair of mechanisms is possible.  In env mode env IS the
    live mechanism, so it is enumerated (``CREDSTORE_KEY_*`` entries) and the
    table compares it with the file.

    Memory-safe: collects only KEY names, never batch-loads secret
    values.  For sync comparison, retrieves values one at a time
    and immediately ``del``-s each after comparison.
    """
    backend_mod.init_backend()
    env_fallback = backend_mod.get_system_keyring() is None
    enumerable = True if env_fallback else enumeration_supported()

    # ── 1. File keys only (no values) ──────────────────────────
    cryptfile_keys: set[str] = set()
    cryptfile_path = config_mod.get_cryptfile_path()
    cryptfile_exists = os.path.exists(cryptfile_path)

    master_pw: str | None = None
    if cryptfile_exists and backend_mod.has_master_key():
        master_pw = masked_input("Master password: ")
        if not master_pw.strip():
            del master_pw
            _err("master password is required.")
            return 1

        try:
            backend_mod.init_backend(password=master_pw)
            cf = backend_mod.get_cryptfile()
            if cf is not None:
                with backend_mod.unlocked_cryptfile(master_pw) as cf_ctx:
                    cryptfile_keys = set(store_mod._read_cryptfile_keys(cf_ctx))
        except Exception as exc:  # noqa: BLE001 — reported to the user
            del master_pw
            _err(f"cannot read the encrypted file — {exc}")
            return 1

    # ── 2. Live-mechanism keys only (no values) ────────────────
    primary_keys: set[str] = set()
    if env_fallback:
        # Escaped entries (``CREDSTORE_KEY_*``) are recoverable on their own.
        primary_keys.update(_envstore.list_keys())
        # Bare-name variables are indistinguishable from ordinary environment
        # variables, so only the ones whose name matches a key the file
        # knows about are claimed.  Their spelling is preferred for display:
        # the cryptfile folds option names to upper case, the environment
        # keeps the original, and `get` needs the original.
        known_upper = {k.upper() for k in cryptfile_keys}
        known_upper.update(k.upper() for k in primary_keys)
        for name in _envstore.names():
            key = _envstore.key_from_env_var(name) or name
            if key.upper() in known_upper:
                primary_keys.add(key)
    elif enumerable:
        # Only platforms with a list API are enumerated.  Calling the
        # enumerator where it cannot work printed a "re-run set for every
        # credential" hint on every bare `credstore` invocation — guidance the
        # listing itself already gives, more precisely, below.
        entries = _enumerate_system_keyring(
            store_mod.DEFAULT_SERVICE, with_values=False
        )
        for k, _ in entries:
            primary_keys.add(k)
        del entries

    # ── 3. Env vars (keys only — never decode secret values) ────
    env_keys: set[str] = {
        k for k in primary_keys | cryptfile_keys if _envstore.has_secret(k)
    }

    # ── 4. Merge & display (values retrieved one-at-a-time) ────
    # Cross-mechanism matching is case-insensitive: _read_cryptfile_keys()
    # normalizes cryptfile keys to UPPER (configparser folds option case),
    # while keyring enumeration returns the raw UserName.  Dedup by
    # canonical case, preferring the keyring name for display — otherwise
    # a lowercase key (e.g. mcp_oauth_*) synced into the file shows
    # up as two rows, one "keyring only" and one "file only".
    by_upper: dict[str, str] = {}
    for k in primary_keys:
        by_upper[k.upper()] = k
    for k in cryptfile_keys:
        by_upper.setdefault(k.upper(), k)
    all_keys = sorted(by_upper.values())

    if not all_keys:
        _print_empty_list(primary_keys, cryptfile_exists, cryptfile_keys, env_fallback)
        # Clean up master password reference
        if master_pw is not None:
            del master_pw
        return 0

    # Unlock the file once for the comparison pass, or pass None
    cf = backend_mod.get_cryptfile()
    try:
        if cf is not None and master_pw is not None:
            with backend_mod.unlocked_cryptfile(master_pw) as cf_ctx:
                _print_credential_table_safe(
                    all_keys,
                    primary_keys,
                    cryptfile_keys,
                    env_keys,
                    cf_ctx,
                    enumerable,
                    env_fallback,
                )
        else:
            _print_credential_table_safe(
                all_keys,
                primary_keys,
                cryptfile_keys,
                env_keys,
                None,
                enumerable,
                env_fallback,
            )
    finally:
        if master_pw is not None:
            del master_pw

    return 0


def _print_empty_list(
    keyring_keys: set[str],
    cryptfile_exists: bool,
    cryptfile_keys: set[str],
    env_fallback: bool = False,
) -> None:
    """Print the empty-credential message with appropriate guidance."""
    print("No credentials stored.")
    print()
    if not keyring_keys and not cryptfile_exists:
        print("Run 'credstore set <KEY>' to store a credential.")
    elif not keyring_keys and not cryptfile_keys:
        if env_fallback:
            print("The encrypted file exists but is empty.")
        else:
            print("The encrypted file exists but is empty.  Credentials in the")
            print("keyring cannot be enumerated on this platform.")
        print("Run 'credstore set <KEY>' to populate both mechanisms.")


def _classify_credential_row(
    key: str,
    in_ring: bool,
    in_crypt: bool,
    in_env: bool,
    cf_ctx,  # unlocked cryptfile or None
    enumerable: bool = True,
    env_primary: bool = False,
):
    """Compare a single credential across mechanisms and classify its status.

    The encrypted file is the reference: every other copy the row has
    (keyring, environment variable) is compared against its value.
    When there is no readable file copy — no file yet, or no entry for
    this key — the live mechanism (keyring, or env) is the reference
    instead.

    Returns ``(ring_mark, crypt_mark, env_mark, status, delta)``.  A mark is
    ``✔`` when its copy is present and matches the reference, ``≠`` when it is
    present but differs, ``—`` when it is absent, and ``?`` when it cannot be
    inspected (the platform cannot list the keyring, or the file entry is
    sealed under another spelling).  *delta* is one of ``("synced",
    "ring_only", "crypt_only", "mismatched", "unknown")``; the caller updates
    aggregate counters from it.

    *enumerable* is False on platforms whose keyring has no list API (macOS,
    Linux): membership there is unknowable, so the keyring column stays ``?``
    and no verdict about the pair is given — an environment copy is still
    compared where a reference value can be read.

    *env_primary* relabels the live-mechanism side: in env mode the first
    column is the environment, not the keyring.

    Memory-safe: retrieves at most one value per mechanism, compares, and
    ``del``-s immediately.
    """
    primary_only = "env only" if env_primary else "keyring only"

    # Keyring copy first: with no readable file it is the reference.  On a
    # platform that cannot enumerate the keyring it is unknowable, so it is
    # neither read nor claimed.
    ring_present = False
    ring_val: str | None = None
    if in_ring and enumerable:
        ring_val = store_mod.get_credential(key)
        ring_present = ring_val is not None

    # File copy — the preferred reference.  A ValueError means the entry is
    # sealed under another spelling of the key and cannot be read back under
    # this one; that is a divergence, which is what MISMATCH reports.
    crypt_val: str | None = None
    crypt_unreadable = False
    if in_crypt and (in_ring or in_env) and cf_ctx is not None:
        try:
            crypt_val = cf_ctx.get_password(store_mod.DEFAULT_SERVICE, key)
        except ValueError:
            crypt_unreadable = True

    # The file is the truth; without a readable file copy, the live
    # mechanism is.
    reference = crypt_val if crypt_val is not None else ring_val

    ring_mark = "—"
    if ring_present:
        if crypt_val is None:
            ring_mark = "✔"  # the reference (or nothing to compare against)
        else:
            ring_mark = "✔" if ring_val == crypt_val else "≠"

    crypt_mark = "—"
    if in_crypt:
        crypt_mark = "?" if (crypt_unreadable and enumerable) else "✔"

    # Environment copy.  A missing variable stays "—" (absent): absence is
    # reported as absence, never as a mismatch.
    env_mark = "—"
    if in_env:
        env_val = _envstore.get_secret(key)
        if env_val is not None:
            if reference is not None:
                env_mark = "✔" if env_val == reference else "≠"
            else:
                env_mark = "✔"  # nothing to compare against — presence only
        del env_val

    if not enumerable:
        # Nothing can be said about the keyring's side: it cannot be listed,
        # so "file only" — which is what every row used to say there —
        # would be a claim about a mechanism nobody looked at, and it sent the
        # user to `sync` for credentials that were never missing.
        # A divergent environment copy is still verifiable.
        if env_mark == "≠":
            status, delta = "MISMATCH ⚠", "mismatched"
        elif in_crypt:
            status, delta = "in file", "unknown"
        else:
            status, delta = "unknown", "unknown"
        result = ("?", crypt_mark, env_mark, status, delta)
    elif crypt_unreadable or env_mark == "≠" or ring_mark == "≠":
        result = (ring_mark, crypt_mark, env_mark, "MISMATCH ⚠", "mismatched")
    elif ring_present:
        result = (
            (ring_mark, crypt_mark, env_mark, "synced", "synced")
            if crypt_val is not None
            else (ring_mark, crypt_mark, env_mark, primary_only, "ring_only")
        )
    else:
        result = (ring_mark, crypt_mark, env_mark, "file only", "crypt_only")

    del crypt_val
    del ring_val
    return result


def _print_credential_table_safe(
    all_keys: list[str],
    keyring_keys: set[str],
    cryptfile_keys: set[str],
    env_keys: set[str],
    cf_ctx,  # unlocked cryptfile or None
    enumerable: bool = True,
    env_primary: bool = False,
) -> None:
    """Print a formatted table of credentials with sync status.

    Columns, in display order: KEY, FILE, KEYRING (or ENV FALLBACK in env
    mode), ENV, STATUS.  FILE is the reference — or the live mechanism for a
    key without a readable file copy — and the other columns say whether
    their copy matches it.  *enumerable* False (macOS, Linux) leaves the
    keyring column unknown — see ``_classify_credential_row``.
    Memory-safe: retrieves values ONE at a time for comparison.
    """
    key_width = max(len(k) for k in all_keys) + 2
    primary_header = "ENV FALLBACK    " if env_primary else "KEYRING         "

    print()
    header = (
        f"  {'KEY':<{key_width}} {'FILE':<14}   {primary_header}{'ENV':<4}   STATUS"
    )
    sep = f"  {'─' * (key_width - 2):─<{key_width}} ──────────────   ──────────────   ────   ──────"
    print(header)
    print(sep)

    counts = {
        "synced": 0,
        "ring_only": 0,
        "crypt_only": 0,
        "mismatched": 0,
        "unknown": 0,
        "env_set": 0,
    }

    # Canonical-case matching: file keys are stored uppercased
    # (_read_cryptfile_keys), keyring keys keep their raw case.
    crypt_upper = {k.upper() for k in cryptfile_keys}

    for key in all_keys:
        in_ring = key in keyring_keys
        in_crypt = key.upper() in crypt_upper
        in_env = key in env_keys
        if in_env:
            counts["env_set"] += 1

        ring_mark, crypt_mark, env_mark, status, delta = _classify_credential_row(
            key,
            in_ring,
            in_crypt,
            in_env,
            cf_ctx,
            enumerable,
            env_primary,
        )
        if delta in counts:
            counts[delta] += 1

        print(
            f"  {key:<{key_width}} {crypt_mark:<14}   {ring_mark:<13}   {env_mark:<4}   {status}"
        )

    print(sep)
    parts = []
    if counts["synced"]:
        parts.append(f"synced: {counts['synced']}")
    if counts["ring_only"]:
        label = "env only" if env_primary else "keyring only"
        parts.append(f"{label}: {counts['ring_only']}")
    if counts["crypt_only"]:
        parts.append(f"file only: {counts['crypt_only']}")
    if counts["mismatched"]:
        parts.append(f"mismatched: {counts['mismatched']}")
    if counts["unknown"]:
        parts.append(f"in file: {counts['unknown']}")
    if counts["env_set"]:
        parts.append(f"env: {counts['env_set']}")
    print(f"  {len(all_keys)} credential(s) — {', '.join(parts)}")

    if not enumerable:
        print()
        print("  The keyring cannot be listed on this platform, so '?' means its")
        print("  contents are unknown here — credentials are shown from the")
        print("  encrypted file. Only Windows and WSL enumerate the keyring.")


@requires_tty
def _cmd_sync(key: str | None = None) -> int:
    """Restore all credentials (or one) from the file to the live mechanism.

    The target is automatic: the keyring when one is available, env
    otherwise.  This is the disaster-recovery direction; ``update-file``
    goes the other way.
    """
    backend_mod.init_backend()
    target = "keyring" if backend_mod.get_system_keyring() is not None else "env"
    scope = f"'{key}'" if key is not None else "all credentials"
    print(f"Sync {scope} from the encrypted file to the {target}.")
    print()

    master_pw = masked_input("Master password: ")

    try:
        count = store_mod.sync_credentials(master_pw, key)
    except KeyError:
        del master_pw
        _err(f"not found in the encrypted file: {key}")
        print(
            "Use 'credstore sync' to restore every credential, or check the "
            "key's spelling with 'credstore' (list).",
            file=sys.stderr,
        )
        return 1
    except ValueError as exc:
        del master_pw
        if "incorrect password" in str(exc).lower():
            _err("incorrect master password.")
        elif key is not None:
            _err(f"{key} — entry exists but could not be read: {exc}")
        else:
            _err(str(exc))
        return 1
    except Exception as exc:  # noqa: BLE001 — reported to the user
        del master_pw
        _err(str(exc))
        return 1

    del master_pw
    if key is not None:
        print(f"Synced {key} to the {target}.")
    else:
        print(f"Synced {count} credential(s) to the {target}.")
    return 0


@requires_tty
def _cmd_update_file(key: str | None, source: str) -> int:
    """Update the encrypted file from the keyring or env.

    *source* is ``"keyring"`` (the CLI default) or ``"env"``.  With *key*,
    only that entry is rewritten; without it, every credential the source
    holds is written.  A missing keyring — or one that cannot be enumerated,
    for an all-key update — is an error: the command has nothing to read.
    """
    backend_mod.init_backend()

    if source == "keyring":
        if backend_mod.get_system_keyring() is None:
            _err("keyring backend not available.")
            print(
                "Use '--env' to update the file from the environment instead.",
                file=sys.stderr,
            )
            return 1
        if key is None and not enumeration_supported():
            # "All" needs the keyring's list API; per-key reads do not.
            _err("the keyring cannot be listed on this platform.")
            print(
                "Pass a KEY to update one credential, or use '--env' to update "
                "every credential env can contribute.",
                file=sys.stderr,
            )
            return 1
        return _update_file_from_keyring(key)

    return _update_file_from_environment(key)


def _update_file_entry(key: str, value: str, source: str) -> int:
    """Write one live-mechanism *value* into the encrypted file."""
    print(f"Update '{key}' in the encrypted file from {source}.")
    print()
    master_pw = masked_input("Master password: ")

    try:
        with backend_mod.unlocked_cryptfile(master_pw) as cf:
            cf.set_password(store_mod.DEFAULT_SERVICE, key, value)
    except ValueError:
        _err("incorrect master password.")
        return 1
    except Exception as exc:  # noqa: BLE001 — reported to the user
        _err(str(exc))
        return 1
    finally:
        del master_pw
        del value

    print(f"Updated {key} in the encrypted file.")
    return 0


def _update_file_from_keyring(key: str | None = None) -> int:
    """Keyring → file: one key, or every credential the keyring holds."""
    sk = backend_mod.get_system_keyring()
    if sk is None:
        _err("keyring backend not available.")
        return 1

    if key is not None:
        value = sk.get_password(store_mod.DEFAULT_SERVICE, key)
        if value is None:
            _err(f"not found in the keyring: {key}")
            return 1
        return _update_file_entry(key, value, "keyring")

    # All keys: enumeration is the only way to discover keyring-only
    # credentials, and writing them needs their values.
    entries = _enumerate_system_keyring(
        store_mod.DEFAULT_SERVICE,
        with_values=True,
    )
    if not entries:
        print("No credentials found in the keyring.")
        return 0

    print(f"Found {len(entries)} credential(s) in the keyring:")
    print()
    master_pw = masked_input("Master password: ")

    synced = 0
    try:
        with backend_mod.unlocked_cryptfile(master_pw) as cf:
            for entry_key, value in entries:
                try:
                    cf.set_password(store_mod.DEFAULT_SERVICE, entry_key, value)
                    print(f"  {entry_key}")
                    synced += 1
                except Exception as exc:  # noqa: BLE001 — one bad key must not abort the update
                    # The cryptfile layer raises from several families
                    # (KeyringError, OSError, RuntimeError on a decrypt
                    # failure), so this deliberately catches broadly.
                    print(f"  {entry_key} — skipped: {exc}", file=sys.stderr)
    except ValueError:
        _err("incorrect master password.")
        return 1
    finally:
        # Release the batch of secrets on every exit path.
        del entries
        del master_pw

    print()
    print(f"Updated {synced} credential(s) in the encrypted file.")
    return 0


def _update_file_from_environment(key: str | None = None) -> int:
    """env → file: one key, or every key env can contribute."""
    if key is not None:
        value = _envstore.get_secret(key)
        if value is None:
            _err(f"not found in env: {key}")
            return 1
        return _update_file_entry(key, value, "env")

    keys = store_mod.environment_file_keys()
    if not keys:
        print("No credentials found in env.")
        return 0

    print(f"Found {len(keys)} credential(s) in env:")
    print()
    master_pw = masked_input("Master password: ")

    try:
        synced, skipped = store_mod.sync_file_from_environment(master_pw)
    except ValueError:
        del master_pw
        _err("incorrect master password.")
        return 1
    except Exception as exc:  # noqa: BLE001 — reported to the user
        del master_pw
        _err(str(exc))
        return 1

    del master_pw
    print(f"Updated {synced} credential(s) in the encrypted file.")
    for skipped_key in skipped:
        print(
            f"  {skipped_key} — skipped: not in env",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
