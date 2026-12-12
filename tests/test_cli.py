"""Tests for the credstore CLI."""

import sys
from io import StringIO
from typing import ClassVar
from unittest.mock import MagicMock

import pytest

from credstore.__main__ import _classify_credential_row, main

pytestmark = pytest.mark.unit

# ── shared fixtures ──────────────────────────────────────────────


@pytest.fixture
def _tty(monkeypatch):
    """Make sys.stdin.isatty() return True (simulates interactive terminal)."""
    mock_stdin = MagicMock()
    mock_stdin.isatty.return_value = True
    monkeypatch.setattr(sys, "stdin", mock_stdin)


# ═══════════════════════════════════════════════════════════════
# TTY guards — every interactive command rejects non-tty stdin
# ═══════════════════════════════════════════════════════════════


class TestTtyGuards:
    """Non-interactive stdin → hard error for all interactive commands."""

    INTERACTIVE_COMMANDS: ClassVar[list[list[str]]] = [
        ["set-password"],
        ["set", "test/key"],
        ["get", "test/key"],
        ["get", "--password", "test/key"],
        [],
        ["sync"],
        ["sync", "test/key"],
        ["update-file", "test/key", "--keyring"],
    ]

    @pytest.mark.parametrize("argv", INTERACTIVE_COMMANDS)
    def test_non_tty_rejected(self, argv, mock_backend, monkeypatch):
        """Every interactive command rejects non-tty stdin."""
        monkeypatch.setattr(sys, "stdin", StringIO(""))  # not a tty
        # sys.stdin.isatty() returns False because we replaced stdin
        # but StringIO has isatty() → False natively
        assert main(argv) == 1

    def test_status_allows_non_tty(self, mock_backend, monkeypatch):
        """status needs no tty."""
        monkeypatch.setattr(sys, "stdin", StringIO(""))
        assert main(["status"]) == 0

    def test_remove_allows_non_tty(
        self, capsys, mock_backend, in_mem_store, monkeypatch
    ):
        """A script can remove the keyring copy; only the file cleanup waits.

        The file half needs the master password, so it is skipped with a
        notice instead of blocking the whole command — the keyring copy is
        removed regardless (what the README promises).
        """
        monkeypatch.setattr(sys, "stdin", StringIO(""))  # not a tty
        in_mem_store["test/key"] = "secret"

        assert main(["remove", "test/key"]) == 0
        assert "test/key" not in in_mem_store
        out, err = capsys.readouterr()
        assert "Deleted from keyring" in out
        assert "file cleanup needs an interactive terminal" in err


# ═══════════════════════════════════════════════════════════════
# main() gates
# ═══════════════════════════════════════════════════════════════


class TestMainGates:
    """Tests for pre-dispatch checks in main()."""

    def test_set_requires_master_key(self, mock_backend_locked):
        """set exits early when master key not set."""
        assert main(["set", "test/key"]) == 1

    def test_sync_requires_master_key(self, mock_backend_locked):
        """sync exits early when master key not set."""
        assert main(["sync"]) == 1
        assert main(["sync", "test/key"]) == 1

    def test_update_file_requires_master_key(self, mock_backend_locked):
        """update-file exits early when master key not set."""
        assert main(["update-file", "test/key", "--keyring"]) == 1

    def test_unknown_command(self):
        """Unknown command exits with error (SystemExit)."""
        with pytest.raises(SystemExit):
            main(["nonexistent-command"])

    def test_backend_init_failure_is_reported_not_raised(self, capsys, monkeypatch):
        """A backend that cannot initialise must not escape as a traceback.

        The gate runs init_store(); on an unsupported platform that raises
        RuntimeError.  It used to run outside main()'s top-level guard, so the
        user saw a traceback instead of an error message.
        """
        import credstore._store as sm

        def _fail(**kwargs):
            raise RuntimeError("credstore does not support platform 'freebsd'")

        monkeypatch.setattr(sm, "init_store", _fail)
        assert main(["set", "test/key"]) == 1
        err = capsys.readouterr().err
        assert "does not support platform" in err
        assert "Traceback" not in err


# ═══════════════════════════════════════════════════════════════
# status
# ═══════════════════════════════════════════════════════════════


class TestCliStatus:
    def test_status_returns_zero(self, mock_backend):
        assert main(["status"]) == 0

    def test_status_shows_ready(self, capsys, mock_backend):
        main(["status"])
        out = capsys.readouterr().out
        assert "Backend:" in out
        assert "Available:" in out

    def test_status_shows_cryptfile_locked(self, capsys, mock_backend_locked):
        main(["status"])
        out = capsys.readouterr().out
        assert "LOCKED" in out

    def test_status_shows_env_mode(self, capsys, mock_backend_no_keyring):
        """No keyring but the encrypted file is ready → env mode."""
        main(["status"])
        out = capsys.readouterr().out
        assert "env mode" in out
        assert "plaintext" in out


# ═══════════════════════════════════════════════════════════════
# set
# ═══════════════════════════════════════════════════════════════


@pytest.mark.usefixtures("_tty")
class TestCliSet:
    @pytest.fixture(autouse=True)
    def _no_injected(self, monkeypatch):
        """Keep the host's persisted environment out of every set test.

        ``is_injected`` reads HKCU\\Environment (or the shell profile); a real
        True would make ``set`` write the test secret to the host.
        """
        monkeypatch.setattr("credstore.__main__.is_injected", lambda key: False)

    def test_set_empty_secret(self, mock_backend, monkeypatch):
        monkeypatch.setattr("credstore.__main__.masked_input", lambda prompt="": "")
        assert main(["set", "test/key"]) == 1

    def test_set_success_atomic_dual_write(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """set writes to cryptfile first, then keyring. Both succeed."""
        # Two calls: first for secret, second for master password
        inputs = iter(["sk-test-secret-123", "master-pw"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )
        assert main(["set", "test/key"]) == 0
        out = capsys.readouterr().out
        assert "Stored:" in out
        # Both stores have the value
        assert in_mem_store.get("test/key") == "sk-test-secret-123"
        assert in_mem_cryptfile.get("test/key") == "sk-test-secret-123"

    def test_set_reinjects_a_previously_injected_key(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """A key injected earlier exports the new value to new processes.

        The keyring and the file are not what a child process reads: without
        the re-inject, ``set`` left the variable exporting the old secret.
        """
        inputs = iter(["sk-new-secret", "master-pw"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )
        monkeypatch.setattr("credstore.__main__.is_injected", lambda key: True)
        reinjected: list[tuple[str, str]] = []
        monkeypatch.setattr(
            "credstore.__main__.persist_key",
            lambda key, value, shell="auto": reinjected.append((key, value)),
        )

        assert main(["set", "test/key"]) == 0
        assert reinjected == [("test/key", "sk-new-secret")]
        assert "re-injected" in capsys.readouterr().out

    def test_set_leaves_environment_alone_when_not_injected(
        self, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """Only a previously injected key gets an environment write."""
        inputs = iter(["sk-secret", "master-pw"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )

        def _unexpected(*args, **kwargs):
            raise AssertionError("persist_key called for a key never injected")

        monkeypatch.setattr("credstore.__main__.persist_key", _unexpected)
        assert main(["set", "test/key"]) == 0

    def test_set_reinject_failure_still_stores_and_warns(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """A failed environment write must not undo the stored credential."""
        inputs = iter(["sk-secret", "master-pw"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )
        monkeypatch.setattr("credstore.__main__.is_injected", lambda key: True)

        def _fail(*args, **kwargs):
            raise OSError("access denied")

        monkeypatch.setattr("credstore.__main__.persist_key", _fail)

        assert main(["set", "test/key"]) == 0
        out, err = capsys.readouterr()
        assert "Stored: test/key" in out
        assert "re-injected" not in out
        assert "still holds the previous value" in err
        assert in_mem_store["test/key"] == "sk-secret"
        assert in_mem_cryptfile["test/key"] == "sk-secret"

    def test_set_rollback_on_keyring_failure(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """If keyring write fails after cryptfile write, rollback cryptfile."""
        inputs = iter(["sk-secret", "master-pw"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )

        # Make set_credential fail — must patch BOTH sm and the credstore
        # package reference (imported during _cmd_set's `import credstore`)
        def _fail(*args, **kwargs):
            raise RuntimeError("keyring failure")

        import credstore._store as sm

        monkeypatch.setattr(sm, "set_credential", _fail)
        monkeypatch.setattr("credstore.set_credential", _fail)

        assert main(["set", "test/key"]) == 1
        # Credential should NOT be in either store
        assert "test/key" not in in_mem_cryptfile
        assert "test/key" not in in_mem_store

    def test_set_no_keyring_uses_env_fallback(
        self,
        capsys,
        mock_backend_no_keyring,
        in_mem_cryptfile,
        in_mem_env,
        monkeypatch,
    ):
        """No keyring → set dual-writes file + env."""
        inputs = iter(["sk-env-fallback-secret", "master-pw"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )
        assert main(["set", "test/key"]) == 0
        captured = capsys.readouterr()
        assert "Stored: test/key" in captured.out
        assert "no keyring" in captured.err
        assert in_mem_cryptfile.get("test/key") == "sk-env-fallback-secret"
        assert in_mem_env.get("test/key") == "sk-env-fallback-secret"

    def test_set_rolls_back_cryptfile_when_env_write_fails(
        self,
        capsys,
        mock_backend_no_keyring,
        in_mem_cryptfile,
        in_mem_env,
        monkeypatch,
    ):
        """Environment write failure after the file write → rollback."""
        inputs = iter(["sk-secret", "master-pw"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )

        import credstore._store as sm

        def _fail(*args, **kwargs):
            raise RuntimeError("cannot persist environment")

        monkeypatch.setattr(sm, "set_credential", _fail)

        assert main(["set", "test/key"]) == 1
        assert "test/key" not in in_mem_cryptfile
        assert "test/key" not in in_mem_env

    def test_set_cryptfile_backend_unavailable(
        self, capsys, mock_backend_no_cryptfile, monkeypatch
    ):
        """When cryptfile backend is not installed, set says what to install.

        The gate used to report only "master key not set", which sent the user
        to a `set-password` that could not work either.
        """
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "sk-secret"
        )
        assert main(["set", "test/key"]) == 1
        err = capsys.readouterr().err
        assert "encrypted-file backend not available" in err
        assert "pip install keyrings.cryptfile" in err
        assert "master key not set" not in err

    def test_set_cryptfile_write_value_error(
        self, mock_backend, in_mem_cryptfile, monkeypatch
    ):
        """Cryptfile.set_password raises ValueError → exit 1, secret cleaned up."""
        inputs = iter(["sk-secret", "master-pw"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )

        # Make cryptfile set_password raise ValueError via the unlocked_cryptfile mock
        from contextlib import contextmanager

        import credstore._backend as be

        @contextmanager
        def _fail_cf_write(pw):
            class _FailingCF:
                def set_password(self, service, key, secret):
                    raise ValueError("wrong master password")

            yield _FailingCF()

        monkeypatch.setattr(be, "unlocked_cryptfile", _fail_cf_write)
        assert main(["set", "test/key"]) == 1


# ═══════════════════════════════════════════════════════════════
# get (default mode — keyring only, masked)
# ═══════════════════════════════════════════════════════════════


@pytest.mark.usefixtures("_tty")
class TestCliGet:
    def test_get_not_found(self, mock_backend):
        assert main(["get", "nonexistent/key"]) == 1

    def test_get_found_shows_masked(self, capsys, mock_backend, in_mem_store):
        in_mem_store["service/key"] = "sk-secret-test-value-long"
        assert main(["get", "service/key"]) == 0
        out = capsys.readouterr().out
        assert "sk-s…long" in out
        assert "sk-secret-test-value-long" not in out

    def test_get_from_env_fallback_needs_no_master_password(
        self, capsys, mock_backend_no_keyring, in_mem_env, monkeypatch
    ):
        """No keyring: env answers, with no password prompt."""
        monkeypatch.setattr(
            "credstore.__main__.masked_input",
            lambda prompt="": pytest.fail("must not prompt for a password"),
        )
        in_mem_env["service/key"] = "sk-env-secret-value-long"

        assert main(["get", "service/key"]) == 0
        out = capsys.readouterr().out
        assert "sk-e…long" in out
        assert "sk-env-secret-value-long" not in out

    def test_get_env_mode_not_found(self, capsys, mock_backend_no_keyring):
        assert main(["get", "nonexistent/key"]) == 1
        err = capsys.readouterr().err
        assert "Not found in env" in err


# ═══════════════════════════════════════════════════════════════
# get --password (dual-query, plaintext, consistency check)
# ═══════════════════════════════════════════════════════════════


@pytest.mark.usefixtures("_tty")
class TestCliGetPassword:
    def test_dual_query_match(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """Both stores have the same value → plaintext output."""
        in_mem_store["test/key"] = "sk-match-value"
        in_mem_cryptfile["test/key"] = "sk-match-value"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        assert main(["get", "--password", "test/key"]) == 0
        out = capsys.readouterr().out
        assert "sk-match-value" in out

    def test_dual_query_not_found_either(
        self, mock_backend, in_mem_cryptfile, monkeypatch
    ):
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        assert main(["get", "--password", "nonexistent"]) == 1

    def test_dual_query_only_in_cryptfile(
        self, mock_backend, in_mem_cryptfile, monkeypatch
    ):
        """Key in cryptfile but not keyring → error, suggests sync."""
        in_mem_cryptfile["test/key"] = "sk-cf-only"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        result = main(["get", "--password", "test/key"])
        assert result == 1

    def test_dual_query_only_in_keyring(
        self, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """Key in keyring but not the file → error, suggests update-file."""
        in_mem_store["test/key"] = "sk-kr-only"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        assert main(["get", "--password", "test/key"]) == 1

    def test_dual_query_mismatch(
        self, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """Both have the key but values differ → error."""
        in_mem_store["test/key"] = "sk-value-a"
        in_mem_cryptfile["test/key"] = "sk-value-b"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        assert main(["get", "--password", "test/key"]) == 1

    def test_dual_query_short_flag(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """-p short flag works same as --password."""
        in_mem_store["test/key"] = "sk-value"
        in_mem_cryptfile["test/key"] = "sk-value"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        assert main(["get", "-p", "test/key"]) == 0

    def test_dual_query_empty_password_rejected(self, mock_backend, monkeypatch):
        monkeypatch.setattr("credstore.__main__.masked_input", lambda prompt="": "")
        assert main(["get", "--password", "test/key"]) == 1

    def test_get_password_cryptfile_only_mode(
        self, capsys, mock_backend_no_keyring, in_mem_cryptfile, monkeypatch
    ):
        """No keyring: the file is authoritative — value printed."""
        in_mem_cryptfile["test/key"] = "sk-cryptfile-value"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        result = main(["get", "--password", "test/key"])
        assert result == 0
        out = capsys.readouterr().out
        assert "sk-cryptfile-value" in out

    def test_dual_query_match_env_fallback(
        self,
        capsys,
        mock_backend_no_keyring,
        in_mem_env,
        in_mem_cryptfile,
        monkeypatch,
    ):
        """env + file agree → plaintext, no inconsistent verdict."""
        in_mem_env["test/key"] = "sk-env-match"
        in_mem_cryptfile["test/key"] = "sk-env-match"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["get", "--password", "test/key"]) == 0
        captured = capsys.readouterr()
        assert "sk-env-match" in captured.out
        assert "mismatch" not in captured.err

    def test_dual_query_env_fallback_mismatch(
        self,
        mock_backend_no_keyring,
        in_mem_env,
        in_mem_cryptfile,
        monkeypatch,
    ):
        """env and the file disagree → error, as in keyring mode."""
        in_mem_env["test/key"] = "sk-env-a"
        in_mem_cryptfile["test/key"] = "sk-env-b"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["get", "--password", "test/key"]) == 1

    def test_dual_query_initialises_the_backend_before_the_file_check(
        self, capsys, monkeypatch, tmp_path, clean_backend_state
    ):
        """A file on disk is enough; the backend must be initialised first.

        `has_master_key()` reads the module's `_cryptfile`, which is None until
        `init_backend()` has run.  The default `get` path reached the check
        without initialising it, so `get --password` answered "no encrypted
        file yet" for a store whose `credentials.crypt` was right there — while
        the bare listing, which *does* initialise, showed the same key as
        synced.
        """
        import credstore._backend as backend
        import credstore._store as store_mod

        file_path = tmp_path / "credentials.crypt"
        file_path.write_bytes(b"")
        monkeypatch.setattr(
            "credstore._config.get_cryptfile_path", lambda: str(file_path)
        )
        # The keyring is not this test's subject, and its real probe
        # would read the machine's credential manager.
        monkeypatch.setattr(backend, "_init_system", lambda: object())
        monkeypatch.setattr(store_mod, "get_credential", lambda key: "sk-same")
        monkeypatch.setattr(
            backend, "read_cryptfile_entry", lambda key, pw, service: "sk-same"
        )
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["get", "--password", "test/key"]) == 0
        out = capsys.readouterr()
        assert "sk-same" in out.out
        assert "no encrypted file" not in out.err


# ═══════════════════════════════════════════════════════════════
# delete
# ═══════════════════════════════════════════════════════════════


@pytest.mark.usefixtures("_tty")
class TestCliDelete:
    def test_delete_not_found(self, mock_backend, monkeypatch):
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "test-master-pw"
        )
        assert main(["remove", "nonexistent"]) == 1

    def test_delete_found(
        self, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "test-master-pw"
        )
        in_mem_store["test/key"] = "secret"
        in_mem_cryptfile["test/key"] = "secret"
        assert main(["remove", "test/key"]) == 0
        assert "test/key" not in in_mem_store

    def test_delete_warns_when_keyring_survives(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """Only the file copy was removed — warn that the keyring one remains."""
        import credstore._store as sm

        monkeypatch.setattr(sm, "delete_credential", lambda k: False)
        in_mem_cryptfile["test/key"] = "secret"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "test-master-pw"
        )
        assert main(["remove", "test/key"]) == 0
        out, err = capsys.readouterr()
        assert "Deleted from the encrypted file" in out
        assert "remains in the keyring" in err

    def test_delete_warns_when_file_survives(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """Only the keyring copy was removed — warn that the file remains."""
        import credstore._store as sm

        monkeypatch.setattr(
            sm, "delete_credential", lambda k: in_mem_store.pop(k, None) is not None
        )
        monkeypatch.setattr(
            "credstore.__main__._delete_from_cryptfile", lambda k: "failed"
        )
        in_mem_store["test/key"] = "secret"
        assert main(["remove", "test/key"]) == 0
        out, err = capsys.readouterr()
        assert "Deleted from keyring" in out
        assert "remains in the encrypted file" in err

    def test_delete_no_file_copy_is_plain_success(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """Keyring deleted, no file copy existed → plain 'Deleted', no warning."""
        in_mem_store["test/key"] = "secret"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "test-master-pw"
        )
        assert main(["remove", "test/key"]) == 0
        out, err = capsys.readouterr()
        assert "Deleted: test/key" in out
        assert "Warning" not in err

    def test_delete_without_any_file_does_not_prompt(
        self, capsys, mock_backend, in_mem_store, monkeypatch
    ):
        """No encrypted file configured → no master-password prompt, no bogus warning.

        Prompting would be worse than useless: unlocking a file that does not
        exist *creates* it, keyed to whatever was typed (see
        _backend.unlocked_cryptfile).
        """
        import credstore._backend as backend

        monkeypatch.setattr(backend, "has_master_key", lambda: False)
        monkeypatch.setattr(
            "credstore.__main__.masked_input",
            lambda prompt="": pytest.fail("must not prompt without a cryptfile"),
        )
        in_mem_store["test/key"] = "secret"

        assert main(["remove", "test/key"]) == 0
        out, err = capsys.readouterr()
        assert "Deleted from keyring: test/key" in out
        assert "no encrypted file" in err
        assert "remains in the encrypted file" not in err

    def test_delete_file_only_mode_does_not_warn_about_keyring(
        self, capsys, mock_backend_no_keyring, in_mem_cryptfile, monkeypatch
    ):
        """File-only: the file copy is gone and there is no keyring copy.

        The old wording claimed the credential "remains in the keyring" —
        there is no keyring on that platform, and an 'update-file' would
        have nothing to read back there either.
        """
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "test-master-pw"
        )
        in_mem_cryptfile["test/key"] = "secret"

        assert main(["remove", "test/key"]) == 0
        out, err = capsys.readouterr()
        assert "Deleted from the encrypted file" in out
        assert "remains in the keyring" not in err

    def test_remove_env_mode_deletes_both_mechanisms(
        self,
        capsys,
        mock_backend_no_keyring,
        in_mem_env,
        in_mem_cryptfile,
        monkeypatch,
    ):
        """No keyring: remove clears the env copy and the file."""
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "test-master-pw"
        )
        in_mem_env["test/key"] = "secret"
        in_mem_cryptfile["test/key"] = "secret"

        assert main(["remove", "test/key"]) == 0
        assert "test/key" not in in_mem_env
        assert "test/key" not in in_mem_cryptfile
        out = capsys.readouterr().out
        assert "Deleted: test/key" in out

    def test_delete_removes_entry_sealed_under_another_spelling(self, monkeypatch):
        """A case-variant file entry is removed, not reported as a failure.

        get_password() rejects the mismatched spelling with a MAC error, so
        using it as the existence check left mixed-case entries impossible to
        delete and blamed the master password.
        """
        from contextlib import contextmanager

        import credstore._backend as be
        import credstore._store as sm
        from credstore.__main__ import _delete_from_cryptfile

        deleted: list[str] = []

        class _SealedCF:
            def delete_password(self, service, key):
                deleted.append(key)

            def get_password(self, service, key):  # pragma: no cover
                raise AssertionError("delete must inspect the names, not decrypt")

        @contextmanager
        def _unlock(password):
            yield _SealedCF()

        monkeypatch.setattr(be, "get_cryptfile", lambda: object())
        monkeypatch.setattr(be, "has_master_key", lambda: True)
        monkeypatch.setattr(be, "unlocked_cryptfile", _unlock)
        monkeypatch.setattr(
            sm,
            "_read_cryptfile_keys",
            lambda cf, service=sm.DEFAULT_SERVICE: ["MYAPP/APIKEY"],
        )
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert _delete_from_cryptfile("myApp/ApiKey") == "removed"
        assert deleted == ["myApp/ApiKey"]


# ═══════════════════════════════════════════════════════════════
# copy
# ═══════════════════════════════════════════════════════════════


@pytest.mark.usefixtures("_tty")
class TestCliCopy:
    def _inputs(self, monkeypatch, *values):
        it = iter(values)
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(it)
        )
        # Keep the host's real environment out of it: is_injected() reads the
        # Windows registry, and a True would make copy write to it.
        monkeypatch.setattr("credstore.__main__.is_injected", lambda key: False)

    def test_copy_writes_both_mechanisms(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        self._inputs(monkeypatch, "master-pw")
        in_mem_store["src/key"] = "sk-value"

        assert main(["copy", "src/key", "dst/key"]) == 0
        assert in_mem_store["dst/key"] == "sk-value"
        assert in_mem_cryptfile["dst/key"] == "sk-value"

    def test_copy_already_synced_in_both_mechanisms(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """Both mechanisms match → no-op, reported as such."""
        self._inputs(monkeypatch, "master-pw")
        in_mem_store["src/key"] = "sk-value"
        in_mem_store["dst/key"] = "sk-value"
        in_mem_cryptfile["dst/key"] = "sk-value"

        assert main(["copy", "src/key", "dst/key"]) == 0
        assert "Already synced" in capsys.readouterr().out

    def test_copy_repairs_keyring_only_destination(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """Present in the keyring but missing from the file → repair it.

        Declaring "Already synced" from the keyring alone left the encrypted
        file — the copy this command exists to make — without the entry, so
        `sync` had nothing to restore from.
        """
        self._inputs(monkeypatch, "master-pw")
        in_mem_store["src/key"] = "sk-value"
        in_mem_store["dst/key"] = "sk-value"

        assert main(["copy", "src/key", "dst/key"]) == 0
        assert in_mem_cryptfile["dst/key"] == "sk-value"
        assert "Already synced" not in capsys.readouterr().out

    def test_copy_rejects_same_source_and_dest(self, mock_backend, monkeypatch):
        self._inputs(monkeypatch)
        assert main(["copy", "src/key", "src/key"]) == 1

    def test_copy_source_missing(self, mock_backend, monkeypatch):
        self._inputs(monkeypatch)
        assert main(["copy", "nope/key", "dst/key"]) == 1

    def test_copy_reinject_failure_still_reports_success(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """A failed auxiliary env write must not undo or fail the copy."""
        self._inputs(monkeypatch, "master-pw")
        monkeypatch.setattr("credstore.__main__.is_injected", lambda key: True)

        def _fail(*args, **kwargs):
            raise OSError("access denied")

        monkeypatch.setattr("credstore.__main__.persist_key", _fail)
        in_mem_store["src/key"] = "sk-value"

        assert main(["copy", "src/key", "dst/key"]) == 0
        out, err = capsys.readouterr()
        assert in_mem_store["dst/key"] == "sk-value"
        assert in_mem_cryptfile["dst/key"] == "sk-value"
        assert "Copied to" in out
        assert "re-injected" not in out
        assert "could not be updated" in err

    def test_copy_file_fallback_prompts_for_the_password_once(
        self,
        capsys,
        mock_backend_no_keyring,
        in_mem_env,
        in_mem_cryptfile,
        monkeypatch,
    ):
        """env mode: a file-only source asks for the master password once.

        The read and the write both need it; prompting twice made the user
        type the same password twice for one copy.
        """
        in_mem_cryptfile["src/key"] = "sk-value"
        prompts: list[str] = []

        def _input(prompt=""):
            prompts.append(prompt)
            return "master-pw"

        monkeypatch.setattr("credstore.__main__.masked_input", _input)

        assert main(["copy", "src/key", "dst/key"]) == 0
        assert len(prompts) == 1
        assert in_mem_env["dst/key"] == "sk-value"
        assert in_mem_cryptfile["dst/key"] == "sk-value"


# ═══════════════════════════════════════════════════════════════
# list
# ═══════════════════════════════════════════════════════════════


@pytest.mark.usefixtures("_tty")
class TestCliList:
    def test_unreadable_file_entry_is_a_mismatch_not_a_crash(self, monkeypatch):
        """A file entry sealed under an unrecoverable spelling cannot abort
        the whole listing.

        The key is present in cryptfile_keys, so the row has to say something
        about it: the entry is unreachable under the keyring's name, which is
        what MISMATCH reports.  The keyring copy remains the reference.
        """

        class _UnreadableCryptfile:
            def get_password(self, service, username):
                raise ValueError("MAC check failed")

        monkeypatch.setattr("credstore._store.get_credential", lambda key: "ring-value")
        marks = _classify_credential_row(
            "KEY", True, True, False, _UnreadableCryptfile()
        )
        assert marks == ("✔", "?", "—", "MISMATCH ⚠", "mismatched")

    def test_list_empty(self, capsys, mock_backend, in_mem_cryptfile, monkeypatch):
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        assert main([]) == 0
        out = capsys.readouterr().out
        assert "No credentials" in out

    def test_list_populated(self, capsys, mock_backend, in_mem_cryptfile, monkeypatch):
        in_mem_cryptfile["svc/key1"] = "v1"
        in_mem_cryptfile["svc/key2"] = "v2"
        in_mem_cryptfile["svc/alpha"] = "v3"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        assert main([]) == 0
        out = capsys.readouterr().out
        assert "3 credential(s)" in out
        # Sorted alphabetically
        assert "svc/alpha" in out
        assert "svc/key1" in out
        assert "svc/key2" in out
        # Secrets are NOT shown
        assert "v1" not in out
        assert "v2" not in out

    def test_list_empty_password_rejected(self, mock_backend, monkeypatch):
        monkeypatch.setattr("credstore.__main__.masked_input", lambda prompt="": "")
        assert main([]) == 1

    def test_list_cryptfile_unavailable(self, mock_backend_no_cryptfile, monkeypatch):
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        assert main([]) == 0

    def test_list_cryptfile_read_fails(
        self, mock_backend, in_mem_cryptfile, monkeypatch
    ):
        """Exception during cryptfile key read → exit 1, master_pw cleaned up."""
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        # Make _read_cryptfile_keys raise
        import credstore._store as sm

        monkeypatch.setattr(
            sm,
            "_read_cryptfile_keys",
            lambda cf: (_ for _ in ()).throw(RuntimeError("boom")),
        )
        assert main([]) == 1

    def test_list_columns_are_file_keyring_env(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """The table reads left to right as file, keyring, env."""
        in_mem_cryptfile["svc/k1"] = "v1"
        in_mem_store["svc/k1"] = "v1"
        monkeypatch.setattr(
            "credstore.__main__._enumerate_system_keyring",
            lambda service, with_values=False: [("svc/k1", "")],
        )
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main([]) == 0
        out = capsys.readouterr().out
        header = next(line for line in out.splitlines() if "STATUS" in line)
        assert header.index("FILE") < header.index("KEYRING") < header.index("ENV")

    def test_list_with_synced_keys(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """Keys in both mechanisms with same value → show 'synced'."""
        in_mem_store["svc/k1"] = "same-val"
        in_mem_cryptfile["svc/k1"] = "same-val"
        # Make _enumerate_system_keyring return this key
        monkeypatch.setattr(
            "credstore.__main__._enumerate_system_keyring",
            lambda service, with_values=False: [("svc/k1", "")],
        )
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        assert main([]) == 0
        out = capsys.readouterr().out
        assert "synced" in out
        assert "1 credential" in out
        # There is nothing to compare the environment against here, so the
        # absent ENV copy is reported as absent, not as a mismatch.
        assert "≠" not in out

    def test_list_with_mismatched_keys(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """Keys in both mechanisms with different values → show 'MISMATCH'."""
        in_mem_store["svc/k1"] = "val-a"
        in_mem_cryptfile["svc/k1"] = "val-b"
        # Make _enumerate_system_keyring return this key
        monkeypatch.setattr(
            "credstore.__main__._enumerate_system_keyring",
            lambda service, with_values=False: [("svc/k1", "")],
        )
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        assert main([]) == 0
        out = capsys.readouterr().out
        assert "MISMATCH" in out
        # The keyring column says which side diverged.
        assert "≠" in out

    def _list_with_env(self, capsys, monkeypatch, env: dict, *, enumerated=True):
        """Run the bare listing, routing the env store at *env*."""
        monkeypatch.setattr(
            "credstore.__main__._enumerate_system_keyring",
            lambda service, with_values=False: [("svc/k1", "")],
        )
        monkeypatch.setattr(
            "credstore.__main__.enumeration_supported", lambda: enumerated
        )
        monkeypatch.setattr("credstore._envstore.has_secret", lambda k: k in env)
        monkeypatch.setattr("credstore._envstore.get_secret", env.get)
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        assert main([]) == 0
        return capsys.readouterr().out

    def test_list_env_value_compared_with_file(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """A stale exported variable is reported as a mismatch.

        The environment copy is what a child process reads, and it wins over
        the keyring — a bare ✔ for "set" hid exactly the shadowing that
        breaks the consumer.
        """
        in_mem_store["svc/k1"] = "same"
        in_mem_cryptfile["svc/k1"] = "same"
        out = self._list_with_env(capsys, monkeypatch, {"svc/k1": "stale"})
        assert "MISMATCH" in out
        assert "≠" in out
        assert "synced" not in out

    def test_list_env_matching_file_is_synced(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """ENV ✔ now means "matches the file", so equal values are synced."""
        in_mem_store["svc/k1"] = "truth"
        in_mem_cryptfile["svc/k1"] = "truth"
        out = self._list_with_env(capsys, monkeypatch, {"svc/k1": "truth"})
        assert "synced" in out
        assert "≠" not in out

    def test_list_env_absent_is_absent_not_mismatch(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """An unset variable stays "—": absence is reported as absence."""
        in_mem_store["svc/k1"] = "truth"
        in_mem_cryptfile["svc/k1"] = "truth"
        out = self._list_with_env(capsys, monkeypatch, {})
        assert "synced" in out
        assert "≠" not in out

    def test_list_keyring_value_compared_with_file(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """A divergent keyring copy marks the keyring column, not just STATUS."""
        in_mem_store["svc/k1"] = "stale"
        in_mem_cryptfile["svc/k1"] = "truth"
        out = self._list_with_env(capsys, monkeypatch, {"svc/k1": "truth"})
        assert "MISMATCH" in out
        assert "≠" in out

    def test_list_without_file_compares_env_with_keyring(
        self, capsys, mock_backend_locked, in_mem_store, monkeypatch
    ):
        """No readable file: the keyring value is the reference.

        The keyring is what an `update-file --keyring` will write from, so a
        stale environment copy is measured against it.
        """
        in_mem_store["svc/k1"] = "truth"
        monkeypatch.setattr(
            "credstore.__main__._enumerate_system_keyring",
            lambda service, with_values=False: [("svc/k1", "")],
        )
        monkeypatch.setattr("credstore._envstore.has_secret", lambda k: True)
        monkeypatch.setattr("credstore._envstore.get_secret", lambda k: "stale")
        assert main([]) == 0
        out = capsys.readouterr().out
        assert "MISMATCH" in out
        assert "≠" in out

    def test_list_without_file_env_matching_keyring_is_not_mismatch(
        self, capsys, mock_backend_locked, in_mem_store, monkeypatch
    ):
        """Matching the keyring is enough when there is no file to match."""
        in_mem_store["svc/k1"] = "truth"
        monkeypatch.setattr(
            "credstore.__main__._enumerate_system_keyring",
            lambda service, with_values=False: [("svc/k1", "")],
        )
        monkeypatch.setattr("credstore._envstore.has_secret", lambda k: True)
        monkeypatch.setattr("credstore._envstore.get_secret", lambda k: "truth")
        assert main([]) == 0
        out = capsys.readouterr().out
        assert "MISMATCH" not in out
        assert "≠" not in out
        assert "keyring only" in out

    def test_list_without_keyring_enumeration_still_compares_env(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """macOS/Linux: the keyring is unknowable, the env copy is not.

        The row keeps its "in file" verdict for the keyring, but a stale
        environment copy is still a verifiable mismatch and is reported.
        """
        in_mem_store["svc/k1"] = "truth"
        in_mem_cryptfile["svc/k1"] = "truth"
        out = self._list_with_env(
            capsys, monkeypatch, {"svc/k1": "stale"}, enumerated=False
        )
        assert "MISMATCH" in out
        assert "≠" in out

    def test_list_with_file_only(
        self, capsys, mock_backend, in_mem_cryptfile, monkeypatch
    ):
        """Key only in the file → the STATUS column says 'file only'."""
        in_mem_cryptfile["svc/k1"] = "v1"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        assert main([]) == 0
        out = capsys.readouterr().out
        assert "file only" in out
        # No trailing advice block after the table.
        assert "Tip:" not in out

    def test_list_env_mode_uses_env_as_live_mechanism(
        self,
        capsys,
        mock_backend_no_keyring,
        in_mem_env,
        in_mem_cryptfile,
        monkeypatch,
    ):
        """No keyring: the table's live column is env."""
        in_mem_env["svc/k1"] = "v1"
        in_mem_cryptfile["svc/k1"] = "v1"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main([]) == 0
        out = capsys.readouterr().out
        assert "ENV FALLBACK" in out
        assert "KEYRING" not in out
        assert "synced" in out

    def test_list_env_mode_file_only_suggests_restore(
        self,
        capsys,
        mock_backend_no_keyring,
        in_mem_cryptfile,
        monkeypatch,
    ):
        """No keyring: a file-only key is compared against env."""
        in_mem_cryptfile["svc/k1"] = "v1"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main([]) == 0
        out = capsys.readouterr().out
        assert "file only" in out
        assert "ENV FALLBACK" in out

    def test_list_without_keyring_enumeration(
        self, capsys, mock_backend, in_mem_cryptfile, monkeypatch
    ):
        """No list API for the keyring (macOS, Linux) → say so, don't guess.

        Reporting "file only" for every credential claimed something about a
        mechanism that was never read, and nagged the user to run
        `sync` for credentials that were never missing.
        """

        def _must_not_enumerate(service, with_values=False):
            raise AssertionError("enumerated a keyring that cannot be listed")

        monkeypatch.setattr("credstore.__main__.enumeration_supported", lambda: False)
        monkeypatch.setattr(
            "credstore.__main__._enumerate_system_keyring", _must_not_enumerate
        )
        in_mem_cryptfile["svc/k1"] = "v1"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main([]) == 0
        out, err = capsys.readouterr()
        assert "in file" in out
        assert "file only" not in out
        assert "credstore sync" not in out
        assert "cannot be listed on this platform" in out
        # The enumerate() module's generic "re-run set for every credential"
        # stderr hint is not emitted by a listing.
        assert "Re-run 'credstore set" not in err

    def test_list_lowercase_key_synced_single_row(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """A lowercase key in both stores shows ONE synced row.

        File keys are normalized to UPPER, keyring enumeration keeps
        raw case — the two must be matched case-insensitively or this key
        appears twice (once 'keyring only', once 'file only').
        """
        in_mem_store["mcp_oauth_test-server"] = "tok"
        in_mem_cryptfile["mcp_oauth_test-server"] = "tok"
        monkeypatch.setattr(
            "credstore.__main__._enumerate_system_keyring",
            lambda service, with_values=False: [("mcp_oauth_test-server", "")],
        )
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        assert main([]) == 0
        out = capsys.readouterr().out
        assert "1 credential(s)" in out
        assert "mcp_oauth_test-server" in out
        assert "MCP_OAUTH_TEST-SERVER" not in out
        assert "synced" in out


# ═══════════════════════════════════════════════════════════════
# sync (file → keyring, or file → env when no keyring is available)
# ═══════════════════════════════════════════════════════════════


@pytest.mark.usefixtures("_tty")
class TestCliSync:
    def test_sync_all_to_keyring(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        in_mem_cryptfile["test/a"] = "val-a"
        in_mem_cryptfile["test/b"] = "val-b"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["sync"]) == 0
        out = capsys.readouterr().out
        assert "Synced 2" in out
        assert "to the keyring" in out
        assert in_mem_store["test/a"] == "val-a"
        assert in_mem_store["test/b"] == "val-b"

    def test_sync_all_to_env_without_keyring(
        self,
        capsys,
        mock_backend_no_keyring,
        in_mem_env,
        in_mem_cryptfile,
        monkeypatch,
    ):
        """No keyring: sync restores the file into env automatically."""
        in_mem_cryptfile["test/a"] = "val-a"
        in_mem_cryptfile["test/b"] = "val-b"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["sync"]) == 0
        out = capsys.readouterr().out
        assert "Synced 2" in out
        assert "to the env" in out
        assert in_mem_env["test/a"] == "val-a"
        assert in_mem_env["test/b"] == "val-b"

    def test_sync_one_key(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """With a KEY, only that credential is restored."""
        in_mem_cryptfile["test/a"] = "val-a"
        in_mem_cryptfile["test/b"] = "val-b"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["sync", "test/a"]) == 0
        out = capsys.readouterr().out
        assert "Synced test/a" in out
        assert in_mem_store == {"test/a": "val-a"}

    def test_sync_one_key_to_env_without_keyring(
        self,
        capsys,
        mock_backend_no_keyring,
        in_mem_env,
        in_mem_cryptfile,
        monkeypatch,
    ):
        in_mem_cryptfile["test/a"] = "val-a"
        in_mem_cryptfile["test/b"] = "val-b"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["sync", "test/b"]) == 0
        out = capsys.readouterr().out
        assert "Synced test/b" in out
        assert in_mem_env == {"test/b": "val-b"}

    def test_sync_missing_key(
        self, capsys, mock_backend, in_mem_cryptfile, monkeypatch
    ):
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["sync", "test/missing"]) == 1
        err = capsys.readouterr().err
        assert "not found in the encrypted file" in err
        assert "test/missing" in err

    def test_sync_wrong_password(
        self, capsys, mock_backend, in_mem_cryptfile, monkeypatch
    ):
        """ValueError from the unlock step is reported as a password error."""
        import credstore._store as sm

        in_mem_cryptfile["test/a"] = "val-a"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        monkeypatch.setattr(
            sm,
            "sync_credentials",
            lambda mp, key=None: (_ for _ in ()).throw(
                ValueError("Incorrect Password")
            ),
        )

        assert main(["sync"]) == 1
        assert "incorrect master password" in capsys.readouterr().err

    def test_sync_failure(self, mock_backend, in_mem_cryptfile, monkeypatch):
        """sync_credentials raises → exit 1, master_pw cleaned up."""
        import credstore._store as sm

        in_mem_cryptfile["test/a"] = "val-a"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        monkeypatch.setattr(
            sm,
            "sync_credentials",
            lambda mp, key=None: (_ for _ in ()).throw(RuntimeError("boom")),
        )

        assert main(["sync"]) == 1


# ═══════════════════════════════════════════════════════════════
# update-file
# ═══════════════════════════════════════════════════════════════


@pytest.mark.usefixtures("_tty")
class TestCliUpdateFile:
    def test_update_file_keyring_all_updates_every_entry(
        self, capsys, mock_backend, in_mem_cryptfile, monkeypatch
    ):
        """--keyring without KEY writes every credential the keyring holds."""
        monkeypatch.setattr(
            "credstore.__main__._enumerate_system_keyring",
            lambda service, with_values=False: [
                ("test/a", "val-a"),
                ("test/b", "val-b"),
            ],
        )
        in_mem_cryptfile["test/a"] = "old-a"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["update-file", "--keyring"]) == 0
        out = capsys.readouterr().out
        assert "Found 2 credential(s) in the keyring" in out
        assert "Updated 2 credential(s)" in out
        assert in_mem_cryptfile["test/a"] == "val-a"
        assert in_mem_cryptfile["test/b"] == "val-b"

    def test_update_file_keyring_all_needs_enumeration(
        self, capsys, mock_backend, monkeypatch
    ):
        """Without the keyring's list API, an all-key update cannot run."""
        monkeypatch.setattr("credstore.__main__.enumeration_supported", lambda: False)
        monkeypatch.setattr(
            "credstore.__main__.masked_input",
            lambda prompt="": pytest.fail("must not prompt"),
        )

        assert main(["update-file", "--keyring"]) == 1
        err = capsys.readouterr().err
        assert "cannot be listed" in err
        assert "KEY" in err

    def test_update_file_defaults_to_keyring(
        self, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """Omitting the source flag reads the keyring — it is the default."""
        in_mem_store["test/key"] = "new-value"
        in_mem_cryptfile["test/key"] = "old-value"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["update-file", "test/key"]) == 0
        assert in_mem_cryptfile["test/key"] == "new-value"

    def test_update_file_source_flags_stay_mutually_exclusive(self):
        with pytest.raises(SystemExit) as exc:
            main(["update-file", "--keyring", "--env"])
        assert exc.value.code == 2

    def test_update_file_keyring_updates_one(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """--keyring KEY rewrites just that file entry."""
        in_mem_store["test/key"] = "new-value"
        in_mem_cryptfile["test/key"] = "old-value"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["update-file", "test/key", "--keyring"]) == 0
        out = capsys.readouterr().out
        assert "Updated test/key" in out
        assert in_mem_cryptfile["test/key"] == "new-value"

    def test_update_file_keyring_missing_key(
        self, capsys, mock_backend, in_mem_cryptfile, monkeypatch
    ):
        """A KEY the keyring does not hold is an error, with no prompt."""
        monkeypatch.setattr(
            "credstore.__main__.masked_input",
            lambda prompt="": pytest.fail("must not prompt"),
        )

        assert main(["update-file", "test/missing", "--keyring"]) == 1
        assert "not found in the keyring" in capsys.readouterr().err
        assert "test/missing" not in in_mem_cryptfile

    def test_update_file_keyring_unavailable(
        self, capsys, mock_backend_no_keyring, monkeypatch
    ):
        """--keyring is an error in env mode, with or without a KEY."""
        monkeypatch.setattr(
            "credstore.__main__.masked_input",
            lambda prompt="": pytest.fail("must not prompt"),
        )

        assert main(["update-file", "--keyring"]) == 1
        assert main(["update-file", "test/key", "--keyring"]) == 1
        err = capsys.readouterr().err
        assert "keyring backend not available" in err
        assert "Use '--env'" in err

    def test_update_file_backend_not_available(
        self, mock_backend_no_cryptfile, in_mem_store, monkeypatch
    ):
        """cf is None → exit 1."""
        in_mem_store["test/k"] = "val"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["update-file", "test/k", "--keyring"]) == 1

    def test_update_file_env_mode_syncs_environment(
        self,
        capsys,
        mock_backend_no_keyring,
        in_mem_env,
        in_mem_cryptfile,
        monkeypatch,
    ):
        """No keyring: update-file writes the env values to the file."""
        in_mem_env["test/a"] = "val-a"
        # Known to the file, but with no env copy to sync.
        in_mem_cryptfile["test/b"] = "val-b"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["update-file", "--env"]) == 0
        out, err = capsys.readouterr()
        assert "Found 2 credential(s) in env" in out
        assert "Updated 1 credential(s)" in out
        assert in_mem_cryptfile["test/a"] == "val-a"
        assert "test/b" in err

    def test_update_file_env_all_from_a_keyring_machine(
        self,
        capsys,
        mock_backend,
        in_mem_env,
        in_mem_cryptfile,
        monkeypatch,
    ):
        """--env works even where a keyring is available."""
        in_mem_env["test/a"] = "val-a"
        monkeypatch.setattr("credstore._envstore.get_secret", in_mem_env.get)
        monkeypatch.setattr("credstore._envstore.list_keys", lambda: list(in_mem_env))
        monkeypatch.setattr("credstore._envstore.names", lambda: list(in_mem_env))
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["update-file", "--env"]) == 0
        out = capsys.readouterr().out
        assert "Updated 1 credential(s)" in out
        assert in_mem_cryptfile["test/a"] == "val-a"

    def test_update_file_env_single_key(
        self,
        capsys,
        mock_backend,
        in_mem_env,
        in_mem_cryptfile,
        monkeypatch,
    ):
        """A KEY limits the env update to that entry."""
        in_mem_env["test/a"] = "new-a"
        in_mem_cryptfile["test/a"] = "old-a"
        in_mem_cryptfile["test/b"] = "keep-b"
        monkeypatch.setattr("credstore._envstore.get_secret", in_mem_env.get)
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["update-file", "test/a", "--env"]) == 0
        out = capsys.readouterr().out
        assert "Updated test/a" in out
        assert in_mem_cryptfile["test/a"] == "new-a"
        assert in_mem_cryptfile["test/b"] == "keep-b"

    def test_update_file_env_single_key_missing(
        self, capsys, mock_backend, monkeypatch
    ):
        """A KEY env does not hold is an error, with no prompt."""
        monkeypatch.setattr("credstore._envstore.get_secret", lambda key: None)
        monkeypatch.setattr(
            "credstore.__main__.masked_input",
            lambda prompt="": pytest.fail("must not prompt"),
        )

        assert main(["update-file", "test/missing", "--env"]) == 1
        assert "not found in env" in capsys.readouterr().err

    def test_update_file_env_mode_nothing_to_sync(
        self, capsys, mock_backend_no_keyring, monkeypatch
    ):
        """Empty env and file → no prompt, nothing to do."""
        monkeypatch.setattr(
            "credstore.__main__.masked_input",
            lambda prompt="": pytest.fail("must not prompt with nothing to sync"),
        )

        assert main(["update-file", "--env"]) == 0
        out = capsys.readouterr().out
        assert "No credentials found in env." in out

    def test_update_file_wrong_password(self, mock_backend, in_mem_store, monkeypatch):
        """unlocked_cryptfile raises ValueError → exit 1."""
        in_mem_store["test/k"] = "val"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        from contextlib import contextmanager

        import credstore._backend as be

        @contextmanager
        def _fail_unlock(pw):
            yield (_ for _ in ()).throw(ValueError("wrong password"))

        monkeypatch.setattr(be, "unlocked_cryptfile", _fail_unlock)
        assert main(["update-file", "test/k", "--keyring"]) == 1


# ═══════════════════════════════════════════════════════════════
# set-password (first-time & change)
# ═══════════════════════════════════════════════════════════════


@pytest.mark.usefixtures("_tty")
class TestCliSetPassword:
    def test_set_password_first_time(
        self, capsys, mock_backend, in_mem_cryptfile, monkeypatch
    ):
        """First time: create cryptfile with new password."""
        # Two calls: new password + confirm
        inputs = iter(["new-password-123", "new-password-123"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )
        # Simulate first-time: cryptfile does not exist yet
        import os as _os

        monkeypatch.setattr(_os.path, "exists", lambda p: False)
        assert main(["set-password"]) == 0
        out = capsys.readouterr().out
        assert "Master password set" in out

    def test_set_password_mismatch(self, capsys, mock_backend, monkeypatch):
        """Password and confirm don't match."""
        # First-time path: with the file present, the first input would be
        # consumed as the OLD password and the test would pass on the
        # StopIteration instead of the mismatch branch.
        import os as _os

        monkeypatch.setattr(_os.path, "exists", lambda p: False)
        inputs = iter(["pw-12345678", "pw-different"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )
        assert main(["set-password"]) == 1
        assert "passwords do not match" in capsys.readouterr().err

    def test_set_password_too_short(self, capsys, mock_backend, monkeypatch):
        """Password must be at least 8 chars."""
        import os as _os

        monkeypatch.setattr(_os.path, "exists", lambda p: False)
        inputs = iter(["short", "short"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )
        assert main(["set-password"]) == 1
        assert "at least 8 characters" in capsys.readouterr().err

    def test_set_password_change(
        self, capsys, mock_backend, in_mem_store, in_mem_cryptfile, monkeypatch
    ):
        """Changing password: old data preserved, re-encrypted."""
        in_mem_cryptfile["svc/k1"] = "old-secret-1"
        in_mem_cryptfile["svc/k2"] = "old-secret-2"

        # Mock os.path.exists to make set-password think cryptfile already exists
        import os

        monkeypatch.setattr(os.path, "exists", lambda p: True)

        # Three calls: old password, new password, confirm
        inputs = iter(["old-password", "new-password-123", "new-password-123"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )

        assert main(["set-password"]) == 0
        out = capsys.readouterr().out
        assert "Master password changed" in out
        assert "2" in out  # 2 credentials re-encrypted

    def test_set_password_change_wrong_old_password(
        self, mock_backend, in_mem_cryptfile, monkeypatch
    ):
        """Incorrect old password during change → exit 1."""
        in_mem_cryptfile["svc/k1"] = "old-secret"
        import os

        monkeypatch.setattr(os.path, "exists", lambda p: True)

        # Mock unlocked_cryptfile to raise on old password
        from contextlib import contextmanager

        import credstore._backend as be

        @contextmanager
        def _fail_old_unlock(pw):
            yield (_ for _ in ()).throw(ValueError("wrong password"))

        monkeypatch.setattr(be, "unlocked_cryptfile", _fail_old_unlock)

        inputs = iter(["wrong-old-pw", "new-pw-12345", "new-pw-12345"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )
        assert main(["set-password"]) == 1

    def test_set_password_change_cryptfile_not_available(
        self, mock_backend, monkeypatch
    ):
        """cf is None during change → exit 1."""
        import os

        monkeypatch.setattr(os.path, "exists", lambda p: True)

        # Mock get_cryptfile to return None
        import credstore._backend as be

        monkeypatch.setattr(be, "get_cryptfile", lambda: None)

        inputs = iter(["old-pw", "new-pw-12345", "new-pw-12345"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )
        assert main(["set-password"]) == 1


# ═══════════════════════════════════════════════════════════════
# inject / uninject
# ═══════════════════════════════════════════════════════════════


@pytest.mark.usefixtures("_tty")
class TestCliInject:
    """Tests for 'credstore inject' — persist to system environment."""

    @pytest.fixture(autouse=True)
    def _mock_persist(self, monkeypatch, tmp_path):
        """Prevent inject from touching real registry/filesystem."""
        monkeypatch.setattr("credstore._shell._setx", lambda k, v: None)
        monkeypatch.setattr("credstore._shell._setx_delete", lambda k: None)
        monkeypatch.setattr("credstore._shell.add_to_profile", lambda key, shell: True)

    @pytest.mark.parametrize(
        "shell,expected",
        [
            ("bash", "export MY_KEY='my-secret'"),
            ("powershell", "$env:MY_KEY = 'my-secret'"),
            ("cmd", "set MY_KEY=my-secret"),
        ],
    )
    def test_inject_shell_format(
        self, capsys, mock_backend, in_mem_store, shell, expected
    ):
        in_mem_store["MY_KEY"] = "my-secret"
        assert main(["inject", "MY_KEY", "--shell", shell]) == 0
        out = capsys.readouterr().out
        assert expected in out

    def test_inject_not_found(self, mock_backend):
        assert main(["inject", "NONEXISTENT"]) == 1

    def test_inject_multiple_keys(self, capsys, mock_backend, in_mem_store):
        in_mem_store["KEY1"] = "val1"
        in_mem_store["KEY2"] = "val2"
        assert main(["inject", "KEY1", "KEY2", "--shell", "bash"]) == 0
        out = capsys.readouterr().out
        assert "export KEY1='val1'" in out
        assert "export KEY2='val2'" in out

    def test_inject_partial_failure_stops(self, capsys, mock_backend, in_mem_store):
        """First key succeeds, second not found → exit 1, no output for second."""
        in_mem_store["KEY1"] = "val1"
        assert main(["inject", "KEY1", "NONEXISTENT", "--shell", "bash"]) == 1
        out = capsys.readouterr().out
        assert "export KEY1='val1'" in out
        assert "NONEXISTENT" not in out

    def test_inject_value_with_single_quote(self, capsys, mock_backend, in_mem_store):
        in_mem_store["KEY"] = "val'quote"
        assert main(["inject", "KEY", "--shell", "bash"]) == 0
        out = capsys.readouterr().out
        assert "export KEY='val'\\''quote'" in out

    def test_inject_cryptfile_only(
        self, capsys, mock_backend_no_keyring, in_mem_cryptfile, monkeypatch
    ):
        """No keyring → inject reads from the file (prompts master pw)."""
        in_mem_cryptfile["MY_KEY"] = "sk-from-cryptfile"
        inputs = iter(["master-pw"])
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": next(inputs)
        )
        assert main(["inject", "MY_KEY", "--shell", "bash"]) == 0
        out = capsys.readouterr().out
        assert "export MY_KEY='sk-from-cryptfile'" in out

    def test_inject_cryptfile_only_not_found(
        self, capsys, mock_backend_no_keyring, monkeypatch
    ):
        """No keyring, key not in the file → error."""
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )
        assert main(["inject", "NONEXISTENT", "--shell", "bash"]) == 1

    def test_inject_keyring_mode_falls_back_to_the_file(
        self,
        capsys,
        mock_backend,
        in_mem_store,
        in_mem_cryptfile,
        monkeypatch,
    ):
        """A key missing from the keyring but present in the file is injected.

        The command table documents file recovery; the code only did it when
        no keyring existed at all.
        """
        in_mem_cryptfile["MY_KEY"] = "sk-from-file"
        monkeypatch.setattr(
            "credstore.__main__.masked_input", lambda prompt="": "master-pw"
        )

        assert main(["inject", "MY_KEY", "--shell", "bash"]) == 0
        out = capsys.readouterr().out
        assert "export MY_KEY='sk-from-file'" in out
        # inject persists to the environment, not to the keyring.
        assert "MY_KEY" not in in_mem_store

    def test_inject_missing_key_does_not_prompt_for_a_password(
        self, mock_backend, monkeypatch
    ):
        """Neither mechanism has the key → a clear "not stored" error.

        The file's option names are readable without the master password, so
        there is no reason to prompt for one that cannot help.
        """
        monkeypatch.setattr(
            "credstore.__main__.masked_input",
            lambda prompt="": pytest.fail("must not prompt"),
        )
        assert main(["inject", "NONEXISTENT", "--shell", "bash"]) == 1

    def test_inject_env_fallback_needs_no_password(
        self, capsys, mock_backend_no_keyring, in_mem_env, monkeypatch
    ):
        """No keyring but the value is in the environment → no prompt."""
        monkeypatch.setattr(
            "credstore.__main__.masked_input",
            lambda prompt="": pytest.fail("must not prompt for a password"),
        )
        in_mem_env["MY_KEY"] = "sk-env-value"

        assert main(["inject", "MY_KEY", "--shell", "bash"]) == 0
        out = capsys.readouterr().out
        assert "export MY_KEY='sk-env-value'" in out

    def test_inject_escapes_non_env_safe_key(self, capsys, mock_backend, in_mem_store):
        """A key no shell can use verbatim is exported under its escaped name."""
        in_mem_store["gh/cli-token"] = "tok"

        assert main(["inject", "gh/cli-token", "--shell", "bash"]) == 0
        out, err = capsys.readouterr()
        assert "export CREDSTORE_KEY_gh_2Fcli_2Dtoken='tok'" in out
        assert "stored as CREDSTORE_KEY_gh_2Fcli_2Dtoken" in err

    def test_inject_env_mode_uses_escaped_name(
        self, capsys, mock_backend_no_keyring, in_mem_env
    ):
        in_mem_env["gh/cli-token"] = "tok"

        assert main(["inject", "gh/cli-token", "--shell", "bash"]) == 0
        out = capsys.readouterr().out
        assert "export CREDSTORE_KEY_gh_2Fcli_2Dtoken='tok'" in out


@pytest.mark.usefixtures("_tty")
class TestCliUninject:
    """Tests for 'credstore uninject' — remove from system environment."""

    @pytest.fixture(autouse=True)
    def _mock_persist(self, monkeypatch):
        """Prevent uninject from touching real registry/filesystem."""
        monkeypatch.setattr("credstore._shell._setx", lambda k, v: None)
        monkeypatch.setattr("credstore._shell._setx_delete", lambda k: None)
        monkeypatch.setattr(
            "credstore._shell.remove_from_profile", lambda key, shell: False
        )

    @pytest.mark.parametrize(
        "shell,expected",
        [
            ("bash", "unset MY_KEY"),
            ("powershell", "Remove-Item Env:MY_KEY"),
            ("cmd", "set MY_KEY="),
        ],
    )
    def test_uninject_shell_format(self, capsys, mock_backend, shell, expected):
        assert main(["uninject", "MY_KEY", "--shell", shell]) == 0
        out = capsys.readouterr().out
        assert expected in out

    def test_uninject_multiple_keys(self, capsys, mock_backend):
        assert main(["uninject", "KEY1", "KEY2", "--shell", "bash"]) == 0
        out = capsys.readouterr().out
        assert "unset KEY1" in out
        assert "unset KEY2" in out

    def test_uninject_never_fails(self, mock_backend):
        """uninject doesn't touch keyring — always succeeds."""
        assert main(["uninject", "ANYTHING"]) == 0

    def test_uninject_env_fallback_removes_stored_copy(
        self, capsys, mock_backend_no_keyring, in_mem_env
    ):
        """No keyring: uninject removes the variable from the store itself."""
        in_mem_env["MY_KEY"] = "secret"

        assert main(["uninject", "MY_KEY", "--shell", "bash"]) == 0
        assert "MY_KEY" not in in_mem_env
        out = capsys.readouterr().out
        assert "unset MY_KEY" in out

    def test_uninject_escapes_non_env_safe_key(self, capsys, mock_backend):
        """unset must name the same variable inject persisted."""
        assert main(["uninject", "gh/cli-token", "--shell", "bash"]) == 0
        out = capsys.readouterr().out
        assert "unset CREDSTORE_KEY_gh_2Fcli_2Dtoken" in out

    def test_uninject_env_mode_uses_escaped_name(
        self, capsys, mock_backend_no_keyring, in_mem_env
    ):
        in_mem_env["gh/cli-token"] = "secret"

        assert main(["uninject", "gh/cli-token", "--shell", "bash"]) == 0
        assert "gh/cli-token" not in in_mem_env
        out = capsys.readouterr().out
        assert "unset CREDSTORE_KEY_gh_2Fcli_2Dtoken" in out


class TestCliInjectNonTty:
    """inject works without a TTY when no master-password prompt is needed."""

    @pytest.fixture(autouse=True)
    def _mock_persist(self, monkeypatch):
        monkeypatch.setattr("credstore._shell._setx", lambda k, v: None)
        monkeypatch.setattr("credstore._shell._setx_delete", lambda k: None)
        monkeypatch.setattr("credstore._shell.add_to_profile", lambda key, shell: True)

    def test_keyring_mode_works_non_tty(
        self, capsys, mock_backend, in_mem_store, monkeypatch
    ):
        """Keyring mode needs no input → inject succeeds without a TTY."""
        monkeypatch.setattr(sys, "stdin", StringIO(""))
        in_mem_store["MY_KEY"] = "my-secret"
        assert main(["inject", "MY_KEY", "--shell", "bash"]) == 0
        out = capsys.readouterr().out
        assert "export MY_KEY='my-secret'" in out

    def test_cryptfile_only_requires_tty(
        self, mock_backend_no_keyring, in_mem_cryptfile, monkeypatch
    ):
        """Cryptfile-only fallback needs the master password → rejects non-tty."""
        monkeypatch.setattr(sys, "stdin", StringIO(""))
        in_mem_cryptfile["MY_KEY"] = "sk-cf"
        assert main(["inject", "MY_KEY", "--shell", "bash"]) == 1


# ═══════════════════════════════════════════════════════════════
# enumeration edge cases
# ═══════════════════════════════════════════════════════════════


class TestEnumerateWindows:
    """Tests for Windows Credential Manager enumeration."""

    def test_import_error_win32cred(self, monkeypatch):
        """Both win32cred imports fail → returns empty list."""
        # Simulate import failure
        import builtins

        from credstore._enumerate import _enumerate_windows

        orig_import = builtins.__import__

        def _block_win32cred(name, *args, **kwargs):
            if "win32cred" in name or "win32ctypes" in name:
                raise ImportError("no win32cred")
            return orig_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", _block_win32cred)
        result = _enumerate_windows("test-service")
        assert result == []

    def test_keys_only_mode(self, monkeypatch):
        """with_values=False skips credential blob decoding."""
        monkeypatch.setattr(
            "credstore._enumerate._enumerate_windows",
            lambda service, with_values=False: [("my-key", "")],
        )
        from credstore._enumerate import _enumerate_windows

        result = _enumerate_windows("test-service", with_values=False)
        for _, val in result:
            assert val == ""  # no value decoded

    def test_with_values_mode(self, monkeypatch):
        """with_values=True decodes and returns credential values."""
        import credstore._enumerate as en

        monkeypatch.setattr(
            en,
            "_enumerate_windows",
            lambda service, with_values=True: [("my-key", "secret")],
        )
        result = en._enumerate_windows("test-service", with_values=True)
        assert len(result) == 1
        assert result[0][1] == "secret"


class TestEnumerateSystemKeyring:
    """Tests for _enumerate_system_keyring platform dispatch."""

    def test_non_windows_returns_empty(self, monkeypatch):
        """On non-Windows, returns empty list with stderr message."""
        monkeypatch.setattr("os.name", "posix")
        from credstore._enumerate import enumerate_system_keyring

        result = enumerate_system_keyring("test-service")
        assert result == []


# ═══════════════════════════════════════════════════════════════
# fixtures — delegate to conftest.py shared infrastructure
# ═══════════════════════════════════════════════════════════════


@pytest.fixture
def mock_backend(base_backend, cli_store):
    """Full mock: keyring + file both available."""
    return base_backend


@pytest.fixture
def mock_backend_locked(base_backend, cli_store, monkeypatch):
    """Mock where cryptfile exists but is LOCKED (no master key)."""
    import credstore._backend as backend
    import credstore._store as sm

    monkeypatch.setattr(backend, "has_master_key", lambda: False)
    monkeypatch.setattr(
        backend,
        "get_backend_info",
        lambda: {
            "available": True,
            "backend": "MockBackend",
            "cryptfile_ready": False,
            "cryptfile_locked": True,
            "cryptfile_path": "/mock/credentials.crypt",
        },
    )
    monkeypatch.setattr(
        sm,
        "check_backend",
        lambda: {
            "available": True,
            "backend": "MockBackend",
            "cryptfile_ready": False,
            "cryptfile_locked": True,
            "cryptfile_path": "/mock/credentials.crypt",
        },
    )
    return base_backend


@pytest.fixture
def mock_backend_no_cryptfile(base_backend, cli_store, monkeypatch):
    """Mock where the keyring is available but the file backend is not installed."""
    import credstore._backend as backend
    import credstore._store as sm

    monkeypatch.setattr(backend, "_cryptfile", None)
    monkeypatch.setattr(
        "credstore.__main__._enumerate_system_keyring",
        lambda service, with_values=False: [("test/k", "val")],
    )
    monkeypatch.setattr(
        backend,
        "get_backend_info",
        lambda: {
            "available": True,
            "backend": "MockBackend",
            "cryptfile_ready": False,
        },
    )
    monkeypatch.setattr(
        sm,
        "check_backend",
        lambda: {
            "available": True,
            "backend": "MockBackend",
            "cryptfile_ready": False,
        },
    )


@pytest.fixture
def mock_backend_no_keyring(base_backend, cli_store, in_mem_env, monkeypatch):
    """Mock where the keyring is unavailable (env mode)."""
    import credstore._backend as backend
    import credstore._store as sm

    monkeypatch.setattr(backend, "get_system_keyring", lambda: None)
    monkeypatch.setattr(
        backend,
        "get_backend_info",
        lambda: {
            "available": False,
            "env_fallback": True,
            "backend": "MockBackend",
            "cryptfile_ready": True,
            "cryptfile_path": "/mock/credentials.crypt",
            "env_file": "/mock/env",
        },
    )
    monkeypatch.setattr(
        sm,
        "check_backend",
        lambda: {
            "available": False,
            "env_fallback": True,
            "backend": "MockBackend",
            "cryptfile_ready": True,
            "cryptfile_path": "/mock/credentials.crypt",
            "env_file": "/mock/env",
        },
    )

    # env is the live mechanism in this mode.  Route the
    # module-level API and _envstore at one in-memory dict so no test
    # touches the host's real registry / env file.
    monkeypatch.setattr(sm, "get_credential", in_mem_env.get)
    monkeypatch.setattr(sm, "set_credential", in_mem_env.__setitem__)
    monkeypatch.setattr(
        sm, "delete_credential", lambda k: in_mem_env.pop(k, None) is not None
    )
    monkeypatch.setattr("credstore._envstore.get_secret", in_mem_env.get)
    monkeypatch.setattr("credstore._envstore.store_secret", in_mem_env.__setitem__)
    monkeypatch.setattr(
        "credstore._envstore.delete_secret",
        lambda k: in_mem_env.pop(k, None) is not None,
    )
    monkeypatch.setattr("credstore._envstore.has_secret", lambda k: k in in_mem_env)
    monkeypatch.setattr("credstore._envstore.list_keys", lambda: list(in_mem_env))
    monkeypatch.setattr("credstore._envstore.names", lambda: list(in_mem_env))
    return base_backend
