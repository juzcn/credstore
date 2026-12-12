"""Tests for credstore._backend — dual-write backend initialization."""

import os
import sys
from unittest.mock import MagicMock, patch

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.usefixtures("clean_backend_state")]

import credstore._backend as backend

# ── get_system_keyring / _init_system ─────────────────────────────────


class TestGetSystemKeyring:
    """Tests for get_system_keyring and _init_system."""

    def test_returns_cached_instance(self):
        with patch("credstore._backend._init_system", return_value="mock_kr"):
            kr1 = backend.get_system_keyring()
            kr2 = backend.get_system_keyring()
            assert kr1 == kr2 == "mock_kr"

    # ── deterministic dispatch ──────────────────────────────────────

    def test_dispatch_windows(self, monkeypatch):
        """Native Windows → credstore's single-target WinBackend."""
        monkeypatch.setattr(backend, "is_wsl", lambda: False)
        monkeypatch.setattr(backend.os, "name", "nt")
        monkeypatch.setattr(backend.sys, "platform", "win32")
        mock_kr = MagicMock()
        mock_mod = MagicMock()
        mock_mod.WinBackend = MagicMock(return_value=mock_kr)
        with patch.dict(
            "sys.modules",
            {
                "keyring": MagicMock(),
                "credstore._win_backend": mock_mod,
            },
        ):
            assert backend._init_system() is mock_kr

    def test_dispatch_wsl(self, monkeypatch):
        """WSL → WslBackend (direct instantiation, no auto-discovery)."""
        monkeypatch.setattr(backend, "is_wsl", lambda: True)
        mock_wsl = MagicMock()
        mock_wsl_mod = MagicMock()
        mock_wsl_mod.WslBackend = MagicMock(return_value=mock_wsl)
        with patch.dict(
            "sys.modules",
            {
                "keyring": MagicMock(),
                "credstore._wsl_backend": mock_wsl_mod,
            },
        ):
            result = backend._init_system()
            assert result is mock_wsl
            mock_wsl.get_password.assert_called_once_with("credstore", "__probe__")

    def test_dispatch_macos(self, monkeypatch):
        """macOS with no CREDSTORE_KEYCHAIN → login keychain (no with_properties)."""
        monkeypatch.setattr(backend, "is_wsl", lambda: False)
        monkeypatch.setattr(backend.os, "name", "posix")
        monkeypatch.setattr(backend.sys, "platform", "darwin")
        monkeypatch.delenv("CREDSTORE_KEYCHAIN", raising=False)
        mock_kr = MagicMock()
        mock_mod = MagicMock()
        mock_mod.Keyring = MagicMock(return_value=mock_kr)
        with patch.dict(
            "sys.modules",
            {
                "keyring": MagicMock(),
                "keyring.backends.macOS": mock_mod,
            },
        ):
            assert backend._init_system() is mock_kr
            mock_mod.Keyring.assert_called_once_with()
            mock_kr.with_properties.assert_not_called()

    def test_dispatch_macos_headless(self, monkeypatch):
        """macOS with CREDSTORE_KEYCHAIN → isolated keychain (with_properties)."""
        monkeypatch.setattr(backend, "is_wsl", lambda: False)
        monkeypatch.setattr(backend.os, "name", "posix")
        monkeypatch.setattr(backend.sys, "platform", "darwin")
        monkeypatch.setenv("CREDSTORE_KEYCHAIN", "/tmp/ci.keychain-db")
        monkeypatch.setattr(backend, "ensure_macos_keychain", lambda k: None)
        mock_kr = MagicMock()
        mock_kr.with_properties.return_value = mock_kr
        mock_mod = MagicMock()
        mock_mod.Keyring = MagicMock(return_value=mock_kr)
        with patch.dict(
            "sys.modules",
            {
                "keyring": MagicMock(),
                "keyring.backends.macOS": mock_mod,
            },
        ):
            result = backend._init_system()
            assert result is mock_kr
            mock_kr.with_properties.assert_called_once_with(
                keychain="/tmp/ci.keychain-db"
            )

    def test_dispatch_linux(self, monkeypatch):
        """Native Linux → KeyutilsBackend (kernel persistent keyring)."""
        monkeypatch.setattr(backend, "is_wsl", lambda: False)
        monkeypatch.setattr(backend.os, "name", "posix")
        monkeypatch.setattr(backend.sys, "platform", "linux")
        monkeypatch.setattr(backend, "_check_keyutils_viable", lambda: None)
        mock_kr = MagicMock()
        mock_mod = MagicMock()
        mock_mod.KeyutilsBackend = MagicMock(return_value=mock_kr)
        with patch.dict(
            "sys.modules",
            {
                "keyring": MagicMock(),
                "credstore._keyutils_backend": mock_mod,
            },
        ):
            assert backend._init_system() is mock_kr

    def test_dispatch_linux_keyutils_unavailable(self, monkeypatch):
        """Native Linux but kernel keyring unusable → None (env mode)."""
        monkeypatch.setattr(backend, "is_wsl", lambda: False)
        monkeypatch.setattr(backend.os, "name", "posix")
        monkeypatch.setattr(backend.sys, "platform", "linux")
        monkeypatch.setattr(
            backend,
            "_check_keyutils_viable",
            lambda: "Persistent keyring unavailable (errno=1: Operation not permitted)",
        )
        with patch.dict(
            "sys.modules",
            {
                "keyring": MagicMock(),
                "credstore._keyutils_backend": MagicMock(),
            },
        ):
            result = backend._init_system()
            assert result is None

    def test_dispatch_unsupported_platform(self, monkeypatch):
        """Unsupported platform → loud RuntimeError."""
        monkeypatch.setattr(backend, "is_wsl", lambda: False)
        monkeypatch.setattr(backend.os, "name", "posix")
        monkeypatch.setattr(backend.sys, "platform", "freebsd")
        with (
            patch.dict("sys.modules", {"keyring": MagicMock()}),
            pytest.raises(RuntimeError, match="does not support platform"),
        ):
            backend._init_system()

    def test_init_system_probe_raises_wsl_tolerated(self, monkeypatch):
        """On WSL, a probe failure is tolerated — WslBackend is still used.

        The WSL path instantiates ``WslBackend`` directly instead of
        going through ``keyring.get_keyring()``, avoiding irrelevant
        Linux backends (SecretService, keyrings.alt chainer, etc.) that
        can trip over encoding errors on WSL.
        """
        monkeypatch.setattr(backend, "is_wsl", lambda: True)

        mock_wsl = MagicMock()
        mock_wsl.get_password.side_effect = OSError("powershell cold start")
        mock_wsl_mod = MagicMock()
        mock_wsl_mod.WslBackend = MagicMock(return_value=mock_wsl)

        mock_keyring = MagicMock()
        with patch.dict(
            "sys.modules",
            {
                "keyring": mock_keyring,
                "credstore._wsl_backend": mock_wsl_mod,
            },
        ):
            result = backend._init_system()
            # On WSL, probe failure does NOT return None — backend is viable
            mock_wsl.get_password.assert_called_once_with("credstore", "__probe__")
            assert result is mock_wsl


# ── macOS keychain resolution (headless isolated keychain) ───────────


class TestResolveMacosKeychain:
    """Tests for _resolve_macos_keychain — login vs isolated keychain."""

    def test_no_env_no_file_returns_none(self, monkeypatch):
        monkeypatch.delenv("CREDSTORE_KEYCHAIN", raising=False)
        monkeypatch.setattr(backend.os.path, "exists", lambda p: False)
        assert backend._resolve_macos_keychain() is None

    def test_env_var_wins(self, monkeypatch):
        monkeypatch.setenv("CREDSTORE_KEYCHAIN", "~/ci/keys.keychain-db")
        monkeypatch.setattr(backend.os.path, "exists", lambda p: False)
        result = backend._resolve_macos_keychain()
        # ~ is expanded (can't be absolute here — path exists() is faked)
        assert result == os.path.expanduser("~/ci/keys.keychain-db")

    def test_default_file_exists_returns_it(self, monkeypatch):
        monkeypatch.delenv("CREDSTORE_KEYCHAIN", raising=False)
        monkeypatch.setattr(
            backend.os.path,
            "exists",
            lambda p: p.endswith("credentials.keychain-db"),
        )
        result = backend._resolve_macos_keychain()
        assert result is not None
        assert result.endswith("credentials.keychain-db")


class TestEnsureMacosKeychain:
    """Tests for ensure_macos_keychain — creates the isolated keychain file."""

    def test_skips_when_exists(self, monkeypatch):
        monkeypatch.setattr(backend.os.path, "exists", lambda p: True)
        with patch("credstore._backend.subprocess.run") as mock_run:
            backend.ensure_macos_keychain("/tmp/keys.keychain-db")
            mock_run.assert_not_called()

    def test_creates_with_security(self, monkeypatch):
        monkeypatch.setattr(backend.os.path, "exists", lambda p: False)
        monkeypatch.setattr(backend.os, "makedirs", lambda *a, **k: None)
        with patch("credstore._backend.subprocess.run") as mock_run:
            backend.ensure_macos_keychain("/tmp/ci/keys.keychain-db")
            mock_run.assert_called_once()
            args = mock_run.call_args.args[0]
            assert args[0] == "security"
            assert "create-keychain" in args
            assert args[-1] == "/tmp/ci/keys.keychain-db"


# ── get_cryptfile / has_master_key ────────────────────────────────────


class TestGetCryptfile:
    """Tests for get_cryptfile."""

    def test_returns_none_initially(self):
        assert backend.get_cryptfile() is None

    def test_returns_set_value(self):
        backend._cryptfile = "mock_cf"
        assert backend.get_cryptfile() == "mock_cf"


class TestHasMasterKey:
    """Tests for has_master_key."""

    def test_no_cryptfile_returns_false(self):
        assert backend.has_master_key() is False

    def test_cryptfile_no_file_returns_false(self, tmp_path):
        mock_cf = MagicMock()
        mock_cf.file_path = str(tmp_path / "nonexistent.crypt")
        backend._cryptfile = mock_cf
        assert backend.has_master_key() is False

    def test_cryptfile_file_exists_returns_true(self, tmp_path):
        cf_path = tmp_path / "exists.crypt"
        cf_path.write_text("data")
        mock_cf = MagicMock()
        mock_cf.file_path = str(cf_path)
        backend._cryptfile = mock_cf
        assert backend.has_master_key() is True


# ── init_backend ──────────────────────────────────────────────────────


class TestInitBackend:
    """Tests for init_backend."""

    def test_init_both_success(self):
        with (
            patch("credstore._backend._init_system", return_value="sys_kr"),
            patch("credstore._backend._init_cryptfile") as mock_init_cf,
            patch("credstore._backend.has_master_key", return_value=True),
        ):
            backend.init_backend()
            assert backend._system_keyring == "sys_kr"
            mock_init_cf.assert_called_once_with(None)

    def test_init_with_password(self):
        with (
            patch("credstore._backend._init_system", return_value="sys_kr"),
            patch("credstore._backend._init_cryptfile") as mock_init_cf,
            patch("credstore._backend.has_master_key", return_value=False),
        ):
            backend.init_backend(password="secret123")
            mock_init_cf.assert_called_once_with("secret123")

    def test_init_cryptfile_ready_with_instance(self):
        """When cryptfile is ready and has an instance, logs info."""
        backend._cryptfile = MagicMock()
        with (
            patch("credstore._backend._init_system", return_value="sys_kr"),
            patch("credstore._backend._init_cryptfile"),
            patch("credstore._backend.has_master_key", return_value=True),
        ):
            backend.init_backend()

    def test_init_skips_system_reinit_when_already_set(self):
        """A second init_backend() does not re-run expensive platform detection."""
        backend._system_keyring = "already-set"
        with (
            patch("credstore._backend._init_system") as mock_init_sys,
            patch("credstore._backend._init_cryptfile") as mock_init_cf,
            patch("credstore._backend.has_master_key", return_value=True),
        ):
            backend.init_backend()
            mock_init_sys.assert_not_called()
            assert backend._system_keyring == "already-set"
            mock_init_cf.assert_called_once_with(None)


# ── reinit_cryptfile ──────────────────────────────────────────────────


class TestReinitCryptfile:
    """Tests for reinit_cryptfile."""

    def test_reinit_logs_on_ready(self):
        with (
            patch("credstore._backend._init_cryptfile") as mock_init,
            patch("credstore._backend.has_master_key", return_value=True),
        ):
            backend.reinit_cryptfile("new_pw")
            mock_init.assert_called_once_with("new_pw")


# ── _init_cryptfile ───────────────────────────────────────────────────


class TestInitCryptfile:
    """Tests for _init_cryptfile."""

    def test_import_error_sets_none(self, monkeypatch):
        backend._cryptfile = "old"
        # Setting a sys.modules entry to None makes Python's import
        # machinery raise ImportError — no __import__ hook needed.
        monkeypatch.setitem(sys.modules, "keyrings.cryptfile.cryptfile", None)
        backend._init_cryptfile()
        assert backend._cryptfile is None

    def test_init_exception_sets_none(self):
        backend._cryptfile = "old"
        mock_cf_cls = MagicMock()
        mock_cf_cls.side_effect = OSError("bad config")
        with patch.dict(
            "sys.modules",
            {"keyrings.cryptfile.cryptfile": MagicMock(CryptFileKeyring=mock_cf_cls)},
        ):
            backend._init_cryptfile()
            assert backend._cryptfile is None

    def test_a_wrong_password_raises_instead_of_degrading(self):
        """A failed unlock is a user error, not an unavailable backend.

        Swallowing it left ``_cryptfile`` None, which a caller cannot tell
        apart from "cryptfile not installed" — so `credstore` (list) printed a
        wrong-password file as EMPTY and pointed the user at
        `update-file`, i.e. at overwriting the file it could not read.
        """
        backend._cryptfile = "old"
        mock_cf_cls = MagicMock()
        mock_cf_cls.side_effect = ValueError("MAC check failed")
        with (
            patch.dict(
                "sys.modules",
                {
                    "keyrings.cryptfile.cryptfile": MagicMock(
                        CryptFileKeyring=mock_cf_cls
                    )
                },
            ),
            pytest.raises(ValueError),
        ):
            backend._init_cryptfile(password="wrong")
        assert backend._cryptfile is None

    def test_init_success_with_password(self, tmp_path):
        cf_path = tmp_path / "test.crypt"
        cf_path.write_text("")

        mock_instance = MagicMock()
        mock_cf_cls = MagicMock(return_value=mock_instance)
        mock_cryptfile_mod = MagicMock(CryptFileKeyring=mock_cf_cls)

        with (
            patch.dict(
                "sys.modules", {"keyrings.cryptfile.cryptfile": mock_cryptfile_mod}
            ),
            patch("credstore._config.get_cryptfile_path", return_value=str(cf_path)),
        ):
            backend._init_cryptfile(password="pw123")
            assert backend._cryptfile is mock_instance
            assert mock_instance.keyring_key == "pw123"
            assert mock_instance.file_path == str(cf_path)


# ── _ensure_dir ───────────────────────────────────────────────────────


class TestEnsureDir:
    """Tests for _ensure_dir."""

    def test_creates_dir_if_missing(self, tmp_path):
        new_dir = tmp_path / "new_subdir"
        backend._ensure_dir(new_dir)
        assert new_dir.exists()

    def test_noop_if_exists(self, tmp_path):
        backend._ensure_dir(tmp_path)
        assert tmp_path.exists()

    def test_chmod_on_posix(self, tmp_path):
        new_dir = tmp_path / "posix_dir"
        with patch.object(os, "name", "posix"):
            backend._ensure_dir(new_dir)
            assert new_dir.exists()


# ── get_backend_info ──────────────────────────────────────────────────


class TestGetBackendInfo:
    """Tests for get_backend_info."""

    def test_basic_info_no_cryptfile(self):
        with (
            patch("credstore._backend._init_system", return_value="sys_kr"),
            patch("credstore._backend._init_cryptfile"),
            patch("credstore._backend.has_master_key", return_value=False),
        ):
            info = backend.get_backend_info()
            assert info["available"] is True
            assert info["cryptfile_ready"] is False

    def test_env_mode_info(self, monkeypatch):
        """No keyring → the info reports env mode."""
        monkeypatch.setattr(backend, "_system_keyring", None)
        with (
            patch("credstore._backend._init_system", return_value=None),
            patch("credstore._backend._init_cryptfile"),
            patch("credstore._backend.has_master_key", return_value=True),
            patch("credstore._config.get_env_file_path", return_value="/tmp/env"),
        ):
            info = backend.get_backend_info()
            assert info["available"] is False
            assert info["env_fallback"] is True
            assert info["env_file"] == "/tmp/env"

    def test_info_with_cryptfile(self):
        mock_cf = MagicMock()
        mock_cf._keyring_key = None
        backend._cryptfile = mock_cf
        with (
            patch("credstore._backend._init_system", return_value="sys_kr"),
            patch("credstore._backend._init_cryptfile"),
            patch("credstore._backend.has_master_key", return_value=True),
            patch(
                "credstore._config.get_cryptfile_path", return_value="/tmp/test.crypt"
            ),
        ):
            info = backend.get_backend_info()
            assert info["cryptfile_ready"] is True
            assert info["cryptfile_path"] == "/tmp/test.crypt"
            assert info["cryptfile_locked"] is True

    def test_info_cryptfile_unlocked(self):
        mock_cf = MagicMock()
        mock_cf._keyring_key = "some_key"
        backend._cryptfile = mock_cf
        with (
            patch("credstore._backend._init_system", return_value="sys_kr"),
            patch("credstore._backend._init_cryptfile"),
            patch("credstore._backend.has_master_key", return_value=True),
            patch(
                "credstore._config.get_cryptfile_path", return_value="/tmp/test.crypt"
            ),
        ):
            info = backend.get_backend_info()
            assert info["cryptfile_locked"] is False


# ── get_active_backend_name ───────────────────────────────────────────


class TestGetActiveBackendName:
    """Tests for get_active_backend_name."""

    def test_dual_write(self):
        backend._system_keyring = "kr"
        backend._cryptfile = MagicMock()
        with patch.object(backend, "has_master_key", return_value=True):
            name = backend.get_active_backend_name()
            assert "dual-write" in name

    def test_keyring_only(self):
        backend._system_keyring = "kr"
        with patch.object(backend, "has_master_key", return_value=False):
            name = backend.get_active_backend_name()
            assert "keyring only" in name

    def test_env_mode(self):
        """No keyring + file → env is the live mechanism."""
        backend._cryptfile = "cf"
        with patch.object(backend, "has_master_key", return_value=True):
            name = backend.get_active_backend_name()
            assert "env + file" in name
            assert "dual-write" in name

    def test_none(self):
        name = backend.get_active_backend_name()
        assert name == "none"


# ── read_cryptfile_entry ────────────────────────────────────────────


class TestReadCryptfileEntry:
    """Tests for read_cryptfile_entry."""

    def test_returns_none_when_cryptfile_is_none(self):
        assert backend.read_cryptfile_entry("key", "pw") is None

    def test_reads_from_unlocked_cryptfile(self, monkeypatch):
        from ._mocks import MockCryptfileBackend

        data = {"key": "secret123"}
        cf = MockCryptfileBackend(data, keyring_key="test-pw")
        monkeypatch.setattr(backend, "_cryptfile", cf)
        # Unlocking is gated on the file existing, and has_master_key() asks
        # the filesystem about the mock's file_path — which must not be left to
        # chance (see MockCryptfileBackend.file_path).
        monkeypatch.setattr(backend, "has_master_key", lambda: True)
        # read_cryptfile_entry calls get_cryptfile() + unlocked_cryptfile.
        # keyring uses (service, username) — mock looks up username only.
        result = backend.read_cryptfile_entry("key", "test-pw", "svc")
        assert result == "secret123"

    def test_recovers_a_case_variant_spelling(self, monkeypatch):
        """The file folds option names, so a case-variant lookup must work.

        read_cryptfile_entry used to pass the caller's spelling straight to
        get_password, which fails the AEAD check; the rest of the code base
        already recovered the sealed spelling through resolve_cryptfile_entry.
        """
        from ._mocks import MockCryptfileBackend

        cf = MockCryptfileBackend({"key": "secret123"}, keyring_key="test-pw")
        monkeypatch.setattr(backend, "_cryptfile", cf)
        monkeypatch.setattr(backend, "has_master_key", lambda: True)

        assert backend.read_cryptfile_entry("KEY", "test-pw", "svc") == "secret123"

    def test_refuses_to_unlock_when_no_file_exists(self, monkeypatch):
        """No master key → refuse, rather than *create* the file.

        keyrings.cryptfile's keyring_key setter initialises a new file (keyed
        to whatever password it was handed) when none is there, so a read path
        that skipped this check planted a file for a store that had none.
        """
        from ._mocks import MockCryptfileBackend

        cf = MockCryptfileBackend({"key": "secret"}, keyring_key="pw")
        monkeypatch.setattr(backend, "_cryptfile", cf)
        monkeypatch.setattr(backend, "has_master_key", lambda: False)

        with pytest.raises(RuntimeError, match="set-password"):
            backend.read_cryptfile_entry("key", "pw", "svc")
