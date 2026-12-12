# credstore

Cross-platform credential storage — an AES-encrypted file dual-written with the OS keyring, or with environment variables where no keyring is available.

A standalone secret manager. It was originally extracted from [Slife](https://github.com/juzcn/slife), which uses it as its credential store, but credstore has **no dependency on Slife**. Declares four runtime dependencies: `keyring`, `keyrings-cryptfile`, `jaraco.classes`, and `pywin32-ctypes` (Windows only).

Supports **Windows**, **macOS** (GUI + headless), **Linux** (desktop + headless), and **WSL** (Windows Credential Manager via a PowerShell bridge).

## Mechanisms

credstore manages credentials through three mechanisms:

| Mechanism | What it is |
|-----------|------------|
| **file** | The AES-encrypted credential file — `~/.credstore/credentials.crypt` by default, overridable with `CREDSTORE_FILE` |
| **keyring** | The OS keyring — Windows Credential Manager (native, or through the WSL bridge), the macOS Keychain, or the Linux kernel keyring |
| **env** | Environment variables, persisted in `HKCU\Environment` on Windows or `~/.credstore/env` on Unix |

Every write is a **dual-write of `file` plus one live mechanism**:

- where the keyring is supported and usable: **`file` + `keyring`**;
- where it is not: **`file` + `env`**.

Reads that need no master password (`get`, `inject`, the Python API) consult the live mechanism — `keyring`, or `env` where there is no keyring. (`inject` falls back to `file` when the live mechanism has no copy; that path prompts for the master password.) Consistency checks (`get -p`, the default listing) compare that copy with `file`.

## Install

Requires **Python ≥ 3.13**.

```bash
pip install credstore
# or, in an isolated environment:
uv tool install --force --python '>=3.13' credstore
```

> `--python '>=3.13'` is not optional. Without it `uv` builds the tool
> environment on whichever interpreter it prefers and then installs the newest
> release compatible with *that* Python — which on a 3.12 environment is the
> long-superseded 0.9.0, not the current release. With the constraint, uv
> fetches a suitable interpreter or fails loudly.

One-click installers (install `uv` if needed, then `uv tool install --force
--python '>=3.13' credstore`):

```bash
# macOS / Linux / WSL
curl -fsSL https://raw.githubusercontent.com/juzcn/credstore/main/install.sh | bash

# Windows PowerShell
powershell -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/juzcn/credstore/main/install.ps1 | iex"
```

The installers and the `--force` form are **idempotent** — the first run
installs, re-running **updates** to the latest PyPI release.  A plain
`uv tool install credstore` no-ops when the tool is already installed.
Uninstall with `uninstall.sh` / `uninstall.ps1` (user data under
`~/.credstore/` is left in place).

Verify: `credstore status`

No configuration needed. Run `credstore set-password` to create the encrypted file and enable dual-write.

## CLI

All secret entry uses masked input — each keystroke echoes `*`, paste works, the actual value is never displayed or logged.

> **Interactive terminal required.** Every command except `status`, `remove`, `inject`, and `uninject` reads from an interactive TTY (`@requires_tty`); run them from a real terminal, not a piped shell or CI step. `remove` runs headless: the keyring/env copy is deleted, and only the file cleanup waits for a terminal (see note ²). `inject` runs headless too — it only needs a terminal when it has to read the encrypted file (see note ³).

### Setup

```bash
credstore set-password    # creates ~/.credstore/credentials.crypt (or change the master key)
```

Path overridable via the `CREDSTORE_FILE` env var.

Changing the master key writes a **new** file and moves the old one to
`credentials.crypt.bak` (alongside it, same `CREDSTORE_FILE` override). The
old file is kept deliberately: it is the only copy of your credentials if
re-encrypting under the new key fails part-way, and it still opens with the
old password.

### Key names in the file

Keys are case-sensitive in the keyring. Inside the encrypted file they are
not: `keyrings.cryptfile` escapes a key into an INI option name and
configparser folds that name to lower case (`gh/cli-token` →
`gh_2fcli_2dtoken`), while the original spelling is bound into the entry's
AEAD associated data. The file alone therefore cannot tell `myapp/api_key`
from `MYAPP/API_KEY` — and a lookup with the wrong spelling fails its MAC
check rather than returning the wrong secret. Reads of the file handle this
by trying the spellings that could have produced the stored name:

- `sync` and a `set-password` change ask the keyring for each
  entry's spelling where the platform can enumerate it (Windows, WSL — the
  only source that can recover a mixed-case key like `myApp/ApiKey`); on macOS
  and Linux they try the upper- and lower-case forms of the recovered name.
- An entry that decrypts under none of those spellings is **reported**, not
  silently dropped. Re-set it with `credstore set KEY` using the spelling it
  was stored under, or rewrite it from the keyring with
  `credstore update-file KEY --keyring`.
- In the listing, a credential the keyring holds but the file cannot read
  back under that name shows as `MISMATCH ⚠`.

### Commands

| Command | Master key | Description |
|---------|-----------|-------------|
| `set-password` | sets it | Create or change the master key (≥8 chars) |
| `status` | — | Show backend health |
| `set KEY` | required¹ | Atomic dual-write: file → keyring (or file → env where no keyring is available). Re-injects to env if previously injected. Rolls back the file entry if the live write fails |
| `get KEY` | — | Keyring or env only, masked output (`sk-…b722`) |
| `get KEY -p` | prompted | Dual-query keyring/env + file, plaintext. Fails on mismatch |
| `remove KEY` | prompted² | Remove from the file and the live mechanism (best-effort) |
| `copy SOURCE DEST` | required¹ | Idempotent copy (file + keyring, or file + env; both must already match). Re-injects dest to env if previously injected |
| *(no command)* | prompted³ | Triple-read: keyring + file + env. Compares every copy against the reference |
| `inject KEY… [--shell]` | — ³ | Persist to system env: registry (Win) or shell profile (Unix). Reads the keyring or env; falls back to the file only when the key is missing there (prompts master pw) |
| `uninject KEY… [--shell]` | — | Remove from system env (in env mode, from the env store too) |
| `sync [KEY]` | prompted | Restore all (or just KEY) from file → keyring, or → env where no keyring is available. Disaster recovery |
| `update-file [KEY] [--keyring/--env]` | required¹ | Update the file from the keyring (the default) or env. With KEY, update just that entry; without KEY, update every credential the source holds. `--env` selects env explicitly; `--keyring` is refused where no keyring is available, and its all-key form also needs keyring enumeration |

¹ `set`, `copy`, `sync`, and `update-file` are gated up front — they refuse to run until the master key has been set (`credstore set-password`).
² `remove` prompts for the master key to clean the file copy; the keyring/env copy is removed regardless, including from a non-interactive shell, where the file copy is skipped with a notice. With no file yet (no `set-password` run) it prompts for nothing — there is nothing to clean up.
³ Master password prompted only if the keyring or env has no copy and the file must be read.

`--shell` accepts `auto` (default), `bash`, `powershell`, or `cmd`.

### `get` Modes

| Mode | Reads from | Output | Use case |
|------|-----------|--------|----------|
| `get KEY` | Keyring or env only | Masked | Quick check, safe for screen sharing |
| `get KEY -p` | Keyring/env + file | Plaintext | Verify consistency, pipe to another tool |

`-p` mode performs a dual-query consistency check:

- Both copies have the value AND they match → prints plaintext
- One copy missing → error with recovery instructions (in env mode a missing
  env copy still prints the file's value, so a file-only workflow keeps
  working)
- Values differ → error, tells you which tool to run

**Env mode — `file` + `env`** (no usable keyring — e.g. Linux where keyctl is
blocked by policy): `env` takes the keyring's place as the live mechanism.
`set`/`copy` dual-write `file` + `env`; `get KEY`, `inject`, and the Python API
read `env` and need **no master password**; `status` reports env mode. The
master password is only needed to unlock the file (`get -p`, `sync`,
`remove`'s file cleanup).

| Platform | Environment persistence |
|----------|-------------------------|
| Windows | `HKCU\Environment` (the `inject` store), plus the live process env |
| Unix | `~/.credstore/env` (mode 0600, `CREDSTORE_ENV_FILE` override), sourced from `~/.bashrc`, plus the live process env |

A key that is a valid environment variable name (`DEEPSEEK_API_KEY`) is stored
under its own name, so child processes see it directly. Any other key
(`myapp/provider/deepseek`) is stored under `CREDSTORE_KEY_` plus a reversible
escape (`/` → `_2F`, `_` → `__`). `CREDSTORE_`-prefixed keys are always escaped,
so a credential can never overwrite credstore's own `CREDSTORE_FILE` /
`CREDSTORE_KEYCHAIN` settings. Reads prefer the live environment: a value
supplied by the container runtime, CI, or a parent shell wins over the
persisted copy.

> ⚠️ **Plaintext at rest.** Unlike the keyring, environment variables are not
> encrypted. The file mechanism remains the encrypted copy; env mode trades
> confidentiality at rest for password-free reads. `credstore status` warns
> when env mode is active.

> **Python API in env mode.** `get_credential`, `exists_credential`, and
> `resolve_uri` read `env` without prompting, so password-free startup
> resolution keeps working with no keyring. Only `file` is unavailable to
> them: with no env copy (and no keyring), they return `None` / raise
> `KeyError`; reading the file itself still requires the CLI and the master
> password.

### `inject` / `uninject`

`inject` reads a secret from the live mechanism (`keyring`, or `env`) and persists it to the system environment:

| Platform | Persistence | Activation |
|----------|-------------|------------|
| Windows | Registry (`HKCU\Environment`) + broadcast | Restart shell, or `Invoke-Expression (credstore inject KEY)` |
| Unix | Shell profile (`~/.bashrc`) | New shell, or `eval "$(credstore inject KEY)"` |

When stdout is a TTY, `inject` prints an activation hint instead of the secret. The actual export command only flows through a pipe.

A key that is a legal environment variable name is exported under that name. Any other key (`myapp/provider/deepseek`) is exported under its reversible `CREDSTORE_KEY_*` name (`CREDSTORE_KEY_myapp_2Fprovider_2Fdeepseek`), because shells cannot hold the raw key as a variable name; this is the same name the env store uses. `inject` prints that name, and `uninject` removes it.

```bash
eval "$(credstore inject DEEPSEEK_API_KEY)"           # Bash/Zsh — activate now
Invoke-Expression (credstore inject DEEPSEEK_API_KEY)  # PowerShell — activate now
```

`uninject` reverses the operation — removes from registry or profile and prints the unset command. In env mode it removes the variable from the env store itself; the file is left for `sync` to restore from.

### Default (bare) Output

```
  KEY                 FILE             KEYRING          ENV    STATUS
  ─────────────────── ──────────────   ──────────────   ────   ──────
  ANTHROPIC_API_KEY   ✔                ✔                —      synced
  DEEPSEEK_API_KEY    ✔                ✔                ≠      MISMATCH ⚠
  OPENAI_API_KEY      ✔                —                —      file only
  ─────────────────── ──────────────   ──────────────   ────   ──────
  3 credential(s) — synced: 1, file only: 1, mismatched: 1, env: 1
```

The encrypted file is the reference: the keyring and env copies are compared
with its value. A key with no readable file copy (no file yet, or no entry for
that key) falls back to the live mechanism — `keyring`, or `env` in env mode —
as the reference instead.

| Column | Meaning |
|--------|---------|
| `FILE` | ✔ = stored in the encrypted file (the reference when readable); `?` = present but sealed under another spelling |
| `KEYRING` | ✔ = stored in the keyring and matches the reference; `≠` = stored but differs; `—` = absent; `?` = this platform cannot list the keyring |
| `ENV` | ✔ = set and matches the reference; `≠` = set but differs; `—` = not set |
| `STATUS` | `synced`, `keyring only`, `file only`, `MISMATCH ⚠` (a present copy differs from the reference), or `in file` (`?` keyring — nothing can be compared) |

An absent copy stays `—`; only a copy that is present and differs is `≠`.

In **env mode** the second column is labelled `ENV FALLBACK` and lists the env
copies; statuses and tips refer to env instead of the keyring.

> On **macOS** and **Linux** the keyring cannot be listed at all (no enumeration API), so the table shows `?` in that column, reports each credential as `in file`, and gives no per-key sync verdict or tip — whether the keyring holds the credential cannot be checked there. Key names appear in their canonical (upper-case) form, since the file does not preserve the original case (see [Key names in the file](#key-names-in-the-file)). Only **Windows** and **WSL** enumerate Credential Manager directly.

## Memory Safety

Secrets are immutable Python `str` objects — they cannot be zeroed in place. Mitigations:

1. **Never batch-load** — `list` collects only key names. Sync comparison fetches one value at a time and immediately `del`s it.
2. **Prefer existence checks** — `exists_credential()` / `list_credential_keys()` never return secret content.
3. **Explicit cleanup** — every CLI handler `del`s secret references on all exit paths including error branches.

| Operation | Cleanup |
|-----------|---------|
| `get` / `get_credential()` | Caller must `del` the returned value |
| `set` | `del secret` + `del master_pw` after dual-write. Re-injects to env if previously injected |
| `copy` | Same as `set`. Idempotent: skips if dest matches source. Re-injects dest to env if previously persisted |
| `list` | Values fetched one-at-a-time, compared, `del`ed immediately |
| `inject` | Value read → persisted → `del`ed. TTY: no secret on stdout |
| `sync` | Each value `del`ed after writing to the keyring, or to the env store |
| `update-file` | Keyring all-key path batch-loads (unavoidable); env and single-key paths read one value at a time |

`masked_input()` echoes `*` per keystroke — paste works, actual value never displayed.

## Python API

```python
import credstore

# Read / check / delete (keyring or env only, no prompt)
credstore.get_credential("myapp/api_key")      # → str | None
credstore.exists_credential("myapp/api_key")   # → bool  (NEVER returns secret)
credstore.list_credential_keys()               # → list[str]  (NEVER returns values)
credstore.set_credential("myapp/api_key", "sk-…")
credstore.delete_credential("myapp/api_key")   # → bool

# keyring: URI resolution
credstore.is_keyring_uri("keyring:myapp/k")    # → True
credstore.resolve_uri("keyring:myapp/k")       # → the secret value (or KeyError)
credstore.parse_keyring_uri("keyring:srv/k")   # → ("srv", "k") | None

# Shell formatting
credstore.format_export("KEY", "secret", "bash")   # → "export KEY='secret'"
credstore.format_unset("KEY", "bash")              # → "unset KEY"

# Environment persistence (programmatic form of `inject` / `uninject`)
credstore.persist_key("KEY", "secret", "bash")     # registry (Win) / profile (Unix)
credstore.unpersist_key("KEY", "bash")             # remove from system environment
# Both use the same env-safe naming as `inject`: a key that is not a legal
# variable name is stored under its CREDSTORE_KEY_* name.

# Diagnostics
credstore.init_store()              # → CredentialStore (explicit lazy init)
credstore.check_backend()           # → {"available": True, "backend": "…", …}
credstore.get_backend_name()        # → "keyring + file (dual-write)"
```

**Python API talks to the live mechanism only** — no master password, no prompt. That is `keyring`, or `env` when no keyring is available (in which case reads and writes work without the master password). Dual-write (`file` + keyring/env) is handled by the CLI. Two exceptions worth noting:

- `set_credential()` writes only to the live mechanism, but it still **requires the master key to have been set** (`credstore set-password` run once — the encrypted file must exist) and raises `RuntimeError` otherwise. This is deliberate: a secret is never written to the live mechanism alone, without the encrypted file to survive OS password changes. It never prompts.
- `get_credential()` and `resolve_uri()` return `None` / raise `KeyError` when the live mechanism has no copy — the API never unlocks the file. Only the CLI can read the encrypted file, which requires the master password.

Callers of `get_credential()` and `resolve_uri()` must `del` the returned value after use. Prefer `exists_credential()` when you only need to know if a credential exists. `sync_credentials()` (for `sync`) exists internally for the CLI but is not part of the public package API.

## Configuration

The encrypted credential file's path is resolved by precedence:

1. `CREDSTORE_FILE=<path>` (env var)
2. `~/.credstore/credentials.crypt` (default)

The env store's file (used only when no keyring is available) is resolved
separately:

1. `CREDSTORE_ENV_FILE=<path>` (env var)
2. `~/.credstore/env` (default; mode 0600, sourced from `~/.bashrc`)

Resolution never depends on the current directory — not even credstore's own
source tree: the keyring and env store are shared between a checkout and a
production install, so a checkout-local file forked the file mechanism rather
than isolating anything.

## Architecture

### Backend Matrix

Backend selection is **deterministic by platform** — no keyring auto-discovery. Exactly five platform configurations are supported; anything else is rejected with a clear error.

| Platform | Backend | Mechanism |
|----------|---------|-----------|
| **Windows** | `WinBackend` | Windows Credential Manager, one `{service}:{key}` target per credential (pywin32-ctypes) |
| **WSL** | `WslBackend` | PowerShell → advapi32.dll CredReadW/CredWriteW (C# P/Invoke) — same store and target format as Windows |
| **macOS** (GUI) | `macOS.Keyring` | macOS login keychain |
| **macOS** (headless) | `macOS.Keyring` + isolated keychain | `CREDSTORE_KEYCHAIN` (or `~/.credstore/credentials.keychain-db`); auto-created via `security create-keychain` |
| **Linux** | `KeyutilsBackend` | Kernel persistent keyring (`@p`) via `add_key`/`keyctl` syscalls (ctypes, zero extra deps) |

`WslBackend` (priority 9.5) and `KeyutilsBackend` (priority 1.5) are also registered as standard `keyring.backends` entry points, so they participate correctly in keyring's own priority chain for external consumers — but credstore's own dispatch selects them directly, never by discovery.

### Credential Layout

On Windows and WSL every credential is one generic credential in Credential Manager:

```
TargetName = "{service}:{key}"
UserName   = key
```

Credential Manager identifies a generic credential by `TargetName` alone — the `UserName` field is metadata and is ignored by the API — so each key needs a distinct target. `{service}:{key}` is the composition used by `keyring_wincred` and `go-keyring`. Windows and WSL write exactly this one shape, with no secondary or overflow entries: a credential set from either side is the same entry the other side reads.

### Dual-Write Flow

```
┌──────────────────────────────────────────────────┐
│  CLI (__main__.py)                               │
│  Interactive: masked_input(), master password    │
│  Atomic dual-write: file → keyring/env           │
│  Rollback on live-mechanism failure              │
├──────────────────────────────────────────────────┤
│  Python API (__init__.py)                        │
│  Programmatic: no prompt, keyring/env only       │
├────────────────────┬─────────────────────────────┤
│  Live mechanism    │  Encrypted file             │
│  keyring or env    │  (the durable half)         │
│  ────────────────  │  ───────────────────────    │
│  Win CredMan       │  keyrings.cryptfile         │
│  WSL (PowerShell)  │  AES-encrypted INI          │
│  macOS Keychain    │  Survives OS pw changes     │
│  Linux keyutils    │                             │
│  env *             │                             │
└────────────────────┴─────────────────────────────┘

* env: used only where no keyring backend is usable.
```

### WSL Backend

On WSL, no Linux desktop keyring is available. `WslBackend` bridges to Windows Credential Manager by calling `powershell.exe` with embedded C# that P/Invokes `advapi32.dll` (`CredReadW`, `CredWriteW`, `CredDeleteW`). Because it targets CredMan directly, WSL and native Windows share the same credential store — `credstore set` on either side is visible on the other.

Every credential is one generic credential with `TargetName = {service}:{key}` and `UserName = key` — the same single target the Windows backend writes. Credential Manager keys a generic credential by TargetName alone, so each key gets its own entry; there is no main/overflow pair to resolve. Unlike platform auto-discovery, `WslBackend` is selected deterministically (no priority roulette).

### Keyutils Backend

On Linux (desktop and headless alike), `KeyutilsBackend` stores credentials in the Linux kernel's persistent keyring (`@p`). Calls `add_key` and `keyctl` syscalls directly through `ctypes` — zero Python dependencies beyond stdlib. Each credential is a `"user"` key with description `"credstore:<service>/<key>"`. Syscall numbers are hard-coded per architecture — `x86_64`, `i686`, `aarch64`, `armv7l`, `ppc64le`, `s390x`, `riscv64` — and taken from the kernel's own syscall tables; a machine outside that list is rejected rather than guessed at. If the kernel keyring is unavailable (e.g. keyctl blocked by seccomp on an HPC login node), credstore degrades to **env mode**: `set` dual-writes `file` + `env`, `get`/`inject`/the Python API read `env` with no master password, `get -p`/`set-password`/`status`/`remove` keep working, and the reason is visible in `credstore status`. A fully unsupported platform still raises rather than picking a wrong backend.

### Env Mode

`_envstore.py` gives `env` the keyring's role when a supported platform has no
usable keyring (Linux with keyctl blocked, a Windows host whose Credential
Manager is unreachable):

- `set` dual-writes `file` + `env`: encrypted file first, then env; a failed
  env write rolls the file entry back, exactly like a failed keyring write.
- `get`, `inject`, and `get_credential()`/`resolve_uri()` read `env` and never
  prompt. `get -p` still compares the env copy with the file and reports drift.
- `sync` restores the file into env when no keyring is available (and into
  the keyring otherwise); `sync KEY` restores just that credential.
- `update-file --env` syncs env back into the encrypted file: escaped
  (`CREDSTORE_KEY_*`) entries plus every key the file already knows, matched
  case-insensitively so the original spelling is kept. A bare-name variable
  the file does not know cannot be enumerated and is reported as skipped.
  `update-file KEY --env` updates just that entry.
- Windows persists to `HKCU\Environment`; Unix persists to
  `~/.credstore/env` (0600, sourced from `~/.bashrc`) and also reads it
  directly, so non-interactive processes work even when no profile is loaded.
- Reads prefer the live process environment, so a container runtime or CI can
  supply the value without `credstore set` at all.

Environment variables are plaintext. This is the deliberate trade-off of env
mode; the encrypted file stays the encrypted copy.

### macOS Backend

macOS uses `keyring.backends.macOS.Keyring` (the login keychain) in GUI sessions. For headless macOS (CI, servers) — where login-keychain interaction would fail with `errSecInteractionNotAllowed` — set `CREDSTORE_KEYCHAIN` to an isolated keychain path, or let credstore use `~/.credstore/credentials.keychain-db`; the file is created automatically via `security create-keychain` on first use.

### Credential Enumeration

`credstore` (the default, no-command view) reads keys from the OS credential store using platform-specific APIs:

| Platform | API |
|----------|-----|
| **Windows** | `win32cred.CredEnumerate` |
| **WSL** | `powershell.exe` + inline C# `CredEnumerateW` via `advapi32.dll` |
| **Other** | Unsupported — the listing uses `env` and the file's key names |

Enumeration retrieves key names only — secret values are never batch-loaded. On WSL the PowerShell bridge is told not to read the credential blobs at all unless values are actually wanted, so a listing never moves secrets out of Credential Manager. Sync comparison fetches one value at a time and immediately discards it. Only targets of the form `{service}:{key}` are listed; credentials written by other applications are never touched.

## Development

Requires [uv](https://docs.astral.sh/uv/).

```bash
uv sync --locked     # create .venv with runtime + dev dependencies
uv run pytest        # run the test suite
uv run ruff check    # lint
uv run ruff format   # format
uv run pyright       # type-check
```

CI runs the suite on Windows, macOS, and Linux (`.github/workflows/ci.yml`), plus lint and type-check jobs.

### Releasing

Bump `version` in `pyproject.toml`, commit, then push a tag with the same
version:

```bash
git tag -a v0.11.4 -m "credstore 0.11.4" && git push origin v0.11.4
```

`.github/workflows/publish.yml` fails unless the tag matches the package
version exactly, then uploads to PyPI via trusted publishing.

## License

MIT
