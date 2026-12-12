"""Decode Windows Credential Manager credential blobs.

credstore writes a secret as UTF-16-LE bytes.  Foreign writers (a native tool
that produced the entry before credstore did, or a keyring backend other than
credstore's) may have stored UTF-8 instead, so the decode chain is: UTF-16-LE
first — the format credstore itself writes — then UTF-8.

Keeping the chain in one place matters: Windows enumeration, the WSL bridge,
and the native Windows backend each read credential blobs, and a divergence
between them would make the same credential readable through one path and not
another.
"""

from __future__ import annotations

#: Encodings tried, in order.  UTF-16-LE first: it is what credstore writes.
_BLOB_ENCODINGS = ("utf-16-le", "utf-8")


def decode_credential_blob(blob: bytes) -> str | None:
    """Decode *blob* as text, or return None when neither encoding fits.

    None means the blob is not text (or is corrupted); callers skip such an
    entry rather than moving opaque bytes into the encrypted file.
    """
    for encoding in _BLOB_ENCODINGS:
        try:
            return blob.decode(encoding)
        except UnicodeDecodeError:
            continue
    return None
