"""Terminal I/O helpers — platform-agnostic masked input.

Extracted from the CLI module so the command implementations in
``__main__.py`` don't carry the bulk of raw terminal handling.
"""

from __future__ import annotations

import sys


def masked_input(prompt: str = "") -> str:
    """Read a line from stdin, echoing ``*`` for each character.

    Supports paste and backspace.  The actual characters are never
    displayed — only ``*`` placeholders.  Works on Windows (msvcrt)
    and Unix (termios).

    Ctrl+C raises KeyboardInterrupt as usual.
    """
    sys.stdout.write(prompt)
    sys.stdout.flush()

    if sys.platform == "win32":
        return _masked_input_windows()
    else:
        return _masked_input_unix()


def _masked_input_windows() -> str:
    import msvcrt

    chars: list[str] = []
    while True:
        ch = msvcrt.getwch()
        if ch in ("\r", "\n"):
            sys.stdout.write("\n")
            sys.stdout.flush()
            break
        if ch == "\x03":  # Ctrl+C
            sys.stdout.write("\n")
            sys.stdout.flush()
            raise KeyboardInterrupt()
        if ch in ("\x08", "\x7f"):  # Backspace / DEL
            if chars:
                chars.pop()
                sys.stdout.write("\b \b")
                sys.stdout.flush()
        elif ch in ("\x00", "\xe0"):
            # The Windows console's extended-key prefix — arrows, Home/End and
            # the F-keys all arrive as one of these followed by a scan code in
            # a SECOND getwch().  ``\xe0`` is 224, so the printable test below
            # took it AND its scan code (e.g. 'K') straight into the secret;
            # only ``\x00`` was low enough to be dropped, and its scan code
            # still leaked.  Consume the pair, keep neither.
            msvcrt.getwch()
        elif ch == "\x1b":  # a stray Escape key
            # Read the rest of the sequence (if any) and ignore it
            while msvcrt.kbhit():
                msvcrt.getwch()
        elif ord(ch) >= 32:  # Printable characters only
            chars.append(ch)
            sys.stdout.write("*")
            sys.stdout.flush()
    return "".join(chars)


def _masked_input_unix() -> str:  # pyright: ignore[reportUnreachable]
    import termios  # type: ignore[import-not-found]
    import tty  # type: ignore[import-not-found]

    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)  # type: ignore[attr-defined]
    chars: list[str] = []
    try:
        tty.setraw(fd)  # type: ignore[attr-defined]
        while True:
            ch = sys.stdin.read(1)
            if ch == "":
                # EOF (Ctrl-D on a raw terminal).  Reading returned an empty
                # string, which ``ord()`` below cannot handle — the prompt
                # crashed instead of ending the input.
                sys.stdout.write("\r\n")
                sys.stdout.flush()
                break
            if ch in ("\r", "\n"):
                sys.stdout.write("\r\n")
                sys.stdout.flush()
                break
            if ch == "\x03":
                sys.stdout.write("\r\n")
                sys.stdout.flush()
                raise KeyboardInterrupt()
            if ch in ("\x08", "\x7f"):
                if chars:
                    chars.pop()
                    sys.stdout.write("\b \b")
                    sys.stdout.flush()
            elif ord(ch) >= 32:
                chars.append(ch)
                sys.stdout.write("*")
                sys.stdout.flush()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)  # type: ignore[attr-defined]
    return "".join(chars)
