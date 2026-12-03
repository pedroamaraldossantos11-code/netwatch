"""Leitura de teclas sem esperar Enter (POSIX com termios, Windows com msvcrt)."""

from __future__ import annotations

import os
import re
import sys
import time
from typing import Optional

_TOKEN = re.compile(r"\x1b\[[0-9;]*[A-Za-z~]|\x1bO[A-Za-z]|\x1b|.", re.S)
_SEQUENCES = {
    "\x1b[A": "up", "\x1bOA": "up",
    "\x1b[B": "down", "\x1bOB": "down",
    "\x1b[5~": "pgup", "\x1b[6~": "pgdn",
    "\x1b[H": "home", "\x1b[1~": "home", "\x1bOH": "home",
    "\x1b[F": "end", "\x1b[4~": "end", "\x1bOF": "end",
    "\x1b": "esc",
    "\r": "enter", "\n": "enter",
    "\x7f": "backspace", "\x08": "backspace",
}
_WINDOWS_SPECIAL = {"H": "up", "P": "down", "I": "pgup", "Q": "pgdn", "G": "home", "O": "end"}


def decode_keys(data: bytes) -> list[str]:
    """Converte bytes lidos do terminal em nomes de teclas.

    Teclas comuns viram o próprio caractere; as especiais viram ``up``,
    ``down``, ``pgup``, ``pgdn``, ``home``, ``end``, ``esc``, ``enter`` e
    ``backspace``. Sequências de escape desconhecidas são ignoradas.
    """
    keys: list[str] = []
    for token in _TOKEN.findall(data.decode("utf-8", errors="replace")):
        if token in _SEQUENCES:
            keys.append(_SEQUENCES[token])
        elif token.startswith("\x1b"):
            continue
        elif token.isprintable():
            keys.append(token)
    return keys


class RawKeyboard:
    """Contexto que coloca o terminal em modo "tecla a tecla" e o restaura ao sair.

    O Ctrl+C continua funcionando (gera ``KeyboardInterrupt``).
    """

    def __init__(self) -> None:
        self._windows = os.name == "nt"
        self._pending: list[str] = []
        self._fd = -1
        self._saved: Optional[list] = None

    def __enter__(self) -> "RawKeyboard":
        if not self._windows:
            import termios
            import tty

            self._fd = sys.stdin.fileno()
            self._saved = termios.tcgetattr(self._fd)
            tty.setcbreak(self._fd)
        return self

    def __exit__(self, *_exc: object) -> None:
        if not self._windows and self._saved is not None:
            import termios

            termios.tcsetattr(self._fd, termios.TCSADRAIN, self._saved)
            self._saved = None

    def read_key(self, timeout: float) -> Optional[str]:
        """Espera até ``timeout`` segundos por uma tecla; ``None`` se nada foi digitado."""
        if self._pending:
            return self._pending.pop(0)
        keys = self._read_windows(timeout) if self._windows else self._read_posix(timeout)
        if not keys:
            return None
        self._pending.extend(keys[1:])
        return keys[0]

    def _read_posix(self, timeout: float) -> list[str]:
        import select

        ready, _, _ = select.select([self._fd], [], [], timeout)
        if not ready:
            return []
        data = os.read(self._fd, 64)
        if not data:  # entrada fechada (EOF): trata como "sair"
            return ["q"]
        return decode_keys(data)

    def _read_windows(self, timeout: float) -> list[str]:
        import msvcrt  # type: ignore[import-not-found]

        deadline = time.monotonic() + timeout
        while not msvcrt.kbhit():  # type: ignore[attr-defined]
            if time.monotonic() >= deadline:
                return []
            time.sleep(0.02)
        char = msvcrt.getwch()  # type: ignore[attr-defined]
        if char in ("\x00", "\xe0"):
            special = _WINDOWS_SPECIAL.get(msvcrt.getwch())  # type: ignore[attr-defined]
            return [special] if special else []
        if char == "\x03":
            raise KeyboardInterrupt
        return decode_keys(char.encode("utf-8"))
