"""Funções utilitárias: MAC, tempo, privilégios, diretórios e logging."""

from __future__ import annotations

import logging
import os
import platform
import re
import subprocess
import sys
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional, Sequence

_HEX_PAIR = re.compile(r"^[0-9A-Fa-f]{1,2}$")
_HEX_QUAD = re.compile(r"^[0-9A-Fa-f]{4}$")
_HEX_12 = re.compile(r"^[0-9A-Fa-f]{12}$")
_INVALID_MACS = {"000000000000", "FFFFFFFFFFFF"}


# --------------------------------------------------------------------------
# MAC
# --------------------------------------------------------------------------
def normalize_mac(raw: Optional[str]) -> Optional[str]:
    """Converte um MAC em vários formatos para ``AA:BB:CC:DD:EE:FF``.

    Aceita separadores ``:`` ou ``-`` (inclusive sem zeros à esquerda, como no
    macOS), o formato ``aabb.ccdd.eeff`` e ``aabbccddeeff``. Retorna ``None``
    para valores inválidos, nulos (00:..:00) ou de broadcast (FF:..:FF).
    """
    if not raw:
        return None
    text = raw.strip()
    if ":" in text or "-" in text:
        parts = re.split(r"[:-]", text)
        if len(parts) != 6 or not all(_HEX_PAIR.match(p) for p in parts):
            return None
        digits = "".join(p.zfill(2) for p in parts)
    elif "." in text:
        groups = text.split(".")
        if len(groups) != 3 or not all(_HEX_QUAD.match(g) for g in groups):
            return None
        digits = "".join(groups)
    elif _HEX_12.match(text):
        digits = text
    else:
        return None
    digits = digits.upper()
    if digits in _INVALID_MACS:
        return None
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def is_locally_administered(mac: Optional[str]) -> bool:
    """Indica MAC "privado/aleatório" (bit de administração local ligado)."""
    normalized = normalize_mac(mac)
    return bool(normalized) and bool(int(normalized[:2], 16) & 0x02)


def mask_mac(mac: Optional[str]) -> str:
    """Oculta os 3 últimos bytes do MAC (usado em logs)."""
    normalized = normalize_mac(mac)
    if not normalized:
        return "N/A"
    return normalized[:8] + ":**:**:**"


# --------------------------------------------------------------------------
# Tempo
# --------------------------------------------------------------------------
def format_clock(timestamp: Optional[float]) -> str:
    """Formata um timestamp como ``HH:MM:SS`` no horário local."""
    if timestamp is None:
        return "N/A"
    return time.strftime("%H:%M:%S", time.localtime(timestamp))


def format_datetime(timestamp: Optional[float]) -> str:
    """Formata um timestamp como ``AAAA-MM-DD HH:MM:SS`` no horário local."""
    if timestamp is None:
        return "N/A"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))


def format_ago(seconds: float) -> str:
    """Descreve um intervalo de forma curta, ex.: ``há 3min``."""
    seconds = max(0, int(seconds))
    if seconds < 5:
        return "agora"
    if seconds < 60:
        return f"há {seconds}s"
    if seconds < 3600:
        return f"há {seconds // 60}min"
    if seconds < 86400:
        return f"há {seconds // 3600}h"
    return f"há {seconds // 86400}d"


# --------------------------------------------------------------------------
# Sistema e privilégios
# --------------------------------------------------------------------------
def current_os() -> str:
    """Retorna ``Linux``, ``Darwin``, ``Windows`` ou o nome informado pelo SO."""
    return platform.system()


def is_admin() -> bool:
    """True quando o processo roda como root (POSIX) ou administrador (Windows)."""
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return False


def run_command(cmd: Sequence[str], timeout: float = 3.0) -> Optional[subprocess.CompletedProcess]:
    """Executa um comando do sistema sem shell; ``None`` se não puder rodar."""
    env = dict(os.environ, LC_ALL="C", LANG="C")
    try:
        return subprocess.run(
            list(cmd), capture_output=True, text=True, errors="replace",
            timeout=timeout, check=False, env=env,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def supports_unicode(stream: Optional[object] = None) -> bool:
    """Estima se o terminal exibe Unicode corretamente."""
    target = stream if stream is not None else sys.stdout
    encoding = (getattr(target, "encoding", None) or "").lower()
    if "utf" not in encoding:
        return False
    return os.environ.get("TERM") != "linux"  # console de texto do kernel


# --------------------------------------------------------------------------
# Diretórios e arquivos
# --------------------------------------------------------------------------
def project_root() -> Path:
    """Diretório que contém ``netwatch.py`` (raiz do projeto)."""
    return Path(__file__).resolve().parent.parent


def _user_data_dir() -> Path:
    system = current_os()
    if system == "Windows":
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / "netwatch"
    if system == "Darwin":
        return Path.home() / "Library" / "Application Support" / "netwatch"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "netwatch"


def resolve_app_dir(override: Optional[str] = None) -> Path:
    """Escolhe onde ficam config, banco de dados e logs.

    Ordem: argumento ``--data-dir``, variável ``NETWATCH_HOME``, raiz do
    projeto (se gravável) e, por fim, o diretório de dados do usuário.
    """
    chosen = override or os.environ.get("NETWATCH_HOME")
    if chosen:
        path = Path(chosen).expanduser()
    else:
        root = project_root()
        path = root if os.access(root, os.W_OK) else _user_data_dir()
    path.mkdir(parents=True, exist_ok=True)
    return path


def ensure_owner(path: Path) -> None:
    """Sob ``sudo``, devolve a posse do arquivo ao usuário que invocou o sudo.

    Evita que logs/banco/config criados como root bloqueiem execuções futuras
    sem privilégios.
    """
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if not uid or not gid:
        return
    try:
        os.chown(path, int(uid), int(gid))
    except (OSError, ValueError):
        pass


# --------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------
def setup_logging(log_dir: Path, verbose: bool = False) -> tuple[logging.Logger, Optional[str]]:
    """Configura o log em ``<log_dir>/netwatch.log`` (rotativo).

    Retorna o logger e, se o arquivo não puder ser criado, uma mensagem de
    aviso (o programa continua funcionando sem log em disco).
    """
    logger = logging.getLogger("netwatch")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.propagate = False
    for old in list(logger.handlers):
        logger.removeHandler(old)
        old.close()

    warning: Optional[str] = None
    handler: logging.Handler
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        ensure_owner(log_dir)
        log_file = log_dir / "netwatch.log"
        handler = RotatingFileHandler(log_file, maxBytes=512 * 1024, backupCount=3, encoding="utf-8")
        ensure_owner(log_file)
    except OSError as exc:
        handler = logging.NullHandler()
        warning = f"Não foi possível criar o arquivo de log ({exc}). Logs desativados."
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
    logger.addHandler(handler)
    return logger, warning
