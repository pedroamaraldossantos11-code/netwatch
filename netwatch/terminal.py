"""Interface de terminal: banner, varredura única, monitor ao vivo e modo texto."""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path
from typing import Optional

from rich.align import Align
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.text import Text

from .config import Config, save_config
from .monitor import Monitor
from .keyboard import RawKeyboard
from .network import NetworkInfo
from .utils import is_admin
from .views import (
    HEADER_HEIGHT,
    HeaderState,
    Symbols,
    devices_table,
    details_panel,
    event_line,
    footer_text,
    header_panel,
    help_panel,
    history_devices_panel,
    history_events_panel,
    messages_panel,
    settings_panel,
)

LOOP_TICK = 0.2
FLASH_SECONDS = 3.0
_PAGE = 10


def make_console(use_unicode: bool) -> Console:
    """Cria o console Rich (``safe_box`` evita caracteres de moldura em modo ASCII)."""
    return Console(highlight=False, emoji=False, safe_box=not use_unicode)


# --------------------------------------------------------------------------
# Textos de inicialização
# --------------------------------------------------------------------------
def print_banner(console: Console, symbols: Symbols) -> None:
    """Moldura de abertura."""
    title = Text.assemble(("NETWATCH\n", "bold bright_cyan"), ("Local Network Monitor", "dim"))
    console.print(Panel(Align.center(title), box=symbols.frame, border_style="cyan", width=44))


def print_environment(console: Console, info: NetworkInfo, system: str, symbols: Symbols) -> None:
    """Resumo do ambiente detectado e aviso sobre privilégios."""
    rows = [
        ("Sistema", system),
        ("Interface", f"{info.interface} ({info.connection_type})"),
        ("IP local", info.ip),
        ("Máscara", info.netmask),
        ("Rede", info.cidr),
        ("Gateway", info.gateway or "N/A (sem gateway padrão)"),
        ("MAC local", info.mac or "N/A"),
    ]
    for label, value in rows:
        console.print(Text.assemble((f"{label + ':':<11}", "bold cyan"), value))
    if system == "Linux" and not is_admin():
        console.print()
        console.print(Text(f"{symbols.info} Algumas informações de rede podem exigir privilégios administrativos.",
                           style="yellow"))
        console.print(Text("  Sem root o NetWatch usa ICMP + tabela ARP. Para usar ARP direto (mais preciso, "
                           "encontra também hosts que bloqueiam ping), execute:", style="dim"))
        console.print(Text(f"    sudo {sys.executable} netwatch.py", style="bold"))
    console.print()


def print_scan_summary(console: Console, monitor: Monitor, symbols: Symbols) -> None:
    """``✓ Varredura concluída`` / ``✓ N dispositivos encontrados`` (ou o erro ocorrido)."""
    if monitor.error:
        console.print(Text(f"{symbols.fail} {monitor.error}", style="bold red"))
        return
    found = len(monitor.found_devices())
    console.print(Text(f"{symbols.ok} Varredura concluída", style="green"))
    console.print(Text(f"{symbols.ok} {_found_label(found)}", style="green"))


def _found_label(count: int) -> str:
    return f"{count} dispositivo encontrado" if count == 1 else f"{count} dispositivos encontrados"


# --------------------------------------------------------------------------
# Varredura única e modo texto
# --------------------------------------------------------------------------
def print_scan_result(console: Console, monitor: Monitor, symbols: Symbols) -> None:
    """Resultado do modo ``--scan``: rede, contagem e tabela de dispositivos."""
    info = monitor.info
    found = monitor.found_devices()
    if info is not None:
        console.print(Text.assemble(("Rede detectada: ", "bold"), info.cidr))
    console.print()
    console.print(Text(f"{_found_label(len(found)) }.", style="bold green"))
    console.print()
    if found:
        console.print(devices_table(found, None, console.width, 0, symbols, time.time()))
    report = monitor.last_report
    if report is not None:
        console.print(Text(f"Método: {report.method} | duração: {report.duration:.1f}s", style="dim"))
    for note in monitor.notes:
        console.print(Text(f"{symbols.info} {note}", style="yellow"))


def run_plain_monitor(console: Console, monitor: Monitor, symbols: Symbols) -> None:
    """Monitoramento contínuo sem terminal interativo (saída redirecionada, cron, systemd...).

    Imprime a tabela uma vez e depois apenas os eventos, uma linha cada.
    Termina com Ctrl+C.
    """
    console.print(devices_table(monitor.found_devices(), None, console.width, 0, symbols, time.time()))
    console.print(Text("Monitorando... (Ctrl+C para sair)", style="dim"))
    shown_error: Optional[str] = None
    while True:
        time.sleep(monitor.config.scan_interval)
        report = monitor.scan_once()
        if monitor.error and monitor.error != shown_error:
            console.print(Text(f"{symbols.fail} {monitor.error}", style="bold red"))
        shown_error = monitor.error
        for event in report.events if report else []:
            console.print(event_line(event))


# --------------------------------------------------------------------------
# Aplicativo interativo
# --------------------------------------------------------------------------
class TerminalApp:
    """Monitor ao vivo com atalhos de teclado (R, D, L, S, H, Q)."""

    def __init__(self, monitor: Monitor, config: Config, config_path: Path, console: Console,
                 symbols: Symbols, system: str) -> None:
        self.monitor = monitor
        self.config = config
        self.config_path = config_path
        self.console = console
        self.symbols = symbols
        self.system = system
        self.view = "main"
        self._selected: Optional[str] = None
        self._quit = False
        self._thread: Optional[threading.Thread] = None
        self._next_scan = time.monotonic() + config.scan_interval
        self._flash: Optional[str] = None
        self._flash_until = 0.0
        self._settings_message: Optional[str] = None

    # ------------------------------------------------------------------ laço
    def run(self) -> None:
        """Executa a interface até o usuário sair (Q) ou pressionar Ctrl+C."""
        try:
            with RawKeyboard() as keyboard, Live(self._render(), console=self.console, screen=True,
                                                 auto_refresh=False) as live:
                while not self._quit:
                    key = keyboard.read_key(LOOP_TICK)
                    if key is not None:
                        self._handle_key(key)
                    self._schedule_scan()
                    live.update(self._render(), refresh=True)
        finally:
            self._wait_for_scan()

    def _wait_for_scan(self) -> None:
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=5)

    # -------------------------------------------------------------- varredura
    def _scan_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _start_scan(self) -> bool:
        if self._scan_running():
            return False
        self._thread = threading.Thread(target=self._scan_worker, name="scan", daemon=True)
        self._thread.start()
        return True

    def _scan_worker(self) -> None:
        try:
            self.monitor.scan_once()
        finally:
            self._next_scan = time.monotonic() + self.config.scan_interval

    def _schedule_scan(self) -> None:
        if not self._scan_running() and time.monotonic() >= self._next_scan:
            self._start_scan()

    def _flash_message(self, message: str) -> None:
        self._flash, self._flash_until = message, time.monotonic() + FLASH_SECONDS

    # ----------------------------------------------------------------- teclas
    def _handle_key(self, key: str) -> None:
        key = key.lower() if len(key) == 1 else key
        if key == "q":
            self._quit = True
        elif self.view == "settings":
            self._handle_settings_key(key)
        elif key in ("esc", "b") or (key == "enter" and self.view != "main"):
            self.view = "main"
        elif key in ("h", "?"):
            self._toggle_view("help")
        elif key == "d" or (key == "enter" and self.view == "main"):
            self._toggle_view("details")
        elif key == "l":
            self._toggle_view("history")
        elif key == "s":
            self._settings_message = None
            self._toggle_view("settings")
        elif key == "r":
            self._flash_message("Atualizando..." if self._start_scan() else "Varredura já em andamento.")
        else:
            self._handle_navigation(key)

    def _toggle_view(self, name: str) -> None:
        self.view = "main" if self.view == name else name

    def _handle_navigation(self, key: str) -> None:
        devices = self.monitor.devices()
        if not devices:
            return
        keys = [d.key for d in devices]
        current = keys.index(self._selected) if self._selected in keys else 0
        steps = {"up": -1, "k": -1, "down": 1, "j": 1, "pgup": -_PAGE, "pgdn": _PAGE}
        if key in steps:
            current += steps[key]
        elif key == "home":
            current = 0
        elif key == "end":
            current = len(keys) - 1
        else:
            return
        self._selected = keys[max(0, min(len(keys) - 1, current))]

    def _handle_settings_key(self, key: str) -> None:
        config = self.config
        if key in ("esc", "enter", "b", "s"):
            self.view = "main"
        elif key in ("+", "="):
            config.scan_interval = min(3600.0, config.scan_interval + 1)
        elif key in ("-", "_"):
            config.scan_interval = max(1.0, config.scan_interval - 1)
        elif key == "]":
            config.timeout = min(10.0, round(config.timeout + 0.5, 1))
        elif key == "[":
            config.timeout = max(0.2, round(config.timeout - 0.5, 1))
        elif key == "1":
            config.hostname_resolution = not config.hostname_resolution
        elif key == "2":
            config.oui_enabled = not config.oui_enabled
        elif key == "3":
            config.history_enabled = not config.history_enabled
        elif key == "w":
            self._save_settings()

    def _save_settings(self) -> None:
        try:
            save_config(self.config, self.config_path)
        except OSError as exc:
            self._settings_message = f"Não foi possível salvar {self.config_path.name}: {exc}"
        else:
            self._settings_message = f"Configurações salvas em {self.config_path}."

    # ------------------------------------------------------------ renderização
    def _header_state(self) -> HeaderState:
        report = self.monitor.last_report
        scanning = self._scan_running()
        return HeaderState(
            system=self.system, info=self.monitor.info, counts=self.monitor.counts(),
            new_count=self.monitor.new_count, scanning=scanning,
            spinner_frame=int(time.monotonic() * 10),
            next_scan_in=None if scanning else self._next_scan - time.monotonic(),
            method=report.method if report else "", privileged=self.monitor.scanner.privileged)

    def _render(self) -> Layout:
        width, height = self.console.size
        devices = self.monitor.devices()
        now = time.time()
        if self._flash and time.monotonic() > self._flash_until:
            self._flash = None
        selected = self._selected if any(d.key == self._selected for d in devices) else (
            devices[0].key if devices else None)
        compact_bottom = self.view in ("details", "help", "settings")
        events_height = 3 if compact_bottom else (7 if height >= 30 else 5)
        body_height = max(3, height - HEADER_HEIGHT - events_height - 1)

        root = Layout()
        root.split_column(
            Layout(header_panel(self._header_state(), self.symbols, width), size=HEADER_HEIGHT),
            Layout(name="body"),
            Layout(self._render_bottom(events_height - 2), size=events_height),
            Layout(footer_text(self.view, self.monitor.last_scan_at, self._flash, self.symbols, width), size=1),
        )
        root["body"].update(self._render_body(devices, selected, width, body_height, now))
        return root

    def _render_bottom(self, lines: int):
        if self.view == "history":
            return history_events_panel(self.monitor.history_events(lines), self.config.history_enabled,
                                        self.symbols, lines)
        return messages_panel(self.monitor.session_events(lines), self.monitor.error, self.monitor.notes,
                              self.symbols, lines)

    def _render_body(self, devices: list, selected: Optional[str], width: int, height: int, now: float):
        symbols = self.symbols
        if self.view == "help":
            return help_panel(symbols)
        if self.view == "settings":
            return settings_panel(self.config, symbols, self._settings_message)
        if self.view == "details":
            device = next((d for d in devices if d.key == selected), None)
            if device is None:
                return Panel(Text("Nenhum dispositivo selecionado.", style="dim"), box=symbols.frame)
            return details_panel(device, self.monitor.info, symbols, now, width)
        if self.view == "history":
            return history_devices_panel(devices, selected, width, max(1, height - 4), symbols)
        return devices_table(devices, selected, width, max(1, height - 4), symbols, now)
