"""Linha de comando do NetWatch: argumentos, modos de execução e códigos de saída."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Optional, Sequence

from . import APP_NAME, __version__
from .config import Config, load_config
from .exporter import ExportError, export_devices
from .network import NetworkError
from .utils import current_os, resolve_app_dir, setup_logging, supports_unicode

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_INTERRUPTED = 130


def _bounded_float(low: float, high: float):
    """Tipo do argparse: número entre ``low`` e ``high``."""
    def convert(text: str) -> float:
        try:
            value = float(text)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"'{text}' não é um número") from exc
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"deve estar entre {low:g} e {high:g}")
        return value
    return convert


def build_parser() -> argparse.ArgumentParser:
    """Cria o parser de argumentos."""
    parser = argparse.ArgumentParser(
        prog="netwatch.py",
        description="NetWatch - monitor de dispositivos da rede local (somente descoberta de hosts).",
        epilog="Exemplos:  python netwatch.py | python netwatch.py --scan | "
               "python netwatch.py --interface wlan0 --interval 10 | python netwatch.py --export devices.csv")
    parser.add_argument("--scan", action="store_true", help="faz uma única varredura e encerra")
    parser.add_argument("-i", "--interface", metavar="NOME", help="interface de rede (padrão: detectada automaticamente)")
    parser.add_argument("--interval", type=_bounded_float(1, 3600), metavar="SEGUNDOS",
                        help="intervalo entre varreduras no monitoramento contínuo")
    parser.add_argument("--timeout", type=_bounded_float(0.2, 10), metavar="SEGUNDOS",
                        help="tempo máximo de espera por host")
    parser.add_argument("--export", metavar="ARQUIVO",
                        help="faz uma varredura e exporta os dispositivos (.json ou .csv)")
    parser.add_argument("--no-history", action="store_true", help="não lê nem grava o histórico local")
    parser.add_argument("--no-hostnames", action="store_true", help="não tenta descobrir nomes dos dispositivos")
    parser.add_argument("--no-oui", action="store_true", help="não identifica o fabricante pelo MAC")
    parser.add_argument("--ascii", action="store_true", help="usa somente caracteres ASCII (sem Unicode)")
    parser.add_argument("--data-dir", metavar="PASTA",
                        help="pasta de config.json, banco de dados e logs (padrão: pasta do projeto)")
    parser.add_argument("-v", "--verbose", action="store_true", help="registra mensagens de depuração no log")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    return parser


def apply_overrides(config: Config, args: argparse.Namespace) -> None:
    """Aplica as opções da linha de comando sobre o ``config.json`` (só nesta execução)."""
    if args.interval is not None:
        config.scan_interval = args.interval
    if args.timeout is not None:
        config.timeout = args.timeout
    if args.no_history:
        config.history_enabled = False
    if args.no_hostnames:
        config.hostname_resolution = False
    if args.no_oui:
        config.oui_enabled = False
    if args.ascii:
        config.unicode = False


def _use_unicode(config: Config) -> bool:
    return supports_unicode() if config.unicode == "auto" else bool(config.unicode)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Ponto de entrada. Retorna o código de saída do processo."""
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # terminal sem UTF-8: troca caracteres em vez de falhar
            stream.reconfigure(errors="replace")
    try:
        from . import terminal, views
        from .views import plain
        from .monitor import Monitor
    except ImportError as exc:
        print(f"Erro: biblioteca ausente ({exc.name or exc}). Instale as dependências com:\n"
              "    pip install -r requirements.txt\n"
              "(dentro do ambiente virtual: source .venv/bin/activate)", file=sys.stderr)
        return EXIT_ERROR

    try:
        app_dir = resolve_app_dir(args.data_dir)
    except OSError as exc:
        print(f"Erro: não foi possível usar a pasta de dados ({exc}). Use --data-dir para escolher outra.",
              file=sys.stderr)
        return EXIT_ERROR

    config_path = app_dir / "config.json"
    config, config_warnings = load_config(config_path)
    apply_overrides(config, args)
    logger, log_warning = setup_logging(app_dir / "logs", args.verbose)
    system = current_os()
    logger.info("NetWatch %s iniciado (sistema: %s)", __version__, system)

    symbols = views.make_symbols(_use_unicode(config))
    console = terminal.make_console(_use_unicode(config))
    for warning in [*config_warnings, *([log_warning] if log_warning else [])]:
        console.print(plain(f"Aviso: {warning}", "yellow"))

    monitor = Monitor(config, logger, app_dir / "netwatch.db", args.interface)
    try:
        return _run(args, monitor, config, config_path, console, symbols, system, terminal)
    except KeyboardInterrupt:
        console.print("\nEncerrado pelo usuário (Ctrl+C).")
        logger.info("Encerrado pelo usuário")
        return EXIT_INTERRUPTED
    except Exception as exc:  # noqa: BLE001 - última barreira: sempre explicar o erro
        logger.exception("Erro fatal")
        console.print(plain(f"Erro inesperado: {exc}. Detalhes em {app_dir / 'logs' / 'netwatch.log'}",
                                     "bold red"))
        return EXIT_ERROR
    finally:
        monitor.close()
        logger.info("NetWatch encerrado")


def _run(args: argparse.Namespace, monitor, config: Config, config_path: Path, console, symbols, system: str,
         terminal) -> int:
    from .views import plain

    try:
        info = monitor.connect()
    except NetworkError as exc:
        console.print(plain(f"Erro: {exc}", "bold red"))
        return EXIT_ERROR

    terminal.print_banner(console, symbols)
    terminal.print_environment(console, info, system, symbols)
    console.print("Iniciando descoberta...")
    with console.status("Descobrindo dispositivos da rede..."):
        monitor.scan_once()
    terminal.print_scan_summary(console, monitor, symbols)

    one_shot = args.scan or args.export
    if one_shot:
        if monitor.error:
            return EXIT_ERROR
        console.print()
        terminal.print_scan_result(console, monitor, symbols)
        return _export(args, monitor, console) if args.export else EXIT_OK

    if sys.stdin.isatty() and sys.stdout.isatty():
        time.sleep(0.8)
        terminal.TerminalApp(monitor, config, config_path, console, symbols, system).run()
        return EXIT_OK
    terminal.run_plain_monitor(console, monitor, symbols)
    return EXIT_OK


def _export(args: argparse.Namespace, monitor, console) -> int:
    """Grava os dispositivos encontrados em JSON/CSV conforme a extensão do arquivo."""
    from .views import plain

    path = Path(args.export).expanduser()
    try:
        export_devices(monitor.found_devices(), path, network=monitor.info.cidr if monitor.info else None)
    except ExportError as exc:
        console.print(plain(f"Erro: {exc}", "bold red"))
        return EXIT_ERROR
    console.print(plain(f"Exportado para {path}", "green"))
    return EXIT_OK
