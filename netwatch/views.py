"""Telas do terminal (Rich): cabeçalho, tabela, eventos, detalhes, histórico, ajuda e configurações.

Todo texto vindo da rede (hostnames, mensagens de erro) é envolvido em
``Text`` para que colchetes não sejam interpretados como markup do Rich.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence

from rich import box
from rich.align import Align
from rich.console import Group, RenderableType
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from .config import Config
from .devices import Device, DeviceEvent, EventKind, Status
from .network import NetworkInfo
from .utils import format_ago, format_clock, format_datetime

HEADER_HEIGHT = 10

STATUS_STYLES = {
    Status.ONLINE: ("green", "ONLINE", "ON"),
    Status.UNKNOWN: ("yellow", "DESCONHECIDO", "??"),
    Status.OFFLINE: ("red", "OFFLINE", "OFF"),
}
METHOD_LABELS = {
    "arp": "ARP (resposta direta)",
    "icmp": "ICMP (ping)",
    "vizinho": "tabela de vizinhos (ativo)",
    "cache": "tabela ARP (entrada antiga)",
    "local": "este computador",
}


@dataclass(frozen=True)
class Symbols:
    """Conjunto de símbolos e estilos de caixa (Unicode ou ASCII puro)."""

    dot: str
    ok: str
    fail: str
    info: str
    pointer: str
    separator: str
    arrows: str
    rule: str
    spinner: tuple[str, ...]
    frame: box.Box
    outer: box.Box
    table: box.Box


_ASCII_TABLE = box.Box("    \n    \n -- \n    \n    \n    \n    \n    \n")

UNICODE_SYMBOLS = Symbols("●", "✓", "✗", "•", "▶", "·", "↑/↓", "─",
                          tuple("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"), box.ROUNDED, box.DOUBLE, box.SIMPLE_HEAD)
ASCII_SYMBOLS = Symbols("*", "OK", "X", "i", ">", "-", "Up/Down", "-",
                        ("|", "/", "-", "\\"), box.ASCII, box.ASCII, _ASCII_TABLE)


def make_symbols(use_unicode: bool) -> Symbols:
    """Escolhe o conjunto de símbolos conforme o suporte do terminal."""
    return UNICODE_SYMBOLS if use_unicode else ASCII_SYMBOLS


@dataclass
class HeaderState:
    """Dados exibidos no cabeçalho."""

    system: str
    info: Optional[NetworkInfo]
    counts: dict[str, int]
    new_count: int
    scanning: bool
    spinner_frame: int
    next_scan_in: Optional[float]
    method: str
    privileged: bool


def plain(value: object, style: str = "") -> Text:
    """Texto sem interpretação de markup."""
    return Text(str(value), style=style)


# --------------------------------------------------------------------------
# Formatação
# --------------------------------------------------------------------------
def display_name(device: Device) -> str:
    """Nome do dispositivo ou ``desconhecido`` (nunca inventado)."""
    return device.hostname or "desconhecido"


def display_vendor(device: Device) -> str:
    """Fabricante, ``MAC privado`` (endereço aleatório) ou ``desconhecido``."""
    if device.manufacturer:
        return device.manufacturer
    if device.mac is None:
        return "N/A"
    return "MAC privado" if device.mac_randomized else "desconhecido"


def format_latency(latency_ms: Optional[float]) -> str:
    """Latência legível ou ``N/A``."""
    if latency_ms is None:
        return "N/A"
    return f"{latency_ms:.1f} ms" if latency_ms < 10 else f"{latency_ms:.0f} ms"


def format_seen(device: Device, now: float) -> str:
    """Há quanto tempo o dispositivo foi detectado pela última vez."""
    return format_ago(now - device.last_seen)


def status_text(status: Status, symbols: Symbols, compact: bool = False) -> Text:
    """Indicador colorido de estado (ponto + rótulo)."""
    color, label, short = STATUS_STYLES[status]
    return Text.assemble((symbols.dot, color), " ", (short if compact else label, f"bold {color}"))


def columns_for_width(width: int) -> tuple[list[str], bool]:
    """Colunas da tabela que cabem na largura do terminal e se o status é compacto."""
    columns = ["sel", "status", "ip", "mac", "name", "vendor"]
    if width >= 95:
        columns.append("ping")
    if width >= 115:
        columns.append("seen")
    if width >= 140:
        columns.insert(columns.index("ping"), "via")
    return columns, width < 95


def visible_window(total: int, selected: int, capacity: int) -> tuple[int, int]:
    """Intervalo ``[início, fim)`` de linhas visíveis mantendo a seleção na tela."""
    if capacity <= 0 or total <= capacity:
        return 0, total
    start = min(max(0, selected - capacity // 2), total - capacity)
    return start, start + capacity


def _selected_index(devices: Sequence[Device], selected_key: Optional[str]) -> int:
    for index, device in enumerate(devices):
        if device.key == selected_key:
            return index
    return 0


def _role_tag(device: Device) -> str:
    if device.is_self:
        return " (este PC)"
    if device.is_gateway:
        return " (gateway)"
    return ""


# --------------------------------------------------------------------------
# Cabeçalho, rodapé e eventos
# --------------------------------------------------------------------------
def header_panel(state: HeaderState, symbols: Symbols, width: int) -> Panel:
    """Painel superior: título, dados da rede e contadores."""
    info = state.info
    grid = Table.grid(padding=(0, 2))
    for _ in range(2):
        grid.add_column(style="bold cyan", no_wrap=True)
        grid.add_column(no_wrap=True, overflow="ellipsis")
    privilege = "root" if state.privileged else "sem root"
    method = f"{state.method} [{privilege}]" if state.method else f"aguardando [{privilege}]"
    rows = [
        ("Interface", f"{info.interface} ({info.connection_type})" if info else "detectando...",
         "IP local", info.ip if info else "N/A"),
        ("Rede", info.cidr if info else "N/A", "Máscara", info.netmask if info else "N/A"),
        ("Gateway", (info.gateway or "N/A") if info else "N/A", "MAC local", (info.mac or "N/A") if info else "N/A"),
        ("Sistema", state.system, "Método", method),
    ]
    for label_a, value_a, label_b, value_b in rows:
        grid.add_row(plain(label_a + ":"), plain(value_a), plain(label_b + ":"), plain(value_b))

    counts = state.counts
    wide = width >= 135
    summary = Text.assemble(
        (f"{'Dispositivos online' if wide else 'Online'}: {counts.get('online', 0)}", "bold green"), "   ",
        (f"{'Novos dispositivos' if wide else 'Novos'}: {state.new_count}", "bold cyan"), "   ",
        (f"{'Dispositivos ausentes' if wide else 'Ausentes'}: {counts.get('offline', 0)}", "bold red"),
    )
    if counts.get("unknown", 0):
        summary.append(f"   Desconhecidos: {counts['unknown']}", style="yellow")
    if state.scanning:
        activity = Text(f"{symbols.spinner[state.spinner_frame % len(symbols.spinner)]} Varrendo a rede...",
                        style="bold yellow")
    elif state.next_scan_in is not None:
        activity = Text(f"{symbols.dot} Próxima varredura em {max(0, int(state.next_scan_in + 0.99))}s",
                        style="green")
    else:
        activity = Text("")
    footer = Table.grid(expand=True)
    footer.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
    footer.add_column(justify="right", no_wrap=True)
    footer.add_row(summary, activity)

    body = Group(
        Align.center(Text("NETWATCH PYTHON", style="bold bright_cyan")),
        Align.center(Text("Monitor de Rede Local", style="dim")),
        Rule(characters=symbols.rule, style="cyan"),
        grid,
        footer,
    )
    return Panel(body, box=symbols.outer, border_style="cyan", padding=(0, 1))


def event_line(event: DeviceEvent) -> Text:
    """Linha de evento: ``[+] 15:32:18 Novo dispositivo detectado: 192.168.1.35 ...``."""
    if event.kind is EventKind.NEW:
        mark, color, label = "[+]", "green", "Novo dispositivo detectado:"
    elif event.kind is EventKind.LOST:
        mark, color, label = "[-]", "red", "Dispositivo não detectado:"
    else:
        mark, color, label = "[~]", "yellow", "Dispositivo voltou a responder:"
    line = Text(no_wrap=True, overflow="ellipsis")
    line.append(f"{mark} ", style=f"bold {color}")
    line.append(f"{format_clock(event.timestamp)} {label} ", style=color)
    line.append(event.ip, style="bold")
    if event.hostname:
        line.append(f"  Hostname: {event.hostname}")
    if event.mac:
        line.append(f"  MAC: {event.mac}", style="dim")
    return line


def messages_panel(events: Sequence[DeviceEvent], error: Optional[str], notes: Sequence[str],
                   symbols: Symbols, lines: int) -> Panel:
    """Painel inferior com erros, avisos e os eventos mais recentes."""
    content: list[Text] = []
    if error:
        content.append(Text(f"{symbols.fail} {error}", style="bold red", no_wrap=True, overflow="ellipsis"))
    if notes and len(content) < lines:
        content.append(Text(f"{symbols.info} {notes[0]}", style="yellow", no_wrap=True, overflow="ellipsis"))
    for event in events:
        if len(content) >= lines:
            break
        content.append(event_line(event))
    if not events and len(content) < lines:
        content.append(Text("Nenhum evento nesta sessão. Dispositivos novos e ausentes aparecem aqui.", style="dim"))
    return Panel(Group(*content), title=Text(" Eventos ", style="bold"), title_align="left",
                 box=symbols.frame, border_style="blue", padding=(0, 1))


def footer_text(view: str, last_update: Optional[float], flash: Optional[str], symbols: Symbols,
                width: int = 120) -> Text:
    """Linha de ajuda no rodapé."""
    update = format_clock(last_update) if last_update else "aguardando"
    text = Text(no_wrap=True, overflow="ellipsis")
    text.append(f" Última atualização: {update} ", style="bold")
    if flash:
        text.append(f"{symbols.separator} {flash} ", style="bold yellow")
        return text
    if view == "main":
        keys = "R atualizar | D detalhes | L histórico | S config | H ajuda | Q sair"
        if width >= 125:
            keys += f" | {symbols.arrows} selecionar"
    elif view in ("details", "history"):
        keys = f"Esc voltar | Q sair | {symbols.arrows} outro dispositivo"
    else:
        keys = "Esc voltar | Q sair"
    text.append(f"{symbols.separator} {keys}", style="dim")
    return text


# --------------------------------------------------------------------------
# Tabela principal
# --------------------------------------------------------------------------
def devices_table(devices: Sequence[Device], selected_key: Optional[str], width: int, capacity: int,
                  symbols: Symbols, now: float, title: str = "Dispositivos") -> Panel:
    """Painel com a tabela de dispositivos (com rolagem quando ``capacity`` > 0)."""
    columns, compact = columns_for_width(width)
    selected = _selected_index(devices, selected_key)
    start, end = visible_window(len(devices), selected, capacity)

    table = Table(box=symbols.table, show_edge=False, pad_edge=False, expand=True, header_style="bold cyan")
    headers = {
        "sel": ("", {"width": 1}),
        "status": ("STATUS", {"no_wrap": True}),
        "ip": ("IP", {"no_wrap": True, "min_width": 15}),
        "mac": ("MAC", {"no_wrap": True, "min_width": 17}),
        "name": ("NOME", {"no_wrap": True, "overflow": "ellipsis", "ratio": 3, "min_width": 14}),
        "vendor": ("FABRICANTE", {"no_wrap": True, "overflow": "ellipsis", "ratio": 2, "min_width": 11}),
        "via": ("VIA", {"no_wrap": True, "overflow": "ellipsis"}),
        "ping": ("PING", {"no_wrap": True, "justify": "right"}),
        "seen": ("VISTO", {"no_wrap": True}),
    }
    for key in columns:
        header, options = headers[key]
        table.add_column(header, **options)

    for index in range(start, end):
        device = devices[index]
        is_selected = device.key == selected_key
        cells = {
            "sel": plain(symbols.pointer if is_selected else "", "bold cyan"),
            "status": status_text(device.status, symbols, compact),
            "ip": plain(device.ip, "bold" if device.is_self else ""),
            "mac": plain(device.mac or "N/A", "" if device.mac else "dim"),
            "name": _name_cell(device),
            "vendor": plain(display_vendor(device), "" if device.manufacturer else "dim"),
            "via": plain(f"{device.interface or 'N/A'} {symbols.separator} {device.connection_type or 'N/A'}"),
            "ping": plain(format_latency(device.latency_ms), "" if device.latency_ms is not None else "dim"),
            "seen": plain(format_seen(device, now)),
        }
        table.add_row(*(cells[key] for key in columns), style="bold on grey23" if is_selected else "")

    body: RenderableType = table
    if not devices:
        body = Group(table, Text("Nenhum dispositivo encontrado ainda.", style="dim"))
    subtitle = Text(f" {start + 1}-{end} de {len(devices)} ", style="dim") if end - start < len(devices) else None
    return Panel(body, title=Text(f" {title} ({len(devices)}) ", style="bold"), title_align="left",
                 subtitle=subtitle, box=symbols.frame, border_style="cyan", padding=(0, 1))


def _name_cell(device: Device) -> Text:
    cell = plain(display_name(device), "" if device.hostname else "dim italic")
    tag = _role_tag(device)
    if tag:
        cell.append(tag, style="dim cyan")
    return cell


# --------------------------------------------------------------------------
# Detalhes, histórico, ajuda e configurações
# --------------------------------------------------------------------------
def details_panel(device: Device, info: Optional[NetworkInfo], symbols: Symbols, now: float, width: int) -> RenderableType:
    """Painel "Device Details" do dispositivo selecionado."""
    color, label, _ = STATUS_STYLES[device.status]
    status = Text.assemble((symbols.dot, color), " ", (label, f"bold {color}"))
    if device.status is Status.UNKNOWN:
        status.append(" (sem confirmação: visto só na tabela ARP)", style="dim")
    mac = device.mac or "N/A"
    vendor = device.manufacturer or "N/A"
    if device.mac_randomized:
        mac += " (privado/aleatório)"
        vendor = device.manufacturer or "N/A (MAC privado/aleatório)"
    methods = ", ".join(METHOD_LABELS.get(m, m) for m in device.methods) or "N/A"
    link = f"{device.interface} ({device.connection_type})" if device.interface else "N/A"
    role = "este computador" if device.is_self else "gateway (roteador)" if device.is_gateway else "N/A"
    rows: list[tuple[str, RenderableType]] = [
        ("IP:", plain(device.ip)),
        ("MAC:", plain(mac)),
        ("Hostname:", plain(device.hostname or "N/A")),
        ("Fabricante:", plain(vendor)),
        ("Status:", status),
        ("Latência:", plain(format_latency(device.latency_ms))),
        ("Primeira vez:", plain(format_datetime(device.first_seen))),
        ("Última vez:", plain(f"{format_datetime(device.last_seen)} ({format_seen(device, now)})")),
        ("Detecções:", plain(device.times_seen)),
        ("Interface:", plain(link)),
        ("Função:", plain(role)),
        ("Detectado por:", plain(methods)),
    ]
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold cyan", no_wrap=True)
    grid.add_column()
    for label_text, value in rows:
        grid.add_row(plain(label_text), value)
    panel = Panel(grid, title=Text(" Device Details ", style="bold"), box=symbols.frame, border_style="cyan",
                  width=min(72, max(40, width - 2)), padding=(0, 2))
    return Align.center(panel, vertical="top")


def history_devices_panel(devices: Sequence[Device], selected_key: Optional[str], width: int, capacity: int,
                          symbols: Symbols) -> Panel:
    """Primeira/última detecção e quantidade de detecções de cada dispositivo."""
    selected = _selected_index(devices, selected_key)
    start, end = visible_window(len(devices), selected, capacity)
    with_mac = width >= 105
    table = Table(box=symbols.table, show_edge=False, pad_edge=False, expand=True, header_style="bold cyan")
    table.add_column("", width=1)
    table.add_column("IP", no_wrap=True, min_width=15)
    if with_mac:
        table.add_column("MAC", no_wrap=True, min_width=17)
    table.add_column("NOME", no_wrap=True, overflow="ellipsis", ratio=1)
    table.add_column("PRIMEIRA DETECÇÃO", no_wrap=True)
    table.add_column("ÚLTIMA DETECÇÃO", no_wrap=True)
    table.add_column("VEZES", no_wrap=True, justify="right")
    for index in range(start, end):
        device = devices[index]
        is_selected = device.key == selected_key
        cells = [plain(symbols.pointer if is_selected else "", "bold cyan"), plain(device.ip)]
        if with_mac:
            cells.append(plain(device.mac or "N/A"))
        cells += [plain(display_name(device), "" if device.hostname else "dim italic"),
                  plain(format_datetime(device.first_seen)), plain(format_datetime(device.last_seen)),
                  plain(device.times_seen)]
        table.add_row(*cells, style="bold on grey23" if is_selected else "")
    subtitle = Text(f" {start + 1}-{end} de {len(devices)} ", style="dim") if end - start < len(devices) else None
    return Panel(table, title=Text(" Histórico de dispositivos ", style="bold"), title_align="left",
                 subtitle=subtitle, box=symbols.frame, border_style="cyan", padding=(0, 1))


def history_events_panel(events: Sequence[DeviceEvent], history_enabled: bool, symbols: Symbols, lines: int) -> Panel:
    """Eventos recentes (persistidos, quando o histórico está ativo)."""
    content: list[Text] = [event_line(e) for e in list(events)[:lines]]
    if not content:
        content.append(Text("Nenhum evento registrado ainda.", style="dim"))
    title = " Eventos recentes " if history_enabled else " Eventos recentes (histórico em disco desativado) "
    return Panel(Group(*content), title=Text(title, style="bold"), title_align="left",
                 box=symbols.frame, border_style="blue", padding=(0, 1))


def help_panel(symbols: Symbols) -> Panel:
    """Tela de ajuda com atalhos, legenda e observações sobre privilégios."""
    keys = [
        ("R", "Atualizar a varredura agora"),
        ("D / Enter", "Detalhes do dispositivo selecionado"),
        ("L", "Histórico (primeira/última detecção, eventos)"),
        ("S", "Configurações"),
        ("H / ?", "Esta ajuda"),
        (symbols.arrows + " (ou J/K)", "Selecionar dispositivo; PgUp/PgDn/Home/End também funcionam"),
        ("Esc", "Voltar para a lista"),
        ("Q", "Sair"),
    ]
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold cyan", no_wrap=True)
    grid.add_column()
    for key, description in keys:
        grid.add_row(plain(key), plain(description))
    legend = Text.assemble(
        (symbols.dot, "green"), " ONLINE: respondeu ao ARP/ping agora     ",
        (symbols.dot, "yellow"), " DESCONHECIDO: só aparece na tabela ARP, sem confirmação     ",
        (symbols.dot, "red"), " OFFLINE: não respondeu por várias varreduras seguidas")
    notes = Text(
        "Um dispositivo só vira OFFLINE depois de várias varreduras sem resposta (tolerância a falhas de ping). "
        "Sem root, o NetWatch usa ICMP + tabela ARP; com sudo usa ARP direto, que também encontra hosts que "
        "bloqueiam ping. Redes com 'AP Isolation' impedem que clientes Wi-Fi vejam uns aos outros.", style="dim")
    return Panel(Group(grid, Text(""), legend, Text(""), notes), title=Text(" Ajuda ", style="bold"),
                 box=symbols.frame, border_style="cyan", padding=(1, 2))


def settings_panel(config: Config, symbols: Symbols, message: Optional[str]) -> Panel:
    """Tela de configurações editáveis em tempo de execução."""
    def state(value: bool) -> Text:
        return Text("ligado", style="green") if value else Text("desligado", style="red")

    grid = Table.grid(padding=(0, 3))
    grid.add_column(style="bold cyan", no_wrap=True)
    grid.add_column(no_wrap=True)
    grid.add_column(style="dim", no_wrap=True)
    grid.add_row(plain("Intervalo entre varreduras"), plain(f"{config.scan_interval:g} s"), plain("+ / -"))
    grid.add_row(plain("Timeout por host"), plain(f"{config.timeout:g} s"), plain("[ / ]"))
    grid.add_row(plain("Resolver nomes (DNS/mDNS/NetBIOS)"), state(config.hostname_resolution), plain("1"))
    grid.add_row(plain("Identificar fabricante (OUI)"), state(config.oui_enabled), plain("2"))
    grid.add_row(plain("Histórico local (SQLite)"), state(config.history_enabled), plain("3"))
    grid.add_row(plain("Salvar em config.json"), plain(""), plain("W"))
    body: list[RenderableType] = [grid, Text(""), Text("As alterações valem imediatamente; use W para gravá-las.",
                                                      style="dim")]
    if message:
        body.append(Text(message, style="bold yellow"))
    return Panel(Group(*body), title=Text(" Configurações ", style="bold"), box=symbols.frame,
                 border_style="cyan", padding=(1, 2))
