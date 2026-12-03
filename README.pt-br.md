> 🌐 **Idioma:** [English](README.md) | **Português (BR)** · [Manual de instalação (PT-BR)](INSTALL.pt-br.md) · [Install manual (EN)](INSTALL.md)

# NetWatch — Monitor de Rede Local (Python)

Monitor de terminal que lista os dispositivos visíveis na sua rede local: IP, MAC, nome, fabricante,
status, latência e histórico. 100% Python, sem telemetria — nada sai da sua máquina.
É **somente descoberta de hosts**: não faz port scan, sniffing, ARP spoofing nem acessa os dispositivos.

```
netwatch/
├── netwatch.py            # ponto de entrada
├── config.json            # configuração (criada com padrões se não existir)
├── requirements.txt
├── netwatch/
│   ├── cli.py             # argumentos e modos de execução
│   ├── network.py         # interface, IP, máscara, gateway, sub-rede, MAC local
│   ├── scanner.py         # orquestra ARP + ICMP + tabela de vizinhos
│   ├── probes.py          # sondas de baixo nível (ARP raw, ICMP, ip neigh, ping)
│   ├── resolver.py        # nomes: DNS reverso, mDNS e NetBIOS
│   ├── devices.py         # estado dos dispositivos e eventos (novo/ausente/voltou)
│   ├── monitor.py         # une tudo: varredura, fabricante, nomes, histórico
│   ├── oui.py + data/     # MAC → OUI → fabricante (base IEEE local)
│   ├── database.py        # histórico em SQLite
│   ├── exporter.py        # JSON / CSV
│   ├── terminal.py, views.py, keyboard.py   # interface Rich
│   └── config.py, utils.py
├── tests/                 # pytest, sem acesso à rede real
└── tools/update_oui.py    # (opcional) atualiza a base de fabricantes
```

## Instalação

Requer **Python 3.9+**. No Linux só é preciso a biblioteca `rich`.

```bash
cd netwatch                      # a pasta do projeto
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Uso

```bash
python netwatch.py                          # monitoramento contínuo (interface ao vivo)
python netwatch.py --scan                   # uma varredura e sai
python netwatch.py --interface wlan0        # força a interface (padrão: automática)
python netwatch.py --interval 10            # intervalo entre varreduras, em segundos
python netwatch.py --export devices.json    # varre uma vez e exporta (.json ou .csv)
python netwatch.py --export devices.csv
python netwatch.py --ascii                  # sem Unicode (terminais antigos)
python netwatch.py --help                   # todas as opções
```

`--export` faz uma varredura única e grava os dispositivos encontrados com
`ip, mac, hostname, manufacturer, status, first_seen, last_seen` (+ latência, interface e nº de detecções).

### Teclas (monitoramento contínuo)

| Tecla | Ação |
|---|---|
| `R` | atualizar agora |
| `↑`/`↓` (ou `J`/`K`) | selecionar dispositivo |
| `D` ou `Enter` | detalhes do selecionado |
| `L` | histórico (primeira/última detecção, nº de vezes, eventos) |
| `S` | configurações (intervalo, timeout, nomes, OUI, histórico; `W` grava no config.json) |
| `H` | ajuda |
| `Esc` | voltar |
| `Q` / `Ctrl+C` | sair |

Legenda: 🟢/`●` verde **ONLINE** respondeu agora · amarelo **DESCONHECIDO** só aparece na tabela ARP, sem
confirmação · vermelho **OFFLINE** não respondeu em várias varreduras seguidas (tolerância configurável, padrão 3,
para não acusar falso positivo por um único ping perdido).

## Como a descoberta funciona

1. **Rede**: lê a rota padrão do sistema (`/proc/net/route` no Linux) para achar interface, IP, máscara,
   gateway e MAC; calcula a sub-rede. Redes maiores que `max_hosts` são limitadas à faixa ao redor do seu IP.
2. **Varredura** combina fontes — um dispositivo pode estar online sem responder a ping:
   - **ARP direto** (com root): pergunta "quem tem o IP X?" a cada endereço; quase todo host responde.
   - **ICMP/ping** (sem root, via socket ICMP ou comando `ping`) para provocar a resolução ARP e medir latência.
   - **Tabela de vizinhos do sistema** (`ip neigh`, `/proc/net/arp`). Entradas antigas (STALE) não confirmam
     presença: aparecem como DESCONHECIDO.
3. **Nome** só quando a rede informa: DNS reverso (servidores do `resolv.conf` e o gateway), mDNS e NetBIOS.
   Sem resposta → `desconhecido`. Nada é inventado.
4. **Fabricante**: MAC → OUI → nome, com base IEEE local. Celulares modernos usam **MAC aleatório/privado**
   (por rede Wi-Fi); nesses casos o fabricante é impossível de saber e aparece como `MAC privado`.
5. **Histórico** em SQLite local (`netwatch.db`) e **log** em `logs/netwatch.log` (MACs mascarados, sem nomes).

A "conexão" mostrada (ex.: `wlan0 · Wi-Fi`) é a interface **do seu computador** pela qual o host foi visto;
não é possível saber se o outro dispositivo está em Wi-Fi ou cabo.

## Privilégios (root)

Funciona **sem root** (ICMP + tabela de vizinhos). Com root o NetWatch usa **ARP direto**, mais preciso e
que encontra também hosts que bloqueiam ping. Ele nunca executa nada administrativo por conta própria.
Para usar ARP direto dentro do venv:

```bash
sudo .venv/bin/python netwatch.py
```

Os arquivos criados com `sudo` pertencem ao root; se depois rodar sem `sudo` e houver erro de permissão em
`netwatch.db` ou `logs/`, corrija com `sudo chown -R "$USER": .` ou use `--data-dir ~/.netwatch`.

Se o sem-root mostrar poucos dispositivos, o socket ICMP pode estar desativado
(`cat /proc/sys/net/ipv4/ping_group_range` mostra `1 0`). Para liberar:
`sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"` — ou apenas rode com `sudo`.

## Limitações importantes

A descoberta depende do roteador, firewall e dos próprios dispositivos:

- **Isolamento de clientes / AP Isolation** (comum em redes de convidados e Wi-Fi público) impede que
  dispositivos vejam uns aos outros — só o gateway aparecerá.
- Dispositivos em **suspensão** (celulares) podem não responder por algum tempo.
- Só enxerga a **sub-rede local** (mesmo domínio de broadcast); VLANs diferentes ou redes atrás de outro
  roteador não aparecem. Redes somente IPv6 não são suportadas (o programa avisa).
- Linux é o foco. Windows e macOS usam ICMP + `arp -a` (`pip` instala `psutil` para eles) e têm menos testes.

## Configuração (`config.json`)

```json
{"scan_interval": 5, "timeout": 1, "history_enabled": true, "oui_enabled": true,
 "hostname_resolution": true, "max_workers": 64, "max_hosts": 1024, "miss_tolerance": 3, "unicode": "auto"}
```

`unicode`: `"auto"`, `true` ou `false`. Valores inválidos geram um aviso e voltam ao padrão (o arquivo não é
sobrescrito). Opções de linha de comando valem só para aquela execução.

## Testes

```bash
pip install pytest
python -m pytest
```

Os testes não acessam a rede real (sub-rede, parsing, tracker, SQLite, config, exportação, resolvedor, telas,
monitor e CLI com rede simulada).

## Solução de problemas

| Sintoma | O que fazer |
|---|---|
| `biblioteca ausente (rich)` | ative o venv e rode `pip install -r requirements.txt` |
| `Nenhuma interface de rede ativa` | conecte ao Wi-Fi/cabo; liste com `ip -br addr` e use `--interface` |
| Só o gateway aparece | AP Isolation ou rede de convidados; teste na rede principal |
| Muitos `DESCONHECIDO` | rode com `sudo` para ARP direto |
| Nomes todos `desconhecido` | normal se o roteador não publica DNS local; mDNS exige o dispositivo anunciar |
| Caracteres quebrados | use `--ascii` |
| Permissão negada em `netwatch.db`/`logs` | veja a seção de privilégios acima |

Atualizar a base de fabricantes (opcional, só baixa a lista pública do IEEE): `python tools/update_oui.py`.

Licença: MIT.
