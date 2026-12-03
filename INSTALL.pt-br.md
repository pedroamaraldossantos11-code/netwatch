> 🌐 **Idioma:** [English](INSTALL.md) | **Português (BR)** · Voltar ao [README](README.pt-br.md)

# NetWatch — Manual de Instalação

Este manual explica, passo a passo, como instalar o **NetWatch** (monitor de rede local, 100% Python)
no Linux, macOS e Windows, com e sem privilégios de administrador, e como verificar se tudo funciona.
Não há telemetria; nada sai da sua máquina.

---

## 1. Requisitos

| Requisito | Detalhe |
|---|---|
| **Python** | **3.9 ou mais recente** (`python3 --version`). No Linux/macOS usa-se `python3`; no Windows `python`/`py`. |
| **pip** | Geralmente já vem com o Python; `python3 -m pip --version`. |
| **git** | Só para clonar o repositório. (Ou baixe o ZIP do GitHub.) |
| **Biblioteca `rich>=13.0`** | Única dependência de terceiros no **Linux**; instalada por `pip install -r requirements.txt`. |
| **`psutil>=5.9`** | Necessário só em **Windows/macOS** (não no Linux); instalado automaticamente. |
| **pytest** | Só para rodar a suíte de testes (`pip install pytest`); não é necessário para executar o programa. |

### Ferramentas de sistema usadas no Linux (nada extra a instalar; usadas se presentes)

- `ip` (`iproute2`) para tabela de vizinhos e rota — `ip neigh`, `/proc/net/route`, `/proc/net/arp`.
- `ping` para ICMP quando o socket ICMP sem privilégio não está disponível.
- `resolv.conf` para DNS reverso; mDNS e NetBIOS são tentados automaticamente.
- **root** é opcional: habilita **ARP direto**, mais preciso e encontra hosts que bloqueiam ping.

### Sistemas operacionais suportados

- **Linux** é o foco (totalmente testado).
- **Windows** e **macOS** funcionam com ICMP + `arp -a` e instalam `psutil`, mas têm menos testes.

---

## 2. Obter o código

```bash
git clone <URL deste repositório> netwatch
cd netwatch
```

ou baixe o ZIP do GitHub, extraia e `cd netwatch`.

Você deve ver: `netwatch.py`, `netwatch/`, `tests/`, `requirements.txt`, `config.json`, `LICENSE`, `pytest.ini`, `tools/`.

---

## 3. Criar um ambiente virtual (recomendado)

O ambiente virtual isola as dependências e não toca no Python do sistema.

**Linux / macOS (bash/zsh):**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Linux (shell fish):**

```fish
python3 -m venv .venv
source .venv/bin/activate.fish
```

**Windows (PowerShell):**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**Windows (cmd.exe):**

```bat
python -m venv .venv
.venv\Scripts\activate.bat
```

Quando ativado, o prompt mostra `(.venv)`. Para sair, rode `deactivate`.

---

## 4. Instalar dependências

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

No Linux isso instala só `rich>=13`. No Windows/macOS também instala `psutil>=5.9`.
(Se não usar ambiente virtual, pode precisar `pip install --user ...` ou direitos de administrador;
usar venv é fortemente recomendado.)

### Verificar

```bash
python -m pip show rich          # deve listar Name: rich, Version: >=13
python -c "import rich; print('rich OK')"
```

---

## 5. Executar o NetWatch

Na pasta do projeto, com o venv ativado:

```bash
python netwatch.py                          # monitoramento contínuo (interface ao vivo)
python netwatch.py --scan                   # uma varredura e sai
python netwatch.py --help                   # todas as opções
python netwatch.py --version                # imprime: netwatch 1.0.0
```

Alternativa equivalente:

```bash
python -m netwatch                          # mesmo que python netwatch.py
```

### Opções principais

```text
--scan                     uma varredura e sai
-i, --interface NOME       interface de rede (padrão: detectada automaticamente)
--interval SEGUNDOS        intervalo entre varreduras no modo contínuo (1–3600)
--timeout SEGUNDOS         tempo máximo por host (0.2–10)
--export ARQUIVO           uma varredura + exporta (.json ou .csv)
--no-history               não lê nem grava histórico local
--no-hostnames             não tenta descobrir nomes dos dispositivos
--no-oui                   não identifica fabricante pelo MAC
--ascii                    somente ASCII (sem Unicode)
--data-dir PASTA           pasta de config.json, banco e logs (padrão: pasta do projeto)
-v, --verbose              registra depuração no log
--version                  versão
```

### Onde ficam os dados

Por padrão, os dados de execução são gravados ao lado do projeto: `config.json`, `netwatch.db`, `logs/netwatch.log`.
`config.json` é criado com padrões se não existir. Você pode mudar o local com `--data-dir PASTA` ou a variável
de ambiente `NETWATCH_HOME`. Ordem de resolução: `--data-dir` → `NETWATCH_HOME` → pasta do projeto
(se gravável) → diretório de dados do usuário.

---

## 6. (Opcional) Executar com privilégios de administrador

O NetWatch funciona sem root. Com privilégios de administrador ele usa **ARP direto**, mais preciso e
encontra dispositivos que bloqueiam ping. Ele nunca executa comandos administrativos por conta própria;
você escolhe elevar os privilégios.

**Linux (venv):**

```bash
sudo .venv/bin/python netwatch.py
```

**Arquivos criados como root:** se rodar com `sudo`, `netwatch.db`, `logs/` e `config.json` podem ficar
pertencendo ao root. Execuções posteriores sem `sudo` podem falhar com erro de permissão. Corrija:

```bash
sudo chown -R "$USER": .
```

ou use uma pasta de dados separada que seja sua: `sudo .venv/bin/python netwatch.py --data-dir ~/.netwatch`
(aí também faça `chown` dessa pasta para o seu usuário, ou rode sem `sudo`).

**Se rodar sem root mostrar poucos dispositivos (Linux):** o socket ICMP sem privilégio pode estar desativado.
Verifique `cat /proc/sys/net/ipv4/ping_group_range` (`1 0` = desativado). Para liberar:

```bash
sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
```

ou simplesmente rode com `sudo`. **Windows/macOS:** abra o terminal "como administrador" / com `sudo`
quando suportado; ARP direto depende das permissões do sistema.

---

## 7. (Opcional) Criar um atalho `netwatch`

Para digitar `netwatch` em qualquer lugar do terminal:

**Linux/macOS — link simbólico num diretório do PATH (ex.: `~/.local/bin`):**

```bash
mkdir -p ~/.local/bin
cat > ~/.local/bin/netwatch <<'EOF'
#!/bin/sh
PROJECT_DIR="/caminho/para/netwatch"
if [ -x "$PROJECT_DIR/.venv/bin/python" ]; then PY="$PROJECT_DIR/.venv/bin/python"; else PY="python3"; fi
exec "$PY" "$PROJECT_DIR/netwatch.py" "$@"
EOF
chmod +x ~/.local/bin/netwatch
```

Troque `/caminho/para/netwatch` pelo caminho absoluto deste projeto. Garanta que `~/.local/bin` esteja no `PATH`
(ex.: `export PATH="$HOME/.local/bin:$PATH"` no `~/.bashrc`, ou `fish_add_path ~/.local/bin` no fish).
Com `sudo`, chame pelo caminho completo: `sudo ~/.local/bin/netwatch`.

**Alias mais simples (bash/zsh):** adicione em `~/.bashrc` ou `~/.zshrc`:
`alias netwatch="python /caminho/para/netwatch/netwatch.py"` (com venv ativado, ou aponte para `.venv/bin/python`).
**fish:** `alias netwatch "python /caminho/para/netwatch/netwatch.py"` salvo em `~/.config/fish/config.fish`.

---

## 8. (Opcional) Rodar os testes

```bash
pip install pytest
python -m pytest
```

`pytest.ini` define `testpaths = tests` e `pythonpath = .`. Os testes não acessam a rede real.

---

## 9. (Opcional) Atualizar a base de fabricantes

```bash
python tools/update_oui.py
```

Só baixa a lista pública do IEEE para atualizar `netwatch/data/oui.tsv`. Não é necessário para usar o NetWatch.

---

## 10. Solução de problemas

| Sintoma | O que fazer |
|---|---|
| `NetWatch requer Python 3.9 ou mais recente.` | Instale Python mais recente; veja `python3 --version`. |
| `biblioteca ausente (rich)` / `ModuleNotFoundError: No module named 'rich'` | Ative o venv e `pip install -r requirements.txt`. |
| `Nenhuma interface de rede ativa` | Conecte Wi-Fi/cabo; liste com `ip -br addr`; use `--interface NOME`. |
| Só o gateway aparece | AP Isolation / rede de convidados; tente a rede principal; tente `sudo`. |
| Muitos `DESCONHECIDO` | Rode com `sudo` para ARP direto; veja `net.ipv4.ping_group_range`. |
| Nomes todos `desconhecido` | Normal se o roteador não publica DNS local; mDNS exige o dispositivo anunciar. |
| Caracteres quebrados | Use `--ascii`. |
| Permissão negada em `netwatch.db` / `logs` | Veja seção 6 (`sudo chown -R "$USER": .` ou `--data-dir ~/.netwatch`). |
| `pip` não encontrado | Use `python3 -m pip ...`; no Debian/Ubuntu `sudo apt install python3-pip python3-venv`. |
| Ativação no Windows falha | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` (PowerShell) e `.venv\Scripts\Activate.ps1`. |

---

## 11. Desinstalar

- Remova o ambiente virtual: apague a pasta `.venv`.
- Remova dados de execução: apague `netwatch.db`, `logs/` e qualquer pasta usada em `--data-dir`. `config.json`
  na pasta do projeto é só sua configuração local; apague para voltar aos padrões.
- Remova um atalho: apague `~/.local/bin/netwatch` ou remova o alias do arquivo de configuração do shell.
- Remova a pasta do projeto.

Licença: **MIT** (veja `LICENSE`).
