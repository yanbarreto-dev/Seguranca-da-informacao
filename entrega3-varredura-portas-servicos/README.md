# Entrega 3 — Varredura de portas e serviços

Projeto Integrador · Segurança Aplicada ao Desenvolvimento · Universidade Tiradentes
Disciplina: Segurança da Informação — Profa. Ma. Ana Carla do Nascimento Santos
Equipe: Ian Saulo Barros Fioravante, Yan Felizola e Gustavo Oliveira

## 1. Problema

A equipe precisa avaliar quais serviços de um ambiente de homologação estão **expostos**, comparar o que é **necessário** com o que está **exposto** e propor a redução da superfície de ataque, incluindo boas práticas de autenticação remota (SSH).

## 2. O que o projeto entrega

| Requisito da atividade | Onde está |
|---|---|
| Laboratório local | `lab/` (Docker Compose, estados **antes** e **depois**) |
| Autorização e escopo registrados | `escopo.json`, `docs/termo_autorizacao_escopo.md` e trava no código (`varrer.py` recusa alvos fora do escopo) |
| Descoberta controlada com Nmap | `varrer.py` (comandos registrados em `evidencias/<fase>/registro_execucao.txt`) |
| Portas, protocolos e serviços | `evidencias/<fase>/*.nmap`, `*.xml`, `*.gnmap` |
| Tabela porta/protocolo/serviço/risco/recomendação | `analisar.py` → `evidencias/<fase>/tabela_riscos.md` e `.csv` |
| Necessidade × exposição | campo `servicos_necessarios` do `escopo.json` + coluna "Necessária?" da tabela |
| Análise de SSH e autenticação remota | `lab/ssh/sshd_config.fraco` × `sshd_config.endurecido` + scripts NSE `ssh-*` |
| Redução da superfície de ataque | `lab/docker-compose.depois.yml` + `evidencias/comparativo_antes_depois.md` |
| Relatório técnico (ABNT) | `docs/Documentacao_Entrega3.docx` e `.pdf` |

## 3. O laboratório

Todas as portas são publicadas **somente em `127.0.0.1`**: nada fica acessível pela rede.

| Serviço | Porta | Antes | Depois |
|---|---|---|---|
| `ssh-fraco` (OpenSSH, senha + login de root) | 2222 | aberto | **removido** |
| `ssh-admin` (OpenSSH, somente chave) | 2223 | aberto | aberto (necessário) |
| `web` (nginx 1.27) | 8080 | versão no cabeçalho | sem versão + cabeçalhos de segurança |
| `cache` (Redis 7, sem autenticação) | 6379 | aberto | **não publicado** |
| `db` (PostgreSQL 16) | 5432 | aberto | **não publicado** |

> As senhas fracas (`lab123`, `lab-senha-fraca`) existem **de propósito**, apenas para o laboratório. Nunca reutilize.

## 4. Como executar

### 4.1 Pré-requisitos

- Python 3.10 ou superior (nenhuma biblioteca externa)
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (ou Docker Engine + Compose v2)
- [Nmap](https://nmap.org/download) 7.9x ou superior (no Windows, o instalador inclui o Npcap)
- Cliente OpenSSH (`ssh` e `ssh-keygen`; já vem no Windows 10/11 e no Linux/macOS)

Confira: `python --version`, `docker compose version`, `nmap --version`, `ssh -V`.

### 4.2 Testes automatizados (não precisam de Docker nem de Nmap)

```bash
python -m unittest -v      # 22 testes: escopo, comandos do Nmap e análise
```

As fixtures em `fixtures/` são XMLs **sintéticos** usados só pelos testes; **não** são evidência de varredura.

### 4.3 Passo a passo do laboratório

Os comandos abaixo funcionam no PowerShell e no Linux/macOS. Rode-os na pasta do projeto.

**1) Gerar o par de chaves do SSH endurecido** (aperte Enter duas vezes para deixar sem senha, é só laboratório):

```bash
ssh-keygen -t ed25519 -f lab/ssh/chaves/lab
```

**2) Subir o laboratório no estado ANTES** e esperar ~20 s (o PostgreSQL demora a iniciar):

```bash
docker compose -f lab/docker-compose.antes.yml up -d --build
docker compose -f lab/docker-compose.antes.yml ps
```

**3) Varrer e analisar (ANTES):**

```bash
python varrer.py --fase antes
python analisar.py --fase antes
```

Para só ver os comandos sem executar: `python varrer.py --fase antes --simular`.

**4) Conferir o SSH na prática (opcional, bom para o vídeo):**

```bash
# SSH endurecido: entra com a chave
ssh -i lab/ssh/chaves/lab -p 2223 lab@127.0.0.1 hostname
# SSH endurecido: senha é recusada ("Permission denied (publickey)")
ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 2223 lab@127.0.0.1
# SSH fraco: aceita senha (lab123), o que é o achado
ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 2222 lab@127.0.0.1
```

Se o `ssh` reclamar de "REMOTE HOST IDENTIFICATION HAS CHANGED" depois de recriar os contêineres: `ssh-keygen -R "[127.0.0.1]:2223"` (e `:2222`).

**5) Aplicar a correção e subir o estado DEPOIS:**

```bash
docker compose -f lab/docker-compose.antes.yml down
docker compose -f lab/docker-compose.depois.yml up -d --build
```

**6) Varrer de novo e comparar:**

```bash
python varrer.py --fase depois
python analisar.py --comparar
```

O comparativo fica em `evidencias/comparativo_antes_depois.md`.

**7) Encerrar:**

```bash
docker compose -f lab/docker-compose.depois.yml down
```

### 4.4 Problemas comuns

| Sintoma | Causa provável e solução |
|---|---|
| `Nmap não encontrado` | Instale o Nmap e abra um **novo** terminal para atualizar o PATH |
| `Nenhuma porta aberta encontrada` | O laboratório não subiu: `docker compose -f lab/docker-compose.antes.yml ps` e `... logs` |
| `port is already allocated` | Outro programa usa 8080, 5432, 6379, 2222 ou 2223 (ex.: PostgreSQL local). Pare-o ou troque a porta no compose **e** em `escopo.json` |
| `RECUSADO: ... NÃO está em alvos_permitidos` | A trava de escopo funcionou. Só o `127.0.0.1` é autorizado |
| Contêiner `ssh-*` reiniciando | Arquivo com final de linha do Windows (CRLF). O Dockerfile já corrige; se persistir, rode `git config core.autocrlf false` e clone de novo |
| Entra no `ssh-admin` pedindo senha | Faltou o passo 1 (a chave não foi gerada antes do `up`). Gere a chave e rode `docker compose ... up -d --force-recreate` |

### 4.5 Gravar o vídeo de evidência (Windows, automático)

O script `gravar_video_e3.ps1` executa o roteiro de `docs/roteiro_video.md` sozinho, com legendas na tela.

```powershell
# 1) uma vez, antes de gravar (gera a chave SSH e baixa as imagens)
powershell -ExecutionPolicy Bypass -File .\gravar_video_e3.ps1 -Preparar
# 2) comece a gravar a tela (Win+Alt+R) e rode:
powershell -ExecutionPolicy Bypass -File .\gravar_video_e3.ps1
```

No passo 7, quando o SSH da porta 2222 pedir senha, digite `lab123`. Use `-Pausa 8` para ter mais tempo de narrar.

## 5. Escolhas técnicas

- **`-sT` (connect scan):** não exige privilégios e funciona na interface de loopback do Windows, Linux e macOS. É mais ruidoso que o `-sS`, o que não importa num laboratório próprio.
- **`-Pn -n`:** não depende de descoberta de host e não faz consulta DNS.
- **`-p 1-10000`:** faixa definida no escopo; cobre todas as portas do laboratório.
- **`-sV`:** identifica produto e versão para decidir se o serviço é necessário e se está desatualizado.
- **Scripts NSE (lista fechada no escopo):** `ssh-auth-methods`, `ssh2-enum-algos`, `ssh-hostkey`, `http-title`, `http-headers`, `redis-info`. Nenhum script de força bruta, exploração ou negação de serviço.
- **UDP não é varrido** (lento e fora do escopo do laboratório). Ver limitações.

### SSH: antes × depois

| Diretiva (`sshd_config`) | Fraco | Endurecido | Motivo |
|---|---|---|---|
| `PasswordAuthentication` | yes | **no** | Elimina força bruta de senha |
| `PermitRootLogin` | yes | **no** | Conta mais visada |
| `AuthenticationMethods` | padrão | **publickey** | Exige chave |
| `AllowUsers` | todos | **lab** | Restringe quem entra |
| `MaxAuthTries` / `LoginGraceTime` | 6 / 120 s | **3 / 20 s** | Reduz tentativas |
| `X11Forwarding`, `AllowTcpForwarding` | yes | **no** | Menos funcionalidades expostas |
| `LogLevel` | INFO | **VERBOSE** | Registra chaves usadas (auditoria) |

## 6. Referências normativas usadas

OWASP Top 10:2025 (A02) · OWASP ASVS 5.0 (V13, 12.1.1, 13.3.1) · ISO/IEC 27002:2022 (5.17, 8.5, 8.8, 8.9, 8.20, 8.21, 8.24) · NIST CSF 2.0 (ID.AM-02, ID.RA-01, PR.AA-03, PR.IR-01, PR.PS-01). A matriz completa está no relatório (`docs/`).

## 7. Limitações

- A varredura é feita em loopback, sem firewall, IDS ou latência de rede real; não representa a exposição de um ambiente de produção.
- Só TCP; não há varredura UDP.
- A detecção de versão do Nmap é uma estimativa por banner e comportamento.
- O Nmap não enxerga a configuração interna do `sshd` (ex.: `PermitRootLogin`); isso é verificado no arquivo de configuração.
- As senhas do laboratório estão no `docker-compose` (contraria o ASVS 13.3.1); em produção, usar cofre de segredos.
- O HTTP continua sem TLS no estado "depois": é o principal risco residual.

## 8. Estrutura

```
.
├── varrer.py / analisar.py       # executor do Nmap com trava de escopo / análise do XML
├── escopo.json                   # autorização, alvos, portas, scripts e serviços necessários
├── base_conhecimento.json        # risco, recomendação e referências por serviço
├── test_varrer.py, test_analisar.py
├── fixtures/                     # XMLs sintéticos, só para os testes
├── lab/                          # Docker Compose (antes/depois), SSH fraco/endurecido, nginx
├── evidencias/                   # saídas reais do Nmap (geradas por varrer.py)
└── docs/                         # relatório ABNT, termo de autorização e roteiro do vídeo
```
