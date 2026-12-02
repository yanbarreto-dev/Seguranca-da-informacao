# Entrega 4 — Auditoria e correção de vulnerabilidades

Projeto Integrador · Segurança Aplicada ao Desenvolvimento · Universidade Tiradentes
Disciplina: Segurança da Informação — Profa. Ma. Ana Carla do Nascimento Santos
Equipe: Ian Saulo Barros Fioravante, Yan Felizola e Gustavo Oliveira

## 1. Problema

A **NotasAPI** (API de notas pessoais em Flask, com cadastro, login por token JWT e CRUD de notas) será publicada e precisa passar por revisão de segurança. A equipe auditou a versão original (`app_antes/`), mapeou os achados ao OWASP Top 10:2025, ao ASVS 5.0, à ISO/IEC 27002:2022 e ao NIST CSF 2.0, corrigiu **todos os 9 achados** (`app_depois/`) e reexecutou os mesmos testes (reteste).

## 2. Onde está cada requisito

| Requisito da atividade | Onde está |
|---|---|
| Aplicação analisada | `app_antes/app.py` (original, vulnerável de propósito) |
| Revisão de dependências com ferramenta de auditoria | `pip-audit` + `auditoria/auditar.py` (usa o pip-audit quando instalado; senão, recorte offline em `auditoria/base_vulns_snapshot.json`) |
| Gestão de segredos, autenticação, criptografia, exposição | `auditoria/auditar.py` (análise estática) + `tests/test_seguranca.py` (testes dinâmicos) |
| Mapeamento OWASP / ASVS / ISO 27002 / NIST CSF | `evidencias/auditoria_app_antes.md` e matriz no relatório (`docs/`) |
| Correção de ao menos dois achados verificáveis | `app_depois/app.py` e `app_depois/requirements.txt` (9 achados corrigidos) |
| Retestes | `APP_VERSAO=depois python -m pytest` → `evidencias/5_testes_depois.txt` |
| Relatório antes/depois e matriz achado/risco/referência/correção/reteste | `docs/Documentacao_Entrega4.docx` e `.pdf` |
| Evidências | `evidencias/` (geradas por `python executar_tudo.py`), `docs/video_evidencia_entrega4.mp4` (ataques no painel web, antes e depois) e `docs/video_saidas_terminal_entrega4.mp4` (saídas de terminal) |

## 3. Achados (resumo)

| # | Achado | Severidade | OWASP Top 10:2025 | Correção |
|---|---|---|---|---|
| A1 | Dependências com CVEs (Flask 2.2.2, Werkzeug 2.2.2, Jinja2 3.1.2, PyJWT 2.3.0) | Alta | A03 | Versões atualizadas |
| A2 | `SECRET_KEY` e senha do admin fixas no código | Alta | A04/A02 | Variáveis de ambiente; app não sobe sem segredo forte |
| A3 | Senha com MD5 sem salt | Alta | A04/A07 | scrypt (N=2^17, r=8, p=1) com salt, via Werkzeug |
| A4 | Injeção de SQL na busca | Crítica | A05 | Consulta parametrizada |
| A5 | IDOR: usuário lê nota de outro | Alta | A01 | Filtro por dono; 404 |
| A6 | Debug ligado e stack trace na resposta | Média | A10/A02 | Erro genérico + referência; detalhe só no log |
| A7 | Login sem limite de tentativas e com enumeração | Alta | A07 | Bloqueio após 5 falhas (HTTP 429), mensagem única, tempo constante, log |
| A8 | Token JWT sem expiração | Média | A07 | `exp` de 30 min obrigatório |
| A9 | Sem cabeçalhos de segurança; CORS `*` | Média | A02 | nosniff, CSP frame-ancestors, no-store, sem CORS aberto |

## 4. Como executar

Pré-requisito: Python 3.10+.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    |  Linux/macOS: source .venv/bin/activate
pip install -r app_depois/requirements.txt pytest pip-audit
```

**Tudo de uma vez (gera todas as evidências em `evidencias/`):**

```bash
python executar_tudo.py
```

**Passo a passo:**

```bash
# 1) Auditoria de dependências (ferramenta oficial da PyPA, precisa de internet)
pip-audit -r app_antes/requirements.txt
pip-audit -r app_depois/requirements.txt

# 2) Auditoria automatizada (dependências + segredos + código)
python auditoria/auditar.py app_antes
python auditoria/auditar.py app_depois

# 3) Testes de segurança: FALHAM no antes (vulnerabilidade comprovada) e PASSAM no depois (reteste)
#    PowerShell: $env:APP_VERSAO="antes";  python -m pytest -v
APP_VERSAO=antes  python -m pytest -v
APP_VERSAO=depois python -m pytest -v

# 4) Prova de conceito de cada achado
python demonstrar.py antes
python demonstrar.py depois
```

**Painel web de demonstração (o mesmo do vídeo):**

```bash
python painel_demo.py      # http://127.0.0.1:8000 — sobe as duas versões, cada uma com banco temporário
```

**Subir a API corrigida:**

```bash
# PowerShell: $env:NOTAS_SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(48))"
export NOTAS_SECRET_KEY=$(python -c "import secrets; print(secrets.token_urlsafe(48))")
python app_depois/app.py          # http://127.0.0.1:5000
```

Sem `NOTAS_SECRET_KEY` (mínimo 32 caracteres) a aplicação **se recusa a subir**: é o comportamento esperado.

## 5. Escolhas técnicas

- **scrypt via `werkzeug.security`**: KDF lenta e com salt aleatório de 16 bytes, parâmetros N=2^17, r=8, p=1 (OWASP Password Storage Cheat Sheet); `check_password_hash` compara em tempo constante. Biblioteca consolidada, nada de criptografia própria.
- **Consultas parametrizadas do `sqlite3`**: o texto do usuário nunca vira SQL.
- **Autorização no nível do objeto**: a consulta já filtra por `dono_id`, e a resposta é 404 para não confirmar que o id existe.
- **PyJWT com algoritmo fixo (`HS256`) e `exp`/`iat`/`sub` obrigatórios.**
- **Limitador de tentativas em memória** por usuário+IP (5 falhas em 15 min). Em produção: Redis ou WAF.
- **Auditor próprio (`auditoria/auditar.py`)**: análise da AST do Python, com regras pequenas e testadas (`tests/test_auditoria.py`). Complementa, e não substitui, `pip-audit`, `bandit` e um scanner de segredos.

## 6. Limitações

- Sem internet no ambiente onde as evidências foram geradas, o `pip-audit` não pôde rodar; o auditor usou o recorte offline de avisos (OSV/GitHub Advisory/NVD, conferido em 02/12/2026). Rode `pip-audit` na sua máquina para a lista completa.
- Os testes executam as duas versões do **código** com as bibliotecas instaladas (atuais); as CVEs de A1 são do **manifesto** `requirements.txt` antigo.
- Limitador e logs em memória/console; sem HTTPS local (o HSTS só tem efeito atrás de TLS).
- Não houve teste de carga, fuzzing nem análise de infraestrutura (coberta na Entrega 3).

## 7. Estrutura

```
.
├── app_antes/            # versão original (vulnerável) + requirements antigos
├── app_depois/           # versão corrigida + requirements atualizados + .env.example
├── auditoria/            # auditar.py + recorte offline de avisos de CVE
├── tests/                # funcionais, de segurança (A1–A9) e do próprio auditor
├── demonstrar.py         # prova de conceito antes x depois
├── painel_demo.py        # painel web usado no vídeo (as duas versões lado a lado)
├── executar_tudo.py      # gera todas as evidências
├── evidencias/           # saídas reais (auditoria, pytest, demonstração, resumo do reteste)
└── docs/                 # relatório ABNT (.docx/.pdf) e vídeo de evidência
```
