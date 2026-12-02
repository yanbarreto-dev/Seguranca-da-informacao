# Auditoria automatizada: `app_antes`

- Executada em: 02/12/2026 14:05:54
- Dependências: recorte offline de avisos públicos consultado em 2026-12-02 (pip-audit não instalado)
- Código: análise estática (AST) de 1 arquivo(s) Python
- **Total de achados: 15**

| # | Regra | Severidade | Onde | Evidência | OWASP Top 10:2025 | ASVS 5.0 | ISO 27002 | NIST CSF |
|---|---|---|---|---|---|---|---|---|
| 1 | INJ-01 SQL montado com concatenação/f-string | Crítica | `app.py:126` | db().execute(sql) | A05 Injeção | 1.2.4 | 8.28 | PR.PS-06 |
| 2 | CFG-01 Modo debug habilitado | Alta | `app.py:41` | config['DEBUG'] = True | A02 Configuração incorreta | 13.4.2 | 8.9 | PR.PS-01 |
| 3 | CFG-01 Modo debug habilitado | Alta | `app.py:157` | app.run(debug=True) | A02 Configuração incorreta | 13.4.2 | 8.9 | PR.PS-01 |
| 4 | CRY-01 Hash rápido (MD5/SHA-1/SHA-2 puro) usado para senha | Alta | `app.py:34` | hashlib.md5(...) usado para derivar hash | A04 Falhas criptográficas / A07 | 11.4.1 · 11.4.2 | 8.24 · 5.17 | PR.DS-01 |
| 5 | DEP-01 Dependência com vulnerabilidade conhecida | Alta | `requirements.txt` | flask==2.2.2: CVE-2023-30861 / GHSA-m2qf-hxjv-5gpq (CVSS 7.5, corrigida em 2.2.5 / 2.3.2) | A03 Falhas na cadeia de suprimentos | 15.2.1 | 8.8 | ID.RA-01 · PR.PS-02 |
| 6 | DEP-01 Dependência com vulnerabilidade conhecida | Alta | `requirements.txt` | werkzeug==2.2.2: CVE-2024-34069 / GHSA-2g68-c3qc-8985 (CVSS 7.5, corrigida em 3.0.3) | A03 Falhas na cadeia de suprimentos | 15.2.1 | 8.8 | ID.RA-01 · PR.PS-02 |
| 7 | DEP-01 Dependência com vulnerabilidade conhecida | Alta | `requirements.txt` | jinja2==3.1.2: CVE-2024-22195 / GHSA-h5c8-rqwp-cp95 (CVSS 5.4, corrigida em 3.1.3) | A03 Falhas na cadeia de suprimentos | 15.2.1 | 8.8 | ID.RA-01 · PR.PS-02 |
| 8 | DEP-01 Dependência com vulnerabilidade conhecida | Alta | `requirements.txt` | jinja2==3.1.2: CVE-2024-34064 / GHSA-h75v-3vvj-5mfj (CVSS 5.4, corrigida em 3.1.4) | A03 Falhas na cadeia de suprimentos | 15.2.1 | 8.8 | ID.RA-01 · PR.PS-02 |
| 9 | DEP-01 Dependência com vulnerabilidade conhecida | Alta | `requirements.txt` | pyjwt==2.3.0: CVE-2022-29217 / GHSA-ffqj-6fqr-9h24 (CVSS 7.5, corrigida em 2.4.0) | A03 Falhas na cadeia de suprimentos | 15.2.1 | 8.8 | ID.RA-01 · PR.PS-02 |
| 10 | SEC-01 Segredo fixo no código-fonte | Alta | `app.py:28` | SECRET_KEY = 'nota…' (34 caracteres) | A04 Falhas criptográficas / A02 | 13.3.1 | 5.17 · 8.24 · 8.28 | PR.DS-01 |
| 11 | SEC-01 Segredo fixo no código-fonte | Alta | `app.py:29` | ADMIN_SENHA = 'admi…' (8 caracteres) | A04 Falhas criptográficas / A02 | 13.3.1 | 5.17 · 8.24 · 8.28 | PR.DS-01 |
| 12 | CFG-02 Servidor escutando em todas as interfaces (0.0.0.0) | Média | `app.py:157` | app.run(host='0.0.0.0') | A02 Configuração incorreta | V13 | 8.20 · 8.21 | PR.IR-01 |
| 13 | CRS-01 CORS liberado para qualquer origem ('*') | Média | `app.py:90` | Access-Control-Allow-Origin: * | A02 Configuração incorreta | 3.4.2 | 8.9 | PR.PS-01 |
| 14 | ERR-01 Stack trace devolvido ao cliente | Média | `app.py:96` | traceback.format_exc() dentro de @errorhandler | A10 Condições excepcionais | 16.5.1 | 8.9 · 8.28 | PR.PS-01 |
| 15 | JWT-01 Token JWT emitido sem expiração ('exp') | Média | `app.py:115` | payload com ['papel', 'sub'] e sem 'exp' | A07 Falhas de autenticação | 9.2.1 | 8.5 | PR.AA-03 |
