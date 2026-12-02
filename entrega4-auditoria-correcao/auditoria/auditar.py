"""
Auditoria automatizada da NotasAPI.

    python auditoria/auditar.py app_antes      -> evidencias/auditoria_app_antes.md / .json
    python auditoria/auditar.py app_depois

Três frentes (o que a atividade pede):
  1. Dependências  -> pip-audit (se instalado) ou recorte offline de avisos (base_vulns_snapshot.json)
  2. Segredos      -> literais atribuídos a nomes como SECRET/SENHA/TOKEN/KEY, arquivos .env versionados
  3. Código/config -> análise da AST do Python: hash fraco, SQL dinâmico, debug, bind 0.0.0.0,
                      stack trace na resposta, CORS '*', JWT sem 'exp'

IDOR e força bruta dependem do comportamento em execução: são cobertos por tests/ (testes dinâmicos).
Complementa (não substitui) ferramentas consolidadas: pip-audit, bandit e um scanner de segredos.
"""
from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
SNAPSHOT = Path(__file__).with_name("base_vulns_snapshot.json")

# regra -> (título, severidade, OWASP Top 10:2025, ASVS 5.0, ISO/IEC 27002:2022, NIST CSF 2.0)
REGRAS = {
    "DEP-01": ("Dependência com vulnerabilidade conhecida", "Alta",
               "A03 Falhas na cadeia de suprimentos", "15.2.1", "8.8", "ID.RA-01 · PR.PS-02"),
    "SEC-01": ("Segredo fixo no código-fonte", "Alta",
               "A04 Falhas criptográficas / A02", "13.3.1", "5.17 · 8.24 · 8.28", "PR.DS-01"),
    "SEC-02": ("Arquivo .env com segredos dentro do projeto", "Alta",
               "A02 Configuração incorreta", "13.3.1", "5.17 · 8.9", "PR.DS-01"),
    "CRY-01": ("Hash rápido (MD5/SHA-1/SHA-2 puro) usado para senha", "Alta",
               "A04 Falhas criptográficas / A07", "11.4.1 · 11.4.2", "8.24 · 5.17", "PR.DS-01"),
    "INJ-01": ("SQL montado com concatenação/f-string", "Crítica",
               "A05 Injeção", "1.2.4", "8.28", "PR.PS-06"),
    "CFG-01": ("Modo debug habilitado", "Alta",
               "A02 Configuração incorreta", "13.4.2", "8.9", "PR.PS-01"),
    "CFG-02": ("Servidor escutando em todas as interfaces (0.0.0.0)", "Média",
               "A02 Configuração incorreta", "V13", "8.20 · 8.21", "PR.IR-01"),
    "ERR-01": ("Stack trace devolvido ao cliente", "Média",
               "A10 Condições excepcionais", "16.5.1", "8.9 · 8.28", "PR.PS-01"),
    "CRS-01": ("CORS liberado para qualquer origem ('*')", "Média",
               "A02 Configuração incorreta", "3.4.2", "8.9", "PR.PS-01"),
    "JWT-01": ("Token JWT emitido sem expiração ('exp')", "Média",
               "A07 Falhas de autenticação", "9.2.1", "8.5", "PR.AA-03"),
}

NOMES_SEGREDO = re.compile(r"(secret|senha|password|passwd|token|api_?key|chave)", re.I)


# ----------------------------------------------------------------- dependências
def _versao(v: str) -> tuple:
    return tuple(int(p) if p.isdigit() else 0 for p in re.split(r"[.\-+]", v))


def ler_requirements(pasta: Path) -> dict[str, str]:
    pins = {}
    arq = pasta / "requirements.txt"
    if not arq.exists():
        return pins
    for linha in arq.read_text(encoding="utf-8").splitlines():
        linha = linha.split("#")[0].strip()
        if "==" in linha:
            nome, ver = linha.split("==", 1)
            pins[nome.strip().lower()] = ver.strip()
    return pins


def auditar_dependencias(pasta: Path) -> tuple[list[dict], str]:
    req = pasta / "requirements.txt"
    exe = shutil.which("pip-audit")
    if exe:
        proc = subprocess.run([exe, "-r", str(req), "-f", "json", "--progress-spinner", "off"],
                              capture_output=True, text=True)
        try:
            dados = json.loads(proc.stdout)
            achados = []
            for dep in dados.get("dependencies", dados if isinstance(dados, list) else []):
                for v in dep.get("vulns", []):
                    achados.append({"regra": "DEP-01", "arquivo": "requirements.txt", "linha": 0,
                                    "detalhe": f"{dep['name']}=={dep['version']}: {v['id']} "
                                               f"(corrigida em {', '.join(v.get('fix_versions', [])) or '?'})"})
            return achados, f"pip-audit ({exe})"
        except (json.JSONDecodeError, KeyError):
            pass  # cai para o recorte offline
    base = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    pins = ler_requirements(pasta)
    achados = []
    for av in base["avisos"]:
        ver = pins.get(av["pacote"])
        if ver is None:
            continue
        for ini, fim in av["afetadas"]:
            if _versao(ini) <= _versao(ver) < _versao(fim):
                achados.append({"regra": "DEP-01", "arquivo": "requirements.txt", "linha": 0,
                                "detalhe": f"{av['pacote']}=={ver}: {av['id']} / {av['ghsa']} "
                                           f"(CVSS {av['cvss']}, corrigida em {av['corrigida']})"})
                break
    return achados, f"recorte offline de avisos públicos consultado em {base['consultado_em']} (pip-audit não instalado)"


# ----------------------------------------------------------------- código (AST)
class Verificador(ast.NodeVisitor):
    def __init__(self, arquivo: str):
        self.arquivo = arquivo
        self.achados: list[dict] = []
        self._strings_fmt: set[str] = set()   # variáveis atribuídas com f-string/concatenação
        self._em_errorhandler = False

    def add(self, regra, no, detalhe):
        self.achados.append({"regra": regra, "arquivo": self.arquivo,
                             "linha": getattr(no, "lineno", 0), "detalhe": detalhe})

    @staticmethod
    def _dinamica(no) -> bool:
        return isinstance(no, ast.JoinedStr) or (
            isinstance(no, ast.BinOp) and isinstance(no.op, (ast.Add, ast.Mod))) or (
            isinstance(no, ast.Call) and isinstance(no.func, ast.Attribute) and no.func.attr == "format")

    def visit_Assign(self, no):
        for alvo in no.targets:
            nome = None
            if isinstance(alvo, ast.Name):
                nome = alvo.id
            elif isinstance(alvo, ast.Subscript) and isinstance(alvo.slice, ast.Constant):
                nome = str(alvo.slice.value)
            if nome and isinstance(no.value, ast.Constant) and isinstance(no.value.value, str):
                valor = no.value.value
                if NOMES_SEGREDO.search(nome) and len(valor) >= 6 and not valor.startswith(("scrypt:", "pbkdf2:")):
                    self.add("SEC-01", no, f"{nome} = '{valor[:4]}…' ({len(valor)} caracteres)")
                if nome == "Access-Control-Allow-Origin" and valor == "*":
                    self.add("CRS-01", no, "Access-Control-Allow-Origin: *")
            if nome == "DEBUG" and isinstance(no.value, ast.Constant) and no.value.value is True:
                self.add("CFG-01", no, "config['DEBUG'] = True")
            if isinstance(alvo, ast.Name) and self._dinamica(no.value):
                self._strings_fmt.add(alvo.id)
        self.generic_visit(no)

    def visit_FunctionDef(self, no):
        decor = [ast.unparse(d) for d in no.decorator_list]
        anterior, self._em_errorhandler = self._em_errorhandler, any("errorhandler" in d for d in decor)
        salvos, self._strings_fmt = self._strings_fmt, set()
        self.generic_visit(no)
        self._em_errorhandler, self._strings_fmt = anterior, salvos

    def visit_Call(self, no):
        f = ast.unparse(no.func)
        # hash rápido
        if f in ("hashlib.md5", "hashlib.sha1", "md5", "sha1"):
            self.add("CRY-01", no, f"{f}(...) usado para derivar hash")
        if f in ("hashlib.sha256", "hashlib.sha512") and "senha" in ast.unparse(no).lower():
            self.add("CRY-01", no, f"{f} sobre senha, sem KDF")
        # SQL dinâmico
        if isinstance(no.func, ast.Attribute) and no.func.attr in ("execute", "executemany", "executescript") and no.args:
            a = no.args[0]
            if self._dinamica(a) or (isinstance(a, ast.Name) and a.id in self._strings_fmt):
                self.add("INJ-01", no, f"{f}({ast.unparse(a)[:60]})")
        # app.run(debug=True, host='0.0.0.0')
        if isinstance(no.func, ast.Attribute) and no.func.attr == "run":
            for kw in no.keywords:
                if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self.add("CFG-01", no, "app.run(debug=True)")
                if kw.arg == "host" and isinstance(kw.value, ast.Constant) and kw.value.value == "0.0.0.0":
                    self.add("CFG-02", no, "app.run(host='0.0.0.0')")
        # stack trace devolvido
        if f == "traceback.format_exc" and self._em_errorhandler:
            self.add("ERR-01", no, "traceback.format_exc() dentro de @errorhandler")
        # JWT sem exp
        if f == "jwt.encode" and no.args and isinstance(no.args[0], ast.Dict):
            chaves = {k.value for k in no.args[0].keys if isinstance(k, ast.Constant)}
            if "exp" not in chaves:
                self.add("JWT-01", no, f"payload com {sorted(chaves)} e sem 'exp'")
        self.generic_visit(no)


def auditar_codigo(pasta: Path) -> list[dict]:
    achados = []
    for py in sorted(pasta.rglob("*.py")):
        rel = py.relative_to(pasta).as_posix()
        v = Verificador(rel)
        v.visit(ast.parse(py.read_text(encoding="utf-8"), filename=rel))
        achados.extend(v.achados)
    for env in pasta.rglob(".env"):
        achados.append({"regra": "SEC-02", "arquivo": env.relative_to(pasta).as_posix(), "linha": 0,
                        "detalhe": "arquivo .env dentro do projeto"})
    return achados


# ----------------------------------------------------------------- relatório
def gerar(pasta_nome: str) -> int:
    pasta = (RAIZ / pasta_nome).resolve()
    if not pasta.is_dir():
        print(f"Pasta não encontrada: {pasta}", file=sys.stderr)
        return 2
    deps, fonte = auditar_dependencias(pasta)
    achados = deps + auditar_codigo(pasta)
    ordem = {"Crítica": 0, "Alta": 1, "Média": 2, "Baixa": 3}
    achados.sort(key=lambda a: (ordem[REGRAS[a["regra"]][1]], a["regra"], a["arquivo"], a["linha"]))

    agora = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    linhas = [f"# Auditoria automatizada: `{pasta_nome}`", "",
              f"- Executada em: {agora}",
              f"- Dependências: {fonte}",
              f"- Código: análise estática (AST) de {len(list(pasta.rglob('*.py')))} arquivo(s) Python",
              f"- **Total de achados: {len(achados)}**", "",
              "| # | Regra | Severidade | Onde | Evidência | OWASP Top 10:2025 | ASVS 5.0 | ISO 27002 | NIST CSF |",
              "|---|---|---|---|---|---|---|---|---|"]
    for i, a in enumerate(achados, 1):
        t, sev, owasp, asvs, iso, nist = REGRAS[a["regra"]]
        onde = a["arquivo"] + (f":{a['linha']}" if a["linha"] else "")
        linhas.append(f"| {i} | {a['regra']} {t} | {sev} | `{onde}` | {a['detalhe']} | {owasp} | {asvs} | {iso} | {nist} |")
    if not achados:
        linhas.append("| - | Nenhum achado | - | - | - | - | - | - | - |")
    texto = "\n".join(linhas) + "\n"

    saida = RAIZ / "evidencias"
    saida.mkdir(exist_ok=True)
    (saida / f"auditoria_{pasta_nome}.md").write_text(texto, encoding="utf-8")
    (saida / f"auditoria_{pasta_nome}.json").write_text(
        json.dumps({"pasta": pasta_nome, "executada_em": agora, "fonte_dependencias": fonte,
                    "achados": achados}, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"Auditoria de {pasta_nome} | dependências via: {fonte}")
    for a in achados:
        onde = a["arquivo"] + (f":{a['linha']}" if a["linha"] else "")
        print(f"  [{REGRAS[a['regra']][1]:<7}] {a['regra']}  {onde:<22} {a['detalhe']}")
    print(f"Total: {len(achados)} achado(s). Relatório: evidencias/auditoria_{pasta_nome}.md")
    return 1 if achados else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("uso: python auditoria/auditar.py <app_antes|app_depois>", file=sys.stderr)
        sys.exit(2)
    sys.exit(gerar(sys.argv[1]))
