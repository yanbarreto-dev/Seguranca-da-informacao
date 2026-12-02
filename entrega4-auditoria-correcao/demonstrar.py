"""
Prova de conceito de cada achado, lado a lado (para o relatório e para o vídeo).

    python demonstrar.py antes     -> mostra o ataque funcionando
    python demonstrar.py depois    -> mostra o mesmo ataque bloqueado

Tudo roda em memória com o cliente de testes do Flask, num banco SQLite temporário:
nenhuma porta é aberta e nenhum dado real é usado.
"""
import hashlib
import importlib.util
import json
import os
import secrets
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

import logging

import jwt

RAIZ = Path(__file__).resolve().parent
CHAVE_VAZADA = "notas-api-chave-super-secreta-2026"


def carregar(versao):
    spec = importlib.util.spec_from_file_location(f"app_{versao}", RAIZ / f"app_{versao}" / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def curto(obj, n=150):
    s = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
    s = s.replace("\n", "\\n")
    return s if len(s) <= n else s[:n] + "…"


def main(versao):
    logs = []  # guarda o log do servidor e imprime logo abaixo do caso que o gerou

    class Coletor(logging.Handler):
        def emit(self, rec):
            logs.append(f"      [log do servidor] {rec.levelname} {rec.getMessage()}")

    logging.getLogger("notasapi").addHandler(Coletor(level=logging.WARNING))
    logging.getLogger("notasapi").setLevel(logging.WARNING)
    os.environ["NOTAS_SECRET_KEY"] = secrets.token_urlsafe(48)
    os.environ.pop("NOTAS_ADMIN_SENHA", None)
    mod = carregar(versao)
    pasta = tempfile.mkdtemp()
    app = mod.create_app(os.path.join(pasta, "demo.db"))
    c = app.test_client()
    resultado = []

    def caso(cod, titulo, vulneravel, evidencia):
        estado = "VULNERÁVEL" if vulneravel else "CORRIGIDO "
        print(f"\n[{cod}] {titulo}\n      -> {estado} | {evidencia}")
        for linha in logs:
            print(linha)
        logs.clear()
        resultado.append((cod, vulneravel))

    def entrar(u, s="Senha-de-teste-123"):
        c.post("/api/cadastro", json={"usuario": u, "senha": s})
        return {"Authorization": "Bearer " + c.post("/api/login", json={"usuario": u, "senha": s}).get_json()["token"]}

    print(f"=== NotasAPI: demonstração dos achados | versão: app_{versao} ===")
    h_bruno = entrar("bruno")
    nid = c.post("/api/notas", json={"titulo": "Privada", "texto": "segredo do bruno"}, headers=h_bruno).get_json()["id"]
    h_ana = entrar("ana")
    logs.clear()

    # A2 -- token forjado com a chave que estava no código
    agora = int(time.time())
    forjado = jwt.encode({"sub": "1", "papel": "admin", "iat": agora, "exp": agora + 300},
                         CHAVE_VAZADA, algorithm="HS256")
    r = c.get("/api/notas", headers={"Authorization": f"Bearer {forjado}"})
    caso("A2", "Token forjado com a SECRET_KEY que estava no Git", r.status_code == 200,
         f"GET /api/notas com token forjado -> HTTP {r.status_code}")

    # A3 -- hash da senha no banco
    con = sqlite3.connect(app.config["DB_PATH"])
    h = con.execute("SELECT senha_hash FROM usuarios WHERE usuario='ana'").fetchone()[0]
    con.close()
    md5 = h == hashlib.md5(b"Senha-de-teste-123").hexdigest()
    caso("A3", "Como a senha da ana está guardada no banco", md5, f"senha_hash = {curto(h, 70)}")

    # A4 -- injeção de SQL
    r = c.get("/api/notas", query_string={"busca": "' OR 1=1 --"}, headers=h_ana)
    vaza = "segredo do bruno" in r.get_data(as_text=True)
    caso("A4", "Busca com  ' OR 1=1 --  (logada como ana)", vaza, f"HTTP {r.status_code} {curto(r.get_json())}")

    # A5 -- IDOR
    r = c.get(f"/api/notas/{nid}", headers=h_ana)
    caso("A5", f"ana pede a nota {nid}, que é do bruno (IDOR)", r.status_code == 200,
         f"HTTP {r.status_code} {curto(r.get_json())}")

    # A6 -- erro com stack trace
    r = c.post("/api/cadastro", json={})
    corpo = r.get_data(as_text=True)
    caso("A6", "Cadastro com JSON vazio (entrada inesperada)", "Traceback" in corpo,
         f"HTTP {r.status_code} {curto(corpo, 120)}")

    # A7 -- força bruta e enumeração
    cod = [c.post("/api/login", json={"usuario": "ana", "senha": f"chute-{i}"}).status_code for i in range(7)]
    caso("A7", "7 senhas erradas seguidas para a ana", 429 not in cod, f"respostas: {cod}")
    a = c.post("/api/login", json={"usuario": "bruno", "senha": "errada-123"})
    b = c.post("/api/login", json={"usuario": "naoexiste", "senha": "errada-123"})
    caso("A7", "Login de usuário existente x inexistente", a.get_json() != b.get_json(),
         f"bruno: {a.status_code} {curto(a.get_json())} | naoexiste: {b.status_code} {curto(b.get_json())}")

    # A8 -- token sem expiração
    claims = jwt.decode(h_ana["Authorization"][7:], options={"verify_signature": False})
    caso("A8", "Campos do token emitido no login", "exp" not in claims, f"claims = {sorted(claims)}")

    # A9 -- cabeçalhos
    r = c.get("/api/notas")
    hs = {k: v for k, v in r.headers.items() if k not in ("Content-Type", "Content-Length")}
    caso("A9", "Cabeçalhos de segurança da resposta", r.headers.get("X-Content-Type-Options") is None,
         curto(hs, 160))

    vuln = sum(1 for _, v in resultado if v)
    print(f"\nResumo app_{versao}: {vuln} de {len(resultado)} verificações vulneráveis.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("antes", "depois"):
        print("uso: python demonstrar.py <antes|depois>", file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
