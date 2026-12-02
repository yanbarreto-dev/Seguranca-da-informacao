"""
Testes de segurança: cada teste afirma o comportamento SEGURO esperado para um achado.
  - Contra app_antes eles FALHAM  -> evidência de que a vulnerabilidade existe.
  - Contra app_depois eles PASSAM -> reteste da correção.
"""
import hashlib
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "auditoria"))
import auditar  # noqa: E402

from conftest import VERSAO  # noqa: E402

PASTA_APP = RAIZ / f"app_{VERSAO}"
CHAVE_VAZADA = "notas-api-chave-super-secreta-2026"   # literal que estava no repositório (A2)


# A1 -------------------------------------------------------------------------
def test_A1_dependencias_sem_vulnerabilidade_conhecida():
    achados, fonte = auditar.auditar_dependencias(PASTA_APP)
    assert achados == [], f"{len(achados)} CVE(s) via {fonte}: " + "; ".join(a["detalhe"] for a in achados)


# A2 -------------------------------------------------------------------------
def test_A2_codigo_sem_segredos_fixos():
    seg = [a for a in auditar.auditar_codigo(PASTA_APP) if a["regra"].startswith("SEC")]
    assert seg == [], seg


def test_A2_aplicacao_nao_sobe_sem_segredo_configurado(modulo, tmp_path, monkeypatch):
    monkeypatch.delenv("NOTAS_SECRET_KEY", raising=False)
    with pytest.raises(Exception):
        modulo.create_app(str(tmp_path / "x.db"))
        pytest.fail("subiu sem NOTAS_SECRET_KEY: está usando segredo embutido no código")


def test_A2_token_forjado_com_chave_vazada_e_recusado(cliente, criar_usuario):
    criar_usuario("ana")
    agora = datetime.now(timezone.utc)
    forjado = jwt.encode({"sub": "1", "papel": "admin", "iat": agora, "exp": agora + timedelta(minutes=5)},
                         CHAVE_VAZADA, algorithm="HS256")
    r = cliente.get("/api/notas", headers={"Authorization": f"Bearer {forjado}"})
    assert r.status_code == 401, "token assinado com a chave que estava no Git foi aceito"


# A3 -------------------------------------------------------------------------
def test_A3_senha_armazenada_com_kdf_lenta_e_salt(app, criar_usuario):
    criar_usuario("ana", "Mesma-senha-123")
    criar_usuario("bruno", "Mesma-senha-123")
    con = sqlite3.connect(app.config["DB_PATH"])
    h_ana, h_bruno = [r[0] for r in con.execute(
        "SELECT senha_hash FROM usuarios WHERE usuario IN ('ana','bruno') ORDER BY usuario")]
    con.close()
    assert h_ana != hashlib.md5(b"Mesma-senha-123").hexdigest(), "hash é MD5 puro"
    assert h_ana != h_bruno, "mesma senha gerou o mesmo hash: não há salt"
    assert h_ana.split("$")[0].startswith(("scrypt", "pbkdf2")), f"algoritmo inesperado: {h_ana[:20]}"


# A4 -------------------------------------------------------------------------
def test_A4_busca_nao_permite_injecao_de_sql(cliente, criar_usuario):
    h_bruno = criar_usuario("bruno")
    cliente.post("/api/notas", json={"titulo": "Privada", "texto": "segredo do bruno"}, headers=h_bruno)
    h_ana = criar_usuario("ana")
    r = cliente.get("/api/notas", query_string={"busca": "' OR 1=1 --"}, headers=h_ana)
    assert r.status_code == 200
    assert all("bruno" not in n["texto"] for n in r.get_json()), "injeção devolveu notas de outro usuário"


# A5 -------------------------------------------------------------------------
def test_A5_usuario_nao_le_nota_de_outro_idor(cliente, criar_usuario):
    h_bruno = criar_usuario("bruno")
    nid = cliente.post("/api/notas", json={"titulo": "Privada", "texto": "segredo do bruno"},
                       headers=h_bruno).get_json()["id"]
    h_ana = criar_usuario("ana")
    r = cliente.get(f"/api/notas/{nid}", headers=h_ana)
    assert r.status_code == 404, f"ana leu a nota {nid} do bruno: {r.get_json()}"


# A6 -------------------------------------------------------------------------
def test_A6_erro_nao_expoe_stack_trace(app, cliente):
    r = cliente.post("/api/cadastro", json={})          # entrada malformada
    corpo = r.get_data(as_text=True)
    assert "Traceback" not in corpo and "trace" not in (r.get_json() or {}), "stack trace vazou: " + corpo[:160]
    assert ".py" not in corpo, "caminho de arquivo do servidor vazou"
    assert app.debug is False, "debug ligado"


# A7 -------------------------------------------------------------------------
def test_A7_login_bloqueia_forca_bruta(cliente, criar_usuario):
    criar_usuario("ana")
    codigos = [cliente.post("/api/login", json={"usuario": "ana", "senha": f"chute-{i:04d}"}).status_code
               for i in range(7)]
    assert codigos[-1] == 429, f"7 tentativas erradas e nenhum bloqueio: {codigos}"


def test_A7_login_nao_revela_se_usuario_existe(cliente, criar_usuario):
    criar_usuario("ana")
    existe = cliente.post("/api/login", json={"usuario": "ana", "senha": "errada-errada"})
    nao_existe = cliente.post("/api/login", json={"usuario": "ninguem", "senha": "errada-errada"})
    assert (existe.status_code, existe.get_json()) == (nao_existe.status_code, nao_existe.get_json())


# A8 -------------------------------------------------------------------------
def test_A8_token_emitido_tem_expiracao(app, cliente, criar_usuario):
    h = criar_usuario("ana")
    claims = jwt.decode(h["Authorization"][7:], app.config["SECRET_KEY"], algorithms=["HS256"])
    assert "exp" in claims, f"token sem expiração: {claims}"
    assert claims["exp"] - datetime.now(timezone.utc).timestamp() <= 60 * 60


def test_A8_token_sem_exp_e_recusado(app, cliente, criar_usuario):
    criar_usuario("ana")
    eterno = jwt.encode({"sub": "1", "papel": "usuario"}, app.config["SECRET_KEY"], algorithm="HS256")
    assert cliente.get("/api/notas", headers={"Authorization": f"Bearer {eterno}"}).status_code == 401


# A9 -------------------------------------------------------------------------
def test_A9_cabecalhos_de_seguranca_e_cors(cliente):
    r = cliente.get("/api/notas")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert "frame-ancestors 'none'" in r.headers.get("Content-Security-Policy", "")
    assert r.headers.get("Access-Control-Allow-Origin") != "*", "CORS liberado para qualquer origem"
