"""
NotasAPI - versão DEPOIS da auditoria (corrigida).

Cada correção está marcada com o código do achado (A1 a A9) usado no relatório.
"""
import logging
import os
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

log = logging.getLogger("notasapi.seguranca")

# A3: KDF lenta com salt aleatório (scrypt N=2^17, r=8, p=1, salt de 16 bytes).
# Parâmetros da OWASP Password Storage Cheat Sheet; a comparação é feita pela
# biblioteca (check_password_hash usa hmac.compare_digest, em tempo constante).
METODO_HASH = "scrypt:131072:8:1"
# Hash "falso" para gastar o mesmo tempo quando o usuário não existe (A7: evita
# enumeração por tempo de resposta).
_HASH_FALSO = generate_password_hash("senha-inexistente-para-tempo-constante", method=METODO_HASH)

SENHA_MIN = 8                 # ASVS 6.2.1
MAX_FALHAS = 5                # A7: tentativas antes do bloqueio
JANELA_BLOQUEIO = 15 * 60     # segundos
VALIDADE_TOKEN = timedelta(minutes=30)  # A8


class ConfiguracaoInvalida(RuntimeError):
    pass


def _ler_segredo() -> str:
    # A2: o segredo vem do ambiente (ou de um cofre que o injeta no ambiente).
    # Sem segredo forte a aplicação NÃO sobe (falha segura, não usa valor padrão).
    chave = os.environ.get("NOTAS_SECRET_KEY", "")
    if len(chave) < 32:
        raise ConfiguracaoInvalida(
            "Defina NOTAS_SECRET_KEY com pelo menos 32 caracteres aleatórios "
            "(ex.: python -c \"import secrets; print(secrets.token_urlsafe(48))\")."
        )
    return chave


class LimitadorTentativas:
    """A7: conta falhas por (usuário, IP) em memória. Em produção: Redis/WAF."""

    def __init__(self):
        self._falhas: dict[tuple[str, str], list[float]] = {}
        self._trava = threading.Lock()

    def _recentes(self, chave, agora):
        return [t for t in self._falhas.get(chave, []) if agora - t < JANELA_BLOQUEIO]

    def bloqueado(self, chave) -> bool:
        with self._trava:
            agora = time.monotonic()
            self._falhas[chave] = self._recentes(chave, agora)
            return len(self._falhas[chave]) >= MAX_FALHAS

    def falhou(self, chave):
        with self._trava:
            self._falhas.setdefault(chave, []).append(time.monotonic())

    def limpar(self, chave):
        with self._trava:
            self._falhas.pop(chave, None)


def create_app(db_path: str | None = None) -> Flask:
    app = Flask(__name__)
    segredo = _ler_segredo()
    app.config["SECRET_KEY"] = segredo
    app.config["DB_PATH"] = db_path or os.environ.get(
        "NOTAS_DB", os.path.join(os.path.dirname(__file__), "notas_depois.db"))
    app.config["DEBUG"] = False                      # A6
    app.config["PROPAGATE_EXCEPTIONS"] = False       # A6
    limitador = LimitadorTentativas()

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DB_PATH"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def fechar(_exc):
        con = g.pop("db", None)
        if con is not None:
            con.close()

    with app.app_context():
        con = db()
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario TEXT UNIQUE NOT NULL,
                senha_hash TEXT NOT NULL,
                papel TEXT NOT NULL DEFAULT 'usuario');
            CREATE TABLE IF NOT EXISTS notas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                dono_id INTEGER NOT NULL,
                titulo TEXT NOT NULL,
                texto TEXT NOT NULL);
            """
        )
        # A2: o admin só é criado se a senha vier do ambiente; nunca há senha padrão.
        senha_admin = os.environ.get("NOTAS_ADMIN_SENHA")
        if senha_admin and con.execute("SELECT 1 FROM usuarios WHERE usuario='admin'").fetchone() is None:
            con.execute("INSERT INTO usuarios (usuario, senha_hash, papel) VALUES (?,?,?)",
                        ("admin", generate_password_hash(senha_admin, method=METODO_HASH), "admin"))
            con.commit()

    # ------------------------------------------------------------------ helpers
    def json_obrigatorio(*campos):
        dados = request.get_json(silent=True)
        if not isinstance(dados, dict):
            return None
        if any(not isinstance(dados.get(c), str) or not dados.get(c) for c in campos):
            return None
        return dados

    def usuario_atual():
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        try:
            # A8: algoritmo fixo, assinatura e expiração obrigatórias
            return jwt.decode(auth[7:], segredo, algorithms=["HS256"],
                              options={"require": ["exp", "iat", "sub"]})
        except jwt.PyJWTError:
            return None

    # ------------------------------------------------------------------ A9
    @app.after_request
    def cabecalhos(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        # CORS: nenhum Access-Control-Allow-Origin -> navegador bloqueia origem cruzada
        return resp

    # ------------------------------------------------------------------ A6
    @app.errorhandler(HTTPException)
    def erro_http(e):
        return jsonify(erro=e.name), e.code

    @app.errorhandler(Exception)
    def erro_interno(e):
        ref = uuid.uuid4().hex[:12]
        log.exception("erro interno ref=%s rota=%s", ref, request.path)  # detalhe só no servidor
        return jsonify(erro="erro interno", referencia=ref), 500

    # ------------------------------------------------------------------ rotas
    @app.post("/api/cadastro")
    def cadastro():
        dados = json_obrigatorio("usuario", "senha")
        if dados is None:
            return jsonify(erro="informe usuario e senha"), 400
        if len(dados["senha"]) < SENHA_MIN:
            return jsonify(erro=f"a senha deve ter pelo menos {SENHA_MIN} caracteres"), 400
        con = db()
        try:
            con.execute("INSERT INTO usuarios (usuario, senha_hash) VALUES (?, ?)",
                        (dados["usuario"], generate_password_hash(dados["senha"], method=METODO_HASH)))
            con.commit()
        except sqlite3.IntegrityError:
            return jsonify(erro="não foi possível concluir o cadastro"), 400
        return jsonify(ok=True), 201

    @app.post("/api/login")
    def login():
        dados = json_obrigatorio("usuario", "senha")
        if dados is None:
            return jsonify(erro="informe usuario e senha"), 400
        chave = (dados["usuario"].lower(), request.remote_addr or "?")
        if limitador.bloqueado(chave):
            log.warning("login bloqueado usuario=%r ip=%s", dados["usuario"], chave[1])
            return jsonify(erro="muitas tentativas; tente novamente mais tarde"), 429

        u = db().execute("SELECT * FROM usuarios WHERE usuario = ?", (dados["usuario"],)).fetchone()
        hash_ref = u["senha_hash"] if u is not None else _HASH_FALSO
        senha_ok = check_password_hash(hash_ref, dados["senha"])
        if u is None or not senha_ok:
            limitador.falhou(chave)
            log.warning("falha de login usuario=%r ip=%s", dados["usuario"], chave[1])  # sem a senha
            return jsonify(erro="usuário ou senha inválidos"), 401  # A7: mesma resposta

        limitador.limpar(chave)
        agora = datetime.now(timezone.utc)
        token = jwt.encode({"sub": str(u["id"]), "papel": u["papel"], "iat": agora,
                            "exp": agora + VALIDADE_TOKEN}, segredo, algorithm="HS256")
        log.info("login ok usuario=%r ip=%s", dados["usuario"], chave[1])
        return jsonify(token=token, expira_em=int(VALIDADE_TOKEN.total_seconds()))

    @app.get("/api/notas")
    def listar():
        u = usuario_atual()
        if not u:
            return jsonify(erro="não autenticado"), 401
        busca = request.args.get("busca", "")
        # A4: consulta parametrizada; o texto da busca nunca vira SQL
        linhas = db().execute(
            "SELECT id, titulo, texto FROM notas WHERE dono_id = ? AND titulo LIKE ?",
            (int(u["sub"]), f"%{busca}%"),
        ).fetchall()
        return jsonify([dict(r) for r in linhas])

    @app.get("/api/notas/<int:nota_id>")
    def ler(nota_id):
        u = usuario_atual()
        if not u:
            return jsonify(erro="não autenticado"), 401
        # A5: a nota só é encontrada se pertencer ao usuário do token.
        # Responde 404 (e não 403) para não confirmar que o id existe.
        n = db().execute("SELECT id, titulo, texto FROM notas WHERE id = ? AND dono_id = ?",
                         (nota_id, int(u["sub"]))).fetchone()
        if n is None:
            log.warning("acesso negado nota=%s usuario=%s", nota_id, u["sub"])
            return jsonify(erro="não encontrada"), 404
        return jsonify(dict(n))

    @app.post("/api/notas")
    def criar():
        u = usuario_atual()
        if not u:
            return jsonify(erro="não autenticado"), 401
        dados = json_obrigatorio("titulo", "texto")
        if dados is None:
            return jsonify(erro="informe titulo e texto"), 400
        con = db()
        cur = con.execute("INSERT INTO notas (dono_id, titulo, texto) VALUES (?,?,?)",
                          (int(u["sub"]), dados["titulo"][:200], dados["texto"][:5000]))
        con.commit()
        return jsonify(id=cur.lastrowid), 201

    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    # A6: sem debug e só na interface local; em produção, rodar atrás de um
    # servidor WSGI (gunicorn/waitress) e de um proxy com TLS.
    create_app().run(host="127.0.0.1", port=5000, debug=False)
