"""
NotasAPI - versão ANTES da auditoria (VULNERÁVEL DE PROPÓSITO).

API de notas pessoais com cadastro, login (token JWT) e CRUD de notas.
Este arquivo reproduz erros comuns de quem está com pressa de publicar.
NÃO use este código fora do laboratório. A versão corrigida está em app_depois/.

Achados (ver docs/ e evidencias/):
  A1 dependências com CVEs conhecidas (requirements.txt)
  A2 segredos fixos no código
  A3 senha com MD5 sem salt
  A4 injeção de SQL na busca
  A5 IDOR: qualquer usuário lê a nota de outro
  A6 stack trace devolvido ao cliente + debug ligado
  A7 login sem limite de tentativas e com enumeração de usuários
  A8 token sem expiração
  A9 sem cabeçalhos de segurança e CORS liberado para qualquer origem
"""
import hashlib
import os
import sqlite3
import traceback

import jwt
from flask import Flask, g, jsonify, request

# A2: segredos fixos no código-fonte (vão para o Git junto com o código)
SECRET_KEY = "notas-api-chave-super-secreta-2026"
ADMIN_SENHA = "admin123"


def hash_senha(senha: str) -> str:
    # A3: MD5 é rápido demais e não tem salt -> quebrado por dicionário/rainbow table
    return hashlib.md5(senha.encode()).hexdigest()


def create_app(db_path: str | None = None) -> Flask:
    app = Flask(__name__)
    app.config["SECRET_KEY"] = SECRET_KEY
    app.config["DB_PATH"] = db_path or os.path.join(os.path.dirname(__file__), "notas_antes.db")
    app.config["DEBUG"] = True  # A6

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
        if con.execute("SELECT 1 FROM usuarios WHERE usuario='admin'").fetchone() is None:
            con.execute("INSERT INTO usuarios (usuario, senha_hash, papel) VALUES (?,?,?)",
                        ("admin", hash_senha(ADMIN_SENHA), "admin"))
            con.execute("INSERT INTO notas (dono_id, titulo, texto) VALUES (1, ?, ?)",
                        ("Acesso do servidor", "SEGREDO DO ADMIN: senha do banco de produção"))
            con.commit()

    def usuario_atual():
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        try:
            # A8: o token não tem 'exp', então vale para sempre
            return jwt.decode(auth[7:], SECRET_KEY, algorithms=["HS256"])
        except jwt.PyJWTError:
            return None

    @app.after_request
    def cabecalhos(resp):
        resp.headers["Access-Control-Allow-Origin"] = "*"  # A9
        return resp

    @app.errorhandler(Exception)
    def erro(e):
        # A6: "ajuda a depurar"... e entrega caminho de arquivos, SQL e versão ao atacante
        return jsonify(erro=str(e), trace=traceback.format_exc()), 500

    @app.post("/api/cadastro")
    def cadastro():
        dados = request.get_json()
        con = db()
        con.execute("INSERT INTO usuarios (usuario, senha_hash) VALUES (?, ?)",
                    (dados["usuario"], hash_senha(dados["senha"])))
        con.commit()
        return jsonify(ok=True), 201

    @app.post("/api/login")
    def login():
        dados = request.get_json()
        u = db().execute("SELECT * FROM usuarios WHERE usuario = ?", (dados["usuario"],)).fetchone()
        if u is None:
            return jsonify(erro="usuário não existe"), 404           # A7: enumeração
        if u["senha_hash"] != hash_senha(dados["senha"]):             # A7: sem limite de tentativas
            return jsonify(erro="senha incorreta"), 401
        token = jwt.encode({"sub": str(u["id"]), "papel": u["papel"]}, SECRET_KEY, algorithm="HS256")
        return jsonify(token=token)

    @app.get("/api/notas")
    def listar():
        u = usuario_atual()
        if not u:
            return jsonify(erro="não autenticado"), 401
        busca = request.args.get("busca", "")
        # A4: SQL montado com f-string -> injeção
        sql = f"SELECT id, titulo, texto FROM notas WHERE dono_id = {u['sub']} AND titulo LIKE '%{busca}%'"
        linhas = db().execute(sql).fetchall()
        return jsonify([dict(r) for r in linhas])

    @app.get("/api/notas/<int:nota_id>")
    def ler(nota_id):
        u = usuario_atual()
        if not u:
            return jsonify(erro="não autenticado"), 401
        # A5: não confere se a nota é do usuário (IDOR / BOLA)
        n = db().execute("SELECT id, dono_id, titulo, texto FROM notas WHERE id = ?", (nota_id,)).fetchone()
        if n is None:
            return jsonify(erro="não encontrada"), 404
        return jsonify(dict(n))

    @app.post("/api/notas")
    def criar():
        u = usuario_atual()
        if not u:
            return jsonify(erro="não autenticado"), 401
        dados = request.get_json()
        con = db()
        cur = con.execute("INSERT INTO notas (dono_id, titulo, texto) VALUES (?,?,?)",
                          (int(u["sub"]), dados["titulo"], dados["texto"]))
        con.commit()
        return jsonify(id=cur.lastrowid), 201

    return app


if __name__ == "__main__":
    # A6: debug ligado e escutando em todas as interfaces
    create_app().run(host="0.0.0.0", port=5000, debug=True)
