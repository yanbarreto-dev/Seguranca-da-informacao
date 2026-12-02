"""
Os MESMOS testes rodam contra as duas versões:

    APP_VERSAO=antes  python -m pytest -v    -> os testes de segurança FALHAM (vulnerabilidade comprovada)
    APP_VERSAO=depois python -m pytest -v    -> todos PASSAM (reteste da correção)

No Windows (PowerShell): $env:APP_VERSAO="antes"; python -m pytest -v
"""
import importlib.util
import os
import secrets
import sys
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent
VERSAO = os.environ.get("APP_VERSAO", "depois")
if VERSAO not in ("antes", "depois"):
    raise SystemExit("APP_VERSAO deve ser 'antes' ou 'depois'")


def _carregar_modulo():
    caminho = RAIZ / f"app_{VERSAO}" / "app.py"
    spec = importlib.util.spec_from_file_location(f"notas_app_{VERSAO}", caminho)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def pytest_report_header(config):
    return f"NotasAPI - versão testada: app_{VERSAO}"


@pytest.fixture(scope="session")
def modulo():
    return _carregar_modulo()


@pytest.fixture
def app(modulo, tmp_path, monkeypatch):
    monkeypatch.setenv("NOTAS_SECRET_KEY", secrets.token_urlsafe(48))   # gerado na hora, só para o teste
    monkeypatch.delenv("NOTAS_ADMIN_SENHA", raising=False)
    a = modulo.create_app(str(tmp_path / "teste.db"))
    a.config["TESTING"] = True
    return a


@pytest.fixture
def cliente(app):
    return app.test_client()


@pytest.fixture
def criar_usuario(cliente):
    def _criar(usuario, senha="Senha-de-teste-123"):
        r = cliente.post("/api/cadastro", json={"usuario": usuario, "senha": senha})
        assert r.status_code == 201, r.get_json()
        r = cliente.post("/api/login", json={"usuario": usuario, "senha": senha})
        assert r.status_code == 200, r.get_json()
        return {"Authorization": "Bearer " + r.get_json()["token"]}
    return _criar
