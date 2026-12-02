"""Comportamento esperado da aplicação (deve passar ANTES e DEPOIS: a correção não quebrou nada)."""


def test_cadastro_login_e_crud_de_notas(cliente, criar_usuario):
    h = criar_usuario("ana")
    r = cliente.post("/api/notas", json={"titulo": "Compras", "texto": "pão e café"}, headers=h)
    assert r.status_code == 201
    nid = r.get_json()["id"]
    assert cliente.get(f"/api/notas/{nid}", headers=h).get_json()["titulo"] == "Compras"
    lista = cliente.get("/api/notas?busca=Comp", headers=h).get_json()
    assert [n["titulo"] for n in lista] == ["Compras"]


def test_login_com_senha_errada_e_recusado(cliente, criar_usuario):
    criar_usuario("bruno")
    r = cliente.post("/api/login", json={"usuario": "bruno", "senha": "errada-errada"})
    assert r.status_code == 401


def test_rota_protegida_exige_token(cliente):
    assert cliente.get("/api/notas").status_code == 401
    assert cliente.get("/api/notas", headers={"Authorization": "Bearer token-falso"}).status_code == 401
