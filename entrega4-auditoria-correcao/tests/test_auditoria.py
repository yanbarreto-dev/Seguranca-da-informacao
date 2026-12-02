"""O próprio auditor precisa ser confiável: detecta o que deve e não acusa o código corrigido."""
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "auditoria"))
import auditar  # noqa: E402


def test_auditor_detecta_todas_as_regras_no_codigo_vulneravel():
    regras = {a["regra"] for a in auditar.auditar_codigo(RAIZ / "app_antes")}
    assert {"SEC-01", "CRY-01", "INJ-01", "CFG-01", "CFG-02", "ERR-01", "CRS-01", "JWT-01"} <= regras


def test_auditor_detecta_cves_nas_dependencias_antigas():
    achados, _ = auditar.auditar_dependencias(RAIZ / "app_antes")
    assert len(achados) >= 4


def test_auditor_nao_acusa_codigo_corrigido():
    assert auditar.auditar_codigo(RAIZ / "app_depois") == []
    assert auditar.auditar_dependencias(RAIZ / "app_depois")[0] == []


def test_auditor_detecta_sql_com_format_e_concatenacao(tmp_path):
    (tmp_path / "x.py").write_text(
        "def f(c, u):\n"
        "    c.execute('SELECT * FROM t WHERE a = ' + u)\n"
        "    c.execute('SELECT * FROM t WHERE a = {}'.format(u))\n"
        "    c.execute('SELECT * FROM t WHERE a = ?', (u,))\n", encoding="utf-8")
    assert [a["regra"] for a in auditar.auditar_codigo(tmp_path)] == ["INJ-01", "INJ-01"]
