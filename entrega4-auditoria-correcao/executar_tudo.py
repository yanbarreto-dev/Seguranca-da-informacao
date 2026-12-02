"""
Gera TODAS as evidências da Entrega 4 de uma vez (antes -> correção -> reteste).

    python executar_tudo.py

Saídas em evidencias/:
  auditoria_app_antes.md/.json   auditoria_app_depois.md/.json   (auditor: dependências, segredos, código)
  1_auditoria_antes.txt          4_auditoria_depois.txt          (saída de terminal)
  2_testes_antes.txt             5_testes_depois.txt             (pytest: falham antes, passam depois)
  3_demonstracao_antes.txt       6_demonstracao_depois.txt       (prova de conceito de cada achado)
  resumo_reteste.md                                              (quadro antes x depois)
"""
import os
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path

RAIZ = Path(__file__).resolve().parent
EVID = RAIZ / "evidencias"
PY = sys.executable


def rodar(nome, args, env_extra=None):
    env = dict(os.environ, PYTHONIOENCODING="utf-8", **(env_extra or {}))
    cab = f"$ {' '.join(['python'] + args[1:])}" if args[0] == PY else "$ " + " ".join(args)
    if env_extra:
        cab = " ".join(f"{k}={v}" for k, v in env_extra.items()) + " " + cab[2:]
        cab = "$ " + cab
    print("\n" + "=" * 78 + f"\n{cab}\n" + "=" * 78, flush=True)
    p = subprocess.run(args, cwd=RAIZ, env=env, capture_output=True, text=True, encoding="utf-8")
    saida = p.stdout + p.stderr
    print(saida, flush=True)
    (EVID / nome).write_text(
        f"# Executado em {datetime.now():%d/%m/%Y %H:%M:%S} | Python {sys.version.split()[0]}\n{cab}\n\n{saida}"
        f"\n[código de saída: {p.returncode}]\n", encoding="utf-8")
    return saida, p.returncode


def contar_pytest(saida):
    m_f = re.search(r"(\d+) failed", saida)
    m_p = re.search(r"(\d+) passed", saida)
    return int(m_p.group(1)) if m_p else 0, int(m_f.group(1)) if m_f else 0


def main():
    EVID.mkdir(exist_ok=True)
    res = {}
    for i, versao in ((1, "antes"), (4, "depois")):
        aud, _ = rodar(f"{i}_auditoria_{versao}.txt", [PY, "auditoria/auditar.py", f"app_{versao}"])
        tst, _ = rodar(f"{i+1}_testes_{versao}.txt", [PY, "-m", "pytest", "-v", "-p", "no:cacheprovider"],
                       {"APP_VERSAO": versao})
        dem, _ = rodar(f"{i+2}_demonstracao_{versao}.txt", [PY, "demonstrar.py", versao])
        res[versao] = {
            "achados_auditor": int(re.search(r"Total: (\d+)", aud).group(1)),
            "testes": contar_pytest(tst),
            "testes_seg": {m.group(1): m.group(2) for m in
                           re.finditer(r"test_seguranca\.py::test_(A\d)\w*\s+(PASSED|FAILED)", tst)},
            "demo_vuln": re.search(r"(\d+) de (\d+) verificações vulneráveis", dem).group(0),
        }
        # agrega por achado: FAILED se qualquer teste daquele achado falhou
        agg = {}
        for m in re.finditer(r"test_seguranca\.py::test_(A\d)\w*\s+(PASSED|FAILED)", tst):
            agg[m.group(1)] = "FALHOU" if (agg.get(m.group(1)) == "FALHOU" or m.group(2) == "FAILED") else "PASSOU"
        res[versao]["por_achado"] = agg

    a, d = res["antes"], res["depois"]
    linhas = [
        "# Resumo do reteste: antes x depois", "",
        f"Gerado por `python executar_tudo.py` em {datetime.now():%d/%m/%Y %H:%M:%S}.", "",
        "| Indicador | Antes | Depois |", "|---|---|---|",
        f"| Achados do auditor automatizado | {a['achados_auditor']} | {d['achados_auditor']} |",
        f"| Testes que passam / falham (pytest) | {a['testes'][0]} / {a['testes'][1]} | {d['testes'][0]} / {d['testes'][1]} |",
        f"| Demonstração de ataque | {a['demo_vuln']} | {d['demo_vuln']} |", "",
        "| Achado | Teste de segurança ANTES | Teste de segurança DEPOIS (reteste) |", "|---|---|---|",
    ]
    for ach in sorted(set(a["por_achado"]) | set(d["por_achado"])):
        linhas.append(f"| {ach} | {a['por_achado'].get(ach, '-')} (vulnerável) | {d['por_achado'].get(ach, '-')} |"
                      if a["por_achado"].get(ach) == "FALHOU" else
                      f"| {ach} | {a['por_achado'].get(ach, '-')} | {d['por_achado'].get(ach, '-')} |")
    (EVID / "resumo_reteste.md").write_text("\n".join(linhas) + "\n", encoding="utf-8")
    print("\n" + "\n".join(linhas))
    ok = d["achados_auditor"] == 0 and d["testes"][1] == 0
    print("\nRESULTADO:", "todas as correções verificadas no reteste." if ok else "ATENÇÃO: reteste com falhas.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
