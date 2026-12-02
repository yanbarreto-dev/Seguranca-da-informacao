"""Analisa a saída XML do Nmap e gera a tabela porta/protocolo/serviço/risco/recomendação.

Uso:
    python analisar.py --fase antes
    python analisar.py --fase depois
    python analisar.py --comparar
"""
import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

RAIZ = Path(__file__).resolve().parent
NIVEIS = ["Baixa", "Média", "Alta", "Crítica"]


def carregar_json(nome: str) -> dict:
    with open(RAIZ / nome, encoding="utf-8") as f:
        return json.load(f)


def _maior(a: str, b: str) -> str:
    return a if NIVEIS.index(a) >= NIVEIS.index(b) else b


# ---------------------------------------------------------------- leitura
def ler_nmap_xml(caminho) -> dict:
    """Lê um arquivo -oX do Nmap e devolve alvo, comando, versão e portas."""
    raiz = ET.parse(caminho).getroot()
    info = {
        "comando": raiz.get("args", ""),
        "versao_nmap": raiz.get("version", ""),
        "alvo": "",
        "portas": [],
    }
    host = raiz.find("host")
    if host is None:
        return info
    addr = host.find("address")
    if addr is not None:
        info["alvo"] = addr.get("addr", "")
    for p in host.findall("./ports/port"):
        estado = p.find("state")
        srv = p.find("service")
        scripts = {s.get("id"): s.get("output", "") for s in p.findall("script")}
        info["portas"].append({
            "porta": int(p.get("portid")),
            "proto": p.get("protocol", "tcp"),
            "estado": estado.get("state") if estado is not None else "desconhecido",
            "servico": (srv.get("name") if srv is not None else "") or "desconhecido",
            "produto": (srv.get("product", "") if srv is not None else ""),
            "versao": (srv.get("version", "") if srv is not None else ""),
            "extra": (srv.get("extrainfo", "") if srv is not None else ""),
            "tunel": (srv.get("tunnel", "") if srv is not None else ""),
            "scripts": scripts,
        })
    return info


def mesclar(infos: list) -> dict:
    """Junta várias execuções (descoberta, versões, scripts) numa visão por porta."""
    final = {"comando": " | ".join(i["comando"] for i in infos if i["comando"]),
             "versao_nmap": next((i["versao_nmap"] for i in infos if i["versao_nmap"]), ""),
             "alvo": next((i["alvo"] for i in infos if i["alvo"]), ""),
             "portas": []}
    por_chave = {}
    for info in infos:
        for p in info["portas"]:
            chave = (p["porta"], p["proto"])
            atual = por_chave.get(chave)
            if atual is None:
                por_chave[chave] = dict(p, scripts=dict(p["scripts"]))
                continue
            # prefere o registro com mais informação de serviço
            if p["produto"] and not atual["produto"]:
                for campo in ("servico", "produto", "versao", "extra", "tunel"):
                    atual[campo] = p[campo]
            elif atual["servico"] == "desconhecido" and p["servico"] != "desconhecido":
                atual["servico"] = p["servico"]
            atual["scripts"].update(p["scripts"])
    final["portas"] = sorted(por_chave.values(), key=lambda x: (x["porta"], x["proto"]))
    return final


def ler_fase(pasta) -> dict:
    arquivos = sorted(Path(pasta).glob("*.xml"))
    if not arquivos:
        raise FileNotFoundError(f"Nenhum .xml do Nmap em {pasta}. Rode varrer.py antes.")
    return mesclar([ler_nmap_xml(a) for a in arquivos])


# ---------------------------------------------------------------- análise
def nome_servico(p: dict, base: dict) -> str:
    nome = p["servico"]
    if p.get("tunel") == "ssl" and not nome.startswith("ssl/"):
        nome = "ssl/" + nome
    nome = base["aliases"].get(nome, nome)
    return nome if nome in base["servicos"] else "desconhecido"


def ajustes_por_script(nome: str, p: dict) -> list:
    """Achados extras derivados dos scripts NSE: lista de (nível, texto)."""
    out = []
    s = p["scripts"]
    if nome == "ssh":
        metodos = s.get("ssh-auth-methods", "")
        if metodos:
            if re.search(r"\bpassword\b", metodos):
                out.append(("Alta", "Aceita autenticação por senha (ssh-auth-methods)"))
            elif "publickey" in metodos:
                out.append(("Baixa", "Aceita somente chave pública (ssh-auth-methods)"))
    elif nome == "redis":
        if s.get("redis-info"):
            out.append(("Crítica", "Responde a comandos sem autenticação (redis-info)"))
    elif nome == "http":
        m = re.search(r"Server:\s*(\S+)", s.get("http-headers", ""))
        if m and re.search(r"/\d", m.group(1)):
            out.append(("Média", f"Cabeçalho Server revela a versão: {m.group(1)}"))
        elif m:
            out.append(("Baixa", "Cabeçalho Server sem número de versão"))
    return out


def classificar(p: dict, base: dict, necessarias: dict) -> dict:
    nome = nome_servico(p, base)
    ref = base["servicos"][nome]
    sev = ref["severidade"]
    achados = []
    for nivel, texto in ajustes_por_script(nome, p):
        achados.append(texto)
        sev = _maior(sev, nivel) if nivel != "Baixa" else sev
    # só chave pública reduz o risco-base do SSH; no HTTP o risco residual (sem TLS) permanece
    if nome == "ssh" and any("somente chave" in a for a in achados):
        sev = "Baixa"
    chave = f"{p['porta']}/{p['proto']}"
    necessaria = chave in necessarias
    if not necessaria and sev == "Baixa":
        sev = "Média"  # porta sem necessidade nunca fica no nível mais baixo
    versao = " ".join(x for x in (p["produto"], p["versao"]) if x)
    return {
        "porta": p["porta"], "proto": p["proto"], "estado": p["estado"],
        "servico": nome, "versao": versao or "-",
        "necessaria": ("Sim: " + necessarias[chave]) if necessaria else "Não",
        "severidade": sev,
        "risco": ref["risco"] + ((" Achados: " + "; ".join(achados) + ".") if achados else ""),
        "recomendacao": ref["recomendacao"],
        "refs": ref["refs"],
    }


def gerar_tabela(info: dict, base: dict, escopo: dict) -> list:
    necessarias = escopo.get("servicos_necessarios", {})
    linhas = [classificar(p, base, necessarias) for p in info["portas"] if p["estado"] == "open"]
    return sorted(linhas, key=lambda r: (-NIVEIS.index(r["severidade"]), r["porta"]))


# ---------------------------------------------------------------- saída
def tabela_markdown(linhas: list, titulo: str, info: dict) -> str:
    cab = ["Porta", "Protocolo", "Serviço", "Versão detectada", "Necessária?",
           "Severidade", "Risco", "Recomendação"]
    out = [f"# {titulo}", "",
           f"- Alvo: `{info.get('alvo', '')}`",
           f"- Nmap: `{info.get('versao_nmap', '')}`", "",
           "| " + " | ".join(cab) + " |", "|" + "---|" * len(cab)]
    for r in linhas:
        out.append("| " + " | ".join([
            str(r["porta"]), r["proto"], r["servico"], r["versao"], r["necessaria"],
            r["severidade"], r["risco"], r["recomendacao"]]) + " |")
    out += ["", "## Referências por serviço", "",
            "| Porta | OWASP Top 10:2025 | ASVS 5.0 | ISO/IEC 27002:2022 | NIST CSF 2.0 |",
            "|---|---|---|---|---|"]
    for r in linhas:
        f = r["refs"]
        out.append(f"| {r['porta']}/{r['proto']} | {f['owasp']} | {f['asvs']} | {f['iso']} | {f['nist']} |")
    return "\n".join(out) + "\n"


def salvar_csv(linhas: list, caminho) -> None:
    campos = ["porta", "proto", "servico", "versao", "necessaria", "severidade", "risco", "recomendacao"]
    with open(caminho, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=campos, extrasaction="ignore", delimiter=";")
        w.writeheader()
        w.writerows(linhas)


def comparar(antes: list, depois: list) -> dict:
    a = {(r["porta"], r["proto"]): r for r in antes}
    d = {(r["porta"], r["proto"]): r for r in depois}
    return {
        "fechadas": sorted(set(a) - set(d)),
        "novas": sorted(set(d) - set(a)),
        "mantidas": sorted(set(a) & set(d)),
        "antes": a, "depois": d,
    }


def comparativo_markdown(cmp: dict) -> str:
    def nome(chave, origem):
        r = cmp[origem][chave]
        return f"{chave[0]}/{chave[1]} ({r['servico']}, {r['severidade']})"
    out = ["# Comparativo antes × depois", "",
           f"- Portas abertas antes: {len(cmp['antes'])}",
           f"- Portas abertas depois: {len(cmp['depois'])}",
           f"- Redução da superfície: {len(cmp['fechadas'])} porta(s) fechada(s)", "",
           "## Portas fechadas", ""]
    out += [f"- {nome(c, 'antes')}" for c in cmp["fechadas"]] or ["- nenhuma"]
    out += ["", "## Portas novas (não esperado)", ""]
    out += [f"- {nome(c, 'depois')}" for c in cmp["novas"]] or ["- nenhuma"]
    out += ["", "## Portas mantidas", "", "| Porta | Severidade antes | Severidade depois |", "|---|---|---|"]
    for c in cmp["mantidas"]:
        out.append(f"| {c[0]}/{c[1]} ({cmp['antes'][c]['servico']}) | "
                   f"{cmp['antes'][c]['severidade']} | {cmp['depois'][c]['severidade']} |")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- CLI
def analisar_fase(fase: str) -> list:
    base, escopo = carregar_json("base_conhecimento.json"), carregar_json("escopo.json")
    pasta = RAIZ / "evidencias" / fase
    info = ler_fase(pasta)
    linhas = gerar_tabela(info, base, escopo)
    (pasta / "tabela_riscos.md").write_text(
        tabela_markdown(linhas, f"Portas e serviços ({fase})", info), encoding="utf-8")
    salvar_csv(linhas, pasta / "tabela_riscos.csv")
    print(f"[{fase}] {len(linhas)} porta(s) aberta(s). Gerado: {pasta / 'tabela_riscos.md'}")
    for r in linhas:
        print(f"  {r['porta']}/{r['proto']:<3} {r['servico']:<11} {r['severidade']:<8} necessária: {r['necessaria'][:3]}")
    return linhas


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Analisa a saída XML do Nmap.")
    ap.add_argument("--fase", choices=["antes", "depois"])
    ap.add_argument("--comparar", action="store_true")
    args = ap.parse_args(argv)
    if not args.fase and not args.comparar:
        ap.error("informe --fase antes|depois ou --comparar")
    try:
        if args.fase:
            analisar_fase(args.fase)
        if args.comparar:
            a, d = analisar_fase("antes"), analisar_fase("depois")
            texto = comparativo_markdown(comparar(a, d))
            (RAIZ / "evidencias" / "comparativo_antes_depois.md").write_text(texto, encoding="utf-8")
            print(texto)
    except FileNotFoundError as e:
        print(e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
