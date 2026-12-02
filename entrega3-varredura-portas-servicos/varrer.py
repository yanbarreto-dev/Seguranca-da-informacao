"""Executa a varredura controlada com Nmap e salva as evidências.

Uso:
    python varrer.py --fase antes
    python varrer.py --fase depois
    python varrer.py --fase antes --simular     # só mostra os comandos

Só varre alvos listados em escopo.json (autorização registrada).
"""
import argparse
import getpass
import ipaddress
import json
import os
import platform
import shutil
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path

import analisar

RAIZ = Path(__file__).resolve().parent
ALVO_PADRAO = "127.0.0.1"
NMAP_WINDOWS = [r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"]


class ForaDoEscopo(Exception):
    pass


def carregar_escopo() -> dict:
    with open(RAIZ / "escopo.json", encoding="utf-8") as f:
        return json.load(f)


def validar_alvo(alvo: str, escopo: dict) -> str:
    """Aceita só um endereço IP único presente em alvos_permitidos."""
    if alvo.lower() == "localhost":
        alvo = "127.0.0.1"
    try:
        ip = ipaddress.ip_address(alvo)
    except ValueError:
        raise ForaDoEscopo(f"'{alvo}' não é um endereço IP único (faixas e nomes não são aceitos).")
    for permitido in escopo["alvos_permitidos"]:
        if ip == ipaddress.ip_address(permitido):
            return str(ip)
    raise ForaDoEscopo(f"{alvo} NÃO está em alvos_permitidos do escopo.json. Varredura recusada.")


def periodo_vigente(escopo: dict, hoje: date = None) -> bool:
    hoje = hoje or date.today()
    p = escopo["autorizacao"]["periodo"]
    return date.fromisoformat(p["inicio"]) <= hoje <= date.fromisoformat(p["fim"])


def achar_nmap() -> str:
    caminho = shutil.which("nmap")
    if caminho:
        return caminho
    for c in NMAP_WINDOWS:
        if os.path.exists(c):
            return c
    return ""


def _base(fase: str) -> Path:
    return RAIZ / "evidencias" / fase


def cmd_descoberta(fase: str, alvo: str, escopo: dict, nmap: str = "nmap") -> list:
    return [nmap, "-sT", "-Pn", "-n", "-p", escopo["portas_permitidas"], "--open",
            "-oA", str(_base(fase) / "01_descoberta"), alvo]


def cmd_servicos(fase: str, alvo: str, portas: list, nmap: str = "nmap") -> list:
    return [nmap, "-sT", "-sV", "-Pn", "-n", "-p", ",".join(map(str, portas)),
            "--version-intensity", "5", "-oA", str(_base(fase) / "02_servicos"), alvo]


def cmd_scripts(fase: str, alvo: str, portas: list, scripts: list, nome: str, nmap: str = "nmap") -> list:
    cmd = [nmap, "-sT", "-Pn", "-n", "-p", ",".join(map(str, portas)),
           "--script", ",".join(scripts)]
    if "ssh-auth-methods" in scripts:
        cmd += ["--script-args", "ssh.user=lab"]
    return cmd + ["-oA", str(_base(fase) / nome), alvo]


# scripts por tipo de serviço; todos precisam estar em scripts_nse_permitidos
PLANO_SCRIPTS = [
    ("ssh", "03_ssh", ["ssh-auth-methods", "ssh2-enum-algos", "ssh-hostkey"]),
    ("http", "04_http", ["http-title", "http-headers"]),
    ("redis", "05_redis", ["redis-info"]),
]


def portas_do_servico(info: dict, prefixo: str) -> list:
    return [p["porta"] for p in info["portas"]
            if p["estado"] == "open" and p["servico"].startswith(prefixo)]


class Registro:
    def __init__(self, fase: str, alvo: str, nmap: str):
        self.caminho = _base(fase) / "registro_execucao.txt"
        self.caminho.parent.mkdir(parents=True, exist_ok=True)
        agora = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        versao = ""
        if nmap:
            try:
                versao = subprocess.run([nmap, "--version"], capture_output=True, text=True,
                                        timeout=15).stdout.splitlines()[0]
            except Exception:
                versao = "(não foi possível ler a versão)"
        self.linhas = [f"Fase: {fase}", f"Data/hora: {agora}", f"Alvo: {alvo}",
                       f"Máquina: {platform.node()} ({platform.system()} {platform.release()})",
                       f"Usuário: {getpass.getuser()}", f"Nmap: {versao}", "", "Comandos executados:"]

    def comando(self, argv: list, codigo=None):
        sufixo = "" if codigo is None else f"   -> código de saída {codigo}"
        self.linhas.append("  " + " ".join(argv) + sufixo)

    def salvar(self):
        self.caminho.write_text("\n".join(self.linhas) + "\n", encoding="utf-8")


def executar(argv: list, registro: Registro) -> int:
    print("\n$ " + " ".join(argv), flush=True)
    codigo = subprocess.run(argv).returncode
    registro.comando(argv, codigo)
    return codigo


def rodar(fase: str, alvo: str, simular: bool) -> int:
    escopo = carregar_escopo()
    try:
        alvo = validar_alvo(alvo, escopo)
    except ForaDoEscopo as e:
        print(f"RECUSADO: {e}", file=sys.stderr)
        return 3
    if not periodo_vigente(escopo):
        p = escopo["autorizacao"]["periodo"]
        print(f"AVISO: hoje está fora do período autorizado ({p['inicio']} a {p['fim']}). "
              "Atualize escopo.json se a autorização foi renovada.", file=sys.stderr)

    if simular:
        print(f"[simulação] alvo autorizado: {alvo}")
        print("$ " + " ".join(cmd_descoberta(fase, alvo, escopo)))
        print("$ " + " ".join(cmd_servicos(fase, alvo, ["<portas abertas>"])))
        for _, nome, scripts in PLANO_SCRIPTS:
            print("$ " + " ".join(cmd_scripts(fase, alvo, ["<portas>"], scripts, nome)))
        return 0

    nmap = achar_nmap()
    if not nmap:
        print("Nmap não encontrado. Instale em https://nmap.org/download e abra um novo terminal.",
              file=sys.stderr)
        return 2

    _base(fase).mkdir(parents=True, exist_ok=True)
    for antigo in _base(fase).glob("0*"):
        antigo.unlink()  # evita misturar execuções diferentes na mesma fase
    reg = Registro(fase, alvo, nmap)

    if executar(cmd_descoberta(fase, alvo, escopo, nmap), reg) != 0:
        reg.salvar()
        return 1
    abertas = [p["porta"] for p in analisar.ler_nmap_xml(_base(fase) / "01_descoberta.xml")["portas"]]
    if not abertas:
        print("Nenhuma porta aberta encontrada. O laboratório está no ar? (docker compose ps)",
              file=sys.stderr)
        reg.salvar()
        return 1

    executar(cmd_servicos(fase, alvo, abertas, nmap), reg)
    info = analisar.ler_nmap_xml(_base(fase) / "02_servicos.xml")
    permitidos = set(escopo["scripts_nse_permitidos"])
    for prefixo, nome, scripts in PLANO_SCRIPTS:
        assert set(scripts) <= permitidos, "script fora do escopo"
        portas = portas_do_servico(info, prefixo)
        if portas:
            executar(cmd_scripts(fase, alvo, portas, scripts, nome, nmap), reg)
    reg.salvar()
    print(f"\nEvidências salvas em {_base(fase)}\nPróximo passo: python analisar.py --fase {fase}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Varredura controlada com Nmap (laboratório).")
    ap.add_argument("--fase", required=True, choices=["antes", "depois"])
    ap.add_argument("--alvo", default=ALVO_PADRAO)
    ap.add_argument("--simular", action="store_true", help="mostra os comandos sem executar")
    a = ap.parse_args(argv)
    return rodar(a.fase, a.alvo, a.simular)


if __name__ == "__main__":
    sys.exit(main())
