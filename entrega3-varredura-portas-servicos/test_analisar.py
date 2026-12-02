import tempfile
import unittest
from pathlib import Path

import analisar

RAIZ = Path(__file__).resolve().parent
BASE = analisar.carregar_json("base_conhecimento.json")
ESCOPO = analisar.carregar_json("escopo.json")


def linhas(fase):
    info = analisar.ler_fase(RAIZ / "fixtures" / fase)
    return {(r["porta"]): r for r in analisar.gerar_tabela(info, BASE, ESCOPO)}


class TestLeitura(unittest.TestCase):
    def test_le_portas_e_versao(self):
        info = analisar.ler_nmap_xml(RAIZ / "fixtures/antes/02_servicos.xml")
        self.assertEqual(info["alvo"], "127.0.0.1")
        self.assertEqual([p["porta"] for p in info["portas"]], [2222, 2223, 5432, 6379, 8080])
        self.assertEqual(info["portas"][0]["produto"], "OpenSSH")

    def test_mescla_descoberta_versoes_e_scripts(self):
        info = analisar.ler_fase(RAIZ / "fixtures/antes")
        p2222 = next(p for p in info["portas"] if p["porta"] == 2222)
        self.assertEqual(p2222["servico"], "ssh")           # nome da descoberta foi substituído
        self.assertIn("password", p2222["scripts"]["ssh-auth-methods"])
        self.assertEqual(len(info["portas"]), 5)            # sem duplicar portas

    def test_pasta_sem_xml_falha_com_mensagem(self):
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(FileNotFoundError):
                analisar.ler_fase(t)


class TestClassificacao(unittest.TestCase):
    def test_antes(self):
        r = linhas("antes")
        self.assertEqual(r[6379]["severidade"], "Crítica")   # Redis sem autenticação
        self.assertEqual(r[2222]["severidade"], "Alta")      # SSH com senha
        self.assertEqual(r[5432]["severidade"], "Alta")
        self.assertEqual(r[2223]["severidade"], "Baixa")     # SSH só chave, necessária
        self.assertEqual(r[8080]["severidade"], "Média")     # versão do nginx exposta
        self.assertIn("revela a versão", r[8080]["risco"])

    def test_necessidade_vem_do_escopo(self):
        r = linhas("antes")
        self.assertTrue(r[8080]["necessaria"].startswith("Sim"))
        self.assertTrue(r[2223]["necessaria"].startswith("Sim"))
        for porta in (2222, 5432, 6379):
            self.assertEqual(r[porta]["necessaria"], "Não")

    def test_depois_http_remove_versao_mas_mantem_risco_residual_sem_tls(self):
        r = linhas("depois")
        self.assertIn("sem número de versão", r[8080]["risco"])
        self.assertNotIn("revela a versão", r[8080]["risco"])
        self.assertEqual(r[8080]["severidade"], "Média")   # ainda sem TLS

    def test_servico_desconhecido_usa_fallback(self):
        p = {"porta": 9999, "proto": "tcp", "estado": "open", "servico": "xyz-qualquer",
             "produto": "", "versao": "", "extra": "", "tunel": "", "scripts": {}}
        r = analisar.classificar(p, BASE, {})
        self.assertEqual(r["servico"], "desconhecido")
        self.assertEqual(r["severidade"], "Média")

    def test_porta_fechada_nao_entra_na_tabela(self):
        info = {"alvo": "127.0.0.1", "versao_nmap": "", "comando": "", "portas": [
            {"porta": 22, "proto": "tcp", "estado": "closed", "servico": "ssh", "produto": "",
             "versao": "", "extra": "", "tunel": "", "scripts": {}}]}
        self.assertEqual(analisar.gerar_tabela(info, BASE, ESCOPO), [])


class TestComparacaoESaida(unittest.TestCase):
    def test_comparar_antes_depois(self):
        a = list(analisar.gerar_tabela(analisar.ler_fase(RAIZ / "fixtures/antes"), BASE, ESCOPO))
        d = list(analisar.gerar_tabela(analisar.ler_fase(RAIZ / "fixtures/depois"), BASE, ESCOPO))
        c = analisar.comparar(a, d)
        self.assertEqual(c["fechadas"], [(2222, "tcp"), (5432, "tcp"), (6379, "tcp")])
        self.assertEqual(c["novas"], [])
        self.assertEqual(c["mantidas"], [(2223, "tcp"), (8080, "tcp")])
        md = analisar.comparativo_markdown(c)
        self.assertIn("3 porta(s) fechada(s)", md)

    def test_markdown_tem_colunas_exigidas(self):
        info = analisar.ler_fase(RAIZ / "fixtures/antes")
        md = analisar.tabela_markdown(analisar.gerar_tabela(info, BASE, ESCOPO), "T", info)
        for col in ("Porta", "Protocolo", "Serviço", "Risco", "Recomendação"):
            self.assertIn(col, md)

    def test_csv_gerado(self):
        info = analisar.ler_fase(RAIZ / "fixtures/antes")
        with tempfile.TemporaryDirectory() as t:
            destino = Path(t) / "x.csv"
            analisar.salvar_csv(analisar.gerar_tabela(info, BASE, ESCOPO), destino)
            self.assertEqual(len(destino.read_text(encoding="utf-8-sig").splitlines()), 6)


class TestBase(unittest.TestCase):
    def test_todos_os_servicos_tem_campos_e_referencias(self):
        for nome, s in BASE["servicos"].items():
            for campo in ("risco", "severidade", "recomendacao", "refs"):
                self.assertIn(campo, s, nome)
            self.assertIn(s["severidade"], analisar.NIVEIS, nome)
            self.assertEqual(set(s["refs"]), {"owasp", "asvs", "iso", "nist"}, nome)

    def test_aliases_apontam_para_servicos_existentes(self):
        for alias, alvo in BASE["aliases"].items():
            self.assertIn(alvo, BASE["servicos"], alias)


if __name__ == "__main__":
    unittest.main()
