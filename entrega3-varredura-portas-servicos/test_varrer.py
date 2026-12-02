import unittest
from datetime import date

import varrer

ESCOPO = varrer.carregar_escopo()


class TestEscopo(unittest.TestCase):
    def test_aceita_loopback(self):
        self.assertEqual(varrer.validar_alvo("127.0.0.1", ESCOPO), "127.0.0.1")
        self.assertEqual(varrer.validar_alvo("localhost", ESCOPO), "127.0.0.1")

    def test_recusa_alvos_fora_do_escopo(self):
        for alvo in ("8.8.8.8", "192.168.0.10", "10.0.0.1", "127.0.0.2"):
            with self.assertRaises(varrer.ForaDoEscopo, msg=alvo):
                varrer.validar_alvo(alvo, ESCOPO)

    def test_recusa_faixas_e_nomes(self):
        for alvo in ("127.0.0.0/24", "example.com", "127.0.0.1,8.8.8.8", ""):
            with self.assertRaises(varrer.ForaDoEscopo, msg=alvo):
                varrer.validar_alvo(alvo, ESCOPO)

    def test_cli_recusa_com_codigo_3(self):
        self.assertEqual(varrer.main(["--fase", "antes", "--alvo", "8.8.8.8"]), 3)

    def test_periodo(self):
        self.assertTrue(varrer.periodo_vigente(ESCOPO, date(2026, 11, 30)))
        self.assertFalse(varrer.periodo_vigente(ESCOPO, date(2027, 1, 10)))


class TestComandos(unittest.TestCase):
    def todos(self):
        cmds = [varrer.cmd_descoberta("antes", "127.0.0.1", ESCOPO),
                varrer.cmd_servicos("antes", "127.0.0.1", [22, 80])]
        for _, nome, scripts in varrer.PLANO_SCRIPTS:
            cmds.append(varrer.cmd_scripts("antes", "127.0.0.1", [22], scripts, nome))
        return cmds

    def test_sempre_conecta_tcp_sem_dns_e_sem_udp(self):
        for c in self.todos():
            self.assertEqual(c[0], "nmap")
            self.assertIn("-sT", c)
            self.assertIn("-n", c)
            self.assertNotIn("-sU", c)
            self.assertNotIn("-A", c)
            self.assertEqual(c[-1], "127.0.0.1")

    def test_descoberta_respeita_faixa_do_escopo(self):
        c = varrer.cmd_descoberta("antes", "127.0.0.1", ESCOPO)
        self.assertEqual(c[c.index("-p") + 1], ESCOPO["portas_permitidas"])

    def test_scripts_dentro_da_lista_permitida(self):
        permitidos = set(ESCOPO["scripts_nse_permitidos"])
        for _, _, scripts in varrer.PLANO_SCRIPTS:
            self.assertTrue(set(scripts) <= permitidos)
        proibidos = ("brute", "exploit", "dos", "vuln", "fuzzer")
        for c in self.todos():
            if "--script" in c:
                for s in c[c.index("--script") + 1].split(","):
                    self.assertFalse(any(x in s for x in proibidos), s)

    def test_nenhum_comando_usa_shell(self):
        for c in self.todos():
            self.assertIsInstance(c, list)


if __name__ == "__main__":
    unittest.main()
