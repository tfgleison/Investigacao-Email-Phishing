"""Teste automatico do parse_eml.py sobre a amostra congelada.

Roda sem rede e sem dependencias:  python3 -m unittest test_parse_eml.py
"""

import unittest
from pathlib import Path

from parse_eml import analyse

SAMPLE = Path(__file__).parent / "amostra" / "amostra-simulada.eml"
EXPECTED_SHA256 = "53717f33dbae03211516d43ea90ed2fdfb7d3ad49dad522bce93ad642bc4b8bb"


class TestParseEml(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = analyse(SAMPLE)

    def test_hash_da_amostra_congelada(self):
        self.assertEqual(self.result["sha256"], EXPECTED_SHA256)

    def test_tres_dominios_divergentes(self):
        domains = self.result["dominios"]
        self.assertEqual(len({domains["from"], domains["reply_to"], domains["return_path"]}), 3)

    def test_autenticacao_falha(self):
        self.assertEqual(
            self.result["autenticacao"],
            {"spf": "fail", "dkim": "none", "dmarc": "fail"},
        )

    def test_link_texto_diferente_do_destino(self):
        self.assertTrue(any(link["texto_cita_dominio_diferente"] for link in self.result["links"]))

    def test_marca_correios_fora_do_dominio_oficial(self):
        self.assertTrue(self.result["alertas_marca"])
        self.assertTrue(all("correios" in alerta for alerta in self.result["alertas_marca"]))

    def test_saida_defanged(self):
        for domain in self.result["dominios"].values():
            self.assertIn("[.]", domain)
        for link in self.result["links"]:
            self.assertTrue(link["href_defanged"].startswith("hxxps://"))


if __name__ == "__main__":
    unittest.main()
