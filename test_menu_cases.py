#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Regresión del menú guiado (v1.49.1): los números de caso guiado deben ser
únicos (en v1.49.0 los casos 54/55 estaban duplicados con bt-audit/bt-scan y
la opción «Filtrar capturas» ejecutaba Bluetooth), el super-multiataque ocupa
la opción 6 del submenú Ataque WPA y el filtro de capturas válidas vive en
«navegar», no en el submenú."""
import re
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent
SH = (RAIZ / "auditor_generico.sh").read_text(encoding="utf-8")


class CasosUnicos(unittest.TestCase):
    def test_sin_casos_guiados_duplicados(self):
        numeros = re.findall(r"^    (\d+)\)\s*$", SH, re.M)
        duplicados = {n for n in numeros if numeros.count(n) > 1}
        self.assertEqual(duplicados, set(),
                         f"casos guiados duplicados: {sorted(duplicados)}")

    def test_validas_y_super_tienen_caso_propio(self):
        self.assertRegex(SH, r"(?m)^    58\)\s*\n\s*tipo=wifi-validas")
        self.assertRegex(SH, r"(?m)^    59\)\s*\n\s*tipo=wifi-super")

    def test_kr00k_tiene_caso_propio(self):
        # v1.50.2: wifi-kr00k lanzable por separado (caso guiado 60)
        self.assertRegex(SH, r"(?m)^    60\)\s*\n\s*tipo=wifi-kr00k")


class SubmenuWPA(unittest.TestCase):
    def test_super_es_opcion_seis(self):
        self.assertIn("6) ejecutar_ronda 59;;", SH)

    def test_kr00k_es_opcion_siete(self):
        self.assertIn("7) ejecutar_ronda 60;;", SH)

    def test_filtro_fuera_del_submenu(self):
        # el filtro ya no es opción del submenú: nada apunta al caso 58
        self.assertNotIn("ejecutar_ronda 58", SH)

    def test_navegar_pregunta_filtro(self):
        bloque = SH[SH.index("navegar_capturas(){"):SH.index("preguntar_ruta(){")]
        self.assertIn("wifi-validas", bloque)
        self.assertIn("--lista", bloque)
        self.assertIn("--recursivo", bloque)


if __name__ == "__main__":
    unittest.main()
