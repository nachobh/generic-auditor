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

    def test_lista_blanca_de_guia_cubre_todas_las_rondas(self):
        # Regresión v1.50.4: el submenú WPA 6/7 mandaba ejecutar_ronda 59/60
        # pero la lista blanca de guia() paraba en 57 → «opción de menú
        # desconocida». Toda ronda >=6 (los modos extra van todos por
        # guia_extra; las 1-5 son las clásicas de tipo) debe estar autorizada.
        m = re.search(r"case \"\$op\" in\n\s+(6\|7\|[0-9|]+)\)\n\s+guia_extra",
                      SH)
        if not m:
            self.fail("no encuentro la lista blanca de guia()")
        autorizadas = {int(x) for x in m.group(1).split("|")}
        invocadas = {int(x) for x in re.findall(r"ejecutar_ronda (\d+)", SH)
                     if int(x) >= 6}
        faltan = invocadas - autorizadas
        self.assertEqual(faltan, set(),
                         f"rondas invocadas pero no autorizadas: {faltan}")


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
