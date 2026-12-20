"""wifi-validas: filtro de capturas que producen un 22000 utilizable.

Sin EAPOL ni PMKID en el aire la captura es 'Raw 802.11' y el analizador
falla sin contexto; el filtro debe separar las analizables de las vacías."""
import io
import os
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import extras_wifi

STUB = """#!/usr/bin/env bash
salida="$2"; archivo="$3"
case "$archivo" in
  *buena*) printf 'WPA*02*handshake\\nWPA*01*pmkid\\n' > "$salida";;
  *solo-pmkid*) printf 'WPA*01*pmkid\\n' > "$salida";;
  *) : > "$salida";;
esac
"""


class CapturasValidasTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / "caps"
        self.dir.mkdir()
        for nombre in ("buena.cap", "solo-pmkid.cap", "vacia.pcap"):
            (self.dir / nombre).write_bytes(b"\x00")
        stub = Path(self.tmp.name) / "hcxpcapngtool"
        stub.write_text(STUB, encoding="utf-8")
        stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
        self.which = mock.patch.object(extras_wifi.shutil, "which",
                                       return_value=str(stub))
        self.which.start()
        self.addCleanup(self.which.stop)

    def _correr(self, directorio):
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {"AUDITOR_IDIOMA": "es"}), \
                redirect_stdout(buf):
            rc = extras_wifi.capturas_validas(directorio)
        return rc, buf.getvalue()

    def test_clasifica_y_devuelve_cero(self):
        rc, salida = self._correr(self.dir)
        self.assertEqual(rc, 0)
        self.assertIn("buena.cap: 2 hash/es válido/s (1 PMKID, 1 handshake)",
                      salida)
        self.assertIn("solo-pmkid.cap: 1 hash/es válido/s (1 PMKID, 0 handshake)",
                      salida)
        self.assertIn("vacia.pcap: sin hash válido", salida)
        self.assertIn("2 de 3 capturas son analizables", salida)

    def test_todas_vacias_es_inconcluyente(self):
        for f in self.dir.glob("*buena*"):
            f.unlink()
        for f in self.dir.glob("*pmkid*"):
            f.unlink()
        rc, salida = self._correr(self.dir)
        self.assertEqual(rc, 3)
        self.assertIn("0 de 1 capturas son analizables", salida)

    def test_directorio_inexistente_es_error(self):
        with self.assertRaises(ValueError):
            self._correr(Path(self.tmp.name) / "no-existe")

    def test_dry_run_no_toca_nada(self):
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {"AUDITOR_IDIOMA": "es"}), \
                redirect_stdout(buf):
            rc = extras_wifi.capturas_validas(self.dir, seco=True)
        self.assertEqual(rc, 0)
        self.assertIn("ensayo", buf.getvalue())

    def test_lista_recursiva_solo_rutas_validas(self):
        sub = self.dir / "sub"
        sub.mkdir()
        (sub / "buena-sub.cap").write_bytes(b"\x00")
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {"AUDITOR_IDIOMA": "es"}), \
                redirect_stdout(buf):
            rc = extras_wifi.capturas_validas(str(self.dir), lista=True,
                                              recursivo=True)
        lineas = buf.getvalue().splitlines()
        self.assertEqual(rc, 0)
        self.assertEqual(
            sorted(Path(x).name for x in lineas),
            ["buena-sub.cap", "buena.cap", "solo-pmkid.cap"])
        self.assertTrue(all("/" in x for x in lineas))  # rutas completas
        self.assertNotIn("analizables", buf.getvalue())

    def test_lista_sin_recursivo_ignora_subdirectorios(self):
        sub = self.dir / "sub"
        sub.mkdir()
        (sub / "buena-sub.cap").write_bytes(b"\x00")
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {"AUDITOR_IDIOMA": "es"}), \
                redirect_stdout(buf):
            extras_wifi.capturas_validas(str(self.dir), lista=True)
        lineas = buf.getvalue().splitlines()
        self.assertEqual([Path(x).name for x in lineas],
                         ["buena.cap", "solo-pmkid.cap"])


if __name__ == "__main__":
    unittest.main()
