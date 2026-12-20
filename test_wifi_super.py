#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests de wifi-super / super-multiattack (v1.49.0): parseo de fases,
validaciones, planes dry-run, ejecución con stubs y clon WPA2 (evil-twin
con --clave)."""
import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).resolve().parent
sys.path.insert(0, str(RAIZ))
import extras_multi  # noqa: E402
import extras_super  # noqa: E402

B = "02:11:22:33:44:55"

STUB_AIRODUMP = """#!/usr/bin/env bash
w=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-w" ]]; then w="$2"; shift 2; else shift; fi
done
head -c 4096 /dev/zero | tr '\\0' 'x' > "$w-01.pcap"
printf 'BSSID, First seen, ESSID\\n%s, 1, Ficticia\\n' "%s" > "$w-01.csv"
sleep 300
"""
STUB_HCX_OK = """#!/usr/bin/env bash
prev=""; out=""
for a in "$@"; do
  [[ "$prev" == "-o" ]] && out="$a"
  prev="$a"
done
[[ -n "$out" ]] && echo 'WPA*02*d3ad*0200000003*001122334455*66778899aabb*4d69*resto' > "$out"
exit 0
"""


def _bin(bin_dir, nombre, contenido):
    ruta = bin_dir / nombre
    ruta.write_text(contenido, encoding="utf-8")
    ruta.chmod(0o755)


def _base_argv(**kw):
    argv = ["wifi-super", "--ataques", kw.get("ataques", "1"),
            "--interfaz", "wlan0mon", "--inyector", "wlan1mon",
            "--bssid", kw.get("bssid", B), "--canal",
            str(kw.get("canal", "6")), "--segundos",
            str(kw.get("segundos", "10"))]
    if kw.get("twin"):
        argv += ["--twin-interfaz", "wlan0"]
    return argv


class ParseoFases(unittest.TestCase):
    def test_todas(self):
        self.assertEqual(extras_super.parse_ataques("1,2,3,4"), [1, 2, 3, 4])

    def test_seis_fases(self):
        self.assertEqual(extras_super.parse_ataques("1,2,3,4,5,6"),
                         [1, 2, 3, 4, 5, 6])

    def test_espacios_y_repetidas(self):
        self.assertEqual(extras_super.parse_ataques(" 2, 2 ,4 "), [2, 4])

    def test_fase_inexistente(self):
        with self.assertRaises(ValueError):
            extras_super.parse_ataques("1,7")

    def test_vacia(self):
        with self.assertRaises(ValueError):
            extras_super.parse_ataques("")


class Validaciones(unittest.TestCase):
    def _rc(self, argv):
        err = io.StringIO()
        with redirect_stderr(err):
            rc = extras_super.main(argv)
        return rc, err.getvalue()

    def test_fase4_sin_twin(self):
        rc, texto = self._rc(_base_argv(ataques="4"))
        self.assertEqual(rc, 2)
        self.assertIn("twin-interfaz", texto)

    def test_twin_igual_inyector(self):
        argv = _base_argv(ataques="4") + ["--twin-interfaz", "wlan1mon"]
        rc, texto = self._rc(argv)
        self.assertEqual(rc, 2)
        self.assertIn("inyector", texto)

    def test_bssid_invalido(self):
        rc, _ = self._rc(_base_argv(bssid="no-es-un-bssid"))
        self.assertEqual(rc, 2)

    def test_segundos_fuera_rango(self):
        rc, _ = self._rc(_base_argv(segundos=2000))
        self.assertEqual(rc, 2)


class Planes(unittest.TestCase):
    def test_dry_run_completo(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = extras_super.main(_base_argv(ataques="1,2,3,4",
                                              twin=True, segundos=60)
                                   + ["--dry-run"])
        salida = buf.getvalue()
        self.assertEqual(rc, 0)
        for marca in ("fase 1", "fase 2", "PMKID", "clon WPA2"):
            self.assertIn(marca, salida)

    def test_dry_run_sae_kr00k(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = extras_super.main(_base_argv(ataques="5,6", segundos=60)
                                   + ["--dry-run"])
        salida = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("SAE", salida)
        self.assertIn("Kr00k", salida)


class Ejecucion(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        (self.home / "capturas_wifi").mkdir(parents=True)
        self.bin = Path(self.tmp.name) / "bin"
        self.bin.mkdir()
        _bin(self.bin, "airodump-ng", STUB_AIRODUMP % (B, B))
        _bin(self.bin, "hcxpcapngtool", STUB_HCX_OK)
        self.env = dict(HOME=str(self.home),
                        PATH=f"{self.bin}:" + os.environ.get("PATH", ""),
                        AUDITOR_IDIOMA="es")

    def tearDown(self):
        self.tmp.cleanup()

    def test_fase1_handshake_rc0(self):
        buf = io.StringIO()
        with mock.patch.dict(os.environ, self.env), \
                mock.patch.object(extras_multi, "_modo_monitor",
                                  lambda i: "monitor"), \
                mock.patch.object(extras_multi, "_orden_inyector",
                                  return_value=(["/bin/true"], None,
                                                "stub")):
            with redirect_stdout(buf):
                rc = extras_super.main(_base_argv(
                    ataques="1", segundos=10) + ["--golpes", "1",
                                                 "--rafaga", "1",
                                                 "--intervalo", "1"])
        self.assertEqual(rc, 0)
        self.assertIn("handshake capturado", buf.getvalue())
        self.assertIn("F1=0", buf.getvalue())

    def test_fase2_autodetecta_cliente(self):
        csv = (self.home / "capturas_wifi" / "wifi-multi_x-01.csv")
        csv.write_text(
            "BSSID, First, ESSID\n"
            f"{B}, 1, Cantando\n\n"
            "Station MAC, First, Last, Power, packets, BSSID, Probed\n"
            f"AA:BB:CC:DD:EE:FF, 1, 2, -50, 10, {B},\n", encoding="utf-8")
        vistos = []

        def _falso_uno(sub, seco=False):
            vistos.append(sub.cliente)
            return 3

        buf = io.StringIO()
        with mock.patch.dict(os.environ, self.env), \
                mock.patch.object(extras_multi, "_multi_uno", _falso_uno):
            with redirect_stdout(buf):
                rc = extras_super.main(_base_argv(ataques="2"))
        self.assertEqual(rc, 3)
        self.assertEqual(vistos, ["AA:BB:CC:DD:EE:FF"])
        self.assertIn("autodetectado", buf.getvalue())


class ClonWPA2(unittest.TestCase):
    def _correr(self, argv):
        env = dict(os.environ, AUDITOR_IDIOMA="es")
        return subprocess.run([sys.executable, str(RAIZ / "extras_wifi.py"),
                               "wifi-evil-twin"] + argv,
                              capture_output=True, text=True, timeout=60,
                              env=env)

    def test_plan_con_clave_anuncia_wpa2(self):
        r = self._correr(["--interfaz", "wlan0", "--ssid", "Cantando",
                          "--canal", "11", "--clave", "clavecilla",
                          "--dry-run"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("WPA2-PSK", r.stdout)

    def test_clave_corta_rechazada(self):
        r = self._correr(["--interfaz", "wlan0", "--ssid", "Cantando",
                          "--clave", "corta", "--dry-run"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("8-63", r.stderr)


class DeduccionDeCsv(unittest.TestCase):
    """Regresiones de la campaña de familias (v1.50.3): el ESSID del clon se
    leía del campo 14 (vacío) en vez del 13, y la autodetección de cliente
    para el deauth dirigido pescaba estaciones de OTROS BSSID (las «not
    associated» que solo sondeaban el canal)."""

    CSV = (
        "BSSID, First time seen, Last time seen, channel, Speed, Privacy, "
        "Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID, ESSID\n"
        "C8:98:28:7B:F3:80, 2026-12-20, 2026-12-20, 40, 866, WPA2, CCMP, PSK,"
        " -78, 878, 0, 0.0.0.0, 0, DIGIFIBRA-PLUS-YtEu\n"
        "\n\nStation MAC, First time seen, Last time seen, Power, # packets,"
        " BSSID, Probed ESSIDs\n"
        "00:AA:00:00:00:01, a, b, -50, 10, C8:98:28:7B:F3:80,\n"
        "00:AA:00:00:00:02, a, b, -60, 5, (not associated),\n"
        "00:AA:00:00:00:03, a, b, -70, 5, F0:81:75:68:B9:E6,\n"
    )

    def _carpeta(self, td):
        from pathlib import Path
        p = Path(td) / "wifi-multi_20261220-225618-01.csv"
        p.write_text(self.CSV, encoding="utf-8")
        return Path(td)

    def test_essid_del_csv_usa_campo_13(self):
        import extras_super
        with tempfile.TemporaryDirectory() as td:
            carpeta = self._carpeta(td)
            # bssid en minúsculas también debe casar
            self.assertEqual(
                extras_super._essid_del_csv(carpeta, "c8:98:28:7b:f3:80"),
                "DIGIFIBRA-PLUS-YtEu")

    def test_clientes_filtran_por_bssid(self):
        import extras_multi
        with tempfile.TemporaryDirectory() as td:
            carpeta = self._carpeta(td)
            csv = carpeta / "wifi-multi_20261220-225618-01.csv"
            self.assertEqual(
                extras_multi._clientes_del_csv(str(csv), "C8:98:28:7B:F3:80"),
                {"00:AA:00:00:00:01"})
            # sin bssid sigue devolviendo todas (compatibilidad)
            self.assertEqual(len(extras_multi._clientes_del_csv(str(csv))), 3)

    def test_ultimo_cliente_no_pescaba_de_otro_ap(self):
        import extras_super
        with tempfile.TemporaryDirectory() as td:
            carpeta = self._carpeta(td)
            self.assertEqual(
                extras_super._ultimo_cliente(carpeta, "C8:98:28:7B:F3:80"),
                "00:AA:00:00:00:01")
            self.assertIsNone(
                extras_super._ultimo_cliente(carpeta, "10:C2:5A:F1:3D:48"))


if __name__ == "__main__":
    unittest.main()
