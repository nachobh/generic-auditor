#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""wifi-endpoints (v1.49.3): el menú «navegar» anota ESSID·BSSID·canal por
captura. Cobertura del parser nativo: pcap radiotap con beacon, pcap sin
beacon (sólo datos), pcapng con SPB (hcxdumptool), hccapx y .22000."""
import os
import struct
import tempfile
import unittest
from pathlib import Path

import extras_wifi

BSSID = bytes.fromhex("10c25af13d48")
STA = bytes.fromhex("00f62047f865")


def _beacon():
    ie = b"\x00\x08Cantando" + b"\x03\x01\x0b"
    cuerpo = (b"\xff" * 6 + BSSID + BSSID + b"\x00\x00"       # addr+seq
              + b"\x00" * 8 + b"\x64\x00" + b"\x01\x04" + ie)  # TS,int,caps
    return b"\x80\x00\x00\x00" + cuerpo


def _pcap(frames, linktype=127):
    rtap = b"\x00\x00\x08\x00\x00\x00\x00\x00" if linktype == 127 else b""
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)]
    for f in frames:
        f = rtap + f
        out.append(struct.pack("<IIII", 0, 0, len(f), len(f)) + f)
    return b"".join(out)


def _data_frame():
    return (b"\x08\x41\x00\x00" + b"\xff" * 6 + STA + BSSID
            + b"\x00\x00" + b"\x00" * 8)


def _pcapng_spb(frame, linktype=127):
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    idb_body = struct.pack("<HHI", linktype, 0, 65535)
    spb_body = frame + struct.pack("<I", len(frame))
    def bloque(t, body):
        total = 12 + len(body)
        return struct.pack("<II", t, total) + body + struct.pack("<I", total)
    return (bloque(0x0A0D0D0A, shb_body) + bloque(1, idb_body)
            + bloque(3, spb_body))


class Endpointes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def _write(self, nombre, datos):
        f = self.dir / nombre
        f.write_bytes(datos)
        return f

    def test_pcap_radiotap_con_beacon(self):
        f = self._write("a.cap", _pcap([_beacon()]))
        self.assertEqual(extras_wifi.endpoint_captura(f),
                         ("Cantando", "10:c2:5a:f1:3d:48", "11"))

    def test_pcap_sin_beacon_usa_datos(self):
        f = self._write("b.cap", _pcap([_data_frame()]))
        essid, bssid, _ = extras_wifi.endpoint_captura(f)
        self.assertEqual((essid, bssid), ("-", "10:c2:5a:f1:3d:48"))

    def test_pcapng_spb_hcxdumptool(self):
        f = self._write("c.pcapng", _pcapng_spb(_beacon(), 105))
        self.assertEqual(extras_wifi.endpoint_captura(f),
                         ("Cantando", "10:c2:5a:f1:3d:48", "11"))

    def test_22000_pmkid_y_handshake(self):
        f = self._write("d.22000", (
            "WPA*01*aabbccdd*10c25af13d48*00f62047f865*"
            "43616e74616e646f*01\n").encode())
        self.assertEqual(extras_wifi.endpoint_captura(f),
                         ("Cantando", "10:c2:5a:f1:3d:48", "-"))
        f = self._write("e.22000", (
            "WPA*02*mic*10c25af13d48*00f62047f865*Cantando*anonce*eapol\n"
        ).encode())
        self.assertEqual(extras_wifi.endpoint_captura(f),
                         ("Cantando", "10:c2:5a:f1:3d:48", "-"))

    def test_hccapx(self):
        datos = bytearray(196)
        datos[0:4] = b"HCPX"
        datos[4:8] = struct.pack("<I", 2)
        ssid = b"Cantando"
        datos[11:11 + len(ssid)] = ssid
        datos[43] = len(ssid)
        datos[44:50] = BSSID
        f = self._write("f.hccapx", bytes(datos))
        self.assertEqual(extras_wifi.endpoint_captura(f),
                         ("Cantando", "10:c2:5a:f1:3d:48", "-"))

    def test_vacio_sin_endpoint(self):
        f = self._write("g.cap", b"")
        self.assertIsNone(extras_wifi.endpoint_captura(f))

    def test_endpoints_imprime_rutas(self):
        self._write("h.cap", _pcap([_beacon()]))
        self._write("vacio.cap", b"")
        import io
        from contextlib import redirect_stdout
        with redirect_stdout(io.StringIO()) as out:
            rc = extras_wifi.endpoints_capturas(str(self.dir))
        lineas = out.getvalue().splitlines()
        self.assertEqual(rc, 0)
        self.assertEqual(len(lineas), 1)
        self.assertTrue(lineas[0].endswith("\tCantando\t10:c2:5a:f1:3d:48\t11"))


class NavegarAnotado(unittest.TestCase):
    def test_navegar_anota_endpoint(self):
        import subprocess
        import sys
        raiz = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as td:
            cap = Path(td) / "captura.cap"
            cap.write_bytes(_pcap([_beacon()]))
            entorno = dict(os.environ, XDG_STATE_HOME=td, AUDITORIA_DIR=td)
            proceso = subprocess.run(
                ["bash", str(raiz / "auditor_generico.sh"), "--dry-run"],
                input=f"2\n3\n1\nnavegar\n{td}\nn\n1\n1\nauto\n",
                capture_output=True, text=True, timeout=60, env=entorno)
            self.assertEqual(proceso.returncode, 0, proceso.stderr)
            self.assertIn("[Cantando · 10:c2:5a:f1:3d:48 · ch 11]",
                          proceso.stderr)


if __name__ == "__main__":
    unittest.main()
