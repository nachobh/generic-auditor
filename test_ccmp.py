#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ccmp.py + wifi-kr00k (v1.50.0): el descifrado CCMP debe validar el MIC
contra el vector oficial (IEEE 802.11-2012 Annex G.3, vía aircrack-ng
test-decrypt-ccmp.c) y Kr00k debe detectar tramas cifradas con clave cero."""
import io
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import extras_wifi
from ccmp import ccmp_descifrar

TK = bytes.fromhex("1d035e8beb4f83611dc93e2657cecf69")
VECTOR = bytes.fromhex(
    "08410201000b86c2a4850013ce5598ef000f66e3e401202e0100002000000000"
    "95c31e2d0201589f4debe227c4e9c21db12c7a666a35808abe1e738dab1da36b"
    "a0f31681709a94f0b6532cd6935b141359"
)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def ccmp_cifrar(cabecera, pn, plano, tk):
    """CCM* espejo del descifrado: cabecera 802.11 (con Protected), PN de
    6 bytes (PN0=LSB), plano del payload, TK. Devuelve la trama completa."""
    ecb = Cipher(algorithms.AES(tk), modes.ECB()).encryptor()
    enc = lambda b: ecb.update(b)
    z = len(cabecera)
    fc0, fc1 = cabecera[0], cabecera[1]
    is_qos = (fc0 & 0x8C) == 0x88
    b0 = bytearray(16)
    b0[0] = 0x59
    b0[2:8] = cabecera[10:16]
    b0[8:14] = pn
    b0[14], b0[15] = len(plano) >> 8, len(plano) & 0xFF
    aad = bytearray(32)
    aad[2], aad[3] = fc0 & 0x8F, fc1 & 0xC7
    aad[4:22] = cabecera[4:22]
    aad[22] = cabecera[22] & 0x0F
    if is_qos:
        aad[24] = cabecera[z - 2] & 0x0F
        b0[1] = aad[24]
        aad[1] = 24
    else:
        aad[1] = 22
    mic = bytearray(enc(bytes(b0)))
    mic = bytearray(enc(_xor(mic, aad[:16])))
    mic = bytearray(enc(_xor(mic, aad[16:])))
    b0[0] &= 0x07
    b0[14] = b0[15] = 0
    s0 = enc(bytes(b0))
    cifrado = bytearray()
    i = 0
    resto = bytes(plano)
    while resto:
        i += 1
        n = min(16, len(resto))
        b0[14], b0[15] = i >> 8, i & 0xFF
        s = enc(bytes(b0))
        mic = bytearray(enc(_xor(mic, bytes(resto[:n]) + bytes(16 - n))))
        c = _xor(resto[:n], s)
        cifrado += c
        resto = resto[n:]
    hdr_ccmp = bytes([pn[5], pn[4], 0x00, 0x20, pn[3], pn[2], pn[1], pn[0]])
    return cabecera + hdr_ccmp + bytes(cifrado) + _xor(mic[:8], s0[:8])


AP = bytes.fromhex("10c25af13d48")
STA = bytes.fromhex("00f62047f865")


def _cabecera():
    # QoS data ToDS+Protected: fc=0x88 0x49, A1=AP, A2=STA, A3=AP, SC, QC
    return (b"\x88\x49\x00\x00" + AP + STA + AP + b"\x00\x00" + b"\x00\x00")


def _pcap(tramas):
    rtap = b"\x00\x00\x08\x00\x00\x00\x00\x00"
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)]
    for t in tramas:
        f = rtap + t
        out.append(struct.pack("<IIII", 0, 0, len(f), len(f)) + f)
    return b"".join(out)


class Ccmp(unittest.TestCase):
    def test_vector_oficial(self):
        ok, plano = ccmp_descifrar(VECTOR, TK)
        self.assertTrue(ok)
        self.assertEqual(plano[:8], bytes.fromhex("aaaa030000000800"))

    def test_clave_incorrecta_rechaza(self):
        self.assertFalse(ccmp_descifrar(VECTOR, bytes(16))[0])

    def test_espejo_cifrar_descifrar(self):
        completa = ccmp_cifrar(_cabecera(), b"\x01" * 6, b"hola kr00k" * 3,
                               bytes(16))
        ok, plano = ccmp_descifrar(completa, bytes(16))
        self.assertTrue(ok)
        self.assertEqual(plano, b"hola kr00k" * 3)


class Kr00k(unittest.TestCase):
    def _analiza(self, tramas, cliente=None):
        with tempfile.TemporaryDirectory() as td:
            pcap = Path(td) / "k.cap"
            pcap.write_bytes(_pcap(tramas))
            return extras_wifi._kr00k_analizar(pcap, cliente)

    def test_clave_cero_detecta_vulnerable(self):
        buena = ccmp_cifrar(_cabecera(), b"\x07" * 6, b"x" * 40, bytes(16))
        rara = ccmp_cifrar(_cabecera(), b"\x08" * 6, b"y" * 40, b"k" * 16)
        probadas, vuln = self._analiza([buena, rara])
        self.assertEqual(probadas, 2)
        self.assertEqual(vuln, {"00:F6:20:47:F8:65": 1})

    def test_sin_tramas_protegidas(self):
        beacon = (b"\x80\x00\x00\x00" + b"\xff" * 6 + AP + AP + b"\x00\x00"
                  + b"\x00" * 8 + b"\x64\x00\x01\x04")
        probadas, vuln = self._analiza([beacon])
        self.assertEqual((probadas, vuln), (0, {}))

    def test_dry_run_offline(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = extras_wifi.kr00k(None, "10:C2:5A:F1:3D:48", 11,
                                   captura="/no/existe.cap", seco=True)
        self.assertEqual(rc, 0)
        self.assertIn("Plan:", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
