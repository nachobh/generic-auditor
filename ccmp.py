#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ccmp.py — descifrado CCMP mínimo (kit-auditoria-claves v1.50.0).

Port del algoritmo CCM* de IEEE 802.11-2012 §12.4.3 tal y como lo implementa
aircrack-ng (lib/crypto/crypto.c: decrypt_ccmp). Sólo lo necesario para la
prueba Kr00k: descifrar una trama de datos con una TK dada y validar el MIC.

Sin dependencias fuera de `cryptography` (AES-ECB a mano; nada de scapy).
"""
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

__all__ = ["ccmp_descifrar"]


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def ccmp_descifrar(trama, tk):
    """trama: MPDU 802.11 completo (cabecera con bit Protected, cabecera
    CCMP de 8 B, datos cifrados, MIC de 8 B). tk: 16 bytes.
    Devuelve (mic_ok, plano)."""
    if len(tk) != 16 or len(trama) < 32:
        return False, b""
    fc0, fc1 = trama[0], trama[1]
    if not fc1 & 0x40:                       # bit Protected (byte 1)
        return False, b""
    is_a4 = (fc1 & 3) == 3
    is_qos = (fc0 & 0x8C) == 0x88
    z = 24 + 6 * is_a4 + 2 * is_qos          # fin de la cabecera 802.11
    if len(trama) < z + 16:
        return False, b""
    pn = bytes([trama[z + 7], trama[z + 6], trama[z + 5], trama[z + 4],
                trama[z + 1], trama[z + 0]])
    data_len = len(trama) - z - 8 - 8
    if data_len < 0:
        return False, b""

    b0 = bytearray(16)
    b0[0] = 0x59
    b0[2:8] = trama[10:16]                   # A2
    b0[8:14] = pn
    b0[14] = (data_len >> 8) & 0xFF
    b0[15] = data_len & 0xFF

    aad = bytearray(32)
    aad[2] = fc0 & 0x8F
    aad[3] = fc1 & 0xC7
    aad[4:22] = trama[4:22]                  # A1 A2 A3
    aad[22] = trama[22] & 0x0F               # SC
    if is_a4:
        aad[24:30] = trama[24:30]
        if is_qos:
            aad[30] = trama[z - 2] & 0x0F
            b0[1] = aad[30]
            aad[1] = 30
        else:
            b0[1] = 0
            aad[1] = 28
    else:
        if is_qos:
            aad[24] = trama[z - 2] & 0x0F
            b0[1] = aad[24]
            aad[1] = 24
        else:
            b0[1] = 0
            aad[1] = 22

    ecb = Cipher(algorithms.AES(tk), modes.ECB()).encryptor()
    enc = lambda bloque: ecb.update(bloque)

    mic = bytearray(enc(bytes(b0)))          # X_1
    mic = bytearray(enc(_xor(mic, aad[0:16])))       # X_2
    mic = bytearray(enc(_xor(mic, aad[16:32])))      # X_3

    b0[0] &= 0x07
    b0[14] = b0[15] = 0
    s0 = enc(bytes(b0))
    t = _xor(trama[-8:], s0[:8])             # T enviado (MIC desenmascarado)

    plano = bytearray()
    offset = z + 8
    i = 0
    restante = data_len
    while restante > 0:
        i += 1
        n = min(16, restante)
        b0[14] = (i >> 8) & 0xFF
        b0[15] = i & 0xFF
        s = enc(bytes(b0))
        trozo = _xor(trama[offset:offset + n], s)
        plano += trozo
        mic = bytearray(enc(_xor(mic, trozo + bytes(16 - n))))
        offset += n
        restante -= n
    return bytes(mic[:8]) == t, bytes(plano)
