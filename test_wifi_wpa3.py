#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""wifi-wpa3 (v1.49.3): la captura SAE debe dirigirse al BSSID objetivo
(hcxdumptool -o), no al canal entero."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import extras_wifi


class Wpa3Apuntado(unittest.TestCase):
    def test_hcxdumptool_recibe_o_bssid(self):
        with tempfile.TemporaryDirectory() as td:
            argvs = []

            def fake_run(argv, **kwargs):
                argvs.append(list(argv))
                return None

            with mock.patch.dict(os.environ, {"AUDITOR_IDIOMA": "es",
                                              "AUDITOR_CAPTURAS_DIR": td}), \
                    mock.patch.object(extras_wifi, "binario",
                                      lambda n: f"/usr/bin/{n}"), \
                    mock.patch.object(extras_wifi, "validar_objetivo",
                                      lambda i, b, c: "10:C2:5A:F1:3D:48"), \
                    mock.patch.object(extras_wifi, "limitar_captura",
                                      lambda: None), \
                    mock.patch.object(extras_wifi.os, "geteuid",
                                      lambda: 0), \
                    mock.patch.object(extras_wifi.subprocess, "run",
                                      side_effect=fake_run):
                extras_wifi.wpa3("mon0", "10:C2:5A:F1:3D:48", 11,
                                 segundos=10)
        hcx = [a for a in argvs if any("hcxdumptool" in x for x in a)]
        self.assertEqual(len(hcx), 1)
        i = hcx[0].index("-o")
        self.assertEqual(hcx[0][i + 1], "10c25af13d48")


if __name__ == "__main__":
    unittest.main()
