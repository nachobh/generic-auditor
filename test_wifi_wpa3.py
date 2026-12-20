#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""wifi-wpa3 (v1.50.2): la captura SAE debe dirigirse al BSSID objetivo.

hcxdumptool >= 6.x NO tiene -o (lo rechaza con usage error): el objetivo
se fija con un filtro BPF compilado por tcpdump (wlan addr3 <bssid>) y
pasado con --bpf=<archivo>.
"""
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

import extras_wifi


class Wpa3Apuntado(unittest.TestCase):
    def test_hcxdumptool_recibe_bpf_con_el_bssid(self):
        with tempfile.TemporaryDirectory() as td:
            argvs = []

            def fake_run(argv, **kwargs):
                argvs.append(list(argv))
                if "tcpdump" in str(argv[0]):
                    return SimpleNamespace(returncode=0, stdout="2\n0\n0\n",
                                           stderr="")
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
            # (las aserciones sobre archivos van dentro del directorio
            # temporal: la carpeta de capturas vive dentro de td)
            hcx = [a for a in argvs if any("hcxdumptool" in x for x in a)]
            self.assertEqual(len(hcx), 1)
            self.assertNotIn("-o", hcx[0])
            bpf = [x for x in hcx[0] if x.startswith("--bpf=")]
            self.assertEqual(len(bpf), 1)
            # tcpdump debe compilarse contra el BSSID objetivo
            td_call = [a for a in argvs if "tcpdump" in str(a[0])]
            self.assertEqual(len(td_call), 1)
            self.assertTrue(any("10:C2:5A:F1:3D:48" in x for x in td_call[0]))
            # y el archivo pasado a hcxdumptool debe existir con el programa BPF
            from pathlib import Path
            self.assertEqual(Path(bpf[0][len("--bpf="):]).read_text(),
                             "2\n0\n0\n")


if __name__ == "__main__":
    unittest.main()
