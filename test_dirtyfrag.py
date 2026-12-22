#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests de extras_dirtyfrag.py: fixtures sin root ni red (todo inyectable)."""
import gzip
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import extras_dirtyfrag as df
from extras_dirtyfrag import CONTENIDO_MITIGACION, Entorno, evaluar

TITULO_ESP = "xfrm: esp: avoid in-place decrypt on shared skb frags"
TITULO_RXR = ("rxrpc: Also unshare DATA/RESPONSE packets when paged "
              "frags are present")


def _escribir(ruta, texto, gz=False):
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    if gz:
        with gzip.open(ruta, "wt", encoding="utf-8") as f:
            f.write(texto)
    else:
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(texto)


def fixture(base, release, modulos=("esp4", "esp6", "rxrpc"),
            cargados=(), builtin=(), changelog=None, userns_clone="1",
            max_userns="448743", apparmor="N", modprobe_cfg=None,
            mitigacion=None, arbol_modulos=True, modules_dep=True,
            proc_modules=True, modules_disabled="0"):
    proc = os.path.join(base, "proc")
    if proc_modules:
        _escribir(os.path.join(proc, "modules"),
                  "".join("%s 16384 0 - Live 0x0\n" % m for m in cargados))
    _escribir(os.path.join(proc, "sys/kernel/unprivileged_userns_clone"),
              userns_clone + "\n")
    _escribir(os.path.join(proc, "sys/user/max_user_namespaces"),
              max_userns + "\n")
    _escribir(os.path.join(proc, "sys/kernel/modules_disabled"),
              modules_disabled + "\n")
    _escribir(os.path.join(base, "etc/os-release"), 'ID=test\nVERSION_ID="1"\n')
    _escribir(os.path.join(base, "sys/module/apparmor/parameters/enabled"),
              apparmor + "\n")
    lib = os.path.join(base, "lib/modules", release)
    if arbol_modulos:
        os.makedirs(lib, exist_ok=True)
        if modules_dep:
            _escribir(os.path.join(lib, "modules.dep"), "")
        for m in modulos:
            if m not in builtin:
                _escribir(os.path.join(lib, "kernel/net/", m + ".ko.xz"), "")
        _escribir(os.path.join(lib, "modules.builtin"),
                  "".join("kernel/net/%s.ko\n" % m for m in builtin))
    if changelog is not None:
        _escribir(os.path.join(base, "usr/share/doc",
                               "linux-image-" + release, "changelog.Debian.gz"),
                  changelog, gz=True)
    md = os.path.join(base, "etc/modprobe.d")
    os.makedirs(md, exist_ok=True)
    if mitigacion is not None:
        _escribir(os.path.join(md, "dirtyfrag.conf"), mitigacion)

    def fake_run(argv):
        return 0, (modprobe_cfg or "")

    return Entorno(proc=proc, sys_root=os.path.join(base, "sys"),
                   modules_base=os.path.join(base, "lib/modules"),
                   doc_base=os.path.join(base, "usr/share/doc"),
                   modprobe_d=md, release=release, run=fake_run)


CHAMADO = "  * %s\n  * %s\n" % (TITULO_ESP, TITULO_RXR)


class DirtyFragTests(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="dirtyfrag-test-")
        self.addCleanup(shutil.rmtree, self.base, True)

    def _nuevo(self, **kw):
        base = tempfile.mkdtemp(prefix="df-", dir=self.base)
        return fixture(base, **kw)

    # ---- detección ----

    def test_host_parcheado_base_nueva(self):
        env = self._nuevo(release="7.1.13+deb13-amd64", apparmor="Y")
        doc = evaluar(env)
        self.assertEqual(doc["verdict"], "PROBABLEMENTE_PARCHEADO")
        for cve in doc["cves"].values():
            self.assertEqual(cve["patch_status"], "patched")
            self.assertIn(cve["patch_confidence"], ("medium", "high"))
        self.assertEqual(doc["schema_version"], 1)
        json.dumps(doc)

    def test_estable_vieja_sin_evidencia(self):
        doc = evaluar(self._nuevo(release="6.6.30-1-amd64"))
        self.assertEqual(doc["verdict"], "INCONCLUYENTE")

    def test_changelog_confirma_backport(self):
        env = self._nuevo(release="6.6.30-1-amd64", changelog=CHAMADO)
        doc = evaluar(env)
        self.assertEqual(doc["verdict"], "PROBABLEMENTE_PARCHEADO")
        for cve in doc["cves"].values():
            self.assertEqual(cve["patch_confidence"], "high")

    def test_revert_no_cuenta_como_parche(self):
        cl = ("  * Revert \"%s\"\n  * Revert \"%s\"\n"
              % (TITULO_ESP, TITULO_RXR))
        doc = evaluar(self._nuevo(release="6.6.30-1-amd64", changelog=cl))
        self.assertEqual(doc["verdict"], "INCONCLUYENTE")

    def test_version_exacta_no_subcadena(self):
        # changelog de 6.6.10 no puede afirmar nada sobre 6.6.1
        base = tempfile.mkdtemp(dir=self.base)
        fixture(base, release="6.6.10-amd64", changelog=CHAMADO)
        env2 = Entorno(proc=os.path.join(base, "proc"),
                       sys_root=os.path.join(base, "sys"),
                       modules_base=os.path.join(base, "lib/modules"),
                       doc_base=os.path.join(base, "usr/share/doc"),
                       modprobe_d=os.path.join(base, "etc/modprobe.d"),
                       release="6.6.1-amd64", run=lambda a: (0, ""))
        doc = evaluar(env2)
        self.assertEqual(doc["verdict"], "INCONCLUYENTE")

    def test_pre_introduccion_mitigado(self):
        doc = evaluar(self._nuevo(release="4.9.9-1-amd64"))
        self.assertEqual(doc["verdict"], "MITIGADO")
        for cve in doc["cves"].values():
            self.assertEqual(cve["patch_status"], "not_affected")

    def test_rc_no_infla_parche(self):
        doc = evaluar(self._nuevo(release="7.1.0-RC1-custom"))
        self.assertNotEqual(doc["verdict"], "PROBABLEMENTE_PARCHEADO")

    def test_modulos_ausentes_mitigado(self):
        doc = evaluar(self._nuevo(release="6.12.5", modulos=()))
        self.assertEqual(doc["verdict"], "MITIGADO")
        for cve in doc["cves"].values():
            self.assertEqual(cve["exposure"], "absent")

    def test_userns_bloqueado_y_rxrpc_ausente(self):
        doc = evaluar(self._nuevo(release="6.12.5", modulos=("esp4", "esp6"),
                                  userns_clone="0"))
        self.assertEqual(doc["verdict"], "MITIGADO")
        self.assertEqual(doc["cves"]["CVE-2026-43284"]["exposure"], "blocked")
        self.assertEqual(doc["cves"]["CVE-2026-43500"]["exposure"], "absent")

    def test_regla_install_bloquea(self):
        doc = evaluar(self._nuevo(
            release="6.12.5",
            modprobe_cfg="install esp4 /bin/false\ninstall esp6 /bin/false\n"
                         "install rxrpc /bin/false\n"))
        self.assertEqual(doc["verdict"], "MITIGADO")
        self.assertEqual(doc["modules"]["rxrpc"]["load_policy"], "blocked")

    def test_modules_disabled_bloquea(self):
        doc = evaluar(self._nuevo(release="6.12.5", modules_disabled="1"))
        self.assertEqual(doc["verdict"], "MITIGADO")
        self.assertEqual(doc["modules"]["esp4"]["load_policy"], "blocked")

    def test_una_sola_via_bloquea_parcial(self):
        doc = evaluar(self._nuevo(release="6.12.5",
                                  modprobe_cfg="install esp4 /bin/false\n"))
        self.assertEqual(doc["verdict"], "PARCIALMENTE_CUBIERTO")
        self.assertTrue(doc["paths_covered"]["esp4"])
        self.assertFalse(doc["paths_covered"]["rxrpc"])

    def test_builtin_cuenta_como_disponible(self):
        doc = evaluar(self._nuevo(release="6.12.5", builtin=("rxrpc",)))
        self.assertEqual(doc["modules"]["rxrpc"]["availability"], "builtin")
        self.assertEqual(doc["cves"]["CVE-2026-43500"]["exposure"], "available")

    def test_arbol_incompleto_inconcluyente(self):
        doc = evaluar(self._nuevo(release="6.12.5", modules_dep=False))
        self.assertEqual(doc["modules"]["esp4"]["availability"], "unknown")
        self.assertEqual(doc["verdict"], "INCONCLUYENTE")

    def test_proc_modules_ilegible_no_infiere_bloqueo(self):
        doc = evaluar(self._nuevo(
            release="6.12.5", proc_modules=False, cargados=("rxrpc",),
            modprobe_cfg="install esp4 /bin/false\ninstall esp6 /bin/false\n"
                         "install rxrpc /bin/false\n"))
        self.assertIsNone(doc["modules"]["rxrpc"]["loaded"])
        self.assertEqual(doc["modules"]["rxrpc"]["load_policy"], "unknown")
        self.assertEqual(doc["verdict"], "INCONCLUYENTE")

    def test_sysctls_ilegibles_userns_desconocido(self):
        base = tempfile.mkdtemp(dir=self.base)
        env = fixture(base, release="6.12.5")
        os.remove(os.path.join(base, "proc/sys/kernel/"
                               "unprivileged_userns_clone"))
        doc = evaluar(env)
        self.assertEqual(doc["userns"], "unknown")

    # ---- acciones ----

    def test_mitigar_dry_run_no_muta(self):
        env = self._nuevo(release="6.6.30", cargados=("rxrpc",))
        doc = evaluar(env)
        llamadas = []
        rc = df.aplicar_mitigacion(env, doc, True,
                                   lambda a: llamadas.append(list(a)) or (0, ""))
        self.assertEqual(rc, 0)
        self.assertEqual(doc["operation"]["status"], "planned")
        self.assertFalse(os.path.exists(os.path.join(env.modprobe_d,
                                                     "dirtyfrag.conf")))
        self.assertEqual(llamadas, [])
        for paso in doc["operation"]["steps"]:
            self.assertEqual(paso["status"], "planned")

    def test_mitigar_aborta_con_esp_en_uso(self):
        env = self._nuevo(release="6.6.30", cargados=("esp4",))
        doc = evaluar(env)
        rc = df.aplicar_mitigacion(env, doc, False, lambda a: (0, ""))
        self.assertEqual(rc, 3)
        self.assertEqual(doc["warnings"][0]["code"], "esp_in_use")
        self.assertFalse(os.path.exists(os.path.join(env.modprobe_d,
                                                     "dirtyfrag.conf")))

    def test_mitigar_respeta_fichero_ajeno(self):
        env = self._nuevo(release="6.6.30",
                          mitigacion="install esp4 /bin/true\n")
        doc = evaluar(env)
        rc = df.aplicar_mitigacion(env, doc, False, lambda a: (0, ""))
        self.assertEqual(rc, 3)
        self.assertEqual(doc["warnings"][0]["code"], "foreign_file")

    def test_marcado_pero_alterado_es_ajeno(self):
        env = self._nuevo(release="6.6.30",
                          mitigacion=CONTENIDO_MITIGACION + "# extra\n")
        doc = evaluar(env)
        rc = df.aplicar_mitigacion(env, doc, False, lambda a: (0, ""))
        self.assertEqual(rc, 3)
        self.assertEqual(doc["warnings"][0]["code"], "foreign_file")
        doc2 = evaluar(env)
        rc2 = df.revertir_mitigacion(env, doc2, False)
        self.assertEqual(rc2, 3)

    def test_mitigar_rmmod_fallido_es_parcial(self):
        env = self._nuevo(release="6.6.30", cargados=("rxrpc",))
        doc = evaluar(env)
        llamadas = []

        def run(argv):
            llamadas.append(list(argv))
            return 1, ""  # rmmod falla

        with mock.patch.object(df.os, "geteuid", lambda: 0):
            rc = df.aplicar_mitigacion(env, doc, False, run)
        self.assertEqual(rc, 3)
        self.assertEqual(doc["operation"]["status"], "partial")
        self.assertEqual(doc["warnings"][0]["code"], "modules_still_loaded")
        self.assertNotIn("drop_caches",
                         [p["id"] for p in doc["operation"]["steps"]])

    def test_mitigar_idempotente_no_vaciar_dos_veces(self):
        env = self._nuevo(release="6.6.30", mitigacion=CONTENIDO_MITIGACION)
        doc = evaluar(env)
        with mock.patch.object(df.os, "geteuid", lambda: 0), \
                mock.patch.object(df, "_drop_caches",
                                  lambda: self.fail("no debe vaciarse")):
            rc = df.aplicar_mitigacion(env, doc, False, lambda a: (0, ""))
        self.assertEqual(rc, 0)
        self.assertEqual(doc["operation"]["status"], "completed")

    def test_reversion_idempotente(self):
        env = self._nuevo(release="6.6.30")
        doc = evaluar(env)
        rc = df.revertir_mitigacion(env, doc, False)
        self.assertEqual(rc, 0)
        self.assertEqual(doc["operation"]["status"], "completed")

    def test_builtin_no_lo_bloquea_un_install(self):
        doc = evaluar(self._nuevo(release="6.12.5", builtin=("rxrpc",),
                                  modprobe_cfg="install rxrpc /bin/false\n"))
        self.assertEqual(doc["modules"]["rxrpc"]["availability"], "builtin")
        self.assertFalse(doc["paths_covered"]["rxrpc"])

    def test_revert_parcional_deja_una_via_abierta(self):
        cl = "  * %s\n  * Revert \"aa54b1d27fe0\"\n" % TITULO_ESP
        doc = evaluar(self._nuevo(release="6.6.30-1-amd64", changelog=cl))
        self.assertEqual(doc["cves"]["CVE-2026-43284"]["patch_status"],
                         "patched")
        self.assertEqual(doc["cves"]["CVE-2026-43500"]["patch_status"],
                         "unknown")
        self.assertEqual(doc["verdict"], "PARCIALMENTE_CUBIERTO")

    def test_mitigar_proc_modules_ilegible_no_afirma(self):
        env = self._nuevo(release="6.6.30", proc_modules=False)
        doc = evaluar(env)
        rc = df.aplicar_mitigacion(env, doc, False, lambda a: (0, ""))
        self.assertEqual(rc, 3)
        self.assertEqual(doc["warnings"][0]["code"], "state_unreadable")

    def test_rc2_argumentos_excluyentes(self):
        import subprocess
        import sys
        ruta = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "extras_dirtyfrag.py")
        p = subprocess.run([sys.executable, ruta, "--mitigar", "--sin-mitigar"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)


if __name__ == "__main__":
    unittest.main()
