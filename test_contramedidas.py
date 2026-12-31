#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests del modo contramedidas: zipbomb, golpes, sobre v1 y DraugrTector.

Sin red ni privilegios: la publicación se prueba con el envío inyectado, el
publicador embebido se ejecuta con urlopen simulado y el honeypot HTTP con un
servidor efímero en bucle cerrado.
"""
import io
import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error

import extras_contramedidas as cm

# Formato REAL de %t de Apache: dos puntos y desfase horario.
HIT1 = '40-all.com 1.2.3.4 [15/Dec/2026:10:00:00 +0200] "GET /.env HTTP/1.1" 200'
HIT2 = '40-all.com 1.2.3.4 [15/Dec/2026:10:00:05 +0200] "GET /wp-login.php HTTP/1.1" 200'
HIT3 = 'otro.sitio 1.2.3.4 [15/Dec/2026:11:00:00 +0200] "GET /xmlrpc.php HTTP/1.1" 200'
ALERTA_OK = ('{"ts":"2026-12-15T09:00:00.000Z","verdict":"ARTEX","signal":"S3",'
             '"source_ip":"9.9.9.9","real_ip":"8.8.8.8","sni":"eth.40-all.com"}')


class TestSobre(unittest.TestCase):
    def test_sobre_es_sobre_v1(self):
        crudo = cm.sobre("e1", "Honeypot.ZipbombHit.v1", "2026-12-31T00:00:00Z",
                         {"ip": "1.2.3.4"}, "zipbomb")
        doc = json.loads(crudo)
        self.assertEqual(1, doc["schemaVersion"])
        self.assertEqual("honeypot", doc["aggregateType"])
        self.assertEqual(cm.PRODUCTOR, doc["producer"])

    def test_event_id_estable_para_la_misma_clave(self):
        a = cm.sha256("zipbomb|2026-12-31|sitio|ip|x")
        self.assertEqual(a, cm.sha256("zipbomb|2026-12-31|sitio|ip|x"))
        self.assertNotEqual(a, cm.sha256("zipbomb|2026-12-31|sitio|ip|y"))


class TestTsApache(unittest.TestCase):
    def test_formato_real_con_desfase(self):
        # 15/Dec/2026:10:00:00 +0200 == 08:00 UTC
        e = cm._ts_apache("15/Dec/2026:10:00:00 +0200")
        self.assertEqual("2026-12-15T08:00:00Z", cm.iso_utc(e))

    def test_sin_desfase_se_lee_como_utc(self):
        e = cm._ts_apache("15/Dec/2026:10:00:00 +0000")
        self.assertEqual("2026-12-15T10:00:00Z", cm.iso_utc(e))

    def test_rechaza_basura(self):
        self.assertIsNone(cm._ts_apache("no es un timestamp"))


class TestZipbomb(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cm-zip-")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_genera_artefactos_y_bomba_real(self):
        import gzip
        rc = cm.generar_zipbomb(self.dir, 2, json_out=True)
        self.assertEqual(0, rc)
        bomba = os.path.join(self.dir, "bomb.gzip")
        reglas = os.path.join(self.dir, "honeypot-rules.conf")
        pub = os.path.join(self.dir, "publicador_honeypot.py")
        for ruta in (bomba, reglas, pub):
            self.assertTrue(os.path.isfile(ruta), ruta)
        self.assertEqual(2 * 1024 * 1024, len(gzip.open(bomba, "rb").read()))
        texto = open(reglas, encoding="utf-8").read()
        self.assertIn("env=honeypot", texto)
        self.assertIn("honeypot-hits.log", texto)
        # el LogFormat generado debe ser una sola cadena entrecomillada para Apache
        logformat = [l for l in texto.splitlines() if l.startswith("LogFormat")][0]
        self.assertEqual(4, logformat.count('"'), logformat)
        import py_compile
        py_compile.compile(pub, doraise=True)

    def test_publicador_embebido_argparse_estricto(self):
        ns = {}
        exec(compile(cm.PUBLICADOR_CODIGO, "publicador", "exec"), ns)
        with self.assertRaises(SystemExit) as ctx:
            ns["main"](["pub", "--hits"])  # sin valor
        self.assertEqual(2, ctx.exception.code)


class TestPublicadorEmbebido(unittest.TestCase):
    """Ejecuta el código que se despliega al servidor con HTTP simulado."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cm-pub-")
        self.hits = os.path.join(self.dir, "hits.log")
        self.state = os.path.join(self.dir, "state")
        self.ns = {}
        exec(compile(cm.PUBLICADOR_CODIGO, "publicador", "exec"), self.ns)
        self.enviados = []

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def _servidor(self, codigo_fallo=None):
        import urllib.request as ur

        class Resp(io.BytesIO):
            def __init__(self, status):
                super().__init__(b"{}")
                self.status = status

            def __enter__(self): return self
            def __exit__(self, *a): return False

        def fake_urlopen(req, timeout=None):
            cuerpo = json.loads(req.data.decode())
            self.enviados.append(cuerpo)
            if codigo_fallo and len(self.enviados) % codigo_fallo == 0:
                raise urllib.error.HTTPError(req.full_url, 503, "down", None, None)
            return Resp(201)

        self.ns["urllib"].request.urlopen = fake_urlopen

    def _escribir(self, lineas):
        with open(self.hits, "w", encoding="utf-8") as f:
            f.write("".join(l + "\n" for l in lineas))

    def test_envia_por_linea_y_reenvio_es_duplicado(self):
        self._servidor()
        self._escribir([HIT1, HIT2])
        rc = self.ns["main"](["pub", "--hits", self.hits, "--state", self.state, "--url", "http://x/events"])
        self.assertEqual(0, rc)
        self.assertEqual(2, len(self.enviados))  # un evento por mordisco
        ids = [e["eventId"] for e in self.enviados]
        self.assertEqual(2, len(set(ids)))
        self.assertEqual("2026-12-15", self.enviados[0]["payload"]["day"])  # +0200 -> UTC
        self.assertEqual("/.env", self.enviados[0]["payload"]["path"])
        inodo = open(self.state).read().split()[1]
        # reenvío de las mismas líneas (offset vuelto a 0): mismos eventIds
        self.enviados.clear()
        with open(self.state, "w") as f:
            f.write("0 " + inodo)
        rc = self.ns["main"](["pub", "--hits", self.hits, "--state", self.state, "--url", "http://x/events"])
        self.assertEqual(0, rc)
        self.assertEqual(ids, [e["eventId"] for e in self.enviados])

    def test_estado_vacio_se_toma_como_cero(self):
        self._servidor()
        self._escribir([HIT1])
        open(self.state, "w").close()  # fichero de estado vacío
        rc = self.ns["main"](["pub", "--hits", self.hits, "--state", self.state, "--url", "http://x/events"])
        self.assertEqual(0, rc)
        self.assertEqual(1, len(self.enviados))

    def test_fallo_reintentable_no_avanza_offset(self):
        self._servidor(codigo_fallo=1)  # todo 503
        self._escribir([HIT1])
        rc = self.ns["main"](["pub", "--hits", self.hits, "--state", self.state, "--url", "http://x/events"])
        self.assertEqual(3, rc)
        self.assertFalse(os.path.exists(self.state))

    def test_linea_incompleta_no_se_da_por_leida(self):
        self._servidor()
        with open(self.hits, "w", encoding="utf-8") as f:
            f.write(HIT1 + "\n" + HIT2[:40])  # segunda línea truncada
        rc = self.ns["main"](["pub", "--hits", self.hits, "--state", self.state, "--url", "http://x/events"])
        self.assertEqual(0, rc)
        offset = int(open(self.state).read().split()[0])
        self.assertEqual(len(HIT1) + 1, offset)

    def test_rotacion_por_inodo_reinicia_offset(self):
        self._servidor()
        self._escribir([HIT1])
        self.ns["main"](["pub", "--hits", self.hits, "--state", self.state, "--url", "http://x/events"])
        # fichero nuevo (otro inodo) más grande: se lee desde cero aunque el
        # inodo hubiera sido reutilizado por el sistema de ficheros
        os.remove(self.hits)
        self._escribir([HIT3, HIT3, HIT3])
        self.enviados.clear()
        rc = self.ns["main"](["pub", "--hits", self.hits, "--state", self.state, "--url", "http://x/events"])
        self.assertEqual(0, rc)
        # si el inodo fue reutilizado, la primera línea se ve truncada y se
        # omite (nunca se consume a medias); en cualquier caso el resto entra
        self.assertGreaterEqual(len(self.enviados), 2)
        # líneas idénticas comparten eventId: el servidor las deduplica (200)
        self.assertEqual(1, len({e["eventId"] for e in self.enviados}))


class TestGolpes(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cm-gol-")
        self.hits = os.path.join(self.dir, "honeypot-hits.log")
        with open(self.hits, "w", encoding="utf-8") as f:
            f.write(HIT1 + "\n" + HIT2 + "\n" + HIT3 + "\nlínea basura sin formato\n")
        self.alertas = os.path.join(self.dir, "alerts.jsonl")
        with open(self.alertas, "w", encoding="utf-8") as f:
            f.write(ALERTA_OK + "\n")
            f.write("{}\n")               # sin signal: descarte
            f.write('{"signal":"S1"}\n')  # sin ts: descarte
            f.write("no-es-json\n")       # descarte

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def _resumen(self, *args, **kw):
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cm.contar_golpes(*args, **kw)
        return rc, json.loads(buf.getvalue())

    def test_resumen_con_formato_real_y_descartes(self):
        rc, doc = self._resumen(self.hits, self.alertas, 3650, False, "", True)
        self.assertEqual(0, rc)
        self.assertEqual(3, doc["hits"])
        self.assertEqual(1, doc["ips_unicas"])  # 1.2.3.4 en dos sitios = 1 IP
        self.assertEqual(1, doc["alertas_draugr"])
        self.assertEqual({"hits": 0, "alertas": 3}, doc["descartes"])

    def test_publicacion_determinista_y_reenvio_igual(self):
        enviados = []
        original = cm._publicar
        cm._publicar = lambda url, cuerpo: enviados.append(json.loads(cuerpo)) or True
        try:
            rc1, _ = self._resumen(self.hits, self.alertas, 3650, True, "http://x", True)
            ids1 = [e["eventId"] for e in enviados]
            enviados.clear()
            rc2, _ = self._resumen(self.hits, self.alertas, 3650, True, "http://x", True)
            ids2 = [e["eventId"] for e in enviados]
        finally:
            cm._publicar = original
        self.assertEqual((0, 0), (rc1, rc2))
        self.assertEqual(ids1, ids2)  # direcciones de contenido estables
        self.assertEqual(4, len(ids1))  # 3 mordiscos + 1 alerta (un evento por línea)
        alerta = [e for e in enviados if e["eventType"] == "Honeypot.DraugrAlert.v1"][0]
        self.assertEqual("9.9.9.9", alerta["payload"]["ip"])
        self.assertEqual("8.8.8.8", alerta["payload"]["real_ip"])
        self.assertEqual("2026-12-15T09:00:00.000Z", alerta["occurredAt"])  # ts con milisegundos

    def test_ventana_excluye_futuro(self):
        futuro = '40-all.com 5.6.7.8 [01/Jan/2027:10:00:00 +0000] "GET /.env HTTP/1.1" 200'
        ruta = os.path.join(self.dir, "futuro.log")
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(futuro + "\n")
        rc, doc = self._resumen(ruta, None, 3650, False, "", True)
        self.assertEqual(0, rc)
        self.assertEqual(0, doc["hits"])
        self.assertEqual(1, doc["descartes"]["hits"])

    def test_fallo_de_publicacion_devuelve_3(self):
        original = cm._publicar
        cm._publicar = lambda url, cuerpo: False
        try:
            rc, _ = self._resumen(self.hits, None, 3650, True, "http://x", True)
        finally:
            cm._publicar = original
        self.assertEqual(3, rc)

    def test_ventana_de_dias_excluye_fuera_de_rango(self):
        rc, doc = self._resumen(self.hits, self.alertas, 1, False, "", True)
        self.assertEqual(0, rc)
        self.assertEqual(0, doc["hits"])
        self.assertEqual(0, doc["alertas_draugr"])

    def test_ficheros_inexistentes_rc3(self):
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            self.assertEqual(3, cm.contar_golpes("/no/existe", None, 30, False, "", True))
            self.assertEqual(3, cm.contar_golpes(None, "/no/existe", 30, False, "", True))


class TestDraugr(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cm-dra-")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_sin_guion_rc3(self):
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            self.assertEqual(3, cm.draugr_ejecutar("check", self.dir, True))

    def test_clonar_duplicado_sin_forzar_rc3(self):
        os.makedirs(os.path.join(self.dir, "draugrtector"))
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            self.assertEqual(3, cm.draugr_clonar(self.dir, False, True))

    def test_clonar_descarga_valida_y_deja_guion(self):
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("draugrtector-main/draugr.sh", "#!/bin/sh\necho ok\n")
            zf.writestr("draugrtector-main/README.md", "hola")
        data = buf.getvalue()

        class Resp(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): return False

        original = cm.urllib.request.urlopen
        cm.urllib.request.urlopen = lambda url, timeout=None: Resp(data)
        try:
            import contextlib
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc = cm.draugr_clonar(self.dir, False, True)
        finally:
            cm.urllib.request.urlopen = original
        self.assertEqual(0, rc)
        self.assertTrue(os.path.isfile(os.path.join(self.dir, "draugrtector", "draugr.sh")))
        self.assertIn("RUTA=", out_buf.getvalue())
        # no quedan temporales
        self.assertEqual(["draugrtector"], sorted(os.listdir(self.dir)))

    def test_zip_danado_no_destruye_instalacion_previa(self):
        repo = os.path.join(self.dir, "draugrtector")
        os.makedirs(repo)
        with open(os.path.join(repo, "draugr.sh"), "w") as f:
            f.write("anterior\n")

        class Resp(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): return False

        original = cm.urllib.request.urlopen
        cm.urllib.request.urlopen = lambda url, timeout=None: Resp(b"no es un zip")
        try:
            import contextlib
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                rc = cm.draugr_clonar(self.dir, True, True)
        finally:
            cm.urllib.request.urlopen = original
        self.assertEqual(3, rc)
        self.assertEqual("anterior\n", open(os.path.join(repo, "draugr.sh")).read())


class TestServir(unittest.TestCase):
    def test_honeypot_anota_responde_y_cierra_head_sin_cuerpo(self):
        import http.client
        log = os.path.join(tempfile.mkdtemp(prefix="cm-srv-"), "hp.jsonl")
        rc_holder = []

        def correr():
            rc_holder.append(cm.servir_honeypot("127.0.0.1", 18088, log, 3, True))

        h = threading.Thread(target=correr, daemon=True)
        h.start()
        import time
        time.sleep(0.4)
        conn = http.client.HTTPConnection("127.0.0.1", 18088, timeout=2)
        conn.request("GET", "/.env", headers={"User-Agent": "scanner/1.0"})
        resp = conn.getresponse()
        self.assertEqual(404, resp.status)
        resp.read()
        conn.request("HEAD", "/admin")
        resp = conn.getresponse()
        self.assertEqual(404, resp.status)
        self.assertEqual(b"", resp.read())  # HEAD sin cuerpo: keep-alive sano
        conn.request("POST", "/", body="x" * 10, headers={"Content-Length": "10"})
        resp = conn.getresponse()
        self.assertEqual(200, resp.status)
        resp.read()
        conn.close()
        h.join(timeout=6)
        self.assertEqual([0], rc_holder)
        lineas = [json.loads(l) for l in open(log, encoding="utf-8")]
        self.assertEqual(["/.env", "/admin", "/"], [l["ruta"] for l in lineas])
        self.assertEqual("scanner/1.0", lineas[0]["agente"])


class TestBytesComunes(unittest.TestCase):
    """Publicador y --golpes deben emitir bytes IDÉNTICOS para la misma línea.

    Si difieren (p. ej. producer), la segunda vía recibe 409 en vez de
    DUPLICATE: la ingesta compara la huella del JSON crudo por eventId.
    """

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cm-bytes-")
        self.hits = os.path.join(self.dir, "hits.log")
        with open(self.hits, "w", encoding="utf-8") as f:
            f.write(HIT1 + "\n")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_sobres_identiques_entre_vias(self):
        import contextlib
        ns = {}
        exec(compile(cm.PUBLICADOR_CODIGO, "pub", "exec"), ns)
        por_pub = []

        class Resp(io.BytesIO):
            status = 201

            def __enter__(self): return self
            def __exit__(self, *a): return False

        ns["urllib"].request.urlopen = lambda req, timeout=None: Resp(
            json.loads(req.data.decode())["eventId"].encode()) and Resp()

        def fake(req, timeout=None):
            por_pub.append(req.data.decode())
            return Resp()
        ns["urllib"].request.urlopen = fake
        rc = ns["main"](["pub", "--hits", self.hits,
                         "--state", os.path.join(self.dir, "st"),
                         "--url", "http://x/events"])
        self.assertEqual(0, rc)
        por_golpes = []
        original = cm._publicar
        cm._publicar = lambda url, cuerpo: por_golpes.append(cuerpo) or True
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                cm.contar_golpes(self.hits, None, 3650, True, "http://x", True)
        finally:
            cm._publicar = original
        self.assertEqual(1, len(por_pub))
        self.assertEqual(1, len(por_golpes))
        self.assertEqual(por_pub[0], por_golpes[0])  # bytes idénticos


    def test_content_length_negativo_cierra_sin_reventar(self):
        import http.client
        import time
        log = os.path.join(tempfile.mkdtemp(prefix="cm-neg-"), "hp.jsonl")

        def correr():
            cm.servir_honeypot("127.0.0.1", 18089, log, 3, True)

        h = threading.Thread(target=correr, daemon=True)
        h.start()
        time.sleep(0.4)
        conn = http.client.HTTPConnection("127.0.0.1", 18089, timeout=2)
        conn.request("POST", "/x", body="", headers={"Content-Length": "-1"})
        resp = conn.getresponse()
        self.assertEqual(200, resp.status)
        resp.read()
        conn.sock.settimeout(2)
        self.assertEqual(b"", conn.sock.recv(1))  # el servidor cerró: sin int(-1)
        conn.close()
        h.join(timeout=6)
        self.assertEqual(1, len(open(log).readlines()))

    def test_estado_sin_permisos_rc3(self):
        d = tempfile.mkdtemp(prefix="cm-perm-")
        hits = os.path.join(d, "h.log")
        open(hits, "w").write(HIT1 + "\n")
        state = os.path.join(d, "st")
        open(state, "w").write("0 1\n")
        os.chmod(state, 0)
        ns = {}
        exec(compile(cm.PUBLICADOR_CODIGO, "pub", "exec"), ns)
        import contextlib
        buf = io.StringIO()
        try:
            with contextlib.redirect_stderr(buf):
                rc = ns["main"](["pub", "--hits", hits, "--state", state,
                                 "--url", "http://x/events"])
        finally:
            os.chmod(state, 0o644)
        if rc != 3:  # root lee igual con 000: no hay fallo que probar
            self.skipTest("el usuario actual puede leer ficheros 000")
        self.assertEqual(3, rc)
        shutil.rmtree(d, ignore_errors=True)


class TestCli(unittest.TestCase):
    def test_sin_accion_es_error_de_uso(self):
        with self.assertRaises(SystemExit) as ctx:
            cm.main([])
        self.assertEqual(2, ctx.exception.code)

    def test_golpes_sin_entradas_rc2(self):
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            self.assertEqual(2, cm.main(["--golpes"]))

    def test_golpes_dias_cero_rc2(self):
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            self.assertEqual(2, cm.main(["--golpes", "--hits", "x", "--dias", "0"]))


if __name__ == "__main__":
    unittest.main()
