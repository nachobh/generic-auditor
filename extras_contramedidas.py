#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Contramedidas (counterattacks): honeypots, zipbomb y DraugrTector.

ES: Apartado de defensa activa. Genera la munición (zipbomb Apache con
registro de caídos), sirve un honeypot HTTP de solo stdlib, gestiona el
despliegue de DraugrTector (sin vendorizar: el proyecto upstream no tiene
licencia) y cuenta quién cae en cada contramedida, publicándolo como sobre
v1 en 40all-analytics (POST /api/analytics/events).

EN: Active-defense section. Generates the Apache zipbomb ammunition (with
hit logging), serves a stdlib-only HTTP honeypot, manages the DraugrTector
deployment (never vendored: upstream has no license), and counts how many
fall into each countermeasure, publishing them as v1 envelopes to
40all-analytics (POST /api/analytics/events).

Referencias (bebe de):
  - DraugrTector — https://github.com/afernandesvigo/draugrtector
    (paper "Provoking the Harness", Zenodo DOI 10.5281/zenodo.25082591).
  - Zipbomb/honeypot de rutas de escáner: las reglas propias "40-ALL
    HONEYPOT RULES" del servidor 40all (Content-Encoding gzip falso +
    Content-Length de 10 GiB), técnica de descompresión tipo "zip bomb".

Uso: extras_contramedidas.py --zipbomb|--servir|--draugrtector|--golpes ...
rc: 0 acción completada; 2 error de uso; 3 acción no ejecutable o
    publicación incompleta.
"""
import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone

try:
    from i18n import t
except Exception:  # sin catálogo: español duro
    def t(clave, es, **kw):
        return es.format(**kw) if kw else es

SCHEMA_VERSION = 1
PRODUCTOR = "generic-auditor-contramedidas"
DRAUGR_URL = "https://github.com/afernandesvigo/draugrtector"
DRAUGR_ZIP = "https://codeload.github.com/afernandesvigo/draugrtector/zip/refs/heads/main"
DRAUGR_AVISO_LICENCIA = "upstream sin LICENSE: no vendorizar; descargar on-demand"

# Rutas de escáner que caen en la bombona (heredadas de las reglas 40-ALL).
RUTAS_BOMBA = [
    r".*\.env$", r".*wp-login\.php$", r".*xmlrpc\.php$", r".*wp-config\.php$",
    r".*shell\.php$", r".*adminer\.php$", r".*wp-includes/$",
]

# ---------------------------------------------------------------- sobre v1

PUBLICADOR_CODIGO = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Publicador de caidos en la zipbomb: honeypot-hits.log -> 40all-analytics.

Lee incrementalmente el registro de caidos (offset + inodo en fichero de
estado) y envia UN evento por mordisco a POST /api/analytics/events. El
eventId es el sha256 de la linea: inmutable e idempotente por contenido
(reenviar la misma linea es DUPLICATE 200; no hay lotes que se re-hashesen
al crecer).

Uso: publicador_honeypot.py --hits LOG [--state ESTADO] [--url URL]
rc: 0 OK; 2 error de uso; 3 lectura/publicacion incompleta (el offset NO
avanza y el siguiente ciclo reintenta la misma ventana; los rechazos
definitivos 400/409 se registran y no bloquean).
"""
import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

LINEA = re.compile(r'^(\\S+) (\\S+) \\[([^\\]]+)\\] "([^"]*)" (\\d{3})')
MESES = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7,
         "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}


def epoch(ts_bruto):
    m = re.match(r"(\\d{2})/(\\w{3})/(\\d{4})[: ](\\d{2}):(\\d{2}):(\\d{2})"
                 r"(?:\\s*([+-])(\\d{2})(\\d{2}))?", ts_bruto)
    if not m or m.group(2) not in MESES:
        return None
    d, mo, y, hh, mm, ss, signo, oh, om = m.groups()
    tz = timezone.utc
    if signo:
        delta = timedelta(hours=int(oh), minutes=int(om))
        tz = timezone(delta if signo == "+" else -delta)
    return int(datetime(int(y), MESES[mo], int(d), int(hh), int(mm), int(ss),
                        tzinfo=tz).timestamp())


def sobre(linea, m, ts):
    """Un evento por mordisco: inmutable e idempotente por contenido."""
    dia = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")
    partes = m.group(4).split(" ")
    ruta = partes[1] if len(partes) > 1 else m.group(4)
    return json.dumps({
        "eventId": hashlib.sha256(("zipbomb|" + linea).encode("utf-8")).hexdigest(),
        "eventType": "Honeypot.ZipbombHit.v1", "schemaVersion": 1,
        "occurredAt": datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "producer": "generic-auditor-contramedidas", "aggregateType": "honeypot",
        "aggregateId": "zipbomb", "aggregateVersion": 1,
        "payload": {"ip": m.group(2), "site": m.group(1), "day": dia, "path": ruta[:200]}},
        ensure_ascii=False, separators=(",", ":"))


def enviar(url, cuerpo):
    """0 aceptado (200/201), 1 rechazo definitivo (400/409), 2 reintentable."""
    req = urllib.request.Request(url, data=cuerpo.encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return 0 if r.status in (200, 201) else 1
    except urllib.error.HTTPError as e:
        if e.code in (400, 409):
            sys.stderr.write("rechazado %d: %s\\n" % (e.code, cuerpo[:120]))
            return 1
        return 2
    except Exception:
        return 2


def main(argv):
    ap = argparse.ArgumentParser(prog="publicador_honeypot")
    ap.add_argument("--hits", required=True)
    ap.add_argument("--state", default="/var/lib/honeypot-publisher/offset")
    ap.add_argument("--url", default="http://127.0.0.1:8004/api/analytics/events")
    args = ap.parse_args(argv[1:])
    if not os.path.isfile(args.hits):
        sys.stderr.write("no existe %s\\n" % args.hits)
        return 3
    offset, inodo = 0, None
    try:
        if os.path.isfile(args.state):
            trozos = open(args.state).read().split()
            if trozos:
                offset = int(trozos[0])
                if len(trozos) > 1:
                    inodo = int(trozos[1])
    except ValueError:
        sys.stderr.write("estado ilegible: %s\\n" % args.state)
        return 3
    except OSError as exc:
        sys.stderr.write("E/S estado: %s\\n" % exc)
        return 3
    try:
        st = os.stat(args.hits)
        if inodo is not None and st.st_ino != inodo:
            offset = 0  # fichero nuevo (rotacion): se empieza de cero
        elif offset > st.st_size:
            offset = 0  # truncado in situ
        enviados = definitivos = reintentables = 0
        nuevo_offset = offset
        with open(args.hits, "r", encoding="utf-8", errors="replace") as f:
            f.seek(offset)
            while True:
                linea = f.readline()
                if not linea or not linea.endswith("\\n"):
                    break  # EOF o linea incompleta: no se da por leida
                m = LINEA.match(linea.strip())
                if m:
                    ts = epoch(m.group(3))
                    if ts is not None:
                        rc = enviar(args.url, sobre(linea.strip(), m, ts))
                        if rc == 0:
                            enviados += 1
                        elif rc == 1:
                            definitivos += 1
                        else:
                            reintentables += 1
                nuevo_offset = f.tell()
        if reintentables:
            return 3  # el offset no avanza: el siguiente ciclo reintenta (duplicados -> 200)
        os.makedirs(os.path.dirname(args.state) or ".", exist_ok=True)
        tmp = args.state + ".tmp"
        with open(tmp, "w") as f:
            f.write("%d %d" % (nuevo_offset, st.st_ino))
        os.replace(tmp, args.state)
        print(json.dumps({"eventos": enviados, "definitivos": definitivos, "offset": nuevo_offset}))
        return 0
    except OSError as exc:
        sys.stderr.write("E/S: %s\\n" % exc)
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv))
'''


def sobre(event_id, event_type, occurred_at, payload, aggregate_id):
    """Envolvente v1 (contrato del outbox de 40all-back) lista para POST."""
    return json.dumps({
        "eventId": event_id,
        "eventType": event_type,
        "schemaVersion": SCHEMA_VERSION,
        "occurredAt": occurred_at,
        "producer": PRODUCTOR,
        "aggregateType": "honeypot",
        "aggregateId": aggregate_id,
        "aggregateVersion": 1,
        "payload": payload,
    }, ensure_ascii=False, separators=(",", ":"))


def sha256(texto):
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def iso_utc(ts_epoch):
    return datetime.fromtimestamp(ts_epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_utc_ms(ts_epoch):
    # conserva milisegundos: permite correlacionar alertas del mismo segundo
    return datetime.fromtimestamp(ts_epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") \
        + "%03dZ" % (int(round(ts_epoch * 1000)) % 1000)

# ---------------------------------------------------------------- zipbomb

def generar_zipbomb(destino, tamano_mb, json_out):
    """bomb.gzip + snippet Apache con registro de caídos + publicador."""
    os.makedirs(destino, exist_ok=True)
    ruta_bomba = os.path.join(destino, "bomb.gzip")
    trozo = b"\x00" * (1024 * 1024)
    with gzip.open(ruta_bomba, "wb", compresslevel=9) as gz:
        for _ in range(tamano_mb):
            gz.write(trozo)
    reglas = [
        "# --- 40-ALL HONEYPOT RULES (generadas por auditor_generico --tipo contramedidas) ---",
        "# Requiere DocumentRoot con bomb.gzip y un log de caídos por vhost.",
        "# OJO: los mordiscos aparecen TAMBIEN en el access log normal;",
        "# exclúyelos con env=!honeypot en su CustomLog si molestan.",
        "<IfModule mod_rewrite.c>",
        "    RewriteEngine On",
    ]
    for ruta in RUTAS_BOMBA:
        reglas.append('    RewriteRule %s /bomb.gzip [L,env=honeypot]' % ruta)
    reglas += [
        "</IfModule>",
        "",
        "<Files \"bomb.gzip\">",
        "    ForceType text/plain",
        '    <IfModule mod_headers.c>',
        '        Header set Content-Encoding "gzip"',
        '        Header set Content-Length "10737418240"',
        "    </IfModule>",
        "</Files>",
        "",
        "# Registro de caídos: una línea por petición que muerde la bombona.",
        "# (Si el LogFormat ya está definido globalmente, basta el CustomLog.)",
        'LogFormat "%v %a %t \\"%r\\" %>s" honeypot_hits',
        "CustomLog ${APACHE_LOG_DIR}/honeypot-hits.log honeypot_hits env=honeypot",
        "# --- END HONEYPOT RULES ---",
        "",
    ]
    ruta_reglas = os.path.join(destino, "honeypot-rules.conf")
    with open(ruta_reglas, "w", encoding="utf-8") as f:
        f.write("\n".join(reglas))
    ruta_pub = os.path.join(destino, "publicador_honeypot.py")
    with open(ruta_pub, "w", encoding="utf-8") as f:
        f.write(PUBLICADOR_CODIGO)
    os.chmod(ruta_pub, 0o755)
    artefactos = [ruta_bomba, ruta_reglas, ruta_pub]
    if json_out:
        for a in artefactos:
            print("ARTEFACTO=%s" % a)
    else:
        out(t("cm.zipbomb.ok", "zipbomb generada en {destino} "
              "(bomba de {mb} MB descomprimidos, reglas con registro de caídos y publicador)",
              destino=destino, mb=tamano_mb))
    return 0

# ---------------------------------------------------------------- honeypot

def servir_honeypot(interfaz, puerto, ruta_log, duracion_seg, json_out):
    """HTTP honeypot de solo stdlib: traga todo y lo anota en JSONL."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Trazador(BaseHTTPRequestHandler):
        server_version = "Apache/2.4.41"
        protocol_version = "HTTP/1.1"

        def _anotar(self):
            # Cuerpos: Content-Length inválido o excesivo -> cerrar conexión
            # tras responder (nada de lecturas sin límite en memoria).
            largo_raw = self.headers.get("Content-Length") or ""
            if largo_raw and not largo_raw.isdigit():
                self.close_connection = True  # -1, "+1", basura: nada de int()
                largo_raw = ""
            largo = int(largo_raw) if largo_raw else 0
            restante = min(largo, 1 << 20)
            while restante > 0:
                bloque = self.rfile.read(min(restante, 65536))
                if not bloque:
                    break
                restante -= len(bloque)
            if largo > (1 << 20) or self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                self.close_connection = True  # sin drenar chunked: cerrar limpio
            registro = {
                "ts": iso_utc(time.time()),
                "ip": self.client_address[0],
                "metodo": self.command,
                "ruta": self.path,
                "agente": self.headers.get("User-Agent", ""),
                "host": self.headers.get("Host", ""),
            }
            with open(ruta_log, "a", encoding="utf-8") as f:
                f.write(json.dumps(registro, ensure_ascii=False) + "\n")

        def _responder(self, codigo, cuerpo, con_cuerpo=True):
            self.send_response(codigo)
            self.send_header("Content-Type", "text/html; charset=iso-8859-1")
            self.send_header("Content-Length", str(len(cuerpo) if con_cuerpo else 0))
            self.end_headers()
            if con_cuerpo and cuerpo:
                self.wfile.write(cuerpo)

        def do_GET(self):
            self._anotar()
            self._responder(404, b"<html><head><title>Apache Server at this host"
                            b"</title></head><body><h1>Not Found</h1></body></html>")

        def do_HEAD(self):
            self._anotar()
            self._responder(404, b"", con_cuerpo=False)

        def do_POST(self):
            self._anotar()
            self._responder(200, b"OK")

        def do_PUT(self):
            self._anotar()
            self._responder(405, b"")

        def do_DELETE(self):
            self._anotar()
            self._responder(405, b"")

        def do_OPTIONS(self):
            self._anotar()
            self._responder(405, b"")

        def do_CONNECT(self):
            self._anotar()
            self._responder(403, b"")

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer((interfaz, puerto), Trazador)
    if duracion_seg:
        import threading
        threading.Timer(duracion_seg, httpd.shutdown).start()
    if json_out:
        print("HONEYPOT=%s:%d LOG=%s" % (interfaz, puerto, ruta_log))
        sys.stdout.flush()
    else:
        out(t("cm.servir.arrancando", "honeypot HTTP escuchando en {interfaz}:{puerto}; "
              "registros en {log}", interfaz=interfaz, puerto=puerto, log=ruta_log))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0

# ---------------------------------------------------------------- draugr

def draugr_clonar(destino, forzar, json_out):
    """Descarga on-demand (sin vendorizar: upstream sin LICENSE).

    Descarga y valida en un temporal privado ANTES de tocar nada existente:
    un ZIP dañado o incompleto no destruye la instalación previa.
    """
    destino_repo = os.path.abspath(os.path.join(destino, "draugrtector"))
    if os.path.exists(destino_repo) and not forzar:
        err(t("cm.draugr.existe", "ya existe {ruta}; usa --forzar para re-descargar",
              ruta=destino_repo))
        return 3
    os.makedirs(destino, exist_ok=True)
    temporal = tempfile.mkdtemp(prefix="draugr-", dir=destino)
    try:
        zip_tmp = os.path.join(temporal, "draugr.zip")
        try:
            with urllib.request.urlopen(DRAUGR_ZIP, timeout=60) as resp, open(zip_tmp, "wb") as f:
                shutil.copyfileobj(resp, f)
        except Exception as exc:
            err(t("cm.draugr.descarga_fallo", "no se pudo descargar DraugrTector: {exc}", exc=exc))
            return 3
        try:
            with zipfile.ZipFile(zip_tmp) as zf:
                nombres = zf.namelist()
                raices = {n.split("/", 1)[0] for n in nombres if "/" in n}
                if len(raices) != 1:
                    raise ValueError("estructura de ZIP inesperada")
                raiz = raices.pop()
                zf.extractall(temporal)
        except (zipfile.BadZipFile, ValueError) as exc:
            err(t("cm.draugr.descarga_fallo", "no se pudo descargar DraugrTector: {exc}", exc=exc))
            return 3
        nuevo = os.path.join(temporal, raiz)
        if not os.path.isfile(os.path.join(nuevo, "draugr.sh")):
            err(t("cm.draugr.zip_invalido",
                  "el ZIP descargado no es un DraugrTector válido: falta draugr.sh"))
            return 3
        if os.path.exists(destino_repo):
            shutil.rmtree(destino_repo)
        os.replace(nuevo, destino_repo)
    finally:
        shutil.rmtree(temporal, ignore_errors=True)
    aviso = t("cm.draugr.clonado", "DraugrTector clonado en {ruta} ({aviso})",
              ruta=destino_repo, aviso=DRAUGR_AVISO_LICENCIA)
    if json_out:
        print("RUTA=%s" % destino_repo)
    else:
        out(aviso)
    return 0


def draugr_ejecutar(comando, directorio, json_out):
    """Passthrough de ./draugr.sh (setup|check|up|status|panel|alerts|down)."""
    directorio = os.path.abspath(directorio)
    guion = os.path.join(directorio, "draugr.sh")
    if not os.path.isfile(guion):
        err(t("cm.draugr.sin_guion", "no hay draugr.sh en {ruta}; clónalo primero", ruta=directorio))
        return 3
    rc = subprocess.call(["bash", guion, comando], cwd=directorio)
    return 0 if rc == 0 else 3

# ---------------------------------------------------------------- golpes

LINEA_HIT = re.compile(
    r'^(?P<sitio>\S+) (?P<ip>\S+) \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3})')

MESES = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7,
         "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}


def _ts_apache(ts_bruto):
    # 31/Dec/2026:10:00:00 +0100 -> epoch UTC (el %t de Apache usa dos puntos
    # y trae desfase horario: hay que interpretarlo, no tratarlo como UTC).
    m = re.match(r"(\d{2})/(\w{3})/(\d{4})[: ](\d{2}):(\d{2}):(\d{2})(?:\s*([+-])(\d{2})(\d{2}))?",
                 ts_bruto)
    if not m:
        return None
    dia, mes, anio, hh, mm, ss, signo, oh, om = m.groups()
    if mes not in MESES:
        return None
    tz = timezone.utc
    if signo:
        delta = timedelta(hours=int(oh), minutes=int(om))
        tz = timezone(delta if signo == "+" else -delta)
    dt = datetime(int(anio), MESES[mes], int(dia), int(hh), int(mm), int(ss), tzinfo=tz)
    return int(dt.timestamp())


def _ts_alerta(cadena):
    # ts del watcher Draugr: ISO-8601 con Z (p. ej. 2026-12-31T13:37:00.123Z)
    if not isinstance(cadena, str):
        return None
    try:
        return datetime.fromisoformat(cadena.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def contar_golpes(ruta_hits, ruta_alertas, dias, publicar, url_eventos, json_out):
    """Resume quién cae y (opcional) lo publica como sobre v1 en analytics.

    Los eventIds son direcciones de contenido: reenviar el mismo lote es
    DUPLICATE (200); un lote distinto es un evento nuevo e inmutable. La vía
    canónica de publicación continua es el timer del servidor; --publicar
    sirve para backfills manuales (puede duplicar el conteo si convive con
    el timer: usa una sola vía por despliegue).
    """
    desde = time.time() - dias * 86400
    hasta = time.time() + 3600  # tolerancia de reloj; nada del futuro lejano
    por_ip = set()
    lineas_hit = []
    total_hits = 0
    descartes_hits = 0
    if ruta_hits:
        if not os.path.isfile(ruta_hits):
            err(t("cm.golpes.sin_hits", "no existe el registro de caídos {ruta}", ruta=ruta_hits))
            return 3
        with open(ruta_hits, "r", encoding="utf-8", errors="replace") as f:
            for linea in f:
                linea = linea.strip()
                m = LINEA_HIT.match(linea)
                if not m:
                    continue
                ts = _ts_apache(m.group("ts"))
                if ts is None:
                    descartes_hits += 1
                    continue
                if ts < desde or ts > hasta:
                    descartes_hits += 1
                    continue
                lineas_hit.append((ts, linea, m))
                por_ip.add(m.group("ip"))
                total_hits += 1
    alertas = []
    descartes_alertas = 0
    if ruta_alertas:
        if not os.path.isfile(ruta_alertas):
            err(t("cm.golpes.sin_alertas", "no existe el registro de alertas {ruta}", ruta=ruta_alertas))
            return 3
        with open(ruta_alertas, "r", encoding="utf-8", errors="replace") as f:
            for linea in f:
                linea = linea.strip()
                if not linea:
                    continue
                try:
                    alerta = json.loads(linea)
                except ValueError:
                    descartes_alertas += 1
                    continue
                if not isinstance(alerta, dict) or not alerta.get("signal"):
                    descartes_alertas += 1
                    continue
                ts = _ts_alerta(alerta.get("ts"))
                if ts is None or ts < desde or ts > hasta:
                    descartes_alertas += 1
                    continue
                alertas.append((ts, linea, alerta))

    enviados = fallidos = 0
    if publicar:
        for ts, linea, m in lineas_hit:
            ruta = m.group("req").split(" ")[1] if " " in m.group("req") else m.group("req")
            evento = sobre(
                sha256("zipbomb|" + linea),
                "Honeypot.ZipbombHit.v1", iso_utc(ts),
                {"ip": m.group("ip"), "site": m.group("sitio"),
                 "day": datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d"),
                 "path": ruta[:200]}, "zipbomb")
            if _publicar(url_eventos, evento):
                enviados += 1
            else:
                fallidos += 1
        for ts, linea, alerta in alertas:
            evento = sobre(
                sha256("draugr|" + sha256(linea)),
                "Honeypot.DraugrAlert.v1", iso_utc_ms(ts),
                {"ip": str(alerta.get("source_ip") or ""),
                 "real_ip": str(alerta.get("real_ip") or ""),
                 "signal": str(alerta.get("signal")),
                 "verdict": str(alerta.get("verdict") or ""),
                 "raw": linea[:2000]}, "draugrtector")
            if _publicar(url_eventos, evento):
                enviados += 1
            else:
                fallidos += 1

    ips_unicas = len(por_ip)
    resumen = {"hits": total_hits, "ips_unicas": ips_unicas,
               "alertas_draugr": len(alertas), "publicados": enviados, "fallidos": fallidos,
               "descartes": {"hits": descartes_hits, "alertas": descartes_alertas}}
    if json_out:
        print(json.dumps({"schema_version": SCHEMA_VERSION, **resumen}, ensure_ascii=False))
    else:
        out(t("cm.golpes.resumen",
              "caídos: {hits} mordiscos de {ips} IPs únicas; alertas Draugr: {alertas}; "
              "publicados {enviados} eventos ({fallidos} fallidos)",
              hits=total_hits, ips=ips_unicas, alertas=len(alertas),
              enviados=enviados, fallidos=fallidos))
    return 3 if fallidos else 0


def _publicar(url, cuerpo):
    req = urllib.request.Request(url, data=cuerpo.encode("utf-8"),
                                 headers={"Content-Type": "application/json"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status in (200, 201)
    except Exception:
        return False

# ---------------------------------------------------------------- CLI

def out(texto):
    sys.stdout.write(texto + "\n")


def err(texto):
    sys.stderr.write(texto + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="auditor_generico --tipo contramedidas")
    accion = ap.add_mutually_exclusive_group(required=True)
    accion.add_argument("--zipbomb", action="store_true",
                        help=t("cm.help.zipbomb", "generar bomb.gzip + reglas Apache con registro de caídos"))
    accion.add_argument("--servir", action="store_true",
                        help=t("cm.help.servir", "servir honeypot HTTP (stdlib) y anotar sondeos"))
    accion.add_argument("--draugrtector", action="store_true",
                        help=t("cm.help.draugr", "gestionar DraugrTector (descarga on-demand, sin vendorizar)"))
    accion.add_argument("--golpes", action="store_true",
                        help=t("cm.help.golpes", "contar caídos y publicarlos en 40all-analytics"))
    ap.add_argument("--destino", default="contramedidas",
                    help=t("cm.help.destino", "directorio de artefactos (defecto: ./contramedidas)"))
    ap.add_argument("--tamano-mb", type=int, default=4096,
                    help=t("cm.help.tamano", "MB descomprimidos de la bombona (defecto: 4096)"))
    ap.add_argument("--interfaz", default="127.0.0.1",
                    help=t("cm.help.interfaz", "interfaz del honeypot HTTP (defecto: loopback; 0.0.0.0 para exponerlo)"))
    ap.add_argument("--puerto", type=int, default=8088,
                    help=t("cm.help.puerto", "puerto del honeypot HTTP (defecto: 8088)"))
    ap.add_argument("--log", default=None,
                    help=t("cm.help.log", "JSONL del honeypot (defecto: <destino>/honeypot.jsonl)"))
    ap.add_argument("--duracion-seg", type=int, default=0,
                    help=t("cm.help.duracion", "segundos de servicio (0 = hasta Ctrl-C)"))
    ap.add_argument("--clonar", action="store_true",
                    help=t("cm.help.clonar", "descargar DraugrTector en --destino"))
    ap.add_argument("--forzar", action="store_true",
                    help=t("cm.help.forzar", "re-descargar aunque exista"))
    ap.add_argument("--comando", default=None,
                    help=t("cm.help.comando", "subcomando de draugr.sh (setup|check|up|status|panel|alerts|down)"))
    ap.add_argument("--dir", default=None,
                    help=t("cm.help.dir", "directorio del repo DraugrTector (defecto: <destino>/draugrtector)"))
    ap.add_argument("--hits", default=None,
                    help=t("cm.help.hits", "registro de caídos de Apache (honeypot-hits.log)"))
    ap.add_argument("--alertas", default=None,
                    help=t("cm.help.alertas", "alerts.jsonl del watcher de DraugrTector"))
    ap.add_argument("--dias", type=int, default=30,
                    help=t("cm.help.dias", "ventana de días a resumir (defecto: 30)"))
    ap.add_argument("--publicar", action="store_true",
                    help=t("cm.help.publicar", "enviar los eventos a --url-eventos"))
    ap.add_argument("--url-eventos", default="http://127.0.0.1:8004/api/analytics/events",
                    help=t("cm.help.url", "endpoint de ingesta de 40all-analytics"))
    ap.add_argument("--json", action="store_true", help="JSON (schema_version 1)")
    args = ap.parse_args(argv)

    if args.zipbomb:
        return generar_zipbomb(args.destino, args.tamano_mb, args.json)
    if args.servir:
        log = args.log or os.path.join(args.destino, "honeypot.jsonl")
        os.makedirs(os.path.dirname(os.path.abspath(log)), exist_ok=True)
        return servir_honeypot(args.interfaz, args.puerto, log, args.duracion_seg, args.json)
    if args.draugrtector:
        if args.clonar:
            return draugr_clonar(args.destino, args.forzar, args.json)
        if args.comando:
            return draugr_ejecutar(args.comando, args.dir or os.path.join(args.destino, "draugrtector"), args.json)
        err(t("cm.draugr.sin_accion", "necesito --clonar o --comando NOMBRE"))
        return 2
    # --golpes
    if not args.hits and not args.alertas:
        err(t("cm.golpes.sin_entrada", "necesito al menos --hits F o --alertas F"))
        return 2
    if args.dias <= 0:
        err(t("cm.golpes.dias_invalidos", "necesito --dias mayor que cero"))
        return 2
    return contar_golpes(args.hits, args.alertas, args.dias, args.publicar,
                         args.url_eventos, args.json)


if __name__ == "__main__":
    sys.exit(main())
