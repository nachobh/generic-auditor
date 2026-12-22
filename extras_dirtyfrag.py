#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dirty Frag (CVE-2026-43284 xfrm-ESP + CVE-2026-43500 RxRPC): detección pasiva.

ES: Diagnóstico local de SOLO LECTURA de la clase "Dirty Frag" (page-cache
write, familia de Dirty Pipe / Copy Fail): dos LPEs encadenadas. Evalúa por
separado el estado del parche y la exposición de cada vía (esp4, esp6,
rxrpc), con evidencia y confianza por señal, y ofrece la mitigación upstream
(bloqueo de módulos vía /etc/modprobe.d) de forma explícita y reversible.
Nunca carga módulos ni crea namespaces durante la detección.

EN: Read-only local detection of the Dirty Frag LPE class plus optional
upstream mitigation (modprobe.d block of esp4/esp6/rxrpc). Patch status and
exposure are judged separately per path with per-signal confidence. The PoC
is deliberately NOT run here: it pollutes the page cache even when it fails.

Uso: extras_dirtyfrag.py [--json] [--dry-run] [--mitigar | --sin-mitigar]
rc: 0 diagnóstico utilizable o acción completada; 2 error de uso;
    3 diagnóstico inviable (sin identidad de kernel) o acción incompleta.
"""
import argparse
import glob
import gzip
import json
import os
import re
import subprocess
import sys
import zlib

try:
    from i18n import t
except Exception:  # sin catálogo: español duro
    def t(clave, es, **kw):
        return es.format(**kw) if kw else es

SCHEMA_VERSION = 1
CVEs = {
    "CVE-2026-43284": {
        "titulo": "xfrm: esp: avoid in-place decrypt on shared skb frags",
        "commit": "f4c50a4034e6",
        "base_fix": (7, 1),          # primera base mainline que incluye el fix
        "intro": (4, 10),            # cac2661c53f3 (2017-01-17)
        "modulos": ("esp4", "esp6"),
        "necesita_userns": True,
    },
    "CVE-2026-43500": {
        "titulo": "rxrpc: Also unshare DATA/RESPONSE packets when paged frags are present",
        "commit": "aa54b1d27fe0",
        "base_fix": (7, 1),          # merge 2026-05-10; 7.1 es la base conocida
        "intro": (6, 5),             # 2dc334f1a63a (2023-06-08)
        "modulos": ("rxrpc",),
        "necesita_userns": False,
    },
}
MODULOS = ("esp4", "esp6", "rxrpc")
VIAS = (("esp4", "CVE-2026-43284"), ("esp6", "CVE-2026-43284"),
        ("rxrpc", "CVE-2026-43500"))
KO_SUFIJOS = (".ko", ".ko.xz", ".ko.zst", ".ko.gz")
ARCHIVO_MITIGACION = "dirtyfrag.conf"
MARCA = "# gestionado por kit-auditoria-claves (modo dirtyfrag)"
CONTENIDO_MITIGACION = (MARCA + "\n"
                        "install esp4 /bin/false\n"
                        "install esp6 /bin/false\n"
                        "install rxrpc /bin/false\n")
DROP_CACHES = "/proc/sys/vm/drop_caches"


def _normaliza(s):
    return re.sub(r"[^a-z0-9]+", " ", (s or "").lower()).strip()


def _version(release):
    """(mayor, menor) o None; None si es rc (a cualquier caja) o no parseable."""
    if not release or "rc" in release.lower():
        return None
    m = re.match(r"^(\d+)\.(\d+)", release)
    return (int(m.group(1)), int(m.group(2))) if m else None


def _ruta_absoluta(nombre):
    for candidato in ("/sbin/" + nombre, "/usr/sbin/" + nombre,
                      "/bin/" + nombre, "/usr/bin/" + nombre):
        if os.path.exists(candidato):
            return candidato
    return None


class Entorno:
    """Puntos de inyección para tests: rutas, uname y ejecutor simulables."""

    def __init__(self, proc="/proc", sys_root="/sys", modules_base="/lib/modules",
                 doc_base="/usr/share/doc", modprobe_d="/etc/modprobe.d",
                 release=None, run=None):
        self.proc = proc
        self.sys_root = sys_root
        self.modules_base = modules_base
        self.doc_base = doc_base
        self.modprobe_d = modprobe_d
        self._release = release
        self._run = run  # fn(argv) -> (rc, stdout) o None para subprocess real

    def leer(self, ruta):
        try:
            with open(ruta, "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    def uname_release(self):
        if self._release:
            return self._release
        try:
            return os.uname().release
        except AttributeError:
            return None

    def os_release(self):
        d = {}
        txt = self.leer(os.path.join(self.proc, "..", "etc", "os-release")) \
            or self.leer("/etc/os-release")
        for linea in (txt or "").splitlines():
            m = re.match(r'^([A-Z_]+)="?(.*?)"?$', linea.strip())
            if m:
                d[m.group(1)] = m.group(2)
        return d

    def modulos_cargados(self):
        """set de nombres, o None si /proc/modules no es legible."""
        txt = self.leer(os.path.join(self.proc, "modules"))
        if txt is None:
            return None
        cargados = set()
        for linea in txt.splitlines():
            m = re.match(r"^(\S+) ", linea)
            if m:
                cargados.add(m.group(1).replace("-", "_"))
        return cargados

    def modulo_en_disco(self, nombre, release):
        raiz = os.path.join(self.modules_base, release or "")
        if not os.path.isdir(raiz):
            return None  # árbol inaccesible: desconocido
        if not (os.path.exists(os.path.join(raiz, "modules.dep"))
                or os.path.exists(os.path.join(raiz, "modules.dep.bin"))):
            return None  # árbol incompleto: no se puede afirmar ausencia
        for dirpath, _dirs, files in os.walk(raiz):
            for f in files:
                for suf in KO_SUFIJOS:
                    if f == nombre + suf:
                        return True
        return False

    def modulo_builtin(self, nombre, release):
        txt = self.leer(os.path.join(self.modules_base, release or "",
                                     "modules.builtin"))
        if txt is None:
            return None
        return any(os.path.basename(l.strip()) == nombre + ".ko"
                   for l in txt.splitlines() if l.strip())

    def sysctl(self, clave):
        txt = self.leer(os.path.join(self.proc, "sys", *clave.split(".")))
        return txt.strip() if txt is not None else None

    def apparmor_habilitado(self):
        txt = self.leer(os.path.join(self.sys_root, "module", "apparmor",
                                     "parameters", "enabled"))
        if txt is None:
            return None
        return (txt or "").strip().upper() == "Y"

    def modprobe_config(self):
        exe = _ruta_absoluta("modprobe")
        if exe is None:
            return None
        if self._run is not None:
            rc, out = self._run([exe, "--showconfig"])
            return out if rc == 0 else None
        try:
            p = subprocess.run([exe, "--showconfig"],
                               capture_output=True, text=True, timeout=10,
                               errors="replace")
            return p.stdout if p.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            return None

    def changelog_fix(self, cve, meta, release):
        """Evidencia en changelogs del paquete del kernel EN ARRANQUE.

        Exige: (a) que el directorio del paquete contenga la release exacta
        (límites de dígito, no subcadena), (b) una LÍNEA que contenga el
        título/commit/CVE normalizado sin la palabra 'revert' en ella.
        """
        patrones = (_normaliza(meta["titulo"]), meta["commit"][:12],
                    _normaliza(cve))
        if not release:
            return []
        limite = re.compile(r"(?<![\d.])" + re.escape(release) + r"(?![\d.])")
        hits = []
        for ruta in sorted(glob.glob(os.path.join(
                self.doc_base, "linux-image-*", "changelog*"))):
            paquete = ruta.split(os.sep)[-2]
            if not limite.search(paquete):
                continue  # changelog de otra versión instalada
            try:
                if ruta.endswith(".gz"):
                    with gzip.open(ruta, "rt", encoding="utf-8",
                                   errors="replace") as f:
                        txt = f.read()
                else:
                    txt = self.leer(ruta)
            except (OSError, EOFError, zlib.error, UnicodeDecodeError):
                continue
            vistos, revertidos = set(), set()
            for linea in (txt or "").splitlines():
                norm = _normaliza(linea)
                for i, p in enumerate(patrones):
                    if p and p in norm:
                        (revertidos if "revert" in linea.lower()
                         else vistos).add(i)
            if vistos - revertidos:
                hits.append(ruta)
        return hits


def evaluar_parche(cve, meta, env, release):
    """(status, confidence, evidence[])."""
    ev = []
    hits = env.changelog_fix(cve, meta, release)
    if hits:
        ev.append({"code": "changelog_fix_mention", "source": hits[0],
                   "confidence": "high"})
        return "patched", "high", ev
    ver = _version(release)
    if ver is None:
        ev.append({"code": "release_unparseable", "source": "uname.release",
                   "confidence": None})
        return "unknown", None, ev
    if ver >= meta["base_fix"]:
        ev.append({"code": "upstream_fix_in_base", "source": "uname.release",
                   "confidence": "medium"})
        return "patched", "medium", ev
    if ver < meta["intro"]:
        ev.append({"code": "predates_introduction", "source": "uname.release",
                   "confidence": "medium"})
        return "not_affected", "medium", ev
    ev.append({"code": "backport_unknown", "source": "uname.release",
               "confidence": "low"})
    return "unknown", "low", ev


def evaluar_modulos(env, release):
    cargados = env.modulos_cargados()
    cfg = env.modprobe_config()
    disabled = (env.sysctl("kernel.modules_disabled") or "0").strip() == "1"
    inventario = {}
    for nombre in MODULOS:
        loaded = None if cargados is None else (nombre in cargados)
        en_disco = env.modulo_en_disco(nombre, release)
        builtin = env.modulo_builtin(nombre, release)
        if loaded is True:
            disponibilidad = "builtin" if builtin else "module"
        elif builtin:
            disponibilidad = "builtin"
        elif en_disco is True:
            disponibilidad = "module"
        elif en_disco is False and builtin is not None:
            disponibilidad = "absent"
        else:
            disponibilidad = "unknown"
        politica = "unknown"
        if disabled and loaded is False and disponibilidad in ("module",
                                                              "absent"):
            politica = "blocked"  # el kernel ya no admite nuevas cargas
        elif cfg is not None:
            if re.search(r"^install\s+%s\s+/bin/false\s*$" % nombre, cfg,
                         re.M):
                if loaded is False:
                    politica = "blocked"
            elif re.search(r"^install\s+%s\s" % nombre, cfg, re.M):
                politica = "unknown"
            elif disponibilidad == "module":
                politica = "allowed"
        inventario[nombre] = {"availability": disponibilidad,
                              "loaded": loaded, "load_policy": politica}
    return inventario


def evaluar_userns(env):
    clone = env.sysctl("kernel.unprivileged_userns_clone")
    maxns = env.sysctl("user.max_user_namespaces")
    if clone is None or maxns is None:
        return "unknown"
    if clone.strip() == "0" or maxns.strip() == "0":
        return "blocked"
    if env.apparmor_habilitado():
        return "conditional"  # perfiles pueden bloquear sin que sea verificable
    return "allowed"


def evaluar_exposicion(meta, inventario, userns):
    if meta["necesita_userns"] and userns == "blocked":
        return "blocked"
    peores = []
    for nombre in meta["modulos"]:
        m = inventario[nombre]
        if m["loaded"] is True or m["availability"] == "builtin":
            peores.append("available")
        elif m["availability"] == "absent":
            peores.append("absent")
        elif m["availability"] == "module":
            if m["load_policy"] == "blocked":
                peores.append("blocked")
            elif m["load_policy"] == "allowed":
                peores.append("available")
            else:
                peores.append("unknown")
        else:
            peores.append("unknown")
    for peor in ("available", "unknown", "conditional", "blocked", "absent"):
        if peor in peores:
            exp = peor
            break
    else:
        exp = "unknown"
    if meta["necesita_userns"] and exp == "available" \
            and userns in ("conditional", "unknown"):
        exp = "conditional" if userns == "conditional" else "unknown"
    return exp


def cubrir_vias(inventario, cves, userns):
    """cobertura por vía individual (esp4, esp6, rxrpc)."""
    cubiertas = {}
    for modulo, cve in VIAS:
        c = cves[cve]
        parcheado = c["patch_status"] in ("patched", "not_affected") \
            and c["patch_confidence"] in ("high", "medium")
        m = inventario[modulo]
        ausente = m["availability"] == "absent"
        # una regla install no puede bloquear un módulo integrado
        bloqueada = (m["load_policy"] == "blocked" and m["loaded"] is not True
                     and m["availability"] == "module")
        prereq_bloqueado = modulo.startswith("esp") and userns == "blocked"
        cubiertas[modulo] = bool(parcheado or ausente or bloqueada
                                 or prereq_bloqueado)
    return cubiertas


def evaluar(env):
    release = env.uname_release()
    osr = env.os_release()
    userns = evaluar_userns(env)
    inventario = evaluar_modulos(env, release)
    doc = {
        "schema_version": SCHEMA_VERSION,
        "mode": "dirtyfrag",
        "dry_run": False,
        "kernel": {"release": release, "os_id": osr.get("ID"),
                   "os_version": osr.get("VERSION_ID"),
                   "package_version": None, "scope": "host"},
        "verdict": None,
        "cves": {},
        "modules": inventario,
        "userns": userns,
        "operation": {"requested": "detect", "status": "not_requested",
                      "steps": []},
        "warnings": [],
    }
    for cve, meta in CVEs.items():
        status, conf, ev = evaluar_parche(cve, meta, env, release)
        exp = evaluar_exposicion(meta, inventario, userns)
        ev.append({"code": "userns_" + userns, "source": "sysctl/apparmor",
                   "confidence": "medium"})
        doc["cves"][cve] = {"patch_status": status, "patch_confidence": conf,
                            "exposure": exp, "modules": list(meta["modulos"]),
                            "evidence": ev}
    parcheados = [c for c in doc["cves"].values()
                  if c["patch_status"] == "patched"
                  and c["patch_confidence"] in ("high", "medium")]
    cubiertas = cubrir_vias(inventario, doc["cves"], userns)
    doc["paths_covered"] = cubiertas
    if len(parcheados) == len(CVEs):
        doc["verdict"] = "PROBABLEMENTE_PARCHEADO"
    elif any(c["patch_status"] == "affected" and c["exposure"] == "available"
             for c in doc["cves"].values()):
        doc["verdict"] = "VULNERABLE"
    elif all(cubiertas.values()):
        doc["verdict"] = "MITIGADO"
    elif any(cubiertas.values()):
        doc["verdict"] = "PARCIALMENTE_CUBIERTO"
    else:
        doc["verdict"] = "INCONCLUYENTE"
    return doc


# ---------- mitigación ----------

def ruta_mitigacion(env):
    return os.path.join(env.modprobe_d, ARCHIVO_MITIGACION)


def estado_mitigacion(env):
    """'gestionada' SOLO si el contenido coincide exacto; 'ajena' si difiere."""
    ruta = ruta_mitigacion(env)
    try:
        st = os.stat(ruta)
        if not os.path.isfile(ruta) or os.path.islink(ruta):
            return "ajena"
    except OSError:
        return "ausente"
    txt = env.leer(ruta)
    if txt is None:
        return "ajena"
    return "gestionada" if txt == CONTENIDO_MITIGACION else "ajena"


def _paso(doc, pid, target, status, reason=None):
    doc["operation"]["steps"].append({"id": pid, "target": target,
                                      "status": status, "reason_code": reason})


def _drop_caches():
    try:
        with open(DROP_CACHES, "w", encoding="ascii") as f:
            f.write("3\n")
        return 0
    except OSError:
        return 1


def aplicar_mitigacion(env, doc, dry_run, run):
    doc["operation"]["requested"] = "mitigate"
    estado = estado_mitigacion(env)
    if estado == "ajena":
        _paso(doc, "write_conf", ruta_mitigacion(env), "skipped",
              "foreign_file")
        doc["operation"]["status"] = "failed"
        doc["warnings"].append({"code": "foreign_file",
                                "source": ruta_mitigacion(env)})
        return 3
    cargados = env.modulos_cargados()
    if cargados is None:
        # sin /proc/modules legible no se puede verificar el estado real
        _paso(doc, "preflight", "/proc/modules", "failed", "state_unreadable")
        doc["operation"]["status"] = "failed"
        doc["warnings"].append({"code": "state_unreadable",
                                "source": "/proc/modules"})
        return 3
    esp_en_uso = [m for m in ("esp4", "esp6") if m in cargados]
    if esp_en_uso:
        _paso(doc, "preflight", ",".join(esp_en_uso), "failed", "esp_in_use")
        doc["operation"]["status"] = "failed"
        doc["warnings"].append({"code": "esp_in_use",
                                "source": "/proc/modules"})
        return 3
    a_descargar = [m for m in MODULOS if m in cargados]
    necesita_caches = bool(a_descargar) or estado != "gestionada"
    if dry_run:
        if estado != "gestionada":
            _paso(doc, "write_conf", ruta_mitigacion(env), "planned")
        for m in a_descargar:
            _paso(doc, "rmmod", m, "planned")
        if necesita_caches:
            _paso(doc, "drop_caches", DROP_CACHES, "planned")
        doc["operation"]["status"] = "planned"
        return 0
    if os.geteuid() != 0:
        doc["operation"]["status"] = "failed"
        doc["warnings"].append({"code": "need_root", "source": "euid"})
        return 3
    if estado != "gestionada":
        ruta = ruta_mitigacion(env)
        tmp = "%s.%d" % (ruta, os.getpid())
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(CONTENIDO_MITIGACION)
            try:
                os.link(tmp, ruta)  # publica sin sobrescribir
            except FileExistsError:
                _paso(doc, "write_conf", ruta, "failed", "foreign_file")
                doc["operation"]["status"] = "failed"
                doc["warnings"].append({"code": "foreign_file",
                                        "source": ruta})
                return 3
            os.unlink(tmp)
            _paso(doc, "write_conf", ruta, "done")
        except OSError:
            _paso(doc, "write_conf", ruta, "failed", "write_error")
            doc["operation"]["status"] = "failed"
            return 3
    else:
        _paso(doc, "write_conf", ruta_mitigacion(env), "skipped",
              "already_managed")
    ruta_rmmod = _ruta_absoluta("rmmod") if a_descargar else None
    if a_descargar and ruta_rmmod is None:
        doc["operation"]["status"] = "failed"
        doc["warnings"].append({"code": "rmmod_missing", "source": "PATH"})
        return 3
    for m in a_descargar:
        rc, _out = run([ruta_rmmod, m])
        _paso(doc, "rmmod", m, "done" if rc == 0 else "failed",
              None if rc == 0 else "rmmod_failed")
    # releer antes de vaciar: si alguna vía sigue activa, no dar por cubierta
    vivos_lectura = env.modulos_cargados()
    if vivos_lectura is None:
        doc["operation"]["status"] = "partial"
        doc["warnings"].append({"code": "state_unreadable",
                                "source": "/proc/modules"})
        return 3
    vivos = [m for m in MODULOS if m in vivos_lectura]
    if vivos:
        doc["operation"]["status"] = "partial"
        doc["warnings"].append({"code": "modules_still_loaded",
                                "source": "/proc/modules"})
        return 3
    if necesita_caches:
        rc = _drop_caches()
        _paso(doc, "drop_caches", DROP_CACHES,
              "done" if rc == 0 else "failed",
              None if rc == 0 else "drop_caches_failed")
        if rc != 0:
            doc["operation"]["status"] = "partial"
            return 3
    doc["operation"]["status"] = "completed"
    return 0


def revertir_mitigacion(env, doc, dry_run):
    doc["operation"]["requested"] = "revert"
    estado = estado_mitigacion(env)
    if estado == "ausente":
        _paso(doc, "remove_conf", ruta_mitigacion(env), "skipped",
              "already_absent")
        doc["operation"]["status"] = "completed"
        return 0
    if estado == "ajena":
        doc["operation"]["status"] = "failed"
        doc["warnings"].append({"code": "foreign_file",
                                "source": ruta_mitigacion(env)})
        return 3
    if dry_run:
        _paso(doc, "remove_conf", ruta_mitigacion(env), "planned")
        doc["operation"]["status"] = "planned"
        return 0
    if os.geteuid() != 0:
        doc["operation"]["status"] = "failed"
        doc["warnings"].append({"code": "need_root", "source": "euid"})
        return 3
    try:
        os.remove(ruta_mitigacion(env))
        _paso(doc, "remove_conf", ruta_mitigacion(env), "done")
        doc["operation"]["status"] = "completed"
        return 0
    except OSError:
        _paso(doc, "remove_conf", ruta_mitigacion(env), "failed",
              "remove_error")
        doc["operation"]["status"] = "failed"
        return 3


# ---------- presentación ----------

def informe(doc, env):
    out = []
    v = doc["verdict"]
    if v == "VULNERABLE":
        out.append(t("dirtyfrag.verdict.vulnerable",
                     "VULNERABLE: hay evidencia de build afectado y una vía disponible"))
    elif v == "PROBABLEMENTE_PARCHEADO":
        out.append(t("dirtyfrag.verdict.patched",
                     "PROBABLEMENTE_PARCHEADO: ambos fixes con evidencia de confianza media o alta"))
    elif v == "MITIGADO":
        out.append(t("dirtyfrag.verdict.mitigated",
                     "MITIGADO: todas las vías cubiertas (ausencia, pre-afectación o bloqueo efectivo)"))
    elif v == "PARCIALMENTE_CUBIERTO":
        out.append(t("dirtyfrag.verdict.partial",
                     "PARCIALMENTE_CUBIERTO: alguna vía sigue sin evidencia suficiente"))
    else:
        out.append(t("dirtyfrag.verdict.inconclusive",
                     "INCONCLUYENTE: falta evidencia para cerrar alguna vía"))
    k = doc["kernel"]
    out.append(t("dirtyfrag.report.kernel",
                 "Kernel: {rel}  (OS: {os} {ver}, userns: {us})",
                 rel=k["release"], os=k["os_id"] or "?",
                 ver=k["os_version"] or "?", us=doc["userns"]))
    for cve, c in doc["cves"].items():
        out.append(t("dirtyfrag.report.cve",
                     "  {cve}: parche={st}/{cf}  exposición={ex}  vías={mods}",
                     cve=cve, st=c["patch_status"], cf=c["patch_confidence"] or "?",
                     ex=c["exposure"], mods=",".join(c["modules"])))
        for e in c["evidence"]:
            out.append(t("dirtyfrag.report.evidence",
                         "    señal: {code} ({conf}) ← {src}",
                         code=e["code"], conf=e["confidence"] or "?",
                         src=e["source"]))
    for nombre, m in doc["modules"].items():
        out.append(t("dirtyfrag.report.module",
                     "  módulo {n}: {av}  cargado={lo}  política={po}",
                     n=nombre, av=m["availability"],
                     lo={True: "sí", False: "no", None: "?"}[m["loaded"]],
                     po=m["load_policy"]))
    estado = estado_mitigacion(env)
    if estado == "ausente":
        out.append(t("dirtyfrag.report.mit_ausente",
                     "  mitigación: sin /etc/modprobe.d/dirtyfrag.conf"))
    elif estado == "gestionada":
        out.append(t("dirtyfrag.report.mit_gestionada",
                     "  mitigación: fichero de gestión presente (eficacia: ver política de carga)"))
    else:
        out.append(t("dirtyfrag.report.mit_ajena",
                     "  mitigación: fichero ajeno en /etc/modprobe.d/dirtyfrag.conf (no se toca)"))
    for w in doc["warnings"]:
        out.append(t("dirtyfrag.report.warning", "  AVISO {code} ← {src}",
                     code=w["code"], src=w["source"]))
    if doc["operation"]["steps"]:
        out.append(t("dirtyfrag.report.op", "  operación {req}: {st}",
                     req=doc["operation"]["requested"],
                     st=doc["operation"]["status"]))
        for p in doc["operation"]["steps"]:
            out.append(t("dirtyfrag.report.step",
                         "    {id} {target}: {st}{r}",
                         id=p["id"], target=p["target"], st=p["status"],
                         r=(" (" + p["reason_code"] + ")") if p["reason_code"] else ""))
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="extras_dirtyfrag.py",
        description=t("dirtyfrag.help.desc",
                      "Dirty Frag (CVE-2026-43284 / CVE-2026-43500): "
                      "detección pasiva y mitigación"))
    ap.add_argument("--json", action="store_true", help="JSON (schema_version 1)")
    ap.add_argument("--dry-run", action="store_true",
                    help="no muta nada; muestra los pasos previstos")
    accion = ap.add_mutually_exclusive_group()
    accion.add_argument("--mitigar", action="store_true",
                        help="aplicar bloqueo upstream de esp4/esp6/rxrpc (root)")
    accion.add_argument("--sin-mitigar", action="store_true",
                        help="retirar el bloqueo SOLO si lo gestiona el kit")
    args = ap.parse_args(argv)

    env = Entorno()
    doc = evaluar(env)
    doc["dry_run"] = args.dry_run
    rc = 0 if doc["kernel"]["release"] else 3
    if args.mitigar or args.sin_mitigar:
        def run(argv_):
            try:
                p = subprocess.run(argv_, capture_output=True, text=True,
                                   timeout=60, errors="replace")
                return p.returncode, p.stdout
            except (OSError, subprocess.TimeoutExpired):
                return 127, ""
        if args.mitigar:
            rc = aplicar_mitigacion(env, doc, args.dry_run, run)
        else:
            rc = revertir_mitigacion(env, doc, args.dry_run)
        doc = dict(evaluar(env), **{"operation": doc["operation"],
                                     "dry_run": doc["dry_run"],
                                     "warnings": doc["warnings"]})
    if args.json:
        print(json.dumps(doc, ensure_ascii=False, indent=2))
    else:
        print(informe(doc, env))
    return rc


if __name__ == "__main__":
    sys.exit(main())
