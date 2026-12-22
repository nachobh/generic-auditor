#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""osint_campana.py — correlación de campañas de phishing desde correos .eml.

Parte de kit-auditoria-claves. Solo stdlib; sin privilegios ni APIs con cuenta.

Lee uno o varios ficheros .eml (o directorios que los contengan) y:
  1. extrae IOCs por mensaje: IPs de la cadena Received (excluyendo redes
     internas), Return-Path, DKIM (d=/s=), Feedback-ID, X-EnvId, Message-ID,
     URLs del cuerpo (des-armadas: hxxps, [.]), token de consulta, hash del
     cuerpo y patrón del Message-ID;
  2. correlaciona: agrupa mensajes que comparten IP de rebote, familia de
     selector DKIM, etiqueta Feedback-ID, host de destino, token de consulta o
     patrón de Message-ID — eso identifica la infraestructura común aunque los
     dominios remitentes cambien (cuentas o webs comprometidas);
  3. con --enriquecer consulta pasivamente (sin cuenta ni clave): rDNS, RDAP
     del IP (red/ASN/país/abuso) vía rdap.org, RDAP del dominio (registrar,
     alta, caducidad) y crt.sh (nº y fechas de certificados emitidos). Cada
     consulta es tolerante a fallos: se anota el error y sigue.

Privacidad: sin --enriquecer no se toca la red. Con --enriquecer, rdap.org y
crt.sh ven tu IP (son consultas a terceros, no al objetivo). --privado doh
envía las resoluciones DNS a dns.google (DoH) en lugar del resolver local.

Salida: informe legible en stdout; con --json, documento JSON (claves estables,
schema_version 1). Códigos de salida: 0 análisis completado (aunque algún
enriquecimiento falle), 2 error de uso, 3 sin evidencia (ningún .eml legible).
"""

import argparse
import email
import email.policy
import hashlib
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0"
UA = "kit-auditoria-claves/osint_campana/%s" % VERSION
REDE_INT = re.compile(r"^(127\.|10\.|192\.168\.|11\.|100\.100\.|172\.(1[6-9]|2\d|3[01])\.)")
RE_IP = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
RE_URL = re.compile(r"https?://[^\s\"'<>()]+", re.I)
RE_DEFANG = re.compile(r"hxxps?|\[\.\]|\[\.\]", re.I)
RE_QUERY_TOKEN = re.compile(r"[?&]([A-Za-z0-9]{6,}=[A-Za-z0-9]{6,})(?:&|$)")
# Hosts de pie de firma/CDN que aparecen en cualquier marketing y no correlan.
RUIDO_HOSTS = {
    "www.facebook.com", "www.twitter.com", "x.com", "www.linkedin.com",
    "www.youtube.com", "www.tiktok.com", "www.instagram.com", "www.w3.org",
    "img.alicdn.com", "at.alicdn.com", "ae01.alicdn.com", "ac.mmstat.com",
    "gm.mmstat.com", "ssl.gstatic.com", "fonts.googleapis.com",
    "fonts.gstatic.com", "cdn.jsdelivr.net", "static.cloudflareinsights.com",
}

PATRONES_MSGID = [
    ("aliyun_dm_auto", re.compile(r"^<\d+\.auto\.\d+@", re.I)),
    ("postfix_numeric_triple", re.compile(r"^<\d{12,14}\.\d+\.\d+@", re.I)),
    ("outlook", re.compile(r"@AM\dPR\d+\.PROD\d*\.OUTLOOK\.COM>$", re.I)),
    ("yahoo", re.compile(r"@yahoo\.com>$", re.I)),
]


def _decodificar(valor):
    if valor is None:
        return None
    try:
        import email.header
        partes = email.header.decode_header(str(valor))
        out = []
        for texto, charsets in partes:
            if isinstance(texto, bytes):
                out.append(texto.decode(charsets or "utf-8", "replace"))
            else:
                out.append(texto)
        return "".join(out)
    except Exception:
        return str(valor)


def _defang_a_url(texto):
    texto = RE_DEFANG.sub(lambda m: "https" if m.group(0).lower().startswith("hxx") else ".",
                          texto)
    return texto


def _cuerpos(msg):
    partes = []
    try:
        if msg.is_multipart():
            for parte in msg.walk():
                if parte.get_content_maintype() == "text":
                    try:
                        partes.append(parte.get_content())
                    except Exception:
                        partes.append(str(parte.get_payload() or ""))
        else:
            partes.append(msg.get_content() or "")
    except Exception:
        partes.append(str(msg.get_payload() or ""))
    return "\n".join(partes)


def analizar_eml(ruta):
    with open(ruta, "rb") as fh:
        msg = email.message_from_binary_file(fh, policy=email.policy.default)
    ips = []
    for rec in (msg.get_all("Received") or []):
        for ip in RE_IP.findall(rec):
            if not REDE_INT.match(ip) and ip not in ips:
                ips.append(ip)
    dk = msg.get("DKIM-Signature") or ""
    d_dkim = re.search(r"\bd=([^;]+)", dk)
    s_dkim = re.search(r"\bs=([^;]+)", dk)
    cuerpo = _cuerpos(msg)
    urls = []
    for url in RE_URL.findall(_defang_a_url(cuerpo)):
        url = url.rstrip(".,;")
        if url not in urls:
            urls.append(url)
    mid = str(msg.get("Message-ID") or "")
    patron = "otro"
    for nombre, rx in PATRONES_MSGID:
        if rx.search(mid):
            patron = nombre
            break
    tokens = []
    hosts = []
    for url in urls:
        try:
            parsed = urllib.parse.urlsplit(url)
            if parsed.netloc and parsed.netloc not in hosts:
                hosts.append(parsed.netloc.lower())
        except ValueError:
            pass
        for tok in RE_QUERY_TOKEN.findall(url):
            if tok not in tokens:
                tokens.append(tok)
    fb = msg.get("Feedback-ID") or ""
    etiqueta_fb = fb.split(":")[-1] if fb else None
    fecha = _decodificar(msg.get("Date"))
    try:
        fecha_iso = email.utils.parsedate_to_datetime(msg["Date"]).isoformat()
    except Exception:
        fecha_iso = None
    return {
        "archivo": str(ruta),
        "fecha": fecha_iso or fecha,
        "de": _decodificar(msg.get("From")),
        "asunto": _decodificar(msg.get("Subject")),
        "return_path": re.sub(r"\s+", "", str(msg.get("Return-Path") or "")) or None,
        "message_id": mid.strip() or None,
        "message_id_patron": patron,
        "dkim_d": d_dkim.group(1) if d_dkim else None,
        "dkim_s": s_dkim.group(1) if s_dkim else None,
        "feedback_id": fb or None,
        "feedback_etiqueta": etiqueta_fb,
        "x_envid": msg.get("X-EnvId"),
        "ips_relay": ips,
        "urls": urls,
        "hosts_destino": hosts,
        "tokens_consulta": tokens,
        "sha256_cuerpo": hashlib.sha256(cuerpo.encode("utf-8", "replace")).hexdigest(),
    }


def correlacionar(mensajes):
    """Devuelve clusters {tipo: {valor: [archivos]}} solo con valor compartido."""
    claves = {
        "ip_relay": lambda m: m["ips_relay"],
        "host_destino": lambda m: m["hosts_destino"],
        "token_consulta": lambda m: m["tokens_consulta"],
        "selector_dkim": lambda m: [m["dkim_s"]] if m["dkim_s"] else [],
        "familia_selector_dkim": lambda m: [m["dkim_s"].split("-")[0]]
            if m["dkim_s"] and "-" in m["dkim_s"] else [],
        "etiqueta_feedback": lambda m: [m["feedback_etiqueta"]]
            if m["feedback_etiqueta"] else [],
        "patron_message_id": lambda m: [m["message_id_patron"]]
            if m["message_id_patron"] != "otro" else [],
    }
    clusters = {}
    for tipo, extraer in claves.items():
        mapa = {}
        for m in mensajes:
            for valor in extraer(m):
                if tipo == "host_destino" and valor in RUIDO_HOSTS:
                    continue
                mapa.setdefault(valor, []).append(m["archivo"])
        compartidos = {v: sorted(set(a)) for v, a in mapa.items() if len(set(a)) > 1}
        if compartidos:
            clusters[tipo] = compartidos
    return clusters


def _http_json(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": UA,
                                               "Accept": "application/json,*/*"})
    import time
    for intento in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 502, 503) and intento < 2:
                time.sleep(4 * (intento + 1))
                continue
            raise
        except OSError:
            if intento < 2:
                time.sleep(2 * (intento + 1))
                continue
            raise


def _rdns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception as exc:
        return "error: %s" % exc.__class__.__name__


def _doh(nombre, tipo="A"):
    datos = _http_json("https://dns.google/resolve?name=%s&type=%s"
                       % (urllib.parse.quote(nombre), tipo))
    return [a["data"] for a in datos.get("Answer", []) if a.get("type") in (1, 28)]


def enriquecer_ip(ip):
    info = {"ip": ip, "rdns": _rdns(ip)}
    try:
        rdap = _http_json("https://rdap.org/ip/%s" % ip)
        if rdap.get("country"):
            info["pais"] = rdap["country"]
        red = None
        for obj in rdap.get("objects", []) or []:
            if obj.get("type") == "network":
                red = obj
                for entrada in obj.get("entities", []):
                    for vta in entrada.get("vcardArray", [None, []])[1]:
                        if vta[0] == "text" and "abuse" in str(vta[3] or ""):
                            info["abuso"] = str(vta[3])[:120]
        if red:
            info["red"] = red.get("id")
            info["nombre_red"] = red.get("name")
        if rdap.get("name"):
            info["nombre_red"] = info.get("nombre_red") or rdap.get("name")
        for ev in rdap.get("events", []):
            if ev.get("eventAction") == "registration":
                info["alta_red"] = ev.get("eventDate")
    except Exception as exc:
        info["rdap_error"] = str(exc)[:160]
    return info


def enriquecer_dominio(dominio, doh=False):
    info = {"dominio": dominio}
    try:
        rdap = _http_json("https://rdap.org/domain/%s" % dominio)
        info["registrar"] = next((e.get("handle") for e in rdap.get("entities", [])
                                  if "registrar" in (e.get("roles") or [])), None)
        for ev in rdap.get("events", []):
            if ev.get("eventAction") == "registration":
                info["alta"] = ev.get("eventDate")
            elif ev.get("eventAction") == "expiration":
                info["caducidad"] = ev.get("eventDate")
    except Exception as exc:
        info["rdap_error"] = str(exc)[:160]
    try:
        certs = _http_json("https://crt.sh/?q=%s&output=json"
                           % urllib.parse.quote("*." + dominio))
        fechas = sorted({c.get("not_before", "") for c in certs
                         if isinstance(c, dict) and c.get("not_before")})
        info["crt_total"] = len(certs)
        if fechas:
            info["crt_primero"] = fechas[0]
            info["crt_ultimo"] = fechas[-1]
    except Exception as exc:
        info["crt_error"] = str(exc)[:160]
    try:
        info["registros_a"] = _doh(dominio) if doh else sorted(
            {a[4][0] for a in socket.getaddrinfo(dominio, None)})
    except Exception as exc:
        info["dns_error"] = str(exc)[:160]
    return info


def informe_texto(doc):
    lineas = []
    p = lineas.append
    p("== CAMPAÑA OSINT — %d mensajes ==" % len(doc["mensajes"]))
    for m in doc["mensajes"]:
        p("")
        p("· %s" % m["archivo"])
        p("  fecha=%s  de=%s" % (m["fecha"], (m["de"] or "?")[:60]))
        p("  return-path=%s  relay=%s" % (m["return_path"], ", ".join(m["ips_relay"]) or "?"))
        p("  dkim d=%s s=%s  feedback=%s" % (m["dkim_d"], m["dkim_s"], m["feedback_etiqueta"]))
        p("  message-id patron=%s  %s" % (m["message_id_patron"], m["message_id"]))
        if m["urls"]:
            p("  urls: %s" % "; ".join(u[:90] for u in m["urls"][:4]))
        if m["tokens_consulta"]:
            p("  tokens: %s" % ", ".join(m["tokens_consulta"]))
    p("")
    p("== CORRELACIONES (valor compartido por >1 mensaje) ==")
    if not doc["correlaciones"]:
        p("  (ninguna: mensajes sin infraestructura común)")
    for tipo, mapa in doc["correlaciones"].items():
        for valor, archivos in sorted(mapa.items()):
            p("  [%s] %s → %d mensajes" % (tipo, valor, len(archivos)))
    if doc.get("enriquecimiento"):
        p("")
        p("== ENRIQUECIMIENTO (RDAP/crt.sh/rDNS) ==")
        for ip in doc["enriquecimiento"].get("ips", []):
            p("  IP %s  rdns=%s  red=%s (%s)  pais=%s  abuso=%s"
              % (ip.get("ip"), ip.get("rdns"), ip.get("nombre_red") or ip.get("red"),
                 ip.get("red"), ip.get("pais") or "?", ip.get("abuso") or "?"))
        for dom in doc["enriquecimiento"].get("dominios", []):
            p("  DOM %s  alta=%s  registrar=%s  crt=%s (%s..%s)  A=%s"
              % (dom.get("dominio"), dom.get("alta"), dom.get("registrar"),
                 dom.get("crt_total"), dom.get("crt_primero"), dom.get("crt_ultimo"),
                 ",".join(dom.get("registros_a") or [])))
    return "\n".join(lineas)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="osint_campana.py",
                                 description="Correlación de campañas de phishing desde .eml")
    ap.add_argument("rutas", nargs="+", help="ficheros .eml o directorios")
    ap.add_argument("--json", action="store_true", help="salida JSON (claves estables)")
    ap.add_argument("--enriquecer", action="store_true",
                    help="consultas pasivas RDAP/crt.sh/rDNS (rdap.org y crt.sh ven tu IP)")
    ap.add_argument("--privado", choices=["directo", "doh"], default="directo",
                    help="doh: resuelve dominios vía dns.google en vez del resolver local")
    ap.add_argument("--max", type=int, default=200, help="máximo de .eml a procesar")
    ap.add_argument("--dry-run", action="store_true", help="solo lista los .eml detectados")
    args = ap.parse_args(argv)

    import os
    rutas = []
    for r in args.rutas:
        if os.path.isdir(r):
            for raiz, _, ficheros in os.walk(r):
                for f in sorted(ficheros):
                    if f.lower().endswith(".eml"):
                        rutas.append(os.path.join(raiz, f))
        elif os.path.isfile(r):
            rutas.append(r)
    rutas = rutas[: args.max]
    if not rutas:
        print("[-] ningún .eml encontrado en las rutas dadas", file=sys.stderr)
        return 3
    if args.dry_run:
        for r in rutas:
            print(r)
        return 0

    mensajes = []
    for r in rutas:
        try:
            mensajes.append(analizar_eml(r))
        except Exception as exc:
            print("[!] no se pudo analizar %s: %s" % (r, exc), file=sys.stderr)
    if not mensajes:
        print("[-] ningún .eml legible", file=sys.stderr)
        return 3

    doc = {
        "schema_version": 1,
        "herramienta": "osint_campana.py v" + VERSION,
        "generado_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mensajes": mensajes,
        "correlaciones": correlacionar(mensajes),
    }

    if args.enriquecer:
        ips = sorted({ip for m in mensajes for ip in m["ips_relay"]})
        dominios = sorted({h for m in mensajes for h in m["hosts_destino"]}
                          | {m["dkim_d"] for m in mensajes if m["dkim_d"]}
                          | {(m["return_path"] or "").split("@")[-1].strip(">")
                             for m in mensajes if "@" in (m["return_path"] or "")})
        dominios = [d for d in dominios if d and "." in d and not REDE_INT.match(d)
                    and d not in RUIDO_HOSTS
                    and not d.endswith(".googleusercontent.com")]
        import time
        enr = {"ips": [], "dominios": []}
        for ip in ips:
            print("[i] enriqueciendo IP %s…" % ip, file=sys.stderr)
            enr["ips"].append(enriquecer_ip(ip))
            time.sleep(1.5)
        for dom in dominios:
            print("[i] enriqueciendo dominio %s…" % dom, file=sys.stderr)
            enr["dominios"].append(enriquecer_dominio(dom, doh=args.privado == "doh"))
            time.sleep(1.5)
        doc["enriquecimiento"] = enr

    if args.json:
        print(json.dumps(doc, ensure_ascii=False, indent=1))
    else:
        print(informe_texto(doc))
    return 0


if __name__ == "__main__":
    sys.exit(main())
