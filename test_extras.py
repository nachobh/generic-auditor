from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from extras_archivos import pdf_permisos, zip_conocido
from extras_wasm import inventario
from extras_web import ruta_lista


BASE = Path(__file__).with_name("examples") / "extras"
AUDITOR = Path(__file__).with_name("auditor_generico.sh")
# navegación del menú anidado: grupo, y para WiFi también bloque y item
MENU = {1: (1, 1), 2: (1, 2), 4: (1, 3), 5: (1, 4), 8: (1, 5), 9: (1, 6),
        22: (1, 7),
        25: (2, 1, 1), 26: (2, 1, 2), 27: (2, 1, 3),
        3: (2, 3, 1), 19: (2, 3, 2), 7: (2, 3, 3), 13: (2, 3, 4), 53: (2, 3, 5),
        14: (2, 4, 1), 20: (2, 4, 2), 6: (2, 4, 3), 21: (2, 4, 4),
        28: (2, 4, 5), 29: (2, 4, 6), 30: (2, 4, 7),
        31: (2, 5, 1), 32: (2, 5, 2), 33: (2, 5, 3), 39: (2, 5, 4),
        34: (2, 5, 5), 35: (2, 5, 6), 36: (2, 5, 7), 37: (2, 5, 8),
        38: (2, 5, 9),
        54: (2, 5, 10), 55: (2, 5, 11), 56: (2, 5, 12), 57: (2, 5, 13),
        40: (3, 4, 1), 41: (3, 4, 2),
        42: (2, 1, 4), 44: (2, 1, 5), 52: (2, 1, 6),
        43: (2, 2, 3),
        45: (3, 4, 3), 46: (3, 4, 4), 47: (3, 5), 48: (3, 6), 49: (3, 7), 50: (4, 6),
        10: (3, 1), 17: (3, 2), 11: (3, 3), 15: (4, 1), 24: (4, 2),
        16: (4, 3), 12: (4, 4), 18: (4, 5), 23: (4, 7)}


FRAGILES = {"xradio_wlan", "xr819", "8188eu", "8188es", "8192eu",
            "8821cu", "88x2bu", "bcmdhd"}


def driver_ruta_defecto():
    # driver de la interfaz que sostiene la ruta por defecto ("" si se
    # desconoce): los tests que tocarían la radio derivan por aquí para ser
    # deterministas en hardware volátil (las placas XR819 mueren al pasar a
    # monitor; el guard de lanzar_monitor_diferido es el comportamiento
    # correcto allí y así se afirma)
    ruta = subprocess.run(["ip", "-o", "route", "show", "default"],
                          capture_output=True, text=True).stdout
    dev = ""
    partes = ruta.split()
    for i, x in enumerate(partes):
        if x == "dev" and i + 1 < len(partes):
            dev = partes[i + 1]
            break
    if not dev:
        return ""
    enlace = Path(f"/sys/class/net/{dev}/device/driver")
    return enlace.resolve().name if enlace.exists() else ""


def entrada_menu(opcion, parametros):
    ruta = MENU[opcion]
    return "".join(f"{paso}\n" for paso in ruta) + parametros


class ExtraTests(unittest.TestCase):
    def test_zipcrypto_sintetico(self):
        self.assertEqual(zip_conocido(BASE / "zipcrypto_demo.zip", "texto_conocido.txt",
                                      BASE / "texto_conocido.txt", seco=True), 0)
        with tempfile.TemporaryDirectory() as td:
            falso = Path(td) / "plano.txt"
            falso.write_text("corto")
            with self.assertRaisesRegex(ValueError, "12 bytes"):
                zip_conocido(BASE / "zipcrypto_demo.zip", "texto_conocido.txt", falso, seco=True)
    @unittest.skipUnless(shutil.which("qpdf"), "qpdf opcional no instalado")
    def test_pdf_restringido(self):
        salida = io.StringIO()
        with redirect_stdout(salida):
            self.assertEqual(pdf_permisos(BASE / "pdf_restringido_demo.pdf"), 0)
        self.assertIn("sin clave de apertura", salida.getvalue())

    def test_wasm_inventario_y_modulo_invalido(self):
        imports, exports = inventario(BASE / "modulo_ficticio.wasm")
        self.assertEqual(imports, [("env", "log", 0)])
        self.assertEqual(exports, [("memory", 2)])
        with tempfile.TemporaryDirectory() as td:
            invalido = Path(td) / "roto.wasm"
            invalido.write_bytes(b"no wasm")
            with self.assertRaisesRegex(ValueError, "no es un módulo"):
                inventario(invalido)

    def test_entrada_comun_para_wifi_sin_radio(self):
        for modo in ("wifi-wps-pin", "wifi-pmkid"):
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--tipo", modo, "--interfaz", "wlan0",
                 "--bssid", "02:11:22:33:44:55", "--canal", "6", "--dry-run"],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(proceso.returncode, 0, proceso.stderr)
            self.assertIn("Plan:", proceso.stdout)

    def test_deauth_y_wps_scan_dry_run(self):
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--tipo", "wifi-deauth", "--interfaz", "wlan0mon",
             "--bssid", "02:11:22:33:44:55", "--cliente", "02:aa:bb:cc:dd:ee",
             "--golpes", "10", "--dry-run"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("aireplay-ng --deauth 10 -a 02:11:22:33:44:55 -c 02:AA:BB:CC:DD:EE",
                      proceso.stdout)
        self.assertIn("4-way handshake", proceso.stdout)
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--tipo", "wifi-wps-scan", "--interfaz", "wlan0mon",
             "--dry-run"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("wash pasivo", proceso.stdout)

    def test_wifi_monitor_listar_y_guardas_dry_run(self):
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--tipo", "wifi-monitor", "--listar"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("INTERFAZ", proceso.stdout)
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--modo", "monitor", "--interfaz", "noexiste0",
             "--accion", "activar", "--dry-run"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(proceso.returncode, 0)
        self.assertIn("no aparece como interfaz WiFi", proceso.stderr)

    def test_deauth_rechaza_mac_invalida(self):
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--tipo", "wifi-deauth", "--interfaz", "wlan0mon",
             "--bssid", "02:11:22:33:44:55", "--cliente", "no-es-mac", "--dry-run"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proceso.returncode, 2)
        self.assertIn("cliente inválida", proceso.stderr)

    def test_menu_retrasar_plan_ensaya_sin_tocar_monitor(self):
        # «retrasar» en el prompt de interfaz monitor + plan: ni hardware ni
        # ciclo; el equivalente CLI sale con la base resuelta
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=estado, AUDITOR_MON_BASE="w")
            proceso = subprocess.run(
                ["bash", str(AUDITOR)],
                input=entrada_menu(13, "retrasar\n02:11:22:33:44:55\n\n\nplan\n"),
                capture_output=True, text=True, timeout=10, env=entorno)
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("Plan:", proceso.stdout)
        self.assertIn("--interfaz w", proceso.stdout)
        self.assertIn("monitor diferido", proceso.stderr)
        self.assertNotIn("[diferido]", proceso.stdout)

    def test_cli_interfaz_retrasar_dry_run(self):
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=estado, AUDITOR_MON_BASE="w")
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--tipo", "wifi-deauth", "--interfaz", "retrasar",
                 "--bssid", "02:11:22:33:44:55", "--golpes", "10", "--dry-run"],
                capture_output=True, text=True, timeout=10, env=entorno)
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("Plan:", proceso.stdout)
        self.assertIn("aireplay-ng --deauth 10", proceso.stdout)
        self.assertIn("monitor diferido", proceso.stderr)

    def test_cli_interfaz_retrasar_rechaza_tipo_sin_monitor(self):
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--tipo", "ssh-brute", "--host", "127.0.0.1",
             "--usuario", "demo", "--interfaz", "retrasar", "--dry-run"],
            capture_output=True, text=True, timeout=10)
        self.assertEqual(proceso.returncode, 2)
        self.assertIn("vale solo en los modos WiFi", proceso.stderr)

    def test_ciclo_diferido_sync_falla_sin_activar_y_no_lanza_ataque(self):
        # AUDITOR_MON_DIFERIDO=sync corre el ciclo en primer plano (tests);
        # sin root ni radio la activación falla y el ataque NO llega a salir
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=estado, AUDITORIA_DIR=estado,
                           AUDITOR_MON_BASE="w", AUDITOR_MON_DIFERIDO="sync")
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--tipo", "wifi-deauth", "--interfaz", "retrasar",
                 "--bssid", "02:11:22:33:44:55", "--golpes", "10"],
                capture_output=True, text=True, timeout=30, env=entorno)
        self.assertNotEqual(proceso.returncode, 0)
        self.assertIn("activando modo monitor en w", proceso.stdout)
        self.assertIn("no se pudo activar el modo monitor", proceso.stdout)
        self.assertNotIn("aireplay", proceso.stdout)

    def test_diferido_refusa_controlador_fragil_sin_forzar(self):
        # XR819 y familia: pasar a monitor puede tumbar la máquina entera;
        # el diferido no toca el hardware salvo opt-in explícito.
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=estado,
                           AUDITORIA_DIR=estado, AUDITOR_MON_BASE="w",
                           AUDITOR_MON_DRIVER="xradio_wlan", AUDITOR_MON_DIFERIDO="sync")
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--tipo", "wifi-deauth", "--interfaz", "retrasar",
                 "--bssid", "02:11:22:33:44:55", "--golpes", "10"],
                capture_output=True, text=True, timeout=30, env=entorno)
        self.assertEqual(proceso.returncode, 2)
        self.assertIn("notoriamente inestable", proceso.stderr)
        self.assertNotIn("activando modo monitor", proceso.stdout)

    def test_diferido_fragil_forzado_intenta_activar(self):
        # con AUDITOR_MON_FORZAR_FRAGIL=1 el usuario asume el riesgo: avisa
        # y deja que el ciclo intente activar (aquí falla por radio inexistente)
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=estado,
                           AUDITORIA_DIR=estado, AUDITOR_MON_BASE="w",
                           AUDITOR_MON_DRIVER="xradio_wlan", AUDITOR_MON_DIFERIDO="sync",
                           AUDITOR_MON_FORZAR_FRAGIL="1")
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--tipo", "wifi-deauth", "--interfaz", "retrasar",
                 "--bssid", "02:11:22:33:44:55", "--golpes", "10"],
                capture_output=True, text=True, timeout=30, env=entorno)
        self.assertIn("forzado", proceso.stderr)
        self.assertIn("activando modo monitor en w", proceso.stdout)
        self.assertNotIn("aireplay", proceso.stdout)

    def test_ui_desconocida_sale_2(self):
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--ui", "freir-huevos", "--tipo", "archivo",
             "--ruta", "/etc/hostname", "--yes"],
            capture_output=True, text=True, timeout=10)
        self.assertEqual(proceso.returncode, 2)
        self.assertIn("UI desconocida", proceso.stderr)

    def test_ui_sin_herramienta_error_claro(self):
        # kdialog no está en la máquina de tests: el menú GUI debe decirlo
        # claro y salir 2, no abrirse en modo consola silenciosamente
        if shutil.which("kdialog"):
            self.skipTest("kdialog instalado: no aplica")
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", AUDITOR_UI="kdialog", XDG_STATE_HOME=estado)
            proceso = subprocess.run(["bash", str(AUDITOR)], input="",
                                     capture_output=True, text=True, timeout=10,
                                     env=entorno)
        self.assertEqual(proceso.returncode, 2)
        self.assertIn("no está instalada", proceso.stderr)

    def test_ui_whiptail_stub_navega_menu(self):
        # doble de whiptail: responde desde una cola por stderr (como hace
        # whiptail de verdad). 2) WiFi → 0) Volver → 0) Salir.
        with tempfile.TemporaryDirectory() as td:
            stub = Path(td) / "whiptail"
            cola = Path(td) / "cola"
            log = Path(td) / "log"
            stub.write_text('#!/usr/bin/env bash\n'
                            'printf "%s\\n" "$*" >> "$STUB_LOG"\n'
                            'resp=$(head -1 "$STUB_Q" 2>/dev/null)\n'
                            'sed -i "1d" "$STUB_Q" 2>/dev/null\n'
                            'case " $* " in\n'
                            '  *" --menu "*|*" --inputbox "*|*" --passwordbox "*|*" --yesno "*) printf "%s\\n" "$resp" >&2;;\n'
                            'esac\nexit 0\n')
            stub.chmod(0o755)
            cola.write_text("n\nn\n2\n0\n0\n")  # n/n: mostrar/guardar secretos
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", AUDITOR_UI="whiptail",
                           PATH=f"{td}:{os.environ['PATH']}",
                           STUB_Q=str(cola), STUB_LOG=str(log),
                           XDG_STATE_HOME=td)
            proceso = subprocess.run(["bash", str(AUDITOR)], stdin=subprocess.DEVNULL,
                                     capture_output=True, text=True, timeout=30,
                                     env=entorno)
            llamadas = log.read_text() if log.exists() else ""
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("--menu", llamadas)
        self.assertIn("Tarjeta de red", llamadas)  # el bloque impreso llegó como ítems
        self.assertIn("Auditoría WiFi", proceso.stdout)  # el menú se pinta también

    def test_sighup_con_menu_activo_sale_129(self):
        # el trap HUP existe para no dejar el equipo con el monitor puesto si
        # muere la sesión SSH: aquí sólo verificamos el código de salida.
        # Como el kernel ante una terminal muerta, HUP va al GRUPO (el menú
        # está bloqueado en un read dentro de una sustitución de comando).
        import signal
        import time
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=estado)
            p = subprocess.Popen(["bash", str(AUDITOR)], stdin=subprocess.PIPE,
                                 stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, env=entorno,
                                 start_new_session=True)
            time.sleep(0.6)
            os.killpg(os.getpgid(p.pid), signal.SIGHUP)
            self.assertEqual(p.wait(timeout=10), 129)

    def test_escanear_ofrece_lista_diferida_guardada(self):
        # tras un escaneo diferido (log reciente con líneas AP en
        # AUDITORIA_DIR/monitor_diferido), Escanear ofrece la lista guardada
        # antes de volver a tocar el hardware
        with tempfile.TemporaryDirectory() as estado:
            d = Path(estado) / "monitor_diferido"
            d.mkdir()
            (d / "wifi-escanear_20261217-000000_1_1.log").write_text(
                "[diferido] restaurado\n"
                "AP 1 F0:81:75:68:B9:E6 6 -40 RedPrueba\n"
                "AP 2 02:AA:BB:CC:DD:EE 11 -70 OtraRed\n")
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", AUDITORIA_DIR=estado, XDG_STATE_HOME=estado)
            proceso = subprocess.run(
                ["bash", str(AUDITOR)], input="2\n2\n1\ns\n0\n0\n0\n0\n",
                capture_output=True, text=True, timeout=30, env=entorno)
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        # (el prompt de confirmar sólo se imprime con tty; basta probar que
        # el flujo usó la lista guardada sin tocar el hardware)
        self.assertIn("Objetivos vistos", proceso.stdout)
        self.assertIn("RedPrueba", proceso.stdout)

    def test_escanear_cancelado_no_lanza_escaneo(self):
        # cancelar (EOF → rc 141) el prompt 1/2/0 NO debe lanzar el escaneo
        # clasico: es justo el que tumba el SSH del que audita
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", AUDITORIA_DIR=estado, XDG_STATE_HOME=estado)
            proceso = subprocess.run(
                ["bash", str(AUDITOR)], input="2\n2\n1\n",
                capture_output=True, text=True, timeout=30, env=entorno)
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertNotIn("escaneando el entorno", proceso.stdout)

    def test_ui_cancelar_ruta_no_buclea(self):
        # regresión (revisión 1.30): cancelar la caja de ruta devolvía el
        # defecto "" con rc 141 que la sustitución anidada tragaba → bucle
        # infinito de diálogos en la R36S (sin teclado para salir). El doble
        # de whiptail cancela (exit 1) cuando la cola se agota.
        with tempfile.TemporaryDirectory() as td:
            stub = Path(td) / "whiptail"
            cola = Path(td) / "cola"
            stub.write_text('#!/usr/bin/env bash\n'
                            'if [ ! -s "$STUB_Q" ]; then exit 1; fi\n'
                            'resp=$(head -1 "$STUB_Q")\n'
                            'sed -i "1d" "$STUB_Q"\n'
                            'case " $* " in\n'
                            '  *" --menu "*|*" --inputbox "*|*" --passwordbox "*|*" --yesno "*) printf "%s\\n" "$resp" >&2;;\n'
                            'esac\nexit 0\n')
            stub.chmod(0o755)
            cola.write_text("n\nn\n1\n1\n")  # n/n secretos; Grupo=ficheros → 1 → ruta: cancel
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", AUDITOR_UI="whiptail",
                           PATH=f"{td}:{os.environ['PATH']}",
                           STUB_Q=str(cola), XDG_STATE_HOME=td)
            proceso = subprocess.run(["bash", str(AUDITOR)], stdin=subprocess.DEVNULL,
                                     capture_output=True, text=True, timeout=25,
                                     env=entorno)
        self.assertEqual(proceso.returncode, 0, proceso.stderr[-800:])
        self.assertEqual(proceso.stdout.count("el fichero no existe"), 0)
        self.assertIn("sin fichero que auditar", proceso.stderr)

    def test_diferido_sin_bssid_ni_canal_no_toca_hardware(self):
        # un ataque diferido sin BSSID ni canal fallaría DESPUÉS de activar
        # el monitor (SSH caído y red perdida para nada): la prevalidación
        # debe cancelarlo antes de tocar nada
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=estado, AUDITORIA_DIR=estado,
                           AUDITOR_MON_BASE="w", AUDITOR_MON_DIFERIDO="sync")
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--tipo", "wifi-deauth", "--interfaz",
                 "retrasar", "--golpes", "10"],
                capture_output=True, text=True, timeout=30, env=entorno)
        self.assertEqual(proceso.returncode, 2)
        self.assertIn("necesita --bssid o --canal", proceso.stderr)
        self.assertNotIn("activando modo monitor", proceso.stdout)

    def test_diferido_sale_del_menu_si_la_sesion_vive_en_la_base(self):
        # lanzar el ciclo diferido sobre la interfaz que sostiene la sesión
        # (tty real): el menú debe SALIR solo con aviso, no quedarse esperando
        # en un prompt condenado (fue la carrera HUP/runner que dejó la R36S
        # sin red). `script -qec` presta un pty al guion.
        ruta_dev = subprocess.run(
            ["ip", "-o", "route", "show", "default"],
            capture_output=True, text=True).stdout
        dev = ""
        partes = ruta_dev.split()
        for i, t in enumerate(partes):
            if t == "dev" and i + 1 < len(partes):
                dev = partes[i + 1]
                break
        if not dev or shutil.which("script") is None:
            self.skipTest("sin ruta por defecto o sin `script`")
        driver = ""
        enlace = Path(f"/sys/class/net/{dev}/device/driver")
        if enlace.exists():
            driver = enlace.resolve().name
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=estado, AUDITORIA_DIR=estado,
                           AUDITOR_MON_BASE=dev, AUDITOR_MON_SYSTEMD="0")
            proceso = subprocess.run(
                ["script", "-qec",
                 f"bash {AUDITOR} --tipo wifi-escanear --interfaz retrasar",
                 "/dev/null"],
                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                timeout=40, env=entorno)
        if driver in {"xradio_wlan", "xr819", "8188eu", "8188es", "8192eu",
                      "8821cu", "88x2bu", "bcmdhd"}:
            # radio notoriamente volátil (XR819 & co.): el guard debe negarse
            # ANTES de desasarse — lanzar aquí ha matado placas enteras
            self.assertEqual(proceso.returncode, 2, proceso.stdout[-800:])
            self.assertIn("notoriamente inestable", proceso.stdout + proceso.stderr)
            return
        self.assertEqual(proceso.returncode, 0, proceso.stdout[-800:])
        self.assertIn("salgo del menú", proceso.stdout + proceso.stderr)
        # el runner se desasó y fallará sin root; deja el log y se limpia
        self.assertIn("ciclo lanzado", proceso.stdout + proceso.stderr)

    def test_diferido_destino_elegir_ultima_lista(self):
        # «escanear+ataque a la vez» sin matar la sesión: el bloque de destino
        # ofrece 3) elegir de la última lista guardada; al elegir, el ataque
        # continúa con BSSID y canal rellenos
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "monitor_diferido"
            d.mkdir()
            (d / "wifi-escanear_clasico_20260101-000000_1_1.log").write_text(
                "AP 1 F0:81:75:68:B9:E6 6 -40 RedGuardada\n"
                "AP 2 02:AA:BB:CC:DD:EE 11 -70 OtraRed\n")
            self._stub_whiptail(td, "2\n3\n2\n3\nRedPrueba\n5\n2\n3\n1\n")
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", AUDITOR_UI="whiptail",
                           PATH=f"{td}:{os.environ['PATH']}",
                           STUB_Q=f"{td}/cola", STUB_LOG=f"{td}/log",
                           XDG_STATE_HOME=td, AUDITORIA_DIR=td,
                           AUDITOR_MON_BASE="w", AUDITOR_MON_DIFERIDO="sync")
            proceso = subprocess.run(["bash", str(AUDITOR)], stdin=subprocess.DEVNULL,
                                     capture_output=True, text=True, timeout=40,
                                     env=entorno)
        self.assertIn("Objetivos vistos", proceso.stdout)
        self.assertIn("activando modo monitor en w", proceso.stdout)

    def test_diferido_anidado_centinela_aborta_el_ataque(self):
        # «escanear» dentro del ataque con 2=diferido: el ciclo se lanza y,
        # como la sesión vive en esa interfaz, el ataque debe ABORTAR con
        # guía clara (no seguir preguntando «minutos» en una sesión muerta)
        ruta_dev = subprocess.run(["ip", "-o", "route", "show", "default"],
                                  capture_output=True, text=True).stdout
        dev = ""
        partes = ruta_dev.split()
        for i, t in enumerate(partes):
            if t == "dev" and i + 1 < len(partes):
                dev = partes[i + 1]
                break
        if not dev or shutil.which("script") is None:
            self.skipTest("sin ruta por defecto o sin `script`")
        with tempfile.TemporaryDirectory() as td:
            self._stub_whiptail(td, "2\n3\n2\n3\nescanear\n1\n2\n")
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", AUDITOR_UI="whiptail",
                           PATH=f"{td}:{os.environ['PATH']}",
                           STUB_Q=f"{td}/cola", STUB_LOG=f"{td}/log",
                           XDG_STATE_HOME=td, AUDITORIA_DIR=td,
                           AUDITOR_MON_BASE=dev, AUDITOR_MON_SYSTEMD="0")
            proceso = subprocess.run(
                ["script", "-qec", f"bash {AUDITOR}", "/dev/null"],
                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                timeout=60, env=entorno)
        salida = proceso.stdout + proceso.stderr
        if driver_ruta_defecto() in FRAGILES:
            # radio volátil: el guard debe negarse ANTES de desasarse; con
            # kernel muerto no hay centinela que abortar nada
            self.assertIn("notoriamente inestable", salida)
            return
        self.assertEqual(proceso.returncode, 0, salida[-800:])
        self.assertIn("cancelo este ataque", salida)
        self.assertIn("reelegir objetivo del último escaneo", salida)

    def test_menu_limpia_centinela_viejo(self):
        # un centinela huérfano (p. ej. de un ciclo lanzado y luego caído) no
        # debe poder «morder» el menú: el menú principal lo limpia al entrar
        # (así dejaron de responder los accesores GUI de la R36S)
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "monitor_diferido"
            d.mkdir()
            (d / ".sesion_condenada").write_text("")
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=td, AUDITORIA_DIR=td)
            proceso = subprocess.run(["bash", str(AUDITOR)], input="0\n",
                                     capture_output=True, text=True, timeout=30,
                                     env=entorno)
            self.assertEqual(proceso.returncode, 0, proceso.stdout[-400:])
            self.assertIn("=== Auditoría guiada ===", proceso.stdout)
            self.assertFalse((d / ".sesion_condenada").exists(),
                             "el menú debió borrar el centinela huérfano al entrar")

    def test_menu_pregunta_politica_de_secretos(self):
        # el menú (GUI aquí; en consola vale el tty) pregunta SIEMPRE al
        # entrar si mostrar y si guardar la contraseña hallada
        with tempfile.TemporaryDirectory() as td:
            self._stub_whiptail(td, "0\n")
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", AUDITOR_UI="whiptail",
                           PATH=f"{td}:{os.environ['PATH']}",
                           STUB_Q=f"{td}/cola", STUB_LOG=f"{td}/log",
                           XDG_STATE_HOME=td, AUDITORIA_DIR=td)
            proceso = subprocess.run(["bash", str(AUDITOR)],
                                     stdin=subprocess.DEVNULL,
                                     capture_output=True, text=True,
                                     timeout=40, env=entorno)
            self.assertEqual(proceso.returncode, 0, proceso.stdout[-400:])
            registro = Path(td, "log").read_text()
            self.assertIn("MOSTRAR la contraseña", registro)
            self.assertIn("GUARDAR la contraseña", registro)

    def _stub_whiptail(self, td, cola_texto):
        # doble de whiptail: responde desde una cola; cancela (exit 1) cuando
        # la cola se agota (las cancelaciones producen los BSSID vacíos que
        # activan el bloque de destino del diferido). El menú SIEMPRE pregunta
        # primero mostrar/guardar secretos: se antepone «n\nn\n» para decir no
        # a ambas; un test que quiera «s» debe incluirla y quitar el prefijo.
        cola_texto = "n\nn\n" + cola_texto
        stub = Path(td) / "whiptail"
        cola = Path(td) / "cola"
        log = Path(td) / "log"
        stub.write_text('#!/usr/bin/env bash\n'
                        'printf "%s\\n" "$*" >> "$STUB_LOG"\n'
                        'if [ ! -s "$STUB_Q" ]; then exit 1; fi\n'
                        'resp=$(head -1 "$STUB_Q")\n'
                        'sed -i "1d" "$STUB_Q"\n'
                        '[ "$resp" = "!" ] && exit 1\n'
                        'case " $* " in\n'
                        '  *" --menu "*|*" --inputbox "*|*" --passwordbox "*|*" --yesno "*) printf "%s\\n" "$resp" >&2;;\n'
                        'esac\nexit 0\n')
        stub.chmod(0o755)
        cola.write_text(cola_texto)
        return stub, cola, log

    def test_diferido_menu_ofrece_rellenar_destino(self):
        # en el menú (UI de diálogos), cancelar la caja de BSSID deja el
        # destino vacío: el diferido debe ofrecer 1) introducir BSSID y
        # continuar con él (aquí, en sync y sin root, la activación falla
        # después — lo que prueba que SÍ llegó a lanzar)
        with tempfile.TemporaryDirectory() as td:
            self._stub_whiptail(td, "2\n3\n4\n3\n!\n!\n!\n2\n1\n02:11:22:33:44:55\n")
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", AUDITOR_UI="whiptail",
                           PATH=f"{td}:{os.environ['PATH']}",
                           STUB_Q=f"{td}/cola", STUB_LOG=f"{td}/log",
                           XDG_STATE_HOME=td, AUDITORIA_DIR=td,
                           AUDITOR_MON_BASE="w", AUDITOR_MON_DIFERIDO="sync")
            proceso = subprocess.run(["bash", str(AUDITOR)], stdin=subprocess.DEVNULL,
                                     capture_output=True, text=True, timeout=40,
                                     env=entorno)
        self.assertIn("necesita un destino", proceso.stderr)
        self.assertIn("activando modo monitor en w", proceso.stdout)

    def test_diferido_menu_volver_atras_sin_lanzar(self):
        # 0) Volver atrás en el bloque de destino: ni monitor ni ataque
        with tempfile.TemporaryDirectory() as td:
            self._stub_whiptail(td, "2\n3\n4\n3\n!\n!\n!\n2\n0\n")
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", AUDITOR_UI="whiptail",
                           PATH=f"{td}:{os.environ['PATH']}",
                           STUB_Q=f"{td}/cola", STUB_LOG=f"{td}/log",
                           XDG_STATE_HOME=td, AUDITORIA_DIR=td,
                           AUDITOR_MON_BASE="w", AUDITOR_MON_DIFERIDO="sync")
            proceso = subprocess.run(["bash", str(AUDITOR)], stdin=subprocess.DEVNULL,
                                     capture_output=True, text=True, timeout=40,
                                     env=entorno)
        self.assertIn("necesita un destino", proceso.stderr)
        self.assertIn("sin destino; vuelvo al menú", proceso.stderr)
        self.assertNotIn("activando modo monitor", proceso.stdout)

    def test_menu_reelegir_ultima_lista_sin_reescanear(self):
        # tras un ciclo diferido el menú vuelve sin objetivo: la opción 4 de
        # Escaneo reelige desde la última lista guardada (aunque el log no
        # tenga la marca «restaurado» ni sea reciente)
        with tempfile.TemporaryDirectory() as estado:
            d = Path(estado) / "monitor_diferido"
            d.mkdir()
            viejo = d / "wifi-escanear_clasico_20260101-000000_1_1.log"
            viejo.write_text("AP 1 F0:81:75:68:B9:E6 6 -40 RedGuardada\n")
            os.utime(viejo, (time.time() - 7200, time.time() - 7200))
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", AUDITORIA_DIR=estado, XDG_STATE_HOME=estado)
            proceso = subprocess.run(
                ["bash", str(AUDITOR)], input="2\n2\n4\n1\n0\n0\n0\n",
                capture_output=True, text=True, timeout=30, env=entorno)
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("Objetivos vistos", proceso.stdout)
        self.assertIn("RedGuardada", proceso.stdout)
        self.assertNotIn("escaneando el entorno", proceso.stdout)

    def test_escanear_inline_ofrece_ultima_lista(self):
        # al responder «escanear» en el prompt de BSSID, el modo de escaneo
        # ofrece también la última lista guardada (opción 3): reelegir
        # objetivo sin reescanear desde cualquier flujo, no solo desde
        # Escaneo → 4
        with tempfile.TemporaryDirectory() as estado:
            d = Path(estado) / "monitor_diferido"
            d.mkdir()
            viejo = d / "wifi-escanear_clasico_20260101-000000_1_1.log"
            viejo.write_text("AP 1 F0:81:75:68:B9:E6 6 -40 RedGuardada\n")
            os.utime(viejo, (time.time() - 7200, time.time() - 7200))
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", AUDITORIA_DIR=estado, XDG_STATE_HOME=estado)
            proceso = subprocess.run(
                ["bash", str(AUDITOR)],
                input="2\n3\n4\n1\nescanear\n1\n3\n1\n\n\n\nplan\n0\n0\n0\n",
                capture_output=True, text=True, timeout=30, env=entorno)
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("3) usar la última lista guardada", proceso.stderr)
        self.assertIn("objetivo en memoria: ESSID='RedGuardada'",
                      proceso.stderr + proceso.stdout)
        self.assertNotIn("escaneando el entorno", proceso.stdout)
        self.assertIn("F0:81:75:68:B9:E6", proceso.stdout + proceso.stderr)

    def test_ui_plan_prueba_e_interfaz_son_listas(self):
        # los bloques impresos por stderr (plan/prueba, interfaz monitor con
        # activar/retrasar) deben llegar al búfer de la UI y ofrecerse como
        # listas seleccionables, no como cajas de texto a teclear
        with tempfile.TemporaryDirectory() as td:
            stub = Path(td) / "whiptail"
            cola = Path(td) / "cola"
            log = Path(td) / "log"
            stub.write_text('#!/usr/bin/env bash\n'
                            'printf "%s\\n" "$*" >> "$STUB_LOG"\n'
                            'if [ ! -s "$STUB_Q" ]; then exit 1; fi\n'
                            'resp=$(head -1 "$STUB_Q")\n'
                            'sed -i "1d" "$STUB_Q"\n'
                            'case " $* " in\n'
                            '  *" --menu "*|*" --inputbox "*|*" --passwordbox "*|*" --yesno "*) printf "%s\\n" "$resp" >&2;;\n'
                            'esac\nexit 0\n')
            stub.chmod(0o755)
            # 2=wifi 4=WPS 1=wash | interfaz:1 (usar defecto) canal:"" s:10 |
            # accion:1 (plan); luego cancelaciones hasta salir
            cola.write_text("n\nn\n2\n4\n1\n1\n\n10\n1\n")
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", AUDITOR_UI="whiptail",
                           PATH=f"{td}:{os.environ['PATH']}",
                           STUB_Q=str(cola), STUB_LOG=str(log),
                           XDG_STATE_HOME=td)
            proceso = subprocess.run(["bash", str(AUDITOR)], stdin=subprocess.DEVNULL,
                                     capture_output=True, text=True, timeout=40,
                                     env=entorno)
            llamadas = log.read_text() if log.exists() else ""
        self.assertEqual(proceso.returncode, 0, proceso.stderr[-800:])
        menus = [l for l in llamadas.splitlines() if " --menu " in f" {l} "]
        self.assertTrue(any("prueba (ejecuta de verdad)" in m for m in menus),
                        "el bloque plan/prueba no llegó como lista")
        self.assertTrue(any("retrasar (monitor solo durante la prueba" in m for m in menus),
                        "el bloque de interfaz monitor no llegó como lista")

    def test_lista_wps_extrae_todos_los_aps(self):
        from wps_capture_utils import lista_wps
        muestra = [
            "BSSID Ch dBm WPS Lck Vendor ESSID\n",
            "02:11:22:33:44:55 6 -54 2.0 No Ficticio Red de prueba\n",
            "02:11:22:33:44:66 36 -50 1.0 Yes Ficticio Otra red\n",
            "basura que no es fila\n",
        ]
        self.assertEqual(lista_wps(muestra), [
            ("02:11:22:33:44:55", 6, "2.0", "No", "Red de prueba"),
            ("02:11:22:33:44:66", 36, "1.0", "Yes", "Otra red"),
        ])

    def test_ssh_brute_dry_run_y_validaciones(self):
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--tipo", "ssh-brute", "--host", "127.0.0.1:22",
             "--usuario", "demo", "--dry-run"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("contra demo@127.0.0.1:22", proceso.stdout)
        for host, error in (("host;mal", "destino inválido"),
                            ("127.0.0.1", "usuario inválido")):
            usuario = "demo" if host == "host;mal" else "us;er"
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--tipo", "ssh-brute", "--host", host,
                 "--usuario", usuario, "--dry-run"],
                capture_output=True, text=True, timeout=10,
            )
            with self.subTest(host=host):
                self.assertEqual(proceso.returncode, 2)
                self.assertIn(error, proceso.stderr)

    @unittest.skipUnless(shutil.which("sshpass") and shutil.which("ssh"),
                         "sshpass/ssh no instalados")
    def test_ssh_brute_puerto_cerrado_sin_acceso(self):
        from extras_ssh import ssh_brute
        lista = Path(__file__).with_name("examples") / "candidatos_web_ficticios.txt"
        # puerto 1/22 cerrado local: sin acceso, sin cuelgue, código 1 o 3
        self.assertIn(ssh_brute("127.0.0.1:1", "demo", lista, 1), {1, 3})

    def test_cred_scan_detecta_enmascara_y_genera(self):
        from extras_credenciales import cred_scan, enmascarar
        self.assertEqual(enmascarar("secreto12"), "se*****12")
        self.assertEqual(enmascarar("ab"), "**")
        with tempfile.TemporaryDirectory() as td:
            origen = Path(td) / "f"
            origen.write_text('password = "S3cr3to:Prueba!"\n'
                              'url: postgres://admin:CoNtr4s3na@db.local/app\n'
                              'password = changeme\n', encoding="utf-8")
            salida = io.StringIO()
            lista = Path(td) / "candidatos.txt"
            with redirect_stdout(salida):
                self.assertEqual(cred_scan(origen, str(lista)), 0)
            texto = salida.getvalue()
            self.assertIn("password-fichero S3***********a!", texto)
            self.assertIn("url-credenciales Co******na", texto)
            self.assertNotIn("S3cr3to:Prueba!", texto)
            self.assertNotIn("changeme", texto)
            self.assertEqual(lista.read_text().splitlines(),
                             ["S3cr3to:Prueba!", "CoNtr4s3na"])
            vacio = Path(td) / "vacio"
            vacio.write_text("nada aqui\n")
            salida = io.StringIO()
            with redirect_stdout(salida):
                self.assertEqual(cred_scan(vacio), 1)

    def test_limites_superiores_x10_aceptados_y_rechazados(self):
        casos_ok = (
            (["--tipo", "wifi-wps-pin", "--interfaz", "w", "--bssid",
              "02:11:22:33:44:55", "--canal", "6", "--limite-intentos", "50"], "Plan:"),
            (["--tipo", "wifi-pmkid", "--interfaz", "w", "--bssid",
              "02:11:22:33:44:55", "--canal", "6", "--segundos", "600"], "Plan:"),
            (["--tipo", "wifi-wps-scan", "--interfaz", "w", "--segundos", "1200"], "Plan:"),
            (["--tipo", "wifi-deauth", "--interfaz", "w", "--bssid",
              "02:11:22:33:44:55", "--golpes", "200"], "Plan:"),
            (["--tipo", "ssh-brute", "--host", "127.0.0.1", "--usuario",
              "demo", "--limite-intentos", "200"], "Plan:"),
            (["--tipo", "web-login", "--url", "https://e.invalid/wp", "--usuario",
              "demo", "--limite-intentos", "50"], "Plan:"),
        )
        for argumentos, esperado in casos_ok:
            proceso = subprocess.run(["bash", str(AUDITOR), *argumentos, "--dry-run"],
                                     capture_output=True, text=True, timeout=10)
            with self.subTest(argumentos=argumentos[-2:]):
                self.assertEqual(proceso.returncode, 0, proceso.stderr)
                self.assertIn(esperado, proceso.stdout)
        for argumentos in (
            ["--tipo", "wifi-wps-pin", "--interfaz", "w", "--bssid",
             "02:11:22:33:44:55", "--canal", "6", "--limite-intentos", "51"],
            ["--tipo", "wifi-pmkid", "--interfaz", "w", "--bssid",
             "02:11:22:33:44:55", "--canal", "6", "--segundos", "601"],
            ["--tipo", "wifi-deauth", "--interfaz", "w", "--bssid",
             "02:11:22:33:44:55", "--golpes", "201"],
            ["--tipo", "ssh-brute", "--host", "127.0.0.1", "--usuario",
             "demo", "--limite-intentos", "201"],
        ):
            proceso = subprocess.run(["bash", str(AUDITOR), *argumentos, "--dry-run"],
                                     capture_output=True, text=True, timeout=10)
            with self.subTest(argumentos=argumentos[-2:]):
                self.assertEqual(proceso.returncode, 2)

    def test_modo_alias_y_tiempo_atajo(self):
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--modo", "pmkid", "--interfaz", "wlan0",
             "--bssid", "02:11:22:33:44:55", "--canal", "6", "--tiempo", "600",
             "--dry-run"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("600s", proceso.stdout)
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--modo", "ssh", "--host", "127.0.0.1",
             "--usuario", "demo", "--dry-run"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("sshpass", proceso.stdout)
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--modo", "ftp", "--host", "127.0.0.1",
             "--usuario", "demo", "--dry-run"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("FTP", proceso.stdout)
        # --modo numérico sigue siendo el modo de hashcat
        with tempfile.TemporaryDirectory() as td:
            hash_file = Path(td) / "md5.txt"
            hash_file.write_text("5f4dcc3b5aa765d61d8327deb882cf99\n")
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--tipo", "hash", "--modo", "0",
                 "--dry-run", str(hash_file)],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(proceso.returncode, 0, proceso.stderr)
            self.assertIn("raw", proceso.stdout)
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--modo", "inexistente", "--dry-run"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proceso.returncode, 2)
        self.assertIn("--tipo desconocido", proceso.stderr)

    def test_mitm_arp_dry_run_y_validaciones(self):
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--modo", "mitm", "--interfaz", "wlan0",
             "--objetivo", "192.168.1.10", "--gateway", "192.168.1.1",
             "--tiempo", "60", "--dry-run"],
            capture_output=True, text=True, timeout=40,
        )
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("bettercap arp-spoof wlan0", proceso.stdout)
        self.assertIn("192.168.1.10", proceso.stdout)
        self.assertIn("60s", proceso.stdout)
        for mal in ("no-es-ip", "999.1.1.1", "1.2.3"):
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--modo", "mitm", "--interfaz", "wlan0",
                 "--objetivo", mal, "--dry-run"],
                capture_output=True, text=True, timeout=40,
            )
            self.assertEqual(proceso.returncode, 2, mal)
            self.assertIn("IPv4", proceso.stderr)
        # sin permisos y sin dry-run debe exigir sudo; bajo root el flujo no
        # existe (la ejecución real arrancaría y se quedaría pidiendo acción
        # por un stdin que aquí no existe)
        if os.geteuid() == 0:
            self.skipTest("root no necesita sudo: el flujo no aplica")
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--modo", "mitm", "--interfaz", "wlan0",
             "--objetivo", "192.168.1.10", "--gateway", "192.168.1.1"],
            capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
        )
        self.assertNotEqual(proceso.returncode, 0)
        self.assertIn("sudo", proceso.stderr + proceso.stdout)

    def test_menu_muestra_comando_equivalente(self):
        # modo extra (opción 13)
        proceso = subprocess.run(
            ["bash", str(AUDITOR)],
            input=entrada_menu(13, "wlan0mon\n02:11:22:33:44:55\n\n\nplan\n"),
            capture_output=True, text=True, timeout=10)
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("Comando equivalente para repetir sin el menú:", proceso.stdout)
        self.assertIn("--tipo wifi-deauth --interfaz wlan0mon "
                      "--bssid 02:11:22:33:44:55 --golpes 10 --dry-run", proceso.stdout)
        # flujo offline (opción 1)
        with tempfile.TemporaryDirectory() as td:
            objetivo = Path(td) / "f.zip"
            objetivo.write_bytes(b"PK\x03\x04")
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--dry-run"],
                input=entrada_menu(1, f"{objetivo}\n1-2\nauto\n"),
                capture_output=True, text=True, timeout=10)
            self.assertEqual(proceso.returncode, 0, proceso.stderr)
            self.assertIn("Comando equivalente para repetir sin el menú:", proceso.stdout)
            self.assertIn(f"--tipo archivo --nivel 1-2 --motor auto --dry-run {objetivo}",
                          proceso.stdout)

    def test_menu_guiado_presenta_y_prepara_todos_los_modos_extra(self):
        for opcion in list(range(6, 25)) + [28, 29, 30] + list(range(31, 40)) + [40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 53, 54, 55, 56, 57]:
            with self.subTest(opcion=opcion):
                if opcion in (6, 7):
                    entradas = f"{opcion}\n\n02:11:22:33:44:55\n6\n\n\n"
                elif opcion == 13:
                    entradas = f"{opcion}\nwlan0mon\n02:11:22:33:44:55\n\n\nplan\n"
                elif opcion == 14:
                    entradas = f"{opcion}\nwlan0mon\n\n\nplan\n"
                elif opcion == 15:
                    entradas = f"{opcion}\n127.0.0.1\ndemo\n\n3\nplan\n"
                elif opcion == 24:
                    entradas = f"{opcion}\n127.0.0.1\nanonymous\n\n3\nplan\n"
                elif opcion == 16:
                    entradas = f"{opcion}\n{Path(__file__).with_name('examples')}\n\nplan\n"
                elif opcion == 17:
                    entradas = f"{opcion}\nhttp://127.0.0.1:9/wp\ndemo\n\n3\nplan\n"
                elif opcion == 18:
                    entradas = f"{opcion}\nwlan0\n192.168.1.10\n192.168.1.1\n60\nplan\n"
                elif opcion == 19:
                    entradas = f"{opcion}\nwlan0\nRed Ficticia\n5\nplan\n"
                elif opcion == 20:
                    entradas = f"{opcion}\nwlan0\n02:11:22:33:44:55\n6\nplan\n"
                elif opcion == 21:
                    entradas = f"{opcion}\nwlan0mon\n02:11:22:33:44:55\n6\n5\n15\nplan\n"
                elif opcion == 22:
                    entradas = (f"{opcion}\n"
                                f"{Path(__file__).with_name('README.md')}\n22000\nplan\n")
                elif opcion == 23:
                    entradas = f"{opcion}\ndemo\nplan\n"
                elif opcion == 28:
                    entradas = f"{opcion}\nwlan0mon\nRed Ficticia\nplan\n"
                elif opcion == 29:
                    entradas = f"{opcion}\nwlan0mon\nRed Ficticia\n\n\n\nplan\n"
                elif opcion == 30:
                    entradas = f"{opcion}\n{BASE / 'firmware_ficticio.bin'}\n\nn\nplan\n"
                elif opcion in (31, 32, 36):
                    entradas = (f"{opcion}\nwlan0mon\n02:11:22:33:44:55\n6\n"
                                f"\nplan\n")
                elif opcion == 33:
                    entradas = f"{opcion}\n\nRed Ficticia\n6\n\nplan\n"
                elif opcion == 34:
                    entradas = f"{opcion}\nwlan0mon\n\nplan\n"
                elif opcion == 35:
                    entradas = f"{opcion}\nplan\n"
                elif opcion == 37:
                    entradas = f"{opcion}\n\nplan\n"
                elif opcion == 38:
                    entradas = f"{opcion}\nplan\n"
                elif opcion == 39:
                    entradas = (f"{opcion}\n\nRed Ficticia\n02:11:22:33:44:55"
                                f"\n6\n\nplan\n")
                elif opcion == 54:
                    entradas = f"{opcion}\nplan\n"
                elif opcion == 55:
                    entradas = f"{opcion}\n\nplan\n"
                elif opcion in (56, 57):
                    entradas = f"{opcion}\nAA:BB:CC:DD:EE:FF\nplan\n"
                elif opcion == 40:
                    entradas = f"{opcion}\nhttp://127.0.0.1:9/wp\nplan\n"
                elif opcion == 41:
                    entradas = f"{opcion}\nplan\n"
                elif opcion == 42:
                    entradas = f"{opcion}\n\nn\nplan\n"
                elif opcion == 43:
                    entradas = f"{opcion}\nplan\n"
                elif opcion == 45:
                    entradas = f"{opcion}\nhttp://127.0.0.1:9/wp\nn\nn\nplan\n"
                elif opcion == 46:
                    entradas = f"{opcion}\n{BASE}\nplan\n"
                elif opcion == 47:
                    entradas = f"{opcion}\nhttp://127.0.0.1:9/wp\n\n\nplan\n"
                elif opcion == 48:
                    entradas = f"{opcion}\nhttp://127.0.0.1:9/submit-form\n0\nplan\n"
                elif opcion == 49:
                    entradas = f"{opcion}\n\n\nn\nplan\n"
                elif opcion == 50:
                    entradas = f"{opcion}\ny\n\nplan\n"
                elif opcion == 44:
                    entradas = f"{opcion}\n\n\nplan\n"
                elif opcion == 52:
                    entradas = (f"{opcion}\n\nRed Ficticia\nsecreta123\n"
                                f"\nplan\n")
                elif opcion == 53:
                    entradas = (f"{opcion}\nwlan0mon\n02:11:22:33:44:55\n6"
                                f"\n1\nwlan1mon\n8\n120\nplan\n")
                else:
                    entradas = f"{opcion}\n" + "\n" * 6
                if opcion == 43 and not (shutil.which("watch") and shutil.which("nmcli")):
                    continue  # live-scan pide watch+nmcli: ausentes aquí
                entradas = entrada_menu(opcion, entradas.split("\n", 1)[1])
                with tempfile.TemporaryDirectory() as estado:
                    entorno = dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=estado)
                    proceso = subprocess.run(["bash", str(AUDITOR)], input=entradas,
                                             capture_output=True, text=True,
                                             timeout=10, env=entorno)
                self.assertEqual(proceso.returncode, 0, proceso.stderr)
                self.assertIn("4) Otros", proceso.stdout)
                self.assertIn("Plan:", proceso.stdout)

    def test_php_cve_static_y_owasp(self):
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--modo", "cve", "--url",
             "http://127.0.0.1:9/", "--dry-run"],
            capture_output=True, text=True, timeout=20)
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("session.upload_progress", proceso.stdout)
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "app.php").write_text(
                "<?php\ninclude $_GET['p'];\n"
                "$r = unserialize($_COOKIE['s']);\n")
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--modo", "estatico", "--ruta", td],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(proceso.returncode, 0, proceso.stderr)
            self.assertIn("ALTA app.php:2", proceso.stdout)
            self.assertIn("ALTA app.php:3", proceso.stdout)
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--modo", "owasp", "--url",
             "http://127.0.0.1:9/", "--dry-run"],
            capture_output=True, text=True, timeout=20)
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("OWASP", proceso.stdout + proceso.stderr.lower()
                      + "owasp")
        with self.subTest("ruta estática inexistente"):
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--modo", "estatico",
                 "--ruta", "/sin/existir/kit"],
                capture_output=True, text=True, timeout=20)
            self.assertEqual(proceso.returncode, 2, proceso.stderr)

    def test_prompts_numerados_e_interfaz_por_numero(self):
        # acción «1» en vez de «plan», interfaz «1» en vez del nombre
        with tempfile.TemporaryDirectory() as td:
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--dry-run"],
                input="2\n1\n5\n1\n\n1\n", capture_output=True,
                text=True, timeout=20,
                env=dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=td))
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("MAC de", proceso.stdout + proceso.stderr)
        self.assertIn("Plan: fijar MAC", proceso.stdout)

    def test_live_scan_sin_terminal_cae_con_aviso(self):
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--modo", "vivo"],
            capture_output=True, text=True, timeout=20)
        self.assertEqual(proceso.returncode, 2, proceso.stderr)
        # sin tty el aviso es «terminal interactiva»; en máquinas sin
        # watch/nmcli el rc 2 llega antes, por herramientas faltantes
        self.assertTrue("terminal interactiva" in proceso.stderr
                        or "falta watch" in proceso.stderr, proceso.stderr)

    def test_wifi_reset_dry_run_y_guardas(self):
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--modo", "reset", "--interfaz",
             "wlan0-ficticia", "--dry-run"],
            capture_output=True, text=True, timeout=15)
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("Plan: reiniciar wlan0-ficticia", proceso.stdout)
        with self.subTest("con rebind de driver"):
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--modo", "reset", "--interfaz",
                 "wlan0-ficticia", "--con-driver", "--dry-run"],
                capture_output=True, text=True, timeout=15)
            self.assertEqual(proceso.returncode, 0, proceso.stderr)
            self.assertIn("rebind del driver PCI", proceso.stdout)
        with self.subTest("interfaz inválida"):
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--modo", "reset", "--interfaz",
                 "la;/"], capture_output=True, text=True, timeout=15)
            self.assertEqual(proceso.returncode, 2, proceso.stderr)

    def test_navegar_capturas_en_ruta_guiada(self):
        with tempfile.TemporaryDirectory() as td:
            cap = Path(td) / "captura_vieja.pcap"
            cap.write_bytes(b"dlt")
            elegida = Path(td) / "captura_nueva.cap"
            elegida.write_bytes(b"pcap")
            # mtimes claramente distintos: con timestamps gemelos el orden de
            # la lista de navegación es arbitrario en algunas placas y «1»
            # dejaba de señalar la captura nueva
            ahora = os.stat(elegida).st_mtime
            os.utime(cap, (ahora - 3600, ahora - 3600))
            # XDG_STATE_HOME/AUDITORIA_DIR aislados: sin aislar, un objetivo
            # guardado en la máquina cambia el flujo del menú y la navegación
            # acaba en el fichero equivocado
            entorno = dict(os.environ, XDG_STATE_HOME=td, AUDITORIA_DIR=td)
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--dry-run"],
                input=f"2\n3\n1\nnavegar\n{td}\nn\n1\n1\nauto\n",
                capture_output=True, text=True, timeout=40, env=entorno)
            self.assertEqual(proceso.returncode, 0, proceso.stderr)
            self.assertIn("captura_nueva.cap", proceso.stdout)
            self.assertIn(str(elegida), proceso.stdout)

    def test_navegar_lista_mas_de_cuarenta(self):
        # v1.49.2: «head -40» recortaba la lista (116 capturas reales se
        # veían como 40); la navegación debe mostrar y dejar elegir todas
        with tempfile.TemporaryDirectory() as td:
            base = os.stat(Path(td)).st_mtime
            for n in range(1, 46):
                f = Path(td) / f"c{n:02d}.cap"
                f.write_bytes(b"pcap")
                os.utime(f, (base + n, base + n))
            entorno = dict(os.environ, XDG_STATE_HOME=td, AUDITORIA_DIR=td)
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--dry-run"],
                input=f"2\n3\n1\nnavegar\n{td}\nn\n45\n1\nauto\n",
                capture_output=True, text=True, timeout=60, env=entorno)
            self.assertEqual(proceso.returncode, 0, proceso.stderr)
            self.assertIn("c01.cap", proceso.stderr)  # el más antiguo, nº 45
            self.assertIn(str(Path(td) / "c01.cap"), proceso.stdout)

    def test_navegar_filtro_validas_sin_ninguna_valida_sigue(self):
        # v1.49.1: contestar «s» al filtro con ficheros que no producen
        # 22000 debe avisar y seguir mostrando todas (no dejar el menú vacío)
        with tempfile.TemporaryDirectory() as td:
            cap = Path(td) / "basura.pcap"
            cap.write_bytes(b"no es wifi")
            entorno = dict(os.environ, XDG_STATE_HOME=td, AUDITORIA_DIR=td)
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--dry-run"],
                input=f"2\n3\n1\nnavegar\n{td}\ns\n1\n1\nauto\n",
                capture_output=True, text=True, timeout=60, env=entorno)
            self.assertEqual(proceso.returncode, 0, proceso.stderr)
            self.assertIn("basura.pcap", proceso.stdout)

    def test_navegar_eliminar_invalidas(self):
        # v1.50.1: tras el filtro, responder «eliminar» borra las no válidas
        # y vuelve a listar; luego se elige objetivo con normalidad
        with tempfile.TemporaryDirectory() as td:
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            stub = bin_dir / "hcxpcapngtool"
            stub.write_text(
                '#!/usr/bin/env bash\n'
                'prev=""; out=""; inp=""\n'
                'for a in "$@"; do [[ "$prev" == "-o" ]] && out="$a"; '
                'prev="$a"; inp="$a"; done\n'
                '[[ -n "$out" ]] && { if grep -qa VALIDA "$inp"; then '
                'echo "WPA*02*aa*10c25af13d48*00f62047f865*'
                '43616e74616e646f*11*22" > "$out"; else : > "$out"; fi; }\n'
                'exit 0\n', encoding="utf-8")
            stub.chmod(0o755)
            valida = Path(td) / "valida.cap"
            valida.write_bytes(b"VALIDA")
            basura = Path(td) / "basura.cap"
            basura.write_bytes(b"no")
            entorno = dict(os.environ, XDG_STATE_HOME=td, AUDITORIA_DIR=td,
                           PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--dry-run"],
                input=f"2\n3\n1\nnavegar\n{td}\ns\neliminar\n1\n1\nauto\n",
                capture_output=True, text=True, timeout=60, env=entorno)
            self.assertEqual(proceso.returncode, 0, proceso.stderr)
            self.assertFalse(basura.exists(), "la no válida debía borrarse")
            self.assertTrue(valida.exists(), "la válida debía conservarse")
            self.assertIn("eliminadas 1", proceso.stderr)
            # tras borrar se vuelve a listar y la válida sigue numerada
            self.assertRegex(proceso.stderr, r"(?m)^\s+1\) .*valida\.cap")
            self.assertIn(str(valida), proceso.stdout)

    def test_php_checklist_y_auditoria_dry_run(self):
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--modo", "php-checklist"],
            capture_output=True, text=True, timeout=15)
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("Type juggling", proceso.stdout)
        self.assertIn("CVE-2026-109618", proceso.stdout)
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--modo", "php", "--url",
             "http://127.0.0.1:9/", "--dry-run"],
            capture_output=True, text=True, timeout=15)
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("Plan:", proceso.stdout)
        self.assertIn("sonda de fuga", proceso.stdout)
        with self.subTest("url inválida"):
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--modo", "php", "--url", "ftp://x/"],
                capture_output=True, text=True, timeout=15)
            self.assertEqual(proceso.returncode, 2, proceso.stderr)

    def test_ftp_brute_dry_run_y_validaciones(self):
        proceso = subprocess.run(
            ["bash", str(AUDITOR), "--tipo", "ftp-brute", "--host", "127.0.0.1:21",
             "--usuario", "demo", "--dry-run"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("contra demo@127.0.0.1:21", proceso.stdout)
        for host, error in (("host;mal", "destino inválido"),
                            ("127.0.0.1", "usuario inválido")):
            usuario = "demo" if host == "host;mal" else "us;er"
            proceso = subprocess.run(
                ["bash", str(AUDITOR), "--tipo", "ftp-brute", "--host", host,
                 "--usuario", usuario, "--dry-run"],
                capture_output=True, text=True, timeout=10,
            )
            with self.subTest(host=host):
                self.assertEqual(proceso.returncode, 2)
                self.assertIn(error, proceso.stderr)

    def test_ftp_brute_puerto_cerrado_sin_acceso(self):
        from extras_ftp import ftp_brute
        lista = Path(__file__).with_name("examples") / "candidatos_web_ficticios.txt"
        resultado = ftp_brute("127.0.0.1:1", "demo", lista, 1)
        self.assertIn(resultado, {1, 3})

    def test_cred_scan_detecta_tokens_modernos(self):
        from extras_credenciales import escanear_arbol
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            origen = Path(td) / "tokens.env"
            origen.write_text(
                'GH_TOKEN=github_pat_11ABCDEFG1234567890abcdefghijklmnopqrstu\n'
                'GITLAB_TOKEN=glpat-AbCdEfGhIjKlMnOpQrSt\n'
                'NPM_TOKEN=npm_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890\n',
                encoding="utf-8"
            )
            hallazgos, _ = escanear_arbol(origen)
            nombres = {h[2] for h in hallazgos}
            self.assertIn("token-formato", nombres)

    def test_menu_web_resuelve_tilde_y_admite_lista_grande_acotada(self):
        with tempfile.TemporaryDirectory(dir=Path.home()) as temporal:
            lista = Path(temporal) / "candidatos_ficticios.txt"
            with lista.open("wb") as archivo:
                archivo.write(b"ficticia_01\nficticia_02\n")
                archivo.truncate(2 * 1024 * 1024)
            nombre_usuario = pwd.getpwuid(os.getuid()).pw_name
            ruta_con_tilde = "~/" + str(lista.relative_to(Path.home()))
            entorno = os.environ.copy()
            entorno["SUDO_USER"] = nombre_usuario
            entradas = entrada_menu(10, "https://ejemplo.invalid/wp-login.php\ndemo\n"
                                    f"{ruta_con_tilde}\n5\nplan\n")
            proceso = subprocess.run(["bash", str(AUDITOR)], input=entradas,
                                     env=entorno, capture_output=True, text=True, timeout=10)
            self.assertEqual(proceso.returncode, 0, proceso.stderr)
            self.assertIn("hasta 5 primeros candidatos", proceso.stdout)
            self.assertEqual(ruta_lista(ruta_con_tilde), lista)
            with patch("extras_web.os.geteuid", return_value=0), \
                    patch.dict(os.environ, {"SUDO_USER": nombre_usuario}):
                self.assertEqual(ruta_lista(ruta_con_tilde), lista)


class DniUtilsTests(unittest.TestCase):
    """Utilidades DNI (v1.26.0): CLI --tipo dni-utils y submenú guiado
    Otros → Utilidades DNI (entrada nativa, sin OP en MENU)."""

    def cli(self, *args):
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=estado)
            return subprocess.run(["bash", str(AUDITOR), *args],
                                  capture_output=True, text=True,
                                  timeout=30, env=entorno)

    def test_dni_comprobar_valido_los_cuatro_formatos(self):
        for dni in ("12345678Z", "12345678-Z", "12345678z", "12345678-z"):
            r = self.cli("--tipo", "dni-utils", "--modo", "comprobar",
                         "--dni", dni)
            self.assertEqual(r.returncode, 0, f"{dni}: {r.stderr}")
            self.assertIn("DNI válido", r.stdout + r.stderr)

    def test_dni_comprobar_letra_incorrecta_rc1(self):
        r = self.cli("--tipo", "dni-utils", "--modo", "comprobar",
                     "--dni", "12345678A")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("NO válido", r.stdout + r.stderr)

    def test_dni_comprobar_formato_malo_rc2(self):
        r = self.cli("--tipo", "dni-utils", "--modo", "comprobar",
                     "--dni", "1234567A")
        self.assertEqual(r.returncode, 2, r.stdout)

    def test_dni_aleatorio_formato_cero_relleno(self):
        import re
        r = self.cli("--modo", "dni", "--cantidad", "5")
        self.assertEqual(r.returncode, 0, r.stderr)
        salida = r.stdout + r.stderr
        self.assertEqual(
            len(re.findall(r"DNI: \d{8}[TRWAGMYFPDXBNJZSQVHLCKE]", salida)), 5)

    def test_dni_menu_navegacion(self):
        # grupo 4 (Otros) → 9 (Utilidades DNI) → 2 (aleatorio) →
        # 1 (comprobar) → dni → volver → volver → salir
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=estado)
            r = subprocess.run(["bash", str(AUDITOR)],
                               input="4\n9\n2\n1\n12345678Z\n0\n0\n0\n",
                               capture_output=True, text=True, timeout=30,
                               env=entorno)
        self.assertEqual(r.returncode, 0, r.stderr)
        salida = r.stdout + r.stderr
        self.assertIn("Utilidades DNI", r.stdout)
        self.assertIn("DNI válido", salida)
        self.assertRegex(salida, r"DNI aleatorio: \d{8}[TRWAGMYFPDXBNJZSQVHLCKE]")


class OsintUrlTests(unittest.TestCase):
    """OSINT URL (v1.28.0): osint_url.sh, CLI --tipo osint y entrada de menú
    Otros → OSINT. La prueba de red usa un servidor local: sin exterior."""

    def cli(self, *args):
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=estado)
            return subprocess.run(["bash", str(AUDITOR), *args],
                                  capture_output=True, text=True,
                                  timeout=60, env=entorno)

    def test_osint_dry_run_sin_red(self):
        r = self.cli("--tipo", "osint", "--url", "https://bito.li/ELV2Z",
                     "--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Plan para https://bito.li/ELV2Z", r.stdout)
        self.assertIn("privado: directo", r.stdout)

    def test_osint_sin_url_rc2(self):
        r = self.cli("--tipo", "osint")
        self.assertEqual(r.returncode, 2, r.stdout)

    def test_osint_cadena_local(self):
        # cadena local /a → 302 → /b → 200 con título; en IP reservada los
        # pasos DNS y RDAP se omiten con aviso honesto, no con error
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading

        class Redir(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/a":
                    self.send_response(302)
                    self.send_header("Location", "/b")
                    self.send_header("X-ServerIndex", "test007")
                    self.end_headers()
                elif self.path == "/b":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"<title>Pagina final</title>")
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Redir)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            r = subprocess.run(
                ["bash", str(Path(__file__).with_name("osint_url.sh")),
                 f"http://127.0.0.1:{srv.server_port}/a"],
                capture_output=True, text=True, timeout=60)
        finally:
            srv.shutdown()
        self.assertEqual(r.returncode, 0, r.stderr)
        salida = r.stdout + r.stderr
        self.assertIn("→ 302", salida)
        self.assertIn("x-server-index=test007", salida)
        self.assertIn("título de la página final: Pagina final", salida)
        self.assertIn("local/reservada", salida)

    def test_osint_menu_entrada(self):
        # grupo 4 (Otros) → 10 (OSINT) → URL en puerto cerrado → sin respuesta
        # (conexión rechazada) → volver ×3
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, AUDITOR_IDIOMA="es", XDG_STATE_HOME=estado)
            r = subprocess.run(["bash", str(AUDITOR)],
                               input="4\n10\nhttp://127.0.0.1:9/x\n1\n2\n"
                                     "0\n0\n0\n",
                               capture_output=True, text=True, timeout=60,
                               env=entorno)
        self.assertIn("OSINT: análisis de URL", r.stdout)
        self.assertIn("conexión rechazada", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
