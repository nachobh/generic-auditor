# Changelog

## [1.53.0] - 2026-12-31
### Añadido
- Modo `contramedidas` (`--tipo contramedidas`; aliases `counterattacks`,
  `counterattack`, `bomba-zip`, `zip-bomb`, `honeypot`, `contragolpes`):
  defensa activa con conteo de caídos.
  - `--zipbomb`: genera `bomb.gzip` (bomba gzip real), snippet Apache que la
    sirve a rutas de escáner con `Content-Encoding` falso + `Content-Length`
    de 10 GiB, registro de mordiscos (`env=honeypot` → `honeypot-hits.log`) y
    publicador incremental autocontenido para 40all-analytics.
  - `--servir`: honeypot HTTP de solo stdlib (JSONL con ip/ruta/UA/host).
  - `--draugrtector`: descarga on-demand y passthrough a `draugr.sh` de
    DraugrTector (https://github.com/afernandesvigo/draugrtector, Zenodo DOI
    10.5281/zenodo.25082591); nunca vendorizado (upstream sin LICENSE).
  - `--golpes`: agrega quién cae y publica sobres v1
    (`Honeypot.ZipbombHit.v1`, `Honeypot.DraugrAlert.v1`) en el nuevo
    `POST /api/analytics/events` de 40all-analytics (idempotente por
    `eventId`); consulta en `GET /api/analytics/honeypot/summary`.
  - Documentación: `docs/contramedidas.md` (con referencias), secciones en
    `README.md`/`README_es.md`, 30 claves i18n es/en, 14 tests nuevos
    (`test_contramedidas.py`).

## [1.52.1] - 2026-12-30
### Documentado
- Nombre real de la monitora (`README.md`/`README_es.md`, sección
  `wifi-monitor`): con bases `wlx<mac>` (15 caracteres) `<base>mon` supera el
  IFNAMSIZ del kernel y airmon-ng la bautiza `wlan0mon`; los guiones deben
  parsear la línea `MONITOR=<nombre>` que imprime `--accion activar` y, para
  re-encontrar una monitora viva de un adaptador `wlx<mac>`, emparejar por
  MAC y no por nombre. Verificado en campaña 5 GHz con COMFAST CF-922AC
  (MT7612U/mt76x2u, inyección 5 GHz certificada: 10 deauth → 1280 respuestas
  reason-7 del AP; baseline 0).

## [1.52.0] - 2026-12-22
### Añadido
- **Detección Dirty Frag (`extras_dirtyfrag.py`, `--tipo dirtyfrag`)**:
  diagnóstico local de solo lectura de la clase de LPE page-cache write
  Dirty Frag (CVE-2026-43284 xfrm-ESP + CVE-2026-43500 RxRPC). Evalúa por
  separado estado del parche (changelogs del paquete del kernel en arranque,
  base mainline ≥7.1, pre-introducción) y exposición por vía (esp4/esp6 +
  user namespaces sin privilegio; rxrpc), con evidencia y confianza por señal
  y veredicto VULNERABLE / PROBABLEMENTE_PARCHEADO / MITIGADO /
  PARCIALMENTE_CUBIERTO / INCONCLUYENTE. `--mitigar` aplica el bloqueo
  upstream (reglas `install … /bin/false` en `/etc/modprobe.d/dirtyfrag.conf`
  gestionadas por el kit, `rmmod` sin forzar y vaciado de caches al final;
  aborta si IPsec está en uso); `--sin-mitigar` revierte solo el fichero
  propio. `--json` emite documento de claves estables (`schema_version: 1`).
  El PoC upstream NO se ejecuta desde el modo: contamina la page cache incluso
  al fallar. Aliases: `dirty-frag`, `page-cache-write`.

## [1.51.0] - 2026-12-22
### Añadido
- **OSINT de campañas (`osint_campana.py`, `--tipo osint-campana`)**: correlación
  de phishing desde correos `.eml` (ficheros o carpetas). Extrae IOCs por mensaje
  (IPs de rebote de `Received`, DKIM `d=`/`s=`, etiqueta `Feedback-ID`, `X-EnvId`,
  patrón de `Message-ID`, URLs des-armadas, hosts de destino, tokens de consulta,
  SHA-256 del cuerpo) y agrupa los valores compartidos por más de un mensaje: la
  infraestructura común sobrevive a los dominios remitentes comprometidos que
  cambian cada día. `--enriquecer` añade pasivamente rDNS, RDAP por IP/dominio
  (rdap.org) e historial de certificados crt.sh sin cuenta ni clave; sin esa
  bandera no se toca la red. `--json` emite documento de claves estables
  (`schema_version: 1`). Menú *Otros* → «OSINT campaña». El mismo módulo viaja en
  los ports Windows/macOS como modo `osint-campana` (solo stdlib).

## [1.50.5] - 2026-12-21
### Arreglado
- Submenú «Ataque WPA» → 6 (Super-multiataque) y → 7 (Kr00k) fallaban con
  «opción de menú desconocida: 59/60»: invocaban `ejecutar_ronda 59/60`
  pero la lista blanca de rondas de `guia()` se quedó en 57. Un test
  genérico en `test_menu_cases` compara en adelante toda ronda ≥6 invocada
  con la lista blanca y falla en el commit que la olvide.

## [1.50.4] - 2026-12-21
### Cambiado
- `wifi-validas` recorre subdirectorios POR DEFECTO (`--no-recursivo` para
  solo la raíz): las capturas de las campañas viven en subcarpetas
  (`wpa3_*/`, `multiattack/`) y el default anterior reportaba «0 de 65
  capturas son analizables» teniendo 8 válidas delante.
- El listado imprime la ruta RELATIVA al directorio escaneado: con
  subcarpetas hay ficheros homónimos (`captura-01.cap` ×4) y el solo-nombre
  no permitía ni abrir el bueno.

## [1.50.3] - 2026-12-20
### Arreglado
- Super fase 4: `_essid_del_csv` leía el ESSID del campo 14 del CSV de
  airodump (siempre vacío) en vez del 13 y no normalizaba mayúsculas del
  BSSID: con 0 clientes asociados el clon abortaba con «no he podido
  deducir el ESSID» y la campaña entera moría con rc 2.
- Autodetección de cliente para el deauth dirigido (fase 2 de wifi-super y
  aviso de wifi-multi): `_clientes_del_csv` sumaba TODAS las estaciones de
  la sección Station, incluidas las «(not associated)» que solo sondeaban
  el canal y las asociadas a otros BSSID — llegó a proponer como cliente de
  una DigiFibra de 5 GHz al de Cantando. Acepta ahora `bssid` opcional y
  ambas llamadas lo pasan.
- wifi-multi dejaba sus artefactos (`-01.cap/.csv/.22000`) como root 0600
  en el home del invocador; ahora se ceden al `SUDO_UID` al terminar, como
  el resto de modos.

## [1.50.2] - 2026-12-20
### Arreglado
- `wifi-wpa3`: hcxdumptool >= 6.x no tiene `-o` y abortaba con usage error
  (la captura SAE no llegaba a empezar). El objetivo se fija ahora con un
  filtro BPF compilado por tcpdump (`wlan addr3 <bssid>` → `--bpf=`), como
  recomienda la ayuda oficial de hcxdumptool.
- Super-multiataque: la fase 6 (Kr00k) fallaba con «captura vacía» si las
  fases 1-2 no se habían lanzado, porque la interfaz monitor de captura no
  existía. Ahora `_reasegurar_monitor` la crea desde la base (y la marca
  no-gestionada en NetworkManager antes de nacer).
- `wifi-kr00k`: el import de `ccmp` era de nivel superior y tumbaba TODOS
  los modos de extras_wifi bajo sudo si `python3-cryptography` no estaba
  instalado sistema-wide. Ahora es perezivo y solo de kr00k, con mensaje
  claro del paquete que falta.
- `wifi-kr00k --dry-run` sin `--inyector`: el plan decía «deauth» cuando no
  se envía ninguno (ahora «captura pasiva … (sin deauth)»).

### Añadido
- `wifi-kr00k` lanzable por separado: `--tipo wifi-kr00k` (CLI) y opción 7
  «Kr00k» en el submenú WPA (caso guiado 60; cliente e inyector opcionales).

## [1.50.1] - 2026-12-20
### Añadido
- «navegar»: tras el filtro de capturas válidas, el prompt de selección
  admite la respuesta «eliminar»: borra las capturas no válidas (las que no
  producen hash), vuelve a listar las restantes y entonces se elige el
  objetivo por número. Sin filtrar antes, «eliminar» avisa y no toca nada.

## [1.50.0] - 2026-12-20
### Añadido
- El super-multiataque pasa de 4 a 6 fases:
  - Fase 5 «SAE/WPA3 dirigido»: lanza `wifi-wpa3` (hcxdumptool `-o`) desde
    el inyector; negocia su propio SAE con el AP → M1/M2 a 22000 aunque el
    cliente ignore los deauths por PMF. El downgrade WPA3→WPA2 se prueba de
    paso (si un cliente cae a WPA2, su EAPOL clásico sale en la captura).
  - Fase 6 «Kr00k (CVE-2019-15122)»: deauth + captura de las tramas del
    cliente y prueba de descifrado CCMP con clave ALL-CERO validando el MIC.
    Veredicto por dispositivo, sin hash offline.
- Modo suelto `wifi-kr00k` (--interfaz/--bssid/--canal [--cliente]
  [--inyector] [--segundos] o `--captura F` para analizar offline).
- `ccmp.py`: descifrado CCMP (CCM*) nativo validado contra el vector
  oficial IEEE 802.11-2012 Annex G.3 (vía test-decrypt-ccmp.c de
  aircrack-ng). FragAttacks sigue documentado como manual (requiere que el
  cliente se asocie a un AP de prueba).

## [1.49.3] - 2026-12-20
### Añadido
- «navegar» anota el endpoint de cada captura: `[ESSID · BSSID · canal]`,
  leído de sus propias tramas con un parser nativo nuevo (`wifi-endpoints`:
  pcap radiotap/prism/ethernet, pcapng EPB/SPB de hcxdumptool, hccapx y
  .22000). Sin beacons usa probe/assoc requests (SSID) y addr3 de datos o
  deauths (BSSID); lo irresoluble (ficheros vacíos, bloques hcx sin tramas)
  sale sin nota. 71 de las 80 capturas reales con datos se resuelven.
- `wifi-wpa3` dirige de verdad al objetivo: `hcxdumptool -o BSSID` (antes
  capturaba el canal entero prometiendo targeting en el plan). README:
  sección WPA3 (cubierto: SAE/PMKID→22000; no automatizado a propósito:
  Dragonblood, mfpfuzz, FragAttacks/Kr00k, downgrade transition).

## [1.49.2] - 2026-12-20
### Corregido
- «navegar» recortaba la lista a 40 capturas (`head -40`): con 116 capturas
  reales bajo ~/capturas_wifi sólo se veían y elegían las 40 más recientes.
  Ahora se listan todas (test con 45 ficheros y elección de la nº 45).

## [1.49.1] - 2026-12-20
### Corregido
- Casos guiados duplicados: `54)`/`55)` chocaban con bt-audit/bt-scan y las
  opciones «Filtrar capturas» y «Super-multiataque» del submenú Ataque WPA
  ejecutaban Bluetooth. `wifi-validas` pasa al caso 58 y `wifi-super` al 59
  (opción 6 del submenú); test de regresión de unicidad de casos.
### Cambiado
- El filtro de capturas válidas vive ahora en «navegar» (dentro de Analizar
  captura): tras listar los ficheros pregunta si quedarse sólo con las que
  producen hash válido (`wifi-validas --lista --recursivo`).

## [1.49.0] - 2026-12-20
### Añadido
- `wifi-super` (alias `super-multiattack`): campaña de 4 fases sobre un AP con
  `--ataques` separado por comas — 1) deauth broadcast + captura (wifi-multi),
  2) deauth dirigido al cliente + captura (cliente autodetectable del último
  CSV), 3) PMKID con hcxdumptool desde el inyector, 4) MITM: clon WPA2 de la red
  en una tercera interfaz managed (`--twin-interfaz`, `--twin-ssid`,
  `--twin-clave`; sin PMF) con deauths broadcast y dirigidos en paralelo y
  captura del handshake en la interfaz del clon. Presupuesto `--segundos` por
  fase. Menú guiado: caso 55 y opción 7 del submenú Ataque WPA.
- `wifi-evil-twin --clave`: clon WPA2-PSK (antes solo abierto) con
  `ieee80211w=0`; los handshakes M1+M2 entrantes son convertibles offline.

## [1.48.1] - 2026-12-20
### Cambiado
- `wifi-multi --segundos` admite hasta 1800 s (30 min) por objetivo: el tope
  de 900 dejaba fuera la ventana de 20-30 min que el propio flujo de campaña
  recomienda.

## [1.48.0] - 2026-12-19
### Añadido
- `wifi-validas`: filtra un directorio de capturas y lista sólo las que
  producen un 22000 utilizable, con conteo de PMKID y handshakes por
  fichero. Evita alimentar al analizador con capturas Raw 802.11 sin
  EAPOL/PMKID (el «el conversor no produjo un hash válido» a ciegas).
  Opción 6) del submenú Ataque WPA y `--tipo wifi-validas --directorio DIR`.

## [1.47.2] - 2026-12-19
### Arreglado
- Bajo `sudo` el trabajo de búsqueda (directorio con `hashcat.pot`,
  `password.txt`, `resultado.txt`) seguía creándose en `/root/auditoria_logs`
  porque `DIR_BASE` usaba `$HOME` a secas. Nuevo `dir_base_defecto()` resuelve
  la casa del `SUDO_USER` (misma regla que ya aplicaba `mon_diferido_dir`, que
  ahora la reutiliza; `AUDITORIA_DIR`/`AUDITOR_LOGS` siguen mandando).
- `resumen_final` hacía `cat` de un `password.txt` inexistente al interrumpirse
  la búsqueda antes de hallar candidato (error `cat: .../password.txt: No such
  file or directory` en claro).
- Los registros de `bt-scan` seguían yendo a `~` del root bajo sudo.

## [1.47.1] - 2026-12-19
### Arreglado
- Capturas y registros bajo `sudo` acababan en `/root` (`Path.home()` es el
  home del root, no del usuario que invoca): `wifi-multi`, `wifi-captura`,
  `wifi-analizar` y el monitor diferido usan ahora el home del `SUDO_USER`
  para `capturas_wifi`, `auditoria_logs` y el directorio inicial de rutas.

## [1.47.0] - 2026-12-19
### Añadido
- `wifi-multi --golpes 0` (nuevo por defecto en el menú): las tandas de
  deauth se repiten cada `--intervalo` hasta el final de la captura, así
  que `--segundos` pasa a ser el único tiempo a elegir por objetivo.

## [1.46.1] - 2026-12-19
### Arreglado
- `wifi-multi` trataba `--segundos` como techo y terminaba la captura en
  cuanto se agotaban los deauths (con 16 golpes, ~2 min de los 900
  pedidos). Ahora `--segundos` es la DURACIÓN por objetivo: agotados los
  deauths la captura sigue sola hasta el tope sondeando el handshake, y el
  mensaje final informa los segundos realmente transcurridos.
- Nota de campo: el inyector RTL8821CU (rtw88) inyecta los deauth en 2.4
  GHz pero NO en 5 GHz (0 tramas deauth en el plano de captura, rc=3 en
  todas las tandas); en 2.4 GHz se verificaron 5760 deauth en el aire.

## [1.46.0] - 2026-12-19
### Añadido
- `wifi-multi` acepta varios objetivos: `--bssid` y `--canal` admiten listas
  separadas por comas (los espacios se ignoran; un solo canal se difunde a
  todos los BSSID). El presupuesto (`--golpes`, `--segundos`) es POR
  objetivo y al final se imprime el resumen `BSSID=rc` por objetivo.
- En el menú guiado del multi-ataque, el prompt de BSSID admite listas y
  «escanear» permite elegir varios números separados por comas
  («Número de los objetivos (0 = no elegir, varios = separar por comas)»).
- Los prompts de interfaz monitor ganan la opción 4) «listar interfaces de
  red» (ip -br link + modos iw dev): ya no hay que recordar el nombre de la
  segunda tarjeta.
- `wifi-deauth` acepta `--canal` y lo fija con `iw` antes de inyectar;
  `wifi-multi` se lo pasa. Sin esto el inyector disparaba en el canal en que
  hubiera quedado su monitor (rc=3 fantasma observado en vivo).
### Arreglado
- `--yes`/`-y`, documentado como global de confirmación, era rechazado
  por el argparse de los módulos al lanzarlos con `--tipo wifi-*`
  directo: `despachar_extra` lo consume ahora igual que el resto de
  despachadores.

## [1.45.1] - 2026-12-19
### Añadido (segundo adaptador Bluetooth)
- `bt-audit` enumera TODOS los controladores (`/sys/class/bluetooth/hci*`) y
  marca como hallazgo MEDIA los adaptadores con LMP < 2.1+EDR (sin SSP ni
  Secure Connections; era BlueBorne/CVE-2017-8291 en Broadcom de esa
  generación, sin BLE) — p. ej. un pincho BCM2035 USB.
- `bt-scan`, `bt-probe` y `bt-gatt` aceptan `--hci hciN` para usar un
  adaptador concreto (`-i` a bluetoothctl/hcitool/l2ping/gatttool) y dejar
  el principal tranquilo.

### Arreglado (sondas reales contra hardware real, verificado con pincho BCM2035)
- `bluetoothctl` 5.82 no admite `-i` ni dos comandos por invocación: con
  `--hci` se abre ahora una sesión por stdin que hace `select <MAC>` (el
  `select hciN` por índice lo responde «not available»; la MAC se resuelve
  por sysfs y, si el sysfs no la expone, con `bluetoothctl show hciN`).
- `hcitool info` imprime `LMP Version: 1.2 (0x2)`, no `LMP version 2`: el
  parser acepta ambos formatos (el número entre paréntesis es el raw).
- `bt-probe` detecta `Operation not permitted` (bluetoothd reserva las
  conexiones ACL para root) y sugiere repetir con sudo en vez de dejar un
  «no respondió» a secas.
- `bt-probe` reintenta una vez los pasos que conectan (page hacia clones
  BR/EDR antiguos es intermitente desde adaptadores 5.x) y, si todo falla,
  hace un inquiry de 15 s: si el destino aparece, el veredicto es «visible
  por inquiry pero no acepta la conexión» (rc 3) en vez del «no respondió»
  (rc 1) — probado con un Silicon Wave SOC2000 (0c10:0000, LMP 1.1) cuyo RF
  alterna ventanas viva/muda.
- `bt-audit` marca adaptadores LMP < 2.1+EDR (probado: hci1 BCM2035 →
  «sin SSP ni Secure Connections, era BlueBorne/CVE-2017-8291»).

## [1.45.0] - 2026-12-19
### Añadido (familia Bluetooth/BLE ampliable a 4 modos)
- `bt-audit`: auditoría LOCAL sin emitir radio — versiones BlueZ/kernel
  contra tabla de CVEs anclada a fuentes (familia AVRCP/OBEX/PBAP sin
  parche upstream en BlueZ ≤5.82, CVE-2023-51596/50230/50229/44431/51580/
  51589/51592/51594/45866), mitigación KNOB/BLUFFS (CVE-2019-9506/
  CVE-2023-24023) según `SecureConnections` en main.conf (BlueZ ≥5.67),
  BleedingTooth/BlueBorne por versión, descubribilidad, nombre difundido,
  BD_ADDR pública y lista de emparejados. rc 1 si hay hallazgo relevante.
- `bt-scan`: inquiry BR/EDR (`hcitool inq`) + escaneo LE acotados con
  artefacto creado en t=0 y fsync por dispositivo; clasifica direcciones
  (pública/static-random/resolvable-private) y señala las rastreables.
- `bt-probe`: sonda activa a UN destino — `sdptool browse` (servicios SDP
  mapeados a su familia CVE), `hcitool info` (versión LMP y Secure
  Connections → superficie KNOB/BLUFFS) y `l2ping` ×3.
- `bt-gatt`: enumeración GATT BLE sin emparejar con tope de operaciones
  (`gatttool`): nombre, batería, System ID y Device Information legibles
  «de la calle».
- Nuevas entradas 10–13 del submenú Otros ataques (OPs 54–57), claves
  i18n es/en y `test_bluetooth.py` (20 tests con stubs; nada toca radio).

## [1.44.5] - 2026-12-18
### Añadido (deferred mode hardened against fragile drivers)
- `lanzar_monitor_diferido` now refuses (rc 2, hardware untouched) when the
  base interface runs a driver notorious for firmware panics on monitor
  switches (`xradio_wlan`/XR819, Realtek out-of-tree, `bcmdhd`): a kernel
  death leaves the runner's EXIT trap no chance to restore the network.
  Opt-in with `AUDITOR_MON_FORZAR_FRAGIL=1` (warns, then proceeds); the
  list is tunable via `AUDITOR_MON_FRAGILES`. Machines whose sysfs exposes
  no driver keep the previous behavior.

## [1.44.4] - 2026-12-18
### Cambiado (revisión Codex de wifi-multi)
- La guía ya no exporta `SSHPASS` al shell: la contraseña pedida para el plano
  inyector remoto vive solo en el entorno del despacho `wifi-multi` (subshell
  en `despachar_extra`), igual que `extras_ssh.py` la pone solo en el entorno
  de cada intento. Ni el plan previo ni ningún otro hijo del script hereda el
  secreto visible por `ps eww`/`/proc/*/environ`.

## [1.44.3] - 2026-12-18
### Arreglado (segunda pasada de la prueba real)
- **Detección de handshake**: se buscaba el token `WPA;` en el fichero
  hc22000, pero el formato real es `WPA*02*…` — el sondeo nunca habría dado
  el handshake ni con el EAPOL en la captura. El mock de test se validaba
  contra sí mismo (stub escribía `WPA;`); ahora el stub escribe formato
  real y hay test negativo de PMKID-only (`WPA*01*` no es handshake).
  Verificado además contra una captura WPA2-PSK real (vanhoefm/
  wifi-example-captures).
- **Numeración de airodump**: el marcador que se toca en t=0 (`-01.cap`)
  se «come» el primer nombre y airodump escribe en `-02.cap`; el sondeo y
  el CSV de clientes ahora globan cualquier `-NN` y eligen la captura más
  grande en vez de un nombre fijo.

## [1.44.2] - 2026-12-18
### Arreglado (prueba real multi-ataque)
- Con contraseña SSH (`SSHPASS`+`sshpass`) el comando remoto llevaba
  `BatchMode=yes`, que deshabilita el prompt de password que sshpass
  responde: todo intento remoto moría con rc 255 sin conectar. BatchMode
  solo en la rama de clave pública.
- Detección del handshake: `airodump-ng` escribe la captura como
  `-01.cap` aunque se pida `--output-format pcap`; el sondeo miraba
  `-01.pcap` (vacío) y nunca habría visto el EAPOL. Se busca el fichero
  real (`-01.cap` primero) y el marcador t=0 se crea sobre ese nombre.
- Los catálogos es/en acompañan el texto corregido (`captura en {pcap}`).

## [1.44.1] - 2026-12-18
### Arreglado
- `wifi-multi` con inyector remoto diferido (`--remoto-interfaz retrasar`):
  un rc≠0 del plano inyector (p. ej. SSH caído porque la placa acaba de pasar
  a monitor con la tanda ya desasada) cortaba el sondeo y mataba la captura.
  Ahora se avisa (`rc={rc}`) y la captura sigue su presupuesto completo; el
  fallo de ejecución (excepción) tampoco corta ya el sondeo. Test nuevo con
  inyector que falla (9 pruebas en `test_wifi_multi.py`).

## [1.44.0] - 2026-12-18
### Añadido
- Modo `wifi-multi` (alias `--modo multi`; menú WiFi → Ataque WPA →
  Multi-ataque): captura WPA con `airodump-ng` en una interfaz monitor
  mientras OTRO plano lanza las desautenticaciones: una segunda interfaz
  local (`--inyector`) o un equipo remoto con el auditor instalado por SSH
  (`--remoto usuario@host`, `--remoto-ruta`, `--remoto-interfaz`; contraseña
  solo por `SSHPASS`, nunca en pantalla ni en argv). Tandas acotadas
  (`--rafaga`/`--golpes`, `--intervalo`) con sondeo del pcap cada segundo:
  al aparecer el EAPOL se convierte a `22000` y termina; sin handshake,
  salida 3 (inconcluyente) con aviso de clientes asociados. `ARTEFACTO=` se
  imprime al arrancar y Ctrl-C conserva la captura parcial.
- `extras_multi.py` y `test_wifi_multi.py` (8 pruebas con stubs de
  airodump-ng/hcxpcapngtool/iw); el menú guiado añade la ronda 53 y los
  catálogos es/en suman 32 claves (1618).

## [1.43.0] - 2026-12-18
### Arreglado (revisión final)
- Completadas etiquetas OSINT, servidor HTTP oculto y severidades PHP en inglés;
  el nombre de un parámetro OWASP se conserva como dato, sin traducirlo.
- Contraseñas de certificados CPU/GPU y fragmentos fuente PHP/Java sólo se
  muestran con consentimiento; stdout de los motores sigue siendo protocolo
  interno y los lanzadores no lo vuelcan sin permiso. Los informes WPS usan
  índices en vez del PIN y no muestran candidatos rechazados.
- Los timeouts de configuración PSK no revelan argv; las URL de diagnósticos
  web/LiteLLM/Node/firmware ocultan credenciales, query y fragmento antes de t().
- Traducidos sólo los comentarios de código de README_en.md, sin cambiar comandos.
- Regresiones añadidas a las puertas i18n/certificados, incluido EN desde otro
  cwd sin PYTHONPATH. Catálogos ampliados conjuntamente a 1586 claves.

### Añadido
- **Multi-idioma español/inglés** de todo el texto propio (menús, diálogos
  GUI, CLI, avisos, planes y resultados del auditor, los 15 `extras_*.py` y
  los guiones auxiliares). Catálogos JSON planos en `i18n/es.json` e
  `i18n/en.json` (1576 claves en paridad, vigilada por `i18n.py
  --comprobar`), pensados para colaboración externa.
- Selección de idioma con precedencia `--idioma es|en|preguntar` >
  `AUDITOR_IDIOMA` > preferencia (`~/.config/kit-auditoria-claves/idioma`) >
  español. La primera entrada al menú interactivo pregunta
  «Idioma / Language» y guarda la elección (consola y las cuatro GUI); con
  stdin pipeado o en CLI nunca interfiere.
- Español como respaldo duro: cada texto lleva su literal español en el
  código; sin Python o con catálogo roto la herramienta sigue en español.
- `i18n.sh`: cargador compartido (`t`/`tr_` sin subshell, una sola pasada de
  Python por arranque) para los guiones auxiliares.
- `README_en.md`: traducción completa del README con conmutador de idioma
  enlazado desde ambos ficheros; sección «Idiomas / Languages» con el flujo
  para colaborar con traducciones.
- `test_i18n.py` ampliado (27 tests: paridad de catálogos, literales de
  respaldo idénticos en bash y Python, selector, precedencia, catálogo roto,
  dump NUL). Suite total: 226/226.

## [1.42.2] - 2026-12-18
### Arreglado
- `select_network` respondía FAIL tras añadir la red: el `reconfigure`
  intermedio recarga el fichero de conf y **descarta la red creada en
  runtime**. La secuencia correcta es add_network → set_network →
  select_network, sin reconfigure. Verificado en placa: la Orange Pi pasó
  de MiFibra-7330 a MiFibra-casa con el kit (1.42.2) y su script de
  reporte al VPS confirmó conexión e IP.

## [1.42.1] - 2026-12-18
### Arreglado
- Sintaxis clásica de wpa_cli (`add_network`/`set_network`/`select_network`):
  los wpa_cli viejos de las placas responden «Unknown command 'network'» al
  subcomando moderno `network add`.

## [1.42.0] - 2026-12-18
### Añadido
- `wifi-conectar` funciona **sin NetworkManager** (compatibilidad con las
  imágenes Armbian ligeras del banco): si no hay `nmcli` pero sí `wpa_cli`,
  crea una red temporal (`network add` + `set_network ssid/psk/key_mgmt` +
  `reconfigure` + `select_network`), espera `wpa_state=COMPLETED` con el
  SSID correcto y empuja el DHCP (`_empujar_dhcp`, extraído de la
  reconexión: dhcpcd → dhclient → networkctl renew/reconfigure). La red
  temporal no persiste tras reinicio — el aviso lo dice y el guion .sh
  grabado es la vía de reconexión.
- El guion `.sh` de reconexión es ahora **dual**: usa `nmcli` si existe y
  si no la secuencia `wpa_cli` equivalente (verificando por `status`).
### Cambiado
- El diario anota el empujón DHCP como `dhcp <iface>: <cliente>` (antes
  vivía solo dentro de «reconectar»). Con `nmcli` presente el flujo
  clásico de `wifi-conectar` no cambia en nada.

## [1.41.1] - 2026-12-18
### Añadido
- Aviso honesto en `wifi-mac` cuando el driver es `xradio_wlan` (XR819 de la
  Orange Pi Zero): el banco de pruebas agotó todas las variantes (supplicant
  vivo, desconectado, unidad parada, interfaz down) y NINGÚN cambio de MAC
  aplicado sobrevivió sin reinicio físico. El kit lo detecta, avisa antes de
  intentarlo, lo anota en el diario y aun así intenta la reconexión.
- README: matriz de la reconexión por capas sin NetworkManager (wpa_cli con
  verificación `COMPLETED` → DHCP por capas → ifupdown/restart de unidad) y
  el límite medido del XR819. Con `nmcli` presente el comportamiento sigue
  siendo el clásico: todo lo nuevo es la rama alternativa.
### Nota
- El experimento final (MAC aplicada con la unidad del supplicant parada)
  volvió a aislar .74: causa raíz confirmada como firmware de la radio, no
  del kit.

## [1.41.0] - 2026-12-17
### Añadido
- `wifi-mac` PARA la unidad systemd que mantiene el supplicant de la
  interfaz (`_unidades_supplicant`: `netplan-wpa-<iface>` /
  `wpa_supplicant@<iface>`, descubiertas con `list-units`) antes de bajar
  la interfaz y cambiar la MAC: en las placas de pruebas el cambio
  «preventivo» con el supplicant solo desconectado siguió aislando la
  placa; queda por probar el cambio con la radio totalmente ociosa. La
  cadena de reconexión reará la unidad después (restart).

## [1.40.9] - 2026-12-17
### Arreglado
- `wpa_cli -i X enable` no reactiva nada en las placas de pruebas: esa
  versión de wpa_cli lo traduce a ENABLE_NETWORK y exige el id de red
  (`rc=255 «Invalid ENABLE_NETWORK command - at least 1 argument is
  required»`, visto en el diario de .51 a las 21:20). Se usa
  `wpa_cli -i X set_network_mode 0`, que es la orden que reactiva una
  interfaz en `INTERFACE_DISABLED`.

## [1.40.8] - 2026-12-17
### Añadido
- `wifi-mac` desconecta y deshabilita el supplicant (`wpa_cli disconnect` +
  `disable`) ANTES de bajar la interfaz y cambiar la MAC. En el banco de
  pruebas ni `enable`+`reconnect`, ni reiniciar el supplicant, ni rebindear
  la radio SDIO devolvieron la placa tras cambiar la MAC con la asociación
  viva (firmware XR819): la prevención es la única vía que queda por probar
  en esas radios. La cadena de reconexión (1.40.7) sigue detrás por si
  acaso.

## [1.40.7] - 2026-12-17
### Arreglado
- Reconexión wpa tras cambio de MAC: el diario del banco de pruebas mostró
  la causa real del aislamiento — `wpa_state=INTERFACE_DISABLED` (el
  supplicant deshabilita la interfaz al desconectarse él solo cuando cambia
  la MAC, y con ella deshabilitada `reconnect` responde FAIL). Ahora la
  cadena empieza con `wpa_cli -i <iface> enable` antes de las órdenes de
  reconexión.

## [1.40.6] - 2026-12-17
### Arreglado
- Lista parcial tras interrupción (Ctrl+C/SIGTERM): el vuelco del handler de
  señal competía con la escritura del CSV de airodump y podía guardar 0 APs
  habiendo ya redes vistas. Ahora, terminada la lectura del CSV, se hace un
  vuelco final forzado con los APs ya releídos — lo que hay en disco es
  siempre lo último que se vio.

## [1.40.5] - 2026-12-17
### Añadido
- Último recurso para imágenes **sin ifupdown** (Armbian con netplan +
  systemd-networkd, como la placa de pruebas .51): `reiniciar_supplicant`
  descubre con `systemctl list-units` la unidad que mantiene el
  `wpa_supplicant` de la interfaz (`netplan-wpa-<iface>`,
  `wpa_supplicant@<iface>`) y la reinicia, esperando hasta 20 s a que
  vuelva la IP; si no, prueba `wpa_supplicant` a secas. El diario de eventos
  anota cada unidad intentada y si devolvió IP.
### Cambiado
- Umbral del test de interrupción SIGINT 30 s → 60 s (fallaba de forma
  intermitente bajo la carga del vigilante nmap; no es un fallo real).

## [1.40.4] - 2026-12-17
### Añadido
- **Último recurso ifupdown**: si tras las órdenes wpa y el empujón DHCP la
  interfaz sigue sin IPv4, el kit hace `ifdown`/`ifup` de la interfaz (y
  espera 8 s a comprobar la IP). En las imágenes Armbian con wpa-roam el
  dueño real de la cadena supplicant→asociación→DHCP es ifupdown: en el
  banco de pruebas se vio que ni `reconnect` la reanima tras un cambio de
  MAC, mientras que `ifup` rehace todo. Cada paso queda en el diario.

## [1.40.3] - 2026-12-17
### Arreglado
- La reconexión wpa ya no se fía de la respuesta de la orden: el diario de
  la placa de pruebas mostró `reauthenticate → OK` con la placa muerta
  (reauthenticate es de 802.1X; con WPA2-PSK responde OK y no completa la
  asociación). Ahora, tras cada orden aceptada, se esperan hasta 8 s a que
  `wpa_cli status` confirme `wpa_state=COMPLETED`; si no llega, se prueba la
  siguiente orden (reassociate → reauthenticate → reconnect) y el diario
  anota el wpa_state visto en cada paso.

## [1.40.2] - 2026-12-17
### Cambiado
- Cadena de reconexión wpa más robusta (probada en la placa de pruebas:
  `reassociate`/`reauthenticate` devolvían FAIL porque el supplicant ya
  estaba desconectado): se espera 2 s tras el link up y se añade
  `wpa_cli reconnect` como tercer intento — es el que reactiva la conexión
  automática cuando las otras dos fallan.
### Añadido
- El diario anota el `wpa_state` del supplicant tras la orden de
  reconexión (COMPLETED/SCANNING/DISCONNECTED…): la evidencia clave para el
  post-mortem de una placa que no volvió por SSH.

## [1.40.1] - 2026-12-17
### Añadido
- La reconexión sin nmcli reconoce **systemd-networkd**: si no existe
  dhcpcd ni dhclient (Armbian con networkd-dispatcher, como la placa de
  pruebas), empuja la IP con `networkctl renew` y, si falla,
  `networkctl reconfigure`. Cada intento queda en el diario de eventos.

## [1.40.0] - 2026-12-17
### Añadido
- **Diario de eventos del kit** (`eventos.log`, junto a los logs de escaneo,
  p. ej. `~/auditoria_logs/eventos.log`): cada operación WiFi relevante se
  registra en disco con `fsync` inmediato — cambio de MAC (MAC vieja →
  nueva), monitor activado/desactivado, cada intento de reconexión
  (`wpa_cli reassociate/reauthenticate` con rc y salida, cliente DHCP
  empujado con su rc), escaneos (inicio, interrupción con segundos
  transcurridos, nº de APs final) y conexiones (nmcli rc, perfil activo).
  Sobrevive a caídas duras y reinicios: es el post-mortem para saber qué
  pasó cuando la placa no volvió por SSH.
- Se lee con `--tipo eventos [--lineas N]` (alias `bitacora`; por defecto
  40 líneas) o desde WiFi → Tarjeta de red → 7. El ciclo diferido anota
  además el lanzamiento (tipo, interfaz, si fue por systemd y ruta del log).
### Cambiado
- `_evento` atrapa cualquier excepción: el diario es diagnóstico y jamás
  debe romper la operación real.

## [1.39.2] - 2026-12-17
### Añadido
- **Reconexión sin NetworkManager** (imágenes Armbian legacy como la de la
  Orange Pi Zero, que solo traen `wpa_supplicant`): tras desactivar el modo
  monitor y tras cambiar la MAC, si no existe `nmcli` el kit ejecuta ahora
  `wpa_cli -i <base> reassociate` (o `reauthenticate`) y empuja al cliente
  DHCP (`dhcpcd -n` o `dhclient -1`). Antes la placa se quedaba
  aislada hasta reinicio físico: la orden de reconectar solo existía para
  NetworkManager. Los mensajes dicen ahora qué mecanismo se usó y cómo
  reconectar a mano en cada caso.
### Cambiado
- Umbral de los tests de interrupción de escaneo 15 s → 30 s (flaqueaban
  con la suite completa en paralelo; siguen demostrando que el SIGINT
  corta en segundos, no a los 600).

## [1.39.1] - 2026-12-17
### Cambiado
- El vuelco parcial del escaneo pasa a ser **por evento**: se escribe en
  cuanto el CSV de airodump muestra un AP nuevo (pérdida máxima ≈1 s, antes
  eran hasta 10 s + el retardo de activar el monitor — en la Orange Pi Zero,
  que se reinicia al pasar a monitor, eso significaba no guardar nunca nada)
  y, como antes, como mucho cada 10 s y en cada señal. El fichero se crea
  además en el segundo 0 (aunque no se haya visto ningún AP, queda prueba y
  cabecera del escaneo).
### Arreglado
- Escaneo interrumpido antes de que existiera el CSV: devolvía error de uso
  (rc 2) en vez de «interrumpido sin resultados» (rc 1).

## [1.39.0] - 2026-12-17
### Añadido
- **El escaneo guarda la lista cada 10 s y al interrumpir** (Ctrl+C,
  SIGTERM o SIGHUP — el de la caída del SSH): antes la lista solo se
  escribía al terminar el escaneo completo, de modo que si perdías la
  sesión por SSH a mitad se perdía todo. Ahora `wifi-escanear` vuelca lo
  visto hasta el momento (con `fsync`) cada 10 s y también en el instante
  de recibir la señal; sin `--guardar-en` lo hace en
  `~/auditoria_logs/monitor_diferido/wifi-escanear_parcial_<ts>.log`, que
  el glob de `escanear_ultima_lista` recoge: al reconectar, la opción
  `3) usar la última lista guardada` ofrece la lista parcial. Ctrl+C
  responde en ~1 s (el bucle duerme en trozos de un segundo), interrumpe
  el escaneo limpiamente, avisa «escaneo interrumpido a los N s» y la
  lista parcial vale para elegir objetivo (rc 0 si hay APs).
- El menú (`ahora`) pasa `--guardar-en` con la ruta del log final: el
  parcial y el definitivo son el mismo fichero; si el escaneo falla, el
  menú avisa de que queda una lista parcial reelegible.
### Cambiado
- El plan (`--dry-run`) de `wifi-escanear` anuncia el vuelco periódico.

## [1.38.0] - 2026-12-17
### Añadido
- El menú «Modo de escaneo» que aparece al escribir `escanear` en cualquier
  prompt de SSID/BSSID ofrece ahora, cuando existe una lista guardada de un
  escaneo anterior (diferido o clásico, sin límite de edad), la opción
  `3) usar la última lista guardada (fecha, N AP sin reescanear)`: se elige
  objetivo de esa lista sin tocar el hardware, sin necesidad de salir al
  menú de escaneo → 4. Se muestra también en los menús gráficos (llega al
  búfer como bloque `N)` seleccionable).

## [1.37.0] - 2026-12-17
### Añadido
- **`wifi-conectar` (WiFi · Tarjeta de red → 6)**: conexión manual a una red
  WiFi por nmcli (SSID con «escanear» incluido, contraseña sin eco —también
  en caja de contraseña en los cuatro menús gráficos—) que **graba un guion
  `.sh` de reconexión** (por defecto `~/wifi-<ssid>.sh`, modo 700, dueño el
  usuario bajo sudo). El guion se escribe ANTES de conectar: si la sesión
  SSH cae al cambiar de red, ya está en disco; el módulo avisa de que la
  sesión caerá si la interfaz elegida es la de la ruta por defecto y
  recuerda que hay que reconectar el SSH. El guion reintenta y verifica el
  perfil activo durante `--espera` s. CLI: `--tipo wifi-conectar --ssid X
  [--pass *** [--interfaz I] [--script R] [--espera N]`.
- `preguntar_password`/`ui_preguntar_password`: contraseña sin eco en
  consola y `--passwordbox`/`--hide-text`/`--password` en la GUI.
### Cambiado
- El «comando equivalente» del menú enmascara el valor de `--pass`
  (imprime `«contraseña»`) para no dejarla en pantalla ni en el historial.

## [1.36.0] - 2026-12-17
### Añadido
- **Política de secretos elegible por el usuario**: al entrar en el menú
  guiado (tty real o diálogos GUI) se pregunta SIEMPRE, una vez por sesión,
  si **MOSTRAR** la contraseña en pantalla cuando se encuentre y si
  **GUARDARLA** en el registro (`resultado.txt` y pot). En CLI son las dos
  banderas independientes `--mostrar-secretos` y `--guardar-secretos`
  (aceptadas también en los modos `--tipo`, donde se traducen al entorno
  `AUDITOR_MOSTRAR_SECRETOS` que leen los módulos). Con `--yes` o stdin
  pipeado no se pregunta (manda la CLI).
### Cambiado
- Donde había un hallazgo oculto, ahora se muestra al responder «sí»: motor
  offline (`CANDIDATO ENCONTRADO: …`), SSH, FTP, WordPress, HTTP Basic,
  registro WPS (PIN y PSK extraídos del registro en crudo) y ZipCrypto/bkcrack
  (claves internas del informe). El mensaje oculto ahora dice cómo verla
  (`--mostrar-secretos`). Los certificados ya la imprimían siempre.
- Por defecto (sin responder y sin banderas) el comportamiento sigue siendo
  el mismo: candidato oculto y `contrasena=omitida` en `resultado.txt`.

## [1.35.0] - 2026-12-17
### Arreglado
- **Runner diferido asesinado por systemd (muerte de la Orange Pi)**:
  `setsid nohup` sobrevive a la señal pero NO sale del cgroup de la sesión
  SSH; al desconectarse el cliente (broken pipe), systemd limpia la sesión y
  se lleva al runner por delante a media prueba — el equipo se queda en
  monitor sin nadie que restaure. Ahora el runner se lanza con `systemd-run`
  (unidad transitoria del manager de sistema/sesión, `--collect`), que
  sobrevive a la limpieza; si `systemd-run` no está o es rechazado, se
  mantiene el `setsid nohup` de siempre. `AUDITOR_MON_SYSTEMD=0` lo desactiva
  (los tests lo usan para no tocar hardware real desde el test suite).
- **Centinela huérfano que «mató» los accesores GUI de la R36S**: el
  centinela de sesión condenada se limpiaba dentro de `guia()`, que solo se
  ejecuta al entrar en una operación; un centinela de una ejecución anterior
  hacía que el PRIMER prompt del menú devolviera el defecto (0) y el menú se
  despidiera sin abrir ningún diálogo — los accesores de escritorio parecían
  muertos. El menú principal (`seleccionar_objetivo`) lo limpia ahora al
  entrar, antes del primer prompt.
- El runner en modo `sync` (tests) vuelve a escribir por la salida del
  guion: el volcado al log que necesita el modo desasado se hace solo cuando
  corre desasado.
### Cambiado
- El aviso de lanzamiento distingue el caso systemd: «ciclo lanzado como
  unidad systemd (sobrevive a la limpieza de esta sesión)».

## [1.34.0] - 2026-12-17
### Arreglado
- **Ataque colgado en sesión condenada**: lanzar el diferido desde dentro de
  un ataque (`escanear` en el prompt del SSID → 2 diferido) ejecutaba el
  `exit` dentro de una sustitución de comando `$( )`, que solo mata el
  subshell: el ataque seguía preguntando («Minutos de captura…») en una
  sesión a punto de caer. Ahora el lanzador deja un **centinela**
  (`monitor_diferido/.sesion_condenada`) y, al detectarlo, todos los prompts
  ceden al defecto, el ataque se cancela con guía clara («al reconectar:
  Escaneo → 4) reelegir objetivo y repite el ataque») y el menú se despide
  solo. El centinela se limpia al abrir un menú nuevo.
### Añadido
- **Escanear+atacar sin matar la sesión**: el bloque de destino diferido
  ofrece ahora `3) Elegir de la última lista guardada (sin reescanear)` —
  resuelve el «SSID ambiguo, indica --canal o --bssid» dentro del propio
  ataque usando la lista del último escaneo (el de la Orange Pi con
  `MiFibra-casa` en dos BSSIDs era el caso real).

## [1.33.0] - 2026-12-17
### Arreglado
- **Carrera HUP/runner que dejaba el equipo sin red**: lanzar el escaneo
  diferido desde dentro del menú (p. ej. `escanear` en el prompt de SSID de
  un ataque) devolvía el control a un prompt condenado; al morir la sesión,
  el trap HUP desarmaba el monitor del runner a media activación (dos
  `airmon-ng` concurrentes) y el ciclo no llegaba a restaurar. Ahora:
  - Tras lanzar el ciclo, si la sesión vive por la interfaz que va a pasar a
    monitor (tty interactivo), el menú **sale solo** con aviso claro; no
    quedan prompts colgados ni trampa para la carrera.
    El runner sigue siendo el único dueño del monitor.
  - El runner escribe un **pidfile** (`monitor_diferido/*.pid`) mientras
    dura; el trap HUP, si detecta un runner vivo, no toca el monitor
    (red de seguridad por si el menú sobrevive).
  - La activación del runner va ahora bajo `timeout 180`: un `airmon-ng
    start` colgado activaba antes la ruta de reaseguro nunca; ahora sí.
### Cambiado
- El prompt «Interfaz WiFi para escanear» ya no promete «se quedará en modo
  monitor» (ahora se puede elegir ahora/diferido).

## [1.32.0] - 2026-12-17
### Añadido
- **Destino pendiente, solución en el sitio**: cuando el lanzamiento diferido
  detecta que faltan BSSID y canal, el menú ya no cancela en seco: ofrece
  `1) Introducir BSSID (o «escanear») 2) Introducir canal 0) Volver atrás`.
  Con 1 o 2 rellena el parámetro y continúa el lanzamiento; con 0 (o
  cancelando) vuelve al menú sin haber tocado el monitor. En la UI de
  diálogos es una lista seleccionable. La CLI no interactiva mantiene el
  error duro (rc 2) como red de seguridad.

## [1.31.0] - 2026-12-17
### Añadido
- **Prevalidación del diferido**: un ataque lanzado con `retrasar` sin BSSID
  ni canal se cancela ANTES de activar el monitor (`necesita --bssid o
  --canal`); antes fallaba después de tumbar la red, con el SSH caído y la
  prueba sin ejecutar.
- **`4) Reelegir objetivo del último escaneo`** en el menú de escaneo:
  reutiliza la última lista guardada (diferida o clásica) sin límite de edad
  y sin volver a tocar el hardware. Las listas del escaneo clásico ahora se
  guardan también (`monitor_diferido/wifi-escanear_clasico_*.log`).
- **Prompts seleccionables en la UI de diálogos**: el stderr se espeja al
  búfer de la UI, de modo que los bloques impresos por stderr (`plan/prueba`,
  `paso` de WPSplinter) se ofrecen como listas navegables en vez de caja de
  texto. El prompt de interfaz monitor y el de modo de escaneo pasan a ser
  bloques numerados (`1) usar … 2) activar 3) retrasar`;
  `1) ahora 2) diferido 0) cancelar`); en consola se siguen aceptando las
  palabras `activar`/`retrasar` y los nombres de interfaz.

## [1.30.1] - 2026-12-17
### Arreglado (revisión de 1.30.0)
- **Bucle infinito al cancelar una caja de ruta** (guía de ficheros y
  verificador externo): el rc 141 de cancelar se tragaba en la sustitución
  anidada y el bucle de validación reabría el diálogo para siempre — sin
  escapatoria en una R36S sin teclado. Ahora cancelar sale del bucle con
  «sin fichero que auditar / sin verificador».
- Cancelar (o EOF) en el prompt «Escaneo: 1/2/0» ya no lanza el escaneo
  clásico que tumba el SSH: sale del menú de escaneo.
- El trap HUP limita su desactivación a `timeout 20` (un `iw` colgado no
  puede retrasar la restauración de la red).
- `monitor_activo` se consulta una sola vez al restaurar tras un escaneo
  fallido (evita llamar a la desactivación con interfaz vacía).
- La lista diferida guardada solo se ofrece si el runner terminó (marca
  `restaurado` en el log) y el reloj no está torcido; el búfer de la UI se
  poda al superar 256 KB y se borra al salir (antes crecía sin límite y se
  fugaba en /tmp).
- El escaneo diferido avisa y no lanza si la interfaz ya estaba en modo
  monitor a propósito (el resalvado del runner la habría desactivado).

## [1.30.0] - 2026-12-17
### Añadido
- **UI con diálogos (`--ui` / clones)**: `--ui whiptail|dialog|zenity|kdialog`
  (o `AUDITOR_UI=<ui>`) añade diálogos nativos al menú guiado: los bloques de
  opciones se ofrecen como lista navegable con flechas/joystick (o con el
  teclado en pantalla onboard) y el resto de preguntas como cajas de texto;
  cancelar en un menú equivale a `0) Volver` y cancelar en una caja deja el
  valor por defecto. La terminal sigue mostrando todo (los clones corren
  dentro de un emulador de terminal). Clones listos para lanzar:
  `auditor_whiptail.sh`, `auditor_dialog.sh` (terminal, sin X),
  `auditor_zenity.sh` (GTK, necesita DISPLAY) y `auditor_kdialog.sh`
  (Qt/KDE, necesita DISPLAY): son el mismo guion con la UI seleccionada,
  pensados para la R36S (joystick, sin teclado) y para auditar en tablets
  Armbian enseñando los resultados en directo.
- **Escaneo diferido (`Escaneo: 2=diferido`)**: `Escanear y elegir objetivo`
  puede ejecutar el airodump dentro del ciclo de monitor diferido: el monitor
  solo dura lo que dura el escaneo y la red vuelve sola al terminar. Al
  reconectar, el menú ofrece la lista guardada del log (menos de 10 min) para
  elegir objetivo sin reescanear ni volver a tumbar el SSH.
### Corregido
- **SIGHUP ya no deja el equipo tirado**: si la sesión que ejecuta el menú
  muere (SSH caído por el monitor, terminal cerrada) con una interfaz en modo
  monitor, el guion la desactiva y pide la reconexión antes de morir (salida
  129). Era el fallo real en la R36S: el escaneo clásico dejaba el monitor
  puesto, NetworkManager quedaba matado por `airmon-ng check kill` y la única
  solución era reiniciar.
- Si el escaneo clásico falla, el monitor se desactiva solo (antes se quedaba
  puesto sin nada que rascar).

## [1.29.0] - 2026-12-16
### Añadido
- **Monitor diferido (`retrasar`)**: en los prompts de interfaz monitor del
  menú (ataques WPA/WPS/WEP/WPA3/enterprise, captura, reaver, wpsplinter) y en
  la CLI (`--interfaz retrasar` o `--interfaz retrasar:<interfaz>`), el modo
  monitor ya no hay que activarlo a mano antes de la prueba: responder
  `retrasar` no toca el hardware y, al elegir **prueba**, el kit lanza un ciclo
  desasado (`setsid`) que activa el monitor, ejecuta solo esa prueba, la
  desactiva y reconecta WiFi al terminar. Pensado para auditar por SSH desde
  el propio adaptador que sostiene la sesión: la activación tumba el SSH, pero
  el ciclo sobrevive a la caída y deja el adaptador en gestionada + reconectado
  (el log del ciclo, en `~/auditoria_logs/monitor_diferido/`; al terminar pone
  `restaurado`). Con **plan** no se toca nada (ensaya con la base en
  gestionada). Tope duro `AUDITOR_MON_DIFERIDO_MAXS` (24 h); `AUDITOR_MON_BASE`
  fija la base y `AUDITOR_MON_DIFERIDO=sync` corre el ciclo en primer plano
  (tests/depuración). El runner reejecuta el comando equivalente impreso por el
  menú, con el nombre real de la monitora que devuelve el módulo (línea
  máquina-legible `MONITOR=<iface>`, estilo `ARTEFACTO=`).
### Corregido
- `wifi-monitor --accion desactivar` ya no afirma éxito a ciegas: verifica el
  modo final de la base con `iw` y sale 3 (inconcluyente) si sigue en monitor
  o si el modo no puede confirmarse (sin `iw` o interfaz renombrada); además
  solo quita el sufijo `mon` para deducir la base si esa base existe como
  WiFi (una gestionada llamada `mimon` ya no se confunde con `mi`).
- El runner diferido se escribe en `mktemp -d` (directorio 0700 del ejecutor:
  bajo sudo, root no ejecuta código escribible por el usuario), el log lleva
  nombre único con noclobber, y `timeout -k 30` garantiza que la restauración
  se alcanza aunque la prueba se atragante; si la restauración no se verifica,
  el ciclo termina con rc 3 pase lo que pase con la prueba.

## [1.28.0] - 2026-12-11
### Añadido
- **OSINT de URLs (`osint_url.sh`, Otros → OSINT, `--tipo osint`)**:
  investigación de infraestructura de una URL (caso típico: phishing por
  enlace acortado). Cadena de redirecciones saltando uno a uno con las
  cabeceras de cada salto (Server, X-ServerIndex, Via, cookies), certificado
  TLS (emisor y caducidad), DNS completo (A/AAAA/CNAME/NS/TXT), rDNS y RDAP
  de cada IP contactada (red, dueño, contacto abuse — incluida la IP real
  tras un CDN vía `remote_ip`), RDAP del dominio (registrar, alta,
  caducidad, aviso si el dominio tiene menos de 90 días), título y marcas
  bancarias/teleco de la página final, y opcionalmente ping y traceroute
  (`--todo`). Resumen final con la cadena y las IPs; avisa cuando la última
  IP es de Cloudflare (hosting original oculto tras el proxy). Sin binario
  `whois` ni APIs con cuenta: RDAP JSON vía `rdap.org`.
- **Privacidad (`--privado`)**: `directo` (por defecto), `doh` (DNS cifrado
  por DNS-over-HTTPS, Cloudflare con Quad9 de reserva: el ISP no ve las
  consultas) y `tor` (HTTP y RDAP por el SOCKS5 de Tor 127.0.0.1:9050: el
  destino no ve tu IP; ping y traza se desactivan porque ICMP/UDP no pasan
  por Tor; exige Tor escuchando o error honesto).
- 4 tests (`OsintUrlTests`): dry-run sin red, uso incorrecto, cadena de
  redirecciones contra servidor HTTP local (X-ServerIndex incluido) y
  navegación del menú.

## [1.27.1] - 2026-12-03
### Arreglado
- **La reanudación de fuerza bruta GPU con `--juego 8` no arrancaba**:
  `_juego_a_cs` imprimía el juego con `printf '…%&…'` sin `'%s'`; bash
  tomaba `%&` como especificador de formato, truncaba el juego y la CLI
  respondía «falta --juego» al reejecutar el comando impreso tras el Ctrl-C.
- **`--modo brute-gpu|brute-both --juego N --longitud M` caía al menú
  interactivo**: la CLI validaba juego/longitud pero no se los pasaba a
  `probar_clave_gpu`/`probar_clave_hibrida`, que volvían a preguntar (con
  stdin cerrado, la búsqueda no llegaba a empezar).
- **Hint de reanudación inútil al agotar el tope en GPU**: `--max` cota el
  índice global en los lanzadores GPU (en CPU cuenta los intentos de la
  tanda), así que repetir el `AUDITOR_CERT_MAX` del hint tras agotarlo daba
  «Rango vacio». El hint imprime ahora `AUDITOR_CERT_MAX=0` cuando la cota
  quedó agotada (si la búsqueda se interrumpió antes del tope, se conserva).

## [1.27.0] - 2026-12-03
### Añadido
- **Diccionario por GPU (PKCS#12)**: el kernel HIP acepta `--wl FICHERO|-`
  (línea a línea, `--desde` salta las ya probadas, `--max` cota el índice
  global; la línea es el índice, comparable con la ruta CPU; palabras de más
  de 24 caracteres se omiten con aviso honesto al agotar). En el menú de
  diccionario de certificados, con terminal y GPU disponibles se pregunta
  «Motor: 1) CPU 2) GPU»; por CLI, `--modo dictionary --motor gpu` (funciona
  igual con `--wl all`). El comando de reanudación lleva `--motor gpu`.
- **Auditorías offline (ficheros, hashes y wifi): elección de motor y punto
  de reanudación**. Sin `--motor` explícito y en terminal se pregunta
  «1) GPU (hashcat) 2) CPU (john) 3) auto» (en wifi 22000/16800 no se ofrece
  john: no sabe leer el hash). Al interrumpir con Ctrl-C se imprime el
  comando exacto para continuar: `… --desde-trabajo <trabajo>` omite del plan
  los trabajos anteriores al nombrado (el nombrado se repite entero).
### Arreglado
- **Ctrl-C ya no se traga el comando de reanudación**: bash mataba el script
  al recibir SIGINT mientras el trabajo estaba en primer plano, antes de que
  el auditor imprimiera la pista. Con el trap global `INT=1` el script
  sobrevive y la pista sale en diccionario, fuerza bruta, DNI e híbrido
  (este último además restauraba el trap por defecto al terminar).
- `probar_clave_dni_cpu` usaba `gen_dni | bucle_cert`: el punto guardado por
  `CERT_RESUME_FILE` se escribía en el subshell de la tubería y se perdía.
  Ahora es sustitución de procesos. `gen_dni` además sale en silencio al
  Ctrl-C (sin traceback de `KeyboardInterrupt`).

## [1.26.0] - 2026-12-03
### Añadido
- **Utilidades DNI** (menú *Otros* → 9): submenú con **1) Comprobación de
  DNI** — valida la letra oficial (tabla `TRWAGMYFPDXBNJZSQVHLCKE` sobre
  `n % 23`) en los cuatro formatos `12345678Z`, `12345678-Z`, `12345678z` y
  `12345678-z`, distinguiendo letra incorrecta (rc 1) de formato no
  reconocido (rc 2) — y **2) Generación aleatoria de DNI** (número 0..99 999
  999 con `secrets`, ocho dígitos con ceros a la izquierda + letra oficial).
  CLI equivalente: `--tipo dni-utils --modo comprobar --dni X` /
  `--modo aleatorio [--cantidad N]` (alias corto `--modo dni`: con `--dni`
  comprueba, sin él genera uno). 5 tests nuevos en `test_extras.py`.

## [1.25.0] - 2026-12-03
### Añadido
- **Espacio DNI (opción 6 del menú de certificados)**: recorre los 10⁸ DNIs
  (`00000000`–`99999999`, letra oficial = tabla `TRWAGMYFPDXBNJZSQVHLCKE` sobre
  `n % 23`) en cuatro formatos — `00000000T`, `00000000t`, `00000000-T`,
  `00000000-t` — con motor CPU (`gen_dni` + `cert_bucle`), GPU (kernel HIP con
  `--dni`) o mixto particionado. El orden de candidatos es idéntico en los tres
  motores y al del diccionario `wordlists/dni_mayusculas.txt` (10⁸ líneas en
  orden alfabético), así que índices y tiempos son comparables.
- **CLI no interactiva del bloque de certificados**: `--tipo cert-crack --modo
  dictionary|brute-cpu|brute-gpu|brute-both` con `--ruta`, `--wl ruta|all`,
  `--dni-formato mayus|min|guion-mayus|guion-min` o `--juego/--longitud`,
  `--ultima-palabra` y `--dry-run`. `--modo NOMBRE` solo reemplaza al modo
  extra si el nombre es un modo conocido (antes `--modo dictionary` se comía
  el `--tipo cert-crack`).
- **Reanudación desde punto guardado**: al interrumpir (Ctrl-C) o agotar el
  tope `AUDITOR_CERT_MAX` sin resultado, el auditor imprime el comando exacto
  para continuar con `--ultima-palabra '<último candidato probado>'`; funciona
  en diccionario (también con `--wl all`: localiza la lista en curso y salta
  las previas), fuerza bruta por juego/longitud y espacio DNI. El híbrido
  imprime una pista por motor (GPU→`brute-gpu`, CPU→`brute-cpu`).
- **Cronómetro en el progreso**: `N candidatos probados durante HH:MM:SS…` y
  intervalo de refresco reducido en la ruta CPU (primer tick a los 256
  candidatos, adaptativo después).
- `run_dni_bench.sh`: comparativa secuencial de los cuatro motores sobre el
  mismo espacio DNI, con resumen y log `bench_dni_<fecha>.log`. Medido en el
  `MARTINEZ_GOMEZ…48619515E_v2.pfx` (hallazgo en el candidato 48 619 516):
  diccionario 331,0 s · CPU 323,4 s (150k c/s) · GPU 53,6 s (907k c/s) ·
  mixta 101,7 s — en esta APU la mixta vuelve a perder contra la GPU sola
  (con la CPU al 100 % el reloj de la GPU cae a ~480k c/s; ver v1.21.0).
### Arreglado
- `probar_clave_hibrida` en modo DNI: `local cs longitud` sin inicializar con
  `set -u` vaciaba el cálculo del reparto (`--desde ''`).
- El generador `gen_dni` imprimía un `BrokenPipeError` al morir el consumidor
  tras un hallazgo temprano (ahora sale en silencio).

## [1.24.0] - 2026-12-03
### Añadido
- **Espacios de búsqueda de hasta 192 bits en la ruta GPU**: el índice
  global de candidatos pasa de 64 a 192 bits (`u192`), así que la opción 4
  ya no rechaza «desborda 64 bits» al juego 8 con longitud 24 (94²⁴ ≈
  1.7·10⁴⁷ candidatos, y el peor caso del kit cabe de sobra). `--max` y
  `--desde` aceptan decimales gigantes; el kernel mantiene la ruta rápida
  de 64 bits para las longitudes realistas (el coste u192 solo se paga en
  índices >2⁶⁴, y la decodificación es por limbs u32 sin depender de
  `__udivti3` en device). El orden de candidatos y los índices globales
  siguen coincidiendo con el driver CPU (verificado cruzado: GPU y
  `cert_bucle --desde` reportan el mismo índice gigante).
### Arreglado
- **El modo híbrido colgaba para siempre con espacios >2⁶⁴**: al partir,
  el rango CPU era inagotable y, cuando la GPU hallaba, `kill` mataba
  `cert_bucle` pero dejaba al generador bloqueado escribiendo en la tubería
  llena — el `wait` final no volvía nunca. Con espacios pequeños el bug no
  se veía porque el CPU se acababa solo. Ahora los dos motores se lanzan
  con `set -m` (grupo de procesos propio) y se mata el grupo entero
  (generador, cert_bucle y workers: adiós también a los órfanos que se
  comían la máquina tras un timeout).
- El reparto del híbrido ya no topa la parte GPU en 2⁶³ (el binario
  aguanta 192 bits) y el aviso de partición imprime índices gigantes
  correctos (bash calculaba `$((x+1))` con aritmética de 64 bits).

## [1.23.3] - 2026-12-02
### Cambiado
- El aviso «espacio de busqueda desborda 64 bits» del motor GPU dice ahora
  la **longitud máxima admisible para el juego elegido** (la GPU numera
  candidatos en 64 bits: dígitos 19, minúsculas o mayúsculas 13,
  minúsculas+dígitos 12, mayúsculas+minúsculas 11, +dígitos 10, +símbolos 9).
  Solo afecta a la opción 4 sin tope (`AUDITOR_CERT_MAX=0`); el modo
  híbrido y los topes explícitos pasan `--max` y la saturación de 64 bits
  les es inofensiva.

## [1.23.2] - 2026-12-02
### Arreglado
- **El motor GPU bajo `sudo` usaba un binario rancio**: con `sudo`, `$HOME`
  vale `/root`, así que la caché de compilación era `/root/.cache/...` y un
  binario compilado allí antes de un fix seguía ganando para siempre (el
  usuario veía «no compatible con la ruta GPU» con ficheros ya corregidos).
  `bin_gpu()` ahora: (1) bajo sudo compila y busca en la caché del USUARIO
  real (`SUDO_USER`), no en la de root; (2) si la fuente `.hip` es más
  reciente que el binario, lo recompila en vez de aceptarlo; (3) tras
  compilar como root, hace `chown` al usuario para que pueda recompilar sin
  sudo. (Mismo familia de problemas que «nunca arrancar servicios como
  root».)

## [1.23.1] - 2026-12-02
### Arreglado
- **Wordlists con bytes que no son UTF-8 válido** (p. ej. «ñ» en Latin-1 de
  listas antiguas) reventaban el driver con `UnicodeEncodeError: surrogates
  not allowed` y se llevaba por delante toda la charca de procesos. El
  candidato llegaba como sustituto (`\udcf1`) y se re-codificaba en UTF-8
  estricto. Ahora stdin/stdout del driver usan `surrogateescape` (lea lo que
  lea el locale) y las tres rutas de verificación (ctypes, cryptography y
  subprocesos openssl/keytool) devuelven los bytes originales a libcrypto:
  una contraseña con Latin-1 se prueba con sus bytes Latin-1, que es como la
  exportó el certificado.

## [1.23.0] - 2026-12-02
### Añadido
- **Soporte BER de longitud indefinida en el motor GPU** (`--comprobar`
  también): los exportadores por streaming (NSS/Firefox, openssl antiguos —
  p. ej. los .p12 de la FNMT) escriben SEQUENCE/[0]/OCTET STRING construidos
  con longitud `0x80`, EOC `00 00` y el contenido troceado en hijos `0x04`
  (tag 0x24). El parser del kernel ahora los reconoce: escanea hasta el EOC
  de cada nivel y reconstruye los octetos de contenido en un buffer contiguo
  (una copia por ejecución, no por candidato). Estos ficheros daban
  falsamente «no compatible con la ruta GPU» y se iban a CPU.
- **Criba previa en la opción híbrida (CPU+GPU)**: antes de partir el espacio
  se comprueba la compatibilidad del fichero con la GPU (`--comprobar`); si
  no lo es (PBMAC1, sin MAC, digest exótico), la CPU recorre el espacio
  COMPLETO en vez de solo su 16 %. Antes el rango GPU moría con código 2 y
  el «no hallada» se reportaba como si se hubiera probado todo, habiendo
  quedado el 84 % sin tocar.
### Cambiado
- El aviso «resultado parcial» del híbrido solo aparece cuando de verdad
  quedó un rango sin probar.

## [1.22.0] - 2026-12-02
### Añadido
- **«Usar todos los diccionarios» al elegir wordlist**: tras `listar`, el
  listado de `wordlists/` termina con una opción extra que concatena TODAS
  las listas del kit (centinela `@todos`; también se puede responder
  directamente `todos` sin pasar por el listado). El método diccionario de
  certificados la consume vía sustitución de procesos (si se halla pronto, el
  `cat` muere por SIGPIPE sin contaminar el código de salida con pipefail), y
  el motor offline la acepta en CLI: `--wl @todos` (solo o mezclado con rutas
  propias) expande a un trabajo por lista, igual que `--wl A,B`.
### Corregido
- La última opción del `listar` de wordlists (N+1) pasaba por válida y
  devolvía el directorio en vez de errorar; ahora es «Usar todos».
### Cambiado
- La nota honesta de v1.21.0 se refresca con las cifras medidas en
  concurrente (CPU sola 814 s, híbrida 236 s sobre 100 M; los relojes de la
  GPU caen de ~2200 a ~1200 MHz con la CPU al 100 %).

## [1.21.0] - 2026-12-02
### Añadido
- **Fuerza bruta CPU+GPU particionada (opción 5 del submenú certificados,
  sólo PKCS#12)**: GPU y CPU recorren rangos disjuntos del MISMO espacio de
  candidatos (ambos enumeran en el mismo orden, índices globales comparables
  con las opciones 3 y 4). El binario GPU acepta `--desde I` y satura el
  conteo en vez de errorar cuando `--max` acota antes del desbordamiento; el
  driver CPU acepta `--desde I` como desplazamiento de índice; el coordinador
  bash lanza ambos, el primero que halla mata al otro y el `--par` de CPU
  baja a nproc-1 para no canibalizar el hilo que alimenta la GPU. El ratio
  de partición 84/16 sale de los rendimientos medidos por separado.
### Cambiado
- `probar_clave_gpu` pasa a compartir la resolución del binario con la nueva
  ruta híbrida (`bin_gpu`).
### Nota honesta
- En esta máquina (APU Ryzen AI Max+ 395, GPU y CPU comparten memoria LPDDR5x
  y presupuesto eléctrico/térmico) la ejecución concurrente NO suma: medido
  sobre 100 M de candidatos sin contraseña, GPU sola 138 s (724k c/s a
  2174-2396 MHz), CPU sola 814 s (123k c/s), híbrida 236 s (423k c/s) — con
  la CPU al 100 % los relojes de la GPU caen a ~1180-1274 MHz. La opción 5
  rinde en máquinas con GPU discreta; en esta APU la opción 4 sigue siendo la
  más rápida.

## [1.20.0] - 2026-12-02
### Añadido
- **Fuerza bruta PKCS#12 por GPU (opción 4 del submenú certificados)** con un
  kernel HIP propio (`gpu/pkcs12_bf.hip`): hashcat y john no tienen modo
  PKCS#12, así que se implementa desde cero la verificación MAC-only (KDF
  RFC 7292 B.2 + HMAC, SHA-1 y SHA-256) en device code. Enumera candidatos en
  el mismo orden que la ruta CPU (el número de candidato reportado coincide),
  cubre legacy RC2/RC4 sin provider legacy y deriva PBMAC1 y digests exóticos
  a CPU con código 2 (nunca falso negativo). El binario se compila solo la
  primera vez en `~/.cache/kit-auditoria-claves/pkcs12_bf` (o `AUDITOR_GPU_CRACK`
  para forzar ruta). Medido ~760 000 c/s en Radeon 8060S (gfx1151) frente a
  ~146 000 de la ruta CPU: el truco es no tocar memoria local por hilo — el
  estado del hash tras `D||S'` se precalcula en el host y todo lo demás son
  palabras de 32 bits en registros (scratch 368→80 B/lane, SGPR spill 1010→0).
### Cambiado
- Los prompts de juego de caracteres y longitud de fuerza bruta se comparten
  entre las rutas CPU y GPU (`preguntar_juego_bruta`).

## [1.19.0] - 2026-12-02
### Añadido
- **`AUDITOR_CERT_MAX=0` significa ahora sin límite** (antes cortaba en el
  primer candidato). Afecta al driver (`--max 0`) y al generador de fuerza
  bruta. El tope se lee al arrancar el script — no es modificable en caliente
  — y un valor no numérico avisa y cae al defecto 100000 en vez de reventar.

## [1.18.0] - 2026-12-02
### Añadido
- **Verificación MAC-only de PKCS#12 vía ctypes a libcrypto** en
  `cert_bucle.py`, el atajo de [crackpkcs12](https://github.com/crackpkcs12/crackpkcs12)
  (`PKCS12_verify_mac`) integrado en el driver sin acoplar el binario GPL:
  no descifra ni parsea el fichero por candidato y funciona con legacy
  RC2/RC4 sin provider legacy. Los ficheros PBMAC1 (OID 1.2.840.113549.1.5.14
  en el DER) quedan excluidos del atajo y los sigue cubriendo
  `python-cryptography`. Medido ~146 000 c/s en régimen estable (crackpkcs12
  0.2.11 compilado en esta máquina: ~110 000; v1.17 cryptography completo:
  ~90 000; openssl en serie: ~400).
### Cambiado
- Los legacy RC2/RC4 ya no esperan a openssl `-legacy` candidato a candidato:
  se verifican al instante por MAC-only (test `test_legacy_rc2_hallada_por_mac_only`).

## [1.17.0] - 2026-12-02
### Añadido
- **Verificación nativa in-process de PKCS#12** en `cert_bucle.py` usando
  `python-cryptography` (backend OpenSSL), inspirada en el enfoque de
  [p12tool](https://github.com/Ridter/p12tool) pero sin sus limitaciones:
  su motor `golang.org/x/crypto/pkcs12` sólo soporta PBE-SHA1 legacy
  (3DES/RC2-40) y MAC SHA-1, y falla con los exports modernos de openssl 3
  (PBES2/AES/SHA-256) o PBMAC1. Una sonda inicial con openssl clasifica el
  fichero (sin MAC → no verificable; formato malo → error) y la ruta nativa
  se desactiva si el DER contiene OIDs RC2/RC4 (provider legacy), que siguen
  por openssl con `-legacy`.
### Cambiado
- Los candidatos viajan en **lotes de 256** por tarea del charco (antes una
  tarea por candidato): elimina el cuello de IPC. Medido en Ryzen AI Max+
  395: ~90 000 c/s en PKCS#12 nativo (antes ~6 300 con el motor openssl
  paralelo y ~400 en serie). El progreso se imprime cada ≥10 000 probados.

## [1.16.0] - 2026-12-02
### Añadido
- **Motor paralelo para diccionario y fuerza bruta de certificados**
  (`cert_bucle.py`): charco de procesos que lanza openssl/ssh-keygen/keytool
  en paralelo (`AUDITOR_CERT_PAR`, por defecto `nproc`; ~6 300 c/s medidos
  frente a ~400 en serie). La contraseña se comunica por stdout y los
  mensajes por stderr; el número de candidato reportado es el orden de
  generación (determinista pese al paralelismo). GPU descartada con criterio:
  hashcat 7 carece de modos PKCS#12/JKS/OpenSSH/PKCS#7 y john (build OMP) no
  los cubre por OpenCL — se documenta en el README. Un `.p12` sin MAC
  (`-nomac`) se declara no verificable (código 2).

## [1.15.0] - 2026-12-02
### Cambiado
- **Fuerza bruta de certificados**: ocho juegos de caracteres (dígitos,
  minúsculas, mayúsculas y todas las mezclas alfanuméricas, con y sin
  símbolos) y longitud máxima hasta 24 (el espacio de búsqueda se muestra en
  notación científica cuando supera 10^9; sigue acotado por
  `AUDITOR_CERT_MAX`).

## [1.14.0] - 2026-12-02
### Añadido
- **Apartado 8 del menú de ficheros → submenú de certificados y claves
  cifradas**: siete formatos (PKCS#12 `.p12`/`.pfx`, X.509 PEM y DER `.cer`,
  PKCS#7/CMS `.p7b`/`.p7c`/`.p7m`, clave privada PEM cifrada PKCS#8 o
  tradicional, clave OpenSSH y Java KeyStore `.jks`), cada uno con tres
  métodos: contraseña manual, diccionario/wordlist (ruta o `listar` sobre
  `wordlists/`) y fuerza bruta acotada (juego de caracteres × longitud 1-8).
  El formato se reconoce por contenido (cabeceras + sondas OpenSSL) y
  redirige si la extensión miente (`.cer` que es `.p12`). Veredictos honestos
  donde no hay contraseña (X.509, `.p7b` de sólo certificados, claves sin
  cifrar). Tope duro `AUDITOR_CERT_MAX` (100 000 por defecto); candidatos
  enmascarados durante la prueba. Tests: `test_certificados.py` (fixtures
  reales de openssl/ssh-keygen/keytool).

## [1.13.0] - 2026-11-19
### Añadido
- `java-audit` (`--modo jvm`): auditoría local no destructiva de Java4Shell
  CVE-2026-114938: inventario JVM, comparación de versiones corregidas,
  arquitectura y flags AVX-512, `UseBASE64Intrinsics`, JVM activas y revisión
  estática opcional de usos de Base64/configuración de proyecto. No envía
  payload de explotación que pueda causar DoS/RCE; documenta las limitaciones
  del veredicto y reinicio necesario tras parchear.

## [1.6.0] - 2026-10-22
### Añadido
- **Navegador de capturas**: en cualquier prompt de ruta de la auditoría
  WiFi y de ficheros, responder «navegar» lista las capturas
  (.cap/.pcap/.pcapng/.ivs/.hccapx/.22000/.wpacc) de un directorio
  (por defecto ~/capturas_wifi, más recientes primero) y deja elegir por
  número. También en la ruta del hash de «Analizar captura o hash».
- **Apartado PHP propio dentro de Auditoría Web** (`menu_php`, OP 40-41,
  `--modo php`/`php-audit`/`php-checklist`, módulo `extras_php.py`):
  - Huella de versión por cabeceras (X-Powered-By/Server/PHPSESSID).
  - Veredicto CVE-2026-109618 (limpieza con datos a medio inicializar
    tras OOM) y CVE-2026-109619 (estado rancio de la petición anterior
    tras liberar su memoria): RCE sin autenticar + fuga de memoria,
    CVSS 9.2, PHP 5.4–8.5.11; fix 8.5.12/8.4.27/8.3.36/8.2.35; ≤8.1 EOL
    sin fix (cloud.google.com 2026-10-21, GHSA-w8hw-w9fx-j79w,
    GHSA-6wmf-4rv5-p3rp).
  - Detección de phpinfo() expuesto (6 rutas típicas) y de LFI vía
    wrapper php://filter/convert.base64-encode en parámetros comunes.
  - Checklist clásico de 14 vectores: top-10 de bugbase (SQLi, XSS, RFI,
    LFI, traversal, command injection, deserialización, CSRF/sesión/IDOR,
    SSRF), type juggling y RCE por env/.htaccess/XAMPP CVE-2024-4577 de
    hacktricks, funciones de explotación del gist clásico
    (exec/system/passthru/eval/assert/preg_replace /e/callbacks) y
    divulgación (phpinfo, get_defined_vars).
### Verificado
- 79/79 pruebas. Auditoría real contra servidor PHP 8.4.27 local:
  detección de versión, veredicto «parcheado», phpinfo expuesto y LFI
  real en el parámetro «file» detectados correctamente.

## [1.7.0] - 2026-10-22
### Añadido
- **Reinicio de la interfaz WiFi** desde WiFi · Tarjeta de red (OP 42,
  `--modo reset` / `wifi-reset`): `ip link` down/up + resurrección de
  NetworkManager si `airmon-ng check kill` lo tumbó + reconexión NM. Con
  `--con-driver` hace además rebind completo del driver PCI (unbind/bind),
  el «apagar y encender» para la mt7925 colgada que no responde a un
  simple down/up; avisa si el rebind no devuelve la interfaz en 15 s.
  Rechaza interfaces en modo monitor (dirige a `wifi-monitor --accion
  desactivar`) y por defecto elige la de la ruta por defecto.
### Verificado
- 80/80 pruebas. Reset real sobre wlp195s0: link up, NM 100 (connected) e
  internet 200 tras el ciclo.

## [1.8.0] - 2026-10-22
### Añadido
- **Auditoría PHP con pruebas reales** (`extras_php.py`): la versión
  oculta ya no manda al checklist; siempre se ejecutan sondas activas —
  descargas indiscretas (`index.php~/.bak/.old`, `composer.json`, `.env`,
  `phpunit.xml`, exigiendo contenido característico para no tragar
  páginas de error), phpinfo(), LFI `php://filter`, **sonda de fuga entre
  peticiones** (CVE-2026-109619: petición marcada + 20 en la misma
  conexión; la marca reapareciendo = estado rancio) y **sonda OOM**
  (CVE-2026-109618: POST de 16 MB + GET inmediato en la misma conexión;
  5xx = sospecha; 413 = límite del servidor web, inconcluyente; se
  omite con `--sin-oom`). El checklist queda como referencia al final.
- **Evil twin capturamanos busca clientes de verdad**: antes del deauth
  hay 12 s de airodump en el canal; lista los asociados al BSSID y hace
  deauth DIRIGIDO por cliente (`-c`), con aviso explícito si no hay
  nadie conectado (el broadcast solo era un último recurso).
- **`wifi-mac`** (`--modo mac`, Tarjeta de red → 5): cambia/randomiza la
  MAC (`--mac AA:..|random`, localmente administrada) o la restaura
  (`--restaurar`, vía `ethtool -P` o el `permaddr` de `ip link` si
  ethtool no está). NM suelto + down/up + reconexión.
- **Escaneo vivo por emanación** (`--modo vivo`, Escaneo → 3):
  `watch -n 5 --color -d 'nmcli --colors yes -f IN-USE,NAME,SSID,…
  device wifi list --rescan yes'`; aviso y caída al escaneo clásico si
  faltan `watch`/`nmcli`, hay monitor activo o no hay terminal.
- **Prompt de interfaz con opción `activar`**: donde se pide una interfaz
  en modo monitor, responder `activar` la pone ahora (wifi-monitor
  --forzar) y devuelve la monitora resultante.
- **Prompts numerados**: la acción es `1) plan / 2) prueba` (las palabras
  siguen valiendo) y las interfaces se listan numeradas (se responde el
  número; el nombre también vale).
### Corregido
- `preguntar_accion` toleraba mal el EOF: `preguntar` imprime el defecto
  y devuelve 141; abortaba el subshell del menú y el modo moría sin
  imprimir el plan.
- `wifi-krack` explica por fin el objetivo: KRACK ataca al SUPPLICANT
  del cliente que se conecta; mirarse a sí mismo solo dice si TU
  portátil está parcheado (lo está). La prueba activa exige emitir un AP
  propio y que se conecte el dispositivo objetivo.
### Verificado
- 82/82 pruebas. Sondas PHP contra servidor real 8.4.27: composer.json,
  phpinfo y LFI detectados; fuga y OOM honestamente inconcluyentes/limpias.
  MAC: random → internet 200 → restaurada (permaddr) → NM 100 connected.

## [1.9.0] - 2026-10-22
### Añadido
- **`php-cve` (`--modo cve`)**: la primitiva real de CVE-2026-109618/
  109619 con el script de investigación Masriyan/php2shell vendorizado
  en `third_party/php2shell/` (MIT): huella de CMS/PHP, exposición de la
  config de `session.upload_progress` y sonda de envenenado del fichero
  de sesión; `--activo` = modo active del vendor (evasión de filtros +
  carrera, sin ejecutar código), `--sink-scan` busca sumideros
  include()/LFI. Verificado contra servidor PHP 8.4 real (veredicto
  PRIMITIVE NOT OBSERVED en `php -S`, honesto).
- **`php-static` (`--modo estatico`)**: análisis estático de fuentes PHP
  propias — 16 reglas con severidad ALTA/MEDIA/BAJA (RCE con entrada de
  red, backticks, LFI, deserialización, callbacks, XSS, SQLi por
  interpolación, variable variables, extract, comparación floja, mysql_*,
  display_errors), salida `fichero:línea`, salta vendor/node_modules y
  minificados. Catálogo propio inspirado en Vulny-Code-Static-Analysis,
  SrLiath/vuln-scan (MIT) y Cobra (MIT).
- **`web-owasp` (`--modo owasp`)**: barrido OWASP de ~20 peticiones
  siguiendo las ideas del top-10 de frohrer.com: cabeceras
  (HSTS/X-Frame/CSP/X-Content-Type), flags de cookies, `.git/config`,
  `.env`, `composer.json`, robots.txt, listado de directorios, XSS
  reflejado con marcador `<q>`, SQLi por firma de error, open redirect,
  CRLF en cabeceras, método TRACE (XST) y regex de datos sensibles;
  XXE opcional con `--xml-url`. Cada hallazgo es pista, no sentencia.
- Menús: PHP → 3) php2shell CVE, 4) análisis estático; Web → 5) barrido
  OWASP rápido.
### Referencias estudiadas (no vendorizadas)
- 9bie/php2shell-bypass-aslr-exp (investigación ASLR-pure-HTTP, sin
  licencia), ikow/php2shell-poc (5 cadenas RCE + reglas Suricata/Sigma/
  ModSecurity, MIT), syrex1013/php2shell (PoC UAF, MIT), xiaohuolll/…
  (404). El exploit RCE sigue sin código público weaponizado.
### Verificado
- 83/83 pruebas. php-cve real contra `php -S` 8.4.27; php-static real
  (ALTA en include/unserialize, MEDIA en ==, BAJA en mysql_*);
  web-owasp real (clickjacking, composer.json y TRACE detectados).

## [1.9.1] - 2026-10-22
### Corregido
- `activar` en el prompt de interfaz en monitor: el mensaje del módulo
  («wlpXmon en modo monitor. Úsala tal cual…») se colaba por el `$( )`
  y acababa como valor de `--interfaz` (el bug `$'wlp195s0mon en modo
  monitor. Úsala…'`). La salida del wifi-monitor va ahora a stderr.
### Añadido
- MITM ARP (Otros → 5) lista las interfaces numeradas (todas, wifi
  marcadas, ruta por defecto señalada; por defecto la de la ruta) y
  aclara en pantalla que el MITM ARP va por la gestionada y NO necesita
  modo monitor.
- Todos los prompts de interfaz restantes son numerados: pmkid (con
  opción `activar`), evil twin/capturamanos (gestionada, con su defecto
  mapeado al número) y escaneo de objetivos.
### Verificado
- 83/83 pruebas. Flujo real `activar` → `--interfaz wlp195s0mon` limpio;
  MITM con vacío → wlp195s0 (la de la ruta).

## [1.9.2] - 2026-10-22
### Corregido
- `escanear` dentro de los prompts de SSID/BSSID/canal: la lista de
  objetivos se imprimia DENTRO del `$( )` que capturaba la respuesta,
  asi que los objetivos no se veian en pantalla y el `--ssid` acababa
  conteniendo todo el escaneo (`--ssid $'[i] escaneando...`). La salida
  del escaneo va ahora a stderr.
- `wlpX no tiene phy80211` en evil twin/capturamanos: si un escaneo con
  `escanear` habia dejado el monitor puesto, airmon-ng habia renombrado
  la gestionada a `wlpXmon` y la interfaz respondida antes ya no
  existia. `_restaurar_si_monitor` desactiva el monitor, espera a que
  vuelva la gestionada y reconecta NetworkManager antes de seguir.
### Verificado
- 83/83 pruebas. Real: escaneo desde el prompt -> `--ssid (oculta)`
  limpio y objetivos visibles; monitor activo -> evil-capture recupera
  `wlp195s0` solo y el internet vuelve (NM 100, HTTP 200).

## [1.10.0] - 2026-10-25
### Añadido
- `node2shell` (Web → 6, alias `node`/`brotli`): Node2Shell
  CVE-2026-111497, OOB write del decodificador Brotli de Node.js
  (<22.23.4/24.22.1/26.12.1). Dos fases etiquetadas en salida
  (`fase:`): **comprobación** (¿el endpoint decodifica
  Content-Encoding: br? plano vs brotli válido vs trivial) y **ataque**
  (5 mutaciones deterministas y con hash de un stream brotli real —
  truncados 10/50/90%, flip del último byte, inserción 0xff —
  entregadas en trozos de 1 byte para forzar el decodificador en
  streaming, el camino del bug). Taxonomía CRASH_CONFIRMED (con monitor
  de reinicio 5s×60s y clasificación RESTART_RAPIDO/LENTO) / APP_ERROR /
  INCONCLUSIVE; si el servicio ya estaba caído antes de la primera
  sonda, sale 3 «resultado no atribuible» en vez de forzar veredicto.
  El RCE no se afirma: sin PoC público de grooming de heap, un crash
  confirma primitiva de corrupción.
- Último paso «0) Comprobación / 1) Ataque» (`preguntar_fase_ataque`)
  en los modos de exploit del menú.
- `php-audit`: veredicto informativo CVE-2026-115560 (advisory
  php.net 2026-10-23: RCE solo con session.serialize_handler cambiado
  a 'php' vía ini_set() en runtime + upload_progress activo;
  mitigación session.upload_progress.enabled=0; fix en el próximo
  bugfix). `php-cve`: nota separando PRIMITIVA_UPLOAD_PROGRESS del
  veredicto de versión + referencia al exploit documentado
  mefulton/CVE-2026-109618-analysis (poc/wp.py: cmdexec real en PHP
  8.4.7+WordPress 7.1.3, exact-build; repo sin LICENSE, no vendorizado).
### Verificado
- 83/83 pruebas (nueva OP 48 en el barrido de menú). Node local
  v26.12.1 (parcheado) sirvió de banco: EXPUESTO_A_BROTLI en
  comprobación y APP_ERROR honesto en ataque. Reales:
  princetonintegralendocrinology.com → PHP 8.3.36 parcheado, primitiva
  upload_progress no observada (POST multipart bloqueado con 403),
  OWASP: sin HSTS, sin X-Frame-Options, TRACE 200 sin reflejo (XST no
  confirmado); gloriaynacho.vps.webdock.cloud:3000 → SERVICIO_CAIDO
  (exit 3, no atribuible) a la espera de que el titular lo arranque.

## [1.11.0] - 2026-10-26
### Añadido
- `litellm-check` (Web → 7, alias `litellm`): el compromiso de cadena de
  suministro de LiteLLM 1.107.0 (PyPI e imágenes oficiales, 2026-10-21;
  análisis de Microsoft Security Blog 2026-10-23). El wheel instalaba
  cook.pth («import cook»), cook.py (recolector PRIVCOLLECT) y
  sitecustomize.py (cargador remoto con lock /tmp/remote_code_loader.lock
  y puntero domain.txt→/codepy) en el lib del entorno, fuera del
  directorio de litellm: bastaba arrancar Python. Tres caminos, todos sin
  ejecutar el intérprete sospechoso: `--url` (huella del proxy:
  /health/liveliness + /version; versión 1.107.0 → RELEASE_COMPROMETIDA),
  `--ruta` (recorrido a fichero limpio de un venv/imagen con las marcas
  PRIVCOLLECT/remote_code_loader y dist-info) y `--sistema`
  (site-packages y marcas de /tmp de esta máquina:
  .pc_once_72129118c59f5636c0bb, remote_code_loader.lock).
### Verificado
- 83/83 pruebas (nueva OP 49). Banco positivo: venv simulado con los tres
  archivos → ARCHIVOS_INFECCADOS exit 0. Reales: esta máquina →
  SISTEMA_LIMPIO; https://40-all.com:8003 → NO_ES_LITELLM (404 estilo
  Werkzeug/Flask, /login — es la app Flask del proyecto, no un proxy
  LiteLLM); puerto muerto → INCONCLUYENTE exit 3.

## [1.12.1] - 2026-11-07
### Cambiado — sshole según la revisión Codex (gpt-6.1-sol)
- Modelo corregido: hace falta ADEMÁS una cuenta SHA-$5$/$6$ (aporte
  algoritmo y salt); "sin contraseña" = shadow EXACTO "*" (los "!" de
  cuentas bloqueadas no coinciden); PermitRootLogin prohibit-password
  protege root (no prometer root universal); ventana 257-1024
  INCLUSIVA (auth_password rechaza >1024 por strlen); Alpine <3.16
  puede ser vulnerable pero carece de backport.
- keyboard-interactive usa PAM: NO es vector — se exige el método
  exacto "password" (antes "keyboard" también colaba).
- Falsos positivos locales eliminados: EXPUESTO exige TODOS los
  requisitos booleanos verificados (PasswordAuthentication, UsePAM no,
  cuenta '*', cuenta SHA, rama afectada); requisito cerrado explícito
  → CERRADO salida 1; sin evidencia → INCONCLUYENTE salida 3.
- Sonda que no obtiene la lista de auth (conexión cortada) →
  INCONCLUYENTE 3, nunca negativo 1; el banner se lee con presupuesto
  total (10 s/4 KiB), saltando líneas preliminares RFC 4253.
- Explotación endurecida: ssh aislada de la config del usuario
  (-F /dev/null, sin ProxyCommand ni multiplexación), fallo de
  ejecutable/timeout sin traceback, --puerto validado, --explotar sin
  --host → 2, y nuevo veredicto LOGIN_ACEPTADO_NO_ATRIBUIDO (3):
  rc=0+'uid=' solo es BYPASS_CONFIRMADO (0) si el banner lleva marca
  Alpine. Añadido --longitud con fronteras {256,257,512,700,1024,1025}.
- Reales tras el cambio: los 6 ataques (admin/root en 40-all.com,
  gloriaynacho, adibenito/root en princeton) siguen
  BYPASS_NO_CONFIRMADO salida 3; banners Debian/9.2p1-Debian/sin
  sufijo → glibc, inmunes estructuralmente. 83/83 pruebas.

## [1.12.0] - 2026-11-06
### Añadido
- `sshole` (Otros → 6, alias `sshole`/`asshole`): *sshole
  CVE-2026-123158 (CVSS 8.1), bypass de contraseña en sshd sobre musl
  (Cycode/Orca, 2026-11-05). Raíz: musl hace que crypt() devuelva "*" al
  fallar y sus SHA-crypt rechazan contraseñas de más de 256 bytes; las
  cuentas sin contraseña guardan "*" en shadow; sshd sin PAM (default de
  openssh-server en Alpine) compara "*"=="*" y deja pasar una contraseña
  de 257-1024 bytes. Tres caminos: `--sistema` (musl vs glibc, rama
  Alpine contra la tabla de fixes por rama 3.16→edge, sshd -T, cuentas
  '*' de shadow), `--host` (banner + métodos de auth ofrecidos,
  heurístico) y `--host --explotar` (login acotado a 2 intentos con
  contraseña de 512 y 700 bytes ejecutando `id; hostname`; el
  'Accepted password' resultante ES el IOC de compromiso). glibc, PAM y
  Dropbear: NO_AFECTADO. Mitigación: apk upgrade + `rc-service sshd
  restart` (el paquete nuevo no sustituye al demonio en ejecución) o
  PasswordAuthentication no.
### Verificado
- 83/83 pruebas (nueva OP 50). Reales: esta máquina (Debian/glibc) →
  NO_AFECTADO; sshd local → CANDIDATO heurístico y BYPASS_NO_CONFIRMADO
  al explotar (negativo honesto en glibc); banner SSH-2.0-OpenSSH_10.0p2
  parseado.

## [Unreleased]

## [1.5.0] — 2026-10-21

### Añadido
- `wifi-evil-capture` (alias `--modo evil-capture`, menú Otros→4): evil twin
  capturamanos — escucha los clientes del AP, clona ESSID y BSSID exactos con
  WPA2-PSK dummy (hostapd `macaddr=`/`bssid=`), desautentica con aireplay
  desde un VIF monitor creado en el mismo phy y captura los handshakes de
  reintento convirtiéndolos a 22000. Requiere AP+monitor simultáneos; si el
  chip no los soporta, error honesto.
- Encadenamiento captura→crack en el menú: pmkid, wpa3 y evil-capture
  imprimen `ARTEFACTO=<ruta>` y el despacho guiado ofrece crackear con el
  motor offline sin volver a navegar el menú.

## [1.4.0] — 2026-10-21

### Añadido
- Bloque «Otros ataques» en el menú WiFi (OP 31-38) con ocho familias nuevas:
  `wifi-wep` (IVs + aircrack -a 1), `wifi-wpa3` (captura SAE/EAPOL con
  hcxdumptool → 22000), `wifi-evil-twin` (clon abierto hostapd+dnsmasq con
  conteo de asociaciones), `wifi-enterprise` (detección AUTH=MGT + guía
  eaphammer), `wifi-krack` (versiones wpa_supplicant/hostapd vs KRACK),
  `wps-pins` (diccionario de PINes por defecto de fabricante con Reaver),
  `ble-recon` (bluetoothctl) y `sdr-check` (RTL2832U + rtl_test).
- `wordlists/wps_pins_fabricante.txt` (17 PINes de fábrica publicados).
- `extras_rf.py` para las familias no-WiFi; alias CLI `wep`, `wpa3`,
  `evil-twin`, `enterprise`, `krack`, `pins`, `ble`, `sdr`.
- Pruebas reales: BLE vio 5 dispositivos; enterprise sin MGT (SOHO);
  krack/hostapd 2.10 parcheados; sdr sin dongle.

## [1.3.0] — 2026-10-21

### Añadido
- `wpsplinter-probar` (alias `--modo probe`): provocación acotada del
  desbordamiento WPSplinter con fragmentos de continuación (1-5 golpes ×
  2-48 fragmentos) y clasificación de salud del AP tras cada golpe
  (HEALTHY/WPS_SILENT/SIN_BALIZAS). Riesgo real de DoS asumido por el
  operador; evidencias pcap+JSON.
- `firmware-yara` (alias `--modo firmware`): triage YARA de firmwares de
  router genérico por modelo y proveedor — extrae zip/7z/tar/gz/squashfs y
  aplica las reglas Broadcom WPS Monitor (tercera regla VULN_ del toolkit de
  Kaiser, vendorizada en third_party/broadcom-wps).
- Pixie Dust en `wifi-wps-pin` (`--pixie`): captura de nonces y crack
  offline del PIN con Reaver sin fuerza bruta; pregunta en el menú.
- Navegación y tabla de modos actualizadas; tests `test_escaneo_wpsplinter`
  ampliados (9).

## [1.2.0] — 2026-10-21

### Añadido
- Menú WiFi reorganizado en cuatro bloques (Tarjeta de red, Escaneo de
  objetivos, Ataque WPA, Ataque WPS) y navegación anidada: cada operación
  devuelve al submenú desde el que se lanzó, no al menú principal.
- Objetivo en memoria: `wifi-escanear` (alias `--modo escanear`) barre el
  entorno y deja elegido ESSID/BSSID/canal; los prompts de BSSID/SSID/canal
  reutilizan el objetivo con Enter y aceptan `escanear` para elegirlo en el
  momento. El objetivo persiste en `~/.local/state/kit-auditoria-claves/`.
- El modo monitor ya no se desactiva solo tras escaneos ni capturas
  (`--mantener-monitor` en run_captura_wifi.sh); sólo la opción del menú
  "Desactivar modo monitor" lo quita, y ahora también resucita
  NetworkManager y reconecta la interfaz base tras el `airmon-ng check kill`.
- Nuevo modo `wifi-wpsplinter` (alias `--modo wpsplinter`): huella activa del
  desbordamiento del monitor WPS de Broadcom (Quentin Kaiser, oct-2026)
  usando el fingerprinter oficial (third_party/broadcom-wps, MIT, scapy).
  Veredicto LIKELY_VULNERABLE/NOT/INCONCLUSIVE con evidencias pcap+JSON.
- El menú guiado (sin argumentos) ya no termina el script al acabar una
  auditoría: vuelve a mostrar el menú principal tras cada ronda (fichero o
  modo extra) y sólo sale de verdad cuando se elige "0) Salir" en el menú
  de grupos. Cada ronda corre en un subshell para que un fallo o una
  cancelación tampoco cierren la sesión. La invocación directa por CLI
  (`--tipo ...`) no cambia: sigue ejecutando una sola vez y terminando.
- Nuevo modo `wifi-monitor` (alias `--modo monitor`): activa o desactiva modo
  monitor en una interfaz WiFi propia (equivalente a `airmon-ng start/stop`
  usando `ip`/`iw`), con `--listar` para ver las interfaces WiFi detectadas,
  su modo actual y si alguna es la de la ruta por defecto. Se niega a poner
  en modo monitor la interfaz de la ruta por defecto salvo `--forzar`, para
  no cortar por accidente la propia conexión a internet o la sesión SSH.
  Disponible también en el menú guiado (grupo "Auditoría WiFi").
- `wifi-wps-scan` ahora usa `wash -j` para leer, cuando el AP lo anuncia, el
  fabricante y modelo del elemento de información WPS (`wps_manufacturer`,
  `wps_model_name`, `wps_model_number`); si no está disponible, estima el
  fabricante por el OUI de la MAC con la base local `ieee-data` (nuevo
  módulo `oui_lookup.py`, sin consultas externas). Si el fabricante
  coincide con la lista pública de marcas citadas en el aviso de
  WPSplinter, añade un aviso puramente informativo (sin comprobar ni
  explotar el fallo).

### Corregido
- El inventario WASM restringe cada lectura a su sección y rechaza enteros
  de más de 32 bits, UTF-8 inválido, secciones de inventario repetidas y
  contenido sobrante. La lectura del archivo también queda limitada a 8 MiB.
- `cred-scan` recorre los archivos de forma incremental y termina al alcanzar
  el límite; oculta completamente secretos de hasta cuatro caracteres y
  escapa controles de terminal en los hallazgos.
- El descargador rechaza nombres desconocidos antes de procesar una selección,
  enlaces y destinos no regulares; informa fallos al guardar y acota la espera
  de las descargas.
- Los cortes y límites de autenticación SSH devuelven estado inconcluyente
  (código 3), en lugar de éxito.
- Pruebas de regresión con módulos, listas y motores ficticios para estos casos.

## [1.1.0] — 2026-10-05

### Añadido
- Wordlists en español (Pwdb común, lang-spanish, Moby, RAE y usuarios/contraseñas
  de SecLists) en el manifiesto y en los niveles 1 y 3 del auditor.
- `ftp-brute`: intentos de contraseña FTP acotados con `ftplib` (hasta 200,
  un intento por candidato, se detiene ante 421 o error de conexión).
- `mitm-arp`: envenenamiento ARP acotado con bettercap (10–3600 s),
  autodetección de gateway, `--sin-gateway` y restauración garantizada de
  `ip_forward`.
- `run_mascara_larga.sh`: máscaras alfanuméricas largas (10–12) con pausa
  (`--parar`), reanudación automática por `.restore` y estado (`--estado`).
- `cred-scan` reconoce tokens `github_pat_`, `glpat-`, `npm_`, `dckr_pat_` y
  descarta marcadores de plantilla (`changeme`, `<token>`, …).
- `--version` en `auditor_generico.sh` y este changelog.
- Licencia Apache-2.0 (`LICENSE`) con `NOTICE` de atribuciones: RainbowCrack 1.2
  incluido en el repo (términos del autor en `rainbowcrack/disclaimer.txt`) y
  terceros externos documentados (SecLists MIT, john/aircrack-ng/reaver GPL,
  bettercap GPLv3, hashcat y bkcrack MIT).

### Cambiado
- Prioridad del motor GPU: hashcat HIP 7.1.2 en `~/.local/share` antes que el
  paquete apt (OpenCL/CPU); `-w 4` en ataques y calibración con la misma
  workload para que la estimación sea justa.
- `wash` en vivo deja de ser el método único: con chips que no entregan
  beacons en monitor (mt7925) se captura con `airodump-ng` y se analiza
  offline con `wash -f`.
- `aireplay-ng` se invoca con `--ignore-negative-one` (drivers que reportan
  canal -1).

### Corregido
- `.hccapx`: conversión con `hccap2john` (hashcat 7 eliminó el modo 2500).
- Contraseñas del pot de john que contienen `:` sin truncar (corte sólo en el
  primer dos puntos).
- Propiedad del directorio de salida al ejecutar bajo sudo.
- Regresiones de menús y aliases de `--modo` (números vs nombres).

## [1.0.0] — 2026-10-02

### Añadido
- `auditor_generico.sh` con niveles 1–5, calibración de velocidad,
  verificación externa y salida enmascarada por defecto.
- Captura WiFi dirigida (`run_captura_wifi.sh`), observación WPS y evidencia.
- Auditorías acotadas: WiFi (WPS PIN, PMKID, deauth, escaneo WPS), archivos
  (ZipCrypto, permisos PDF), web (login WordPress, HTTP Basic, SQLi booleana),
  SSH con sshpass, credenciales en ficheros e inventario WASM.
- Menú guiado con comando equivalente impreso antes de ejecutar.
