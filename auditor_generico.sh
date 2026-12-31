#!/usr/bin/env bash
set -uo pipefail
export LC_ALL=C

VERSION="1.53.0"
SCRIPT_DIR=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
WL_DIR="${AUDITOR_WORDLISTS:-$SCRIPT_DIR/wordlists}"

HC="${AUDITOR_HASHCAT:-}"
[ -x "$HC" ] || HC="$HOME/.local/share/hashcat-7.1.2/hashcat"
[ -x "$HC" ] || HC="/home/ignacia/.local/share/hashcat-7.1.2/hashcat"
[ -x "$HC" ] || HC="$HOME/.hermes/cache/scratch/hc712/hashcat-7.1.2/hashcat"
[ -x "$HC" ] || HC=$(command -v hashcat 2>/dev/null)
HC_DIR=$(dirname -- "$HC")
RULES="${AUDITOR_RULES:-$HC_DIR/rules}"
[ -d "$RULES" ] || RULES=/usr/share/hashcat/rules

JOHN="${AUDITOR_JOHN:-}"
[ -x "$JOHN" ] || JOHN=$(command -v john 2>/dev/null)
[ -x "$JOHN" ] || JOHN="$HOME/john-src/run/john"
[ -x "$JOHN" ] || JOHN="/home/ignacia/john-src/run/john"
JOHN_RUN=$(dirname -- "$JOHN")

RC_BIN="${AUDITOR_RAINBOW:-$SCRIPT_DIR/rainbowcrack/bin}"
[ -x "$RC_BIN/rcrack" ] || RC_BIN=$(dirname -- "$(command -v rcrack 2>/dev/null || printf 'x')")
RC_TAB="${RC_TABLAS:-${AUDITOR_RAINBOW_TABLES:-$SCRIPT_DIR/rainbowcrack/tables}}"
dir_base_defecto(){
  # bajo sudo, $HOME es la casa de root: los trabajos y sus password.txt
  # acabarían en /root, fuera de la vista del usuario que invoca
  local base="${AUDITORIA_DIR:-${AUDITOR_LOGS:-${HOME:-/}/auditoria_logs}}"
  if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ -z "${AUDITORIA_DIR:-}" ] && [ -z "${AUDITOR_LOGS:-}" ]; then
    local uh
    uh=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)
    [ -n "$uh" ] && base="$uh/auditoria_logs"
  fi
  printf '%s' "$base"
}
DIR_BASE="$(dir_base_defecto)"

[ -d /opt/rocm/lib ] && export LD_LIBRARY_PATH="/opt/rocm/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
if [ -n "${AUDITOR_PERL5LIB:-}" ]; then
  export PERL5LIB="$AUDITOR_PERL5LIB${PERL5LIB:+:$PERL5LIB}"
fi
for _pd in "$HOME/perl5/deb/usr/lib/x86_64-linux-gnu/perl5/5.40" \
           "/home/ignacia/perl5/deb/usr/lib/x86_64-linux-gnu/perl5/5.40"; do
  [ -d "$_pd" ] && { export PERL5LIB="$_pd${PERL5LIB:+:$PERL5LIB}"; break; }
done
unset _pd

buscar_wl(){
  local n=$1 c
  for c in "$WL_DIR/$n" "$HOME/Descargas/$n" "/home/ignacia/Descargas/$n" \
           "$HOME/.hermes/cache/scratch/$n" "/home/ignacia/.hermes/cache/scratch/$n"; do
    [ -f "$c" ] && { printf '%s' "$c"; return 0; }
  done
  if [ -f "$WL_DIR/manifest.tsv" ] \
     && awk -F'\t' -v n="$n" '$1==n{ok=1} END{exit ok?0:1}' "$WL_DIR/manifest.tsv"; then
    { local _i18n_text=; t _i18n_text bash.buscar_wl.wordlists_downloading_run 'wordlists sin descargar ({n}): ejecuta wordlists/descargar_wordlists.sh' n "$n"; PISTAS[wordlists]="$_i18n_text"; }
  fi
  return 1
}

john_tool(){
  local n=$1 c
  [ -x "$JOHN_RUN/$n" ] && { printf '%s' "$JOHN_RUN/$n"; return 0; }
  c=$(command -v "$n" 2>/dev/null)
  [ -x "$c" ] && { printf '%s' "$c"; return 0; }
  printf '%s' "$JOHN_RUN/$n"
}

TIPO_ARG=auto
NIVEL=1-3
MOTOR_ARG=auto
CPU_LIMIT=auto
CPU_PREFIX=()
CARGA=4
MODO_ARG=
TIEMPO_ARG=
SEGUNDOS_ARG=
MAXSEG_ARG=
FMTJ_ARG=
DRY=0
SI=0
AMPLIAR=0
GUARDAR_SECRETOS=0
MOSTRAR_SECRETOS=0
SIN_CAL=0
MAXMIN=0
WL_ARG=
EXT_CMD=
RUTA=
NIVEL_DE=1
NIVEL_HA=3
MOTOR=
MODO=
FMTJ=
FMT=
FASE=
INT=0
TASA_HC=10000
TASA_JOHN=10000
TASA_EXT=0
MEDIDA=0
declare -A TASA_CACHE=()
DESDE_TRABAJO=
FASE_INTERRUMPIDA=
JOBS=()
declare -A JOB_SKIP=()
declare -A PISTAS=()

trap 'INT=1' INT

# Si la sesión SSH muere con una interfaz en modo monitor (el monitor se
# come la interfaz que sostiene la propia sesión), no dejar el equipo
# inalcanzable: al recibir HUP, restaurar gestionada y pedir reconexión.
# Sólo dispara en muerte de sesión, NO en la salida normal del menú (el
# escaneo deja el monitor puesto a propósito). El runner diferido va en
# sesión propia (setsid) y no recibe este HUP.
MON_HUP_HECHO=0
sesion_condenada_file(){
  # centinela: el ciclo diferido se lanzó DENTRO de una sustitución de
  # comando (donde `exit` solo mata el subshell); el menú debe abortar en el
  # siguiente prompt en vez de seguir preguntando en una sesión condenada
  printf '%s/.sesion_condenada' "$(mon_diferido_dir)"
}

runner_dueno_del_monitor(){
  # ¿el monitor puesto es de un runner diferido vivo? (pidfile escrito por el
  # runner; se borra al restaurar). Si responde, el trap HUP del menú NO debe
  # desarmarlo: dos airmon-ng concurrentes dejan el equipo sin red ni dueño.
  local pf pid d
  d=$(mon_diferido_dir 2>/dev/null) || return 1
  while IFS= read -r pf; do
    [ -e "$pf" ] || continue
    pid=$(cat "$pf" 2>/dev/null)
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && return 0
  done < <(ls -- "$d"/*.pid 2>/dev/null)
  return 1
}

restaurar_por_hup(){
  [ "$MON_HUP_HECHO" -eq 1 ] && return
  MON_HUP_HECHO=1
  local mon
  mon=$(monitor_activo)
  [ -n "$mon" ] || return
  [ "$(id -u)" = 0 ] || return
  if runner_dueno_del_monitor; then
    { local _i18n_text_a=; t _i18n_text_a bash.restaurar_por_hup.warning_monitor_live 'aviso: el monitor es de un ciclo diferido vivo: ese ciclo lo restaura al terminar.'; printf '%s\n' "$_i18n_text_a"; } >&2
    return
  fi
  timeout 20 python3 "$SCRIPT_DIR/extras_wifi.py" wifi-monitor --interfaz "$mon" \
    --accion desactivar >/dev/null 2>&1
}
trap 'restaurar_por_hup; exit 129' HUP

info(){ printf '[i] %s\n' "$*"; }
ok(){ printf '[+] %s\n' "$*"; }
aviso(){ printf '[!] %s\n' "$*" >&2; }
err(){ printf '[-] %s\n' "$*" >&2; }

# ------------------------------------------------------------- i18n (v1.43.0)
# Catálogos i18n/{es,en}.json leídos por i18n.py. El español es el respaldo
# duro: cada t() lleva su literal ES y, si falta Python, el catálogo o la
# clave, la interfaz sigue en español. Precedencia de idioma:
# --idioma > AUDITOR_IDIOMA > preferencia guardada > es (nunca el locale del
# sistema: LC_ALL=C protege los parsers y un escritorio inglés no debe
# cambiar la suite de tests).
source "$SCRIPT_DIR/i18n.sh"
IDIOMA=es
IDIOMA_CLI=
IDIOMA_FORZAR=0
IDIOMA_EXPLICITO=0
IDIOMA_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/kit-auditoria-claves/idioma"

idioma_guardar(){
  local v=$1 dir=${IDIOMA_FILE%/*} tmp
  case "$v" in es|en) ;; *) return 1;; esac
  [ -n "$dir" ] && [ "${dir:0:1}" = / ] || return 1
  if [ ! -d "$dir" ] && ! mkdir -p -- "$dir"; then
    { local _i18n_text=; t _i18n_text bash.info.cannot_save_language 'no se puede guardar el idioma (sin permisos en {dir})' dir "$dir"; aviso "$_i18n_text"; }; return 1
  fi
  chmod 700 -- "$dir" 2>/dev/null
  if [ -L "$IDIOMA_FILE" ] || { [ -e "$IDIOMA_FILE" ] && [ ! -f "$IDIOMA_FILE" ]; }; then
    return 1
  fi
  tmp=$(mktemp -- "$dir/.idioma.XXXXXX") || return 1
  if ! printf '%s\n' "$v" > "$tmp"; then rm -f -- "$tmp"; return 1; fi
  chmod 600 -- "$tmp" 2>/dev/null
  if ! mv -f -- "$tmp" "$IDIOMA_FILE"; then rm -f -- "$tmp"; return 1; fi
  return 0
}

resolver_idioma(){
  local v= origen=
  if [ -n "$IDIOMA_CLI" ]; then v=$IDIOMA_CLI; origen=cli
  elif [ -n "${AUDITOR_IDIOMA:-}" ]; then v=$AUDITOR_IDIOMA; origen=entorno
  elif [ -f "$IDIOMA_FILE" ] && [ ! -L "$IDIOMA_FILE" ]; then
    v=$(head -n1 -- "$IDIOMA_FILE" 2>/dev/null) || v=; origen=fichero
  fi
  case "$v" in
    es|en) IDIOMA=$v;;
    '') IDIOMA=es;;
    *) if [ "$origen" = cli ]; then
         { local _i18n_text=; t _i18n_text ui.language.unknown_language_valid 'idioma desconocido: {v} (válido: es|en|preguntar)' v "$v"; err "$_i18n_text"; }; exit 2
       fi
       { local _i18n_text=; t _i18n_text ui.language.invalid_language_corrupt 'idioma inválido o preferencia corrupta ({v}): uso español' v "$v"; aviso "$_i18n_text"; }
       IDIOMA=es;;
  esac
  if [ -n "$IDIOMA_CLI" ] || [ -n "${AUDITOR_IDIOMA:-}" ]; then
    IDIOMA_EXPLICITO=1
  fi
  export AUDITOR_IDIOMA=$IDIOMA
}

# Selector autónomo: texto fijo bilingüe (existe ANTES de elegir idioma), no
# pasa por el búfer de menús. Cancelar/EOF = salir limpio sin ejecutar nada.
seleccionar_idioma(){
  local r=
  if [ "$UI" != consola ]; then
    case "$UI" in
      whiptail|dialog)
        r=$("$UI" --title "Idioma / Language" \
              --menu "Elige idioma / Choose language" 0 0 2 \
              1 Español 2 English 3>&1 1>&2 2>&3) \
          || exit 0;;
      zenity)
        r=$(zenity --title "Idioma / Language" \
              --text "Elige idioma / Choose language" --list \
              --column "Idioma" --hide-header "1) Español" "2) English") \
          || exit 0
        r=${r%%)*};;
      kdialog)
        r=$(kdialog --title "Idioma / Language" --menu \
              "Elige idioma / Choose language" 1 Español 2 English) \
          || exit 0;;
    esac
  else
    printf '=== Idioma / Language ===\n  1) Español\n  2) English\n' >&2
    printf 'Elige idioma / Choose language [1]: ' >&2
    IFS= read -r r || exit 0
  fi
  case "$r" in
    2|English|en) IDIOMA=en;;
    *) IDIOMA=es;;
  esac
  export AUDITOR_IDIOMA=$IDIOMA
  idioma_guardar "$IDIOMA" || true
  IDIOMA_EXPLICITO=1
}

alias_modo(){
  case "$1" in
    wps) printf 'wifi-wps-pin';;
    wps-scan) printf 'wifi-wps-scan';;
    monitor) printf 'wifi-monitor';;
    mac) printf 'wifi-mac';;
    vivo|escaneo-vivo) printf 'live-scan';;
    reset) printf 'wifi-reset';;
    conectar) printf 'wifi-conectar';;
    eventos|bitacora) printf 'eventos';;
    pmkid) printf 'wifi-pmkid';;
    validas) printf 'wifi-validas';;
    deauth) printf 'wifi-deauth';;
    multi) printf 'wifi-multi';;
    super|super-multiattack|supermultiattack) printf 'wifi-super';;
    mitm) printf 'mitm-arp';;
    wpsplinter) printf 'wifi-wpsplinter';;
    probe) printf 'wpsplinter-probar';;
    escanear) printf 'wifi-escanear';;
    firmware) printf 'firmware-yara';;
    wep) printf 'wifi-wep';;
    wpa3) printf 'wifi-wpa3';;
    evil-twin) printf 'wifi-evil-twin';;
    enterprise) printf 'wifi-enterprise';;
    krack) printf 'wifi-krack';;
    pins) printf 'wps-pins';;
    ble) printf 'ble-recon';;
    sdr) printf 'sdr-check';;
    evil-capture) printf 'wifi-evil-capture';;
    php) printf 'php-audit';;
    cve|php2shell) printf 'php-cve';;
    node|node2shell|brotli) printf 'node2shell';;
    litellm) printf 'litellm-check';;
    jvm|java) printf 'java-audit';;
    sshole|asshole) printf 'sshole';;
    estatico) printf 'php-static';;
    owasp) printf 'web-owasp';;
    ssh) printf 'ssh-brute';;
    dni) printf 'dni-utils';;
    osint-url|url-osint) printf 'osint';;
    osint-campana|campana-osint|campana-phishing|phishing-campana) printf 'osint-campana';;
    dirty-frag|page-cache-write) printf 'dirtyfrag';;
    counterattacks|counterattack|bomba-zip|zip-bomb|honeypot|contragolpes) printf 'contramedidas';;
    ftp) printf 'ftp-brute';;
    cred) printf 'cred-scan';;
    captura) printf 'captura-wifi';;
    *) printf '%s' "$1";;
  esac
}

es_modo_extra(){
  case "$(alias_modo "$1")" in
    web-login|web-sqli|web-basic|zip-conocido|pdf-permisos|wifi-wps-pin|wifi-pmkid|wifi-validas|wifi-deauth|wifi-multi|wifi-super|wifi-wps-scan|wifi-monitor|wifi-reset|wifi-conectar|wifi-mac|live-scan|wifi-escanear|wifi-wpsplinter|wpsplinter-probar|firmware-yara|wifi-wep|wifi-wpa3|wifi-kr00k|wifi-evil-twin|wifi-evil-capture|wifi-enterprise|wifi-krack|wps-pins|ble-recon|bt-audit|bt-scan|bt-probe|bt-gatt|sdr-check|php-audit|php-checklist|php-cve|php-static|web-owasp|node2shell|litellm-check|java-audit|sshole|mitm-arp|ssh-brute|ftp-brute|cred-scan|wasm|eventos) return 0;;
    captura-wifi|captura-wps|reaver-largo|mascara-larga|variantes|demo|test|cert-crack|dni-utils|osint|osint-campana|dirtyfrag|contramedidas) return 0;;
    *) return 1;;
  esac
}

uso(){
local _i18n_help_0= _i18n_help_1= _i18n_help_2= _i18n_help_3= _i18n_help_4= _i18n_help_5= _i18n_help_6= _i18n_help_7= _i18n_help_8= _i18n_help_9= _i18n_help_10= _i18n_help_11= _i18n_help_12= _i18n_help_13= _i18n_help_14= _i18n_help_15= _i18n_help_16= _i18n_help_17= _i18n_help_18= _i18n_help_19= _i18n_help_20= _i18n_help_21= _i18n_help_22= _i18n_help_23= _i18n_help_24= _i18n_help_25= _i18n_help_26= _i18n_help_27= _i18n_help_28= _i18n_help_29= _i18n_help_30= _i18n_help_31= _i18n_help_32= _i18n_help_33= _i18n_help_34= _i18n_help_35= _i18n_help_36= _i18n_help_37= _i18n_help_38= _i18n_help_39= _i18n_help_40= _i18n_help_41= _i18n_help_42= _i18n_help_43= _i18n_help_44= _i18n_help_45= _i18n_help_46= _i18n_help_47= _i18n_help_48= _i18n_help_49= _i18n_help_50= _i18n_help_51= _i18n_help_52= _i18n_help_53= _i18n_help_54= _i18n_help_55= _i18n_help_56= _i18n_help_57= _i18n_help_58= _i18n_help_59= _i18n_help_60= _i18n_help_61= _i18n_help_62= _i18n_help_63= _i18n_help_64= _i18n_help_65= _i18n_help_66= _i18n_help_67= _i18n_help_68= _i18n_help_69= _i18n_help_70= _i18n_help_71= _i18n_help_72= _i18n_help_73= _i18n_help_74= _i18n_help_75= _i18n_help_76= _i18n_help_77= _i18n_help_78= _i18n_help_79= _i18n_help_80= _i18n_help_81= _i18n_help_82= _i18n_help_83= _i18n_help_84= _i18n_help_85= _i18n_help_86= _i18n_help_87= _i18n_help_88= _i18n_help_89= _i18n_help_90= _i18n_help_91= _i18n_help_92= _i18n_help_93= _i18n_help_94= _i18n_help_95= _i18n_help_96= _i18n_help_97= _i18n_help_98= _i18n_help_99= _i18n_help_100= _i18n_help_101= _i18n_help_102= _i18n_help_103= _i18n_help_104= _i18n_help_105= _i18n_help_106= _i18n_help_107= _i18n_help_108= _i18n_help_109= _i18n_help_110= _i18n_help_111= _i18n_help_112= _i18n_help_113= _i18n_help_114= _i18n_help_115= _i18n_help_116= _i18n_help_117= _i18n_help_118= _i18n_help_119= _i18n_help_120= _i18n_help_121= _i18n_help_122= _i18n_help_123= _i18n_help_124= _i18n_help_125= _i18n_help_126= _i18n_help_127= _i18n_help_128= _i18n_help_129= _i18n_help_130= _i18n_help_131= _i18n_help_132= _i18n_help_133= _i18n_help_134= _i18n_help_135= _i18n_help_136= _i18n_help_137= _i18n_help_138= _i18n_help_139= _i18n_help_140= _i18n_help_141= _i18n_help_142= _i18n_help_143= _i18n_help_144= _i18n_help_145= _i18n_help_146= _i18n_help_147= _i18n_help_148= _i18n_help_149= _i18n_help_150= _i18n_help_151= _i18n_help_152= _i18n_help_153= _i18n_help_154= _i18n_help_155= _i18n_help_156= _i18n_help_157= _i18n_help_158= _i18n_help_159= _i18n_help_160= _i18n_help_161= _i18n_help_162= _i18n_help_163= _i18n_help_164= _i18n_help_165= _i18n_help_166= _i18n_help_167= _i18n_help_168= _i18n_help_169= _i18n_help_170= _i18n_help_171= _i18n_help_172= _i18n_help_173= _i18n_help_174= _i18n_help_175= _i18n_help_176= _i18n_help_177= _i18n_help_178= _i18n_help_179= _i18n_help_180= _i18n_help_181= _i18n_help_182= _i18n_help_183= _i18n_help_184= _i18n_help_185= _i18n_help_186= _i18n_help_187= _i18n_help_188= _i18n_help_189= _i18n_help_190= _i18n_help_191= _i18n_help_192= _i18n_help_193= _i18n_help_194= _i18n_help_195= _i18n_help_196= _i18n_help_197= _i18n_help_198= _i18n_help_199= _i18n_help_200=
  t _i18n_help_0 cli.help.auditor_generico_sh 'auditor_generico.sh — auditoría guiada de contraseñas (de lo simple a lo complejo)'
  t _i18n_help_1 cli.help.usage_auditor_generico 'Uso: auditor_generico.sh [opciones] [fichero]'
  t _i18n_help_2 cli.help.types 'Tipos (--tipo):'
  t _i18n_help_3 cli.help.certificados_claves_encrypted 'certificados/claves cifradas por CLI: --ruta F'
  t _i18n_help_4 cli.help.dictionary_brute_cpu '--modo dictionary|brute-cpu|brute-gpu|brute-both'
  t _i18n_help_5 cli.help.path_dictionary '(--wl ruta|all para diccionario; --dni-formato'
  t _i18n_help_6 cli.help.mayus_min_guion 'mayus|min|guion-mayus|guion-min para el espacio DNI;'
  t _i18n_help_7 cli.help.n_generic_brute '--juego 1-8 --longitud N para fuerza bruta genérica;'
  t _i18n_help_8 cli.help.resume_option '--ultima-palabra X reanuda tras la última probada)'
  t _i18n_help_9 cli.help.dni_utilities_cli 'utilidades DNI por CLI: --modo comprobar --dni 12345678Z'
  t _i18n_help_10 cli.help.accepts_z_z '(acepta 12345678Z/-Z/z/-z) o --modo aleatorio'
  t _i18n_help_11 cli.help.n_short_alias '[--cantidad N]; alias corto: --modo dni'
  t _i18n_help_12 cli.help.infrastructure_analysis_url 'análisis de infraestructura de una URL (phishing/OSINT):'
  t _i18n_help_13 cli.help.https_direct_doh '--url '"'"'https://…'"'"' [--privado directo|doh|tor] [--todo]'
  t _i18n_help_14 cli.help.n_chain_redirects '[--max-saltos N] [--dry-run]; cadena de redirecciones con'
  t _i18n_help_15 cli.help.headers_server_x 'cabeceras (Server, X-ServerIndex, Via, cookies), certificado'
  t _i18n_help_16 cli.help.tls_dns_rdns 'TLS, DNS/rDNS, RDAP de IPs (dueño/abuse) y del dominio'
  t _i18n_help_17 cli.help.register_registration_expiration '(registrar, alta, caducidad), título y marcas de la página'
  t _i18n_help_18 cli.help.end_adds_ping 'final; --todo añade ping y traceroute. --privado doh cifra las'
  t _i18n_help_19 cli.help.queries_dns_quad9 'consultas DNS (Quad9); --privado tor saca HTTP y RDAP por Tor'
  t _i18n_help_20 cli.help.destination_see_ip '(el destino no ve tu IP; ping y traza se desactivan)'
  t _i18n_help_21 cli.help.encrypted_file_rar 'fichero cifrado (rar/zip/7z/pdf/keepass, autodetecta)'
  t _i18n_help_22 cli.help.doc_xls_ppt 'doc/xls/ppt y variantes office (docx/xlsx/pptx/odt...)'
  t _i18n_help_23 cli.help.captures_cap_pcap 'captura .cap/.pcap/.hccapx o hash .22000'
  t _i18n_help_24 cli.help.loose_hash_hex 'hash suelto (hex 16/32/40/64 o formato $...$)'
  t _i18n_help_25 cli.help.unrecognized_format_e 'formato no reconocido (p.ej. .xdf): usa un verificador externo'
  t _i18n_help_26 cli.help.extension_magic_detection 'detección por extensión y magia (por defecto)'
  t _i18n_help_27 cli.help.limited_attempts_against 'intentos acotados contra login tipo WordPress (HTTPS o localhost)'
  t _i18n_help_28 cli.help.bounded_attempts_against 'intentos acotados contra autenticación HTTP Basic (HTTPS o localhost)'
  t _i18n_help_29 cli.help.boolean_comparison_get 'comparación booleana de un formulario GET (sin extraer datos)'
  t _i18n_help_30 cli.help.test_known_text 'prueba de texto conocido contra ZipCrypto heredado'
  t _i18n_help_31 cli.help.pdf_restrictions_vs 'restricciones PDF frente a contraseña de apertura'
  t _i18n_help_32 cli.help.wps_observation_up 'observación WPS + hasta 5 pruebas PIN con Reaver'
  t _i18n_help_33 cli.help.targeted_acquisition_pmkid 'adquisición dirigida de PMKID con hcxdumptool'
  t _i18n_help_34 cli.help.deauthentication_injection_aireplay 'inyección de desautenticación (aireplay-ng) para forzar el handshake'
  t _i18n_help_189 cli.help.multi_attack_capture_plus_ssh_deauth 'multi-ataque: captura WPA en una interfaz mientras otra interfaz local o un equipo remoto (SSH) lanza los deauth'
  t _i18n_help_35 cli.help.passive_scanning_wps 'escaneo pasivo de objetivos WPS con wash (bloqueo +'
  t _i18n_help_36 cli.help.fabricante_modelo_via 'fabricante/modelo vía WPS o MAC, aviso si coincide con'
  t _i18n_help_37 cli.help.public_list_brands 'la lista pública de marcas citadas en WPSplinter)'
  t _i18n_help_38 cli.help.activa_desactiva_monitor 'activa/desactiva modo monitor en una interfaz WiFi propia'
  t _i18n_help_39 cli.help.monitor_wifi_modes '(en los modos WiFi de monitor, el menú acepta «retrasar» o'
  t _i18n_help_40 cli.help.delay_interface_cli '«retrasar:<interfaz>» y la CLI «--interfaz retrasar»: el'
  t _i18n_help_41 cli.help.monitor_activates_during 'monitor se activa SOLO durante la prueba, en un ciclo'
  t _i18n_help_42 cli.help.detached_deactivates_reconnects 'desasado que lo desactiva y reconecta WiFi al terminar,'
  t _i18n_help_43 cli.help.although_test_knocks 'aunque la prueba tumbe el propio SSH; tope'
  t _i18n_help_44 cli.help.auditor_mon_diferido 'AUDITOR_MON_DIFERIDO_MAXS s, logs en monitor_diferido/)'
  t _i18n_help_190 cli.help.auditor_mon_forzar_fragil 'AUDITOR_MON_FORZAR_FRAGIL=1 fuerza el diferido sobre controladores'
  t _i18n_help_191 cli.help.fragiles_sin_forzar_no_tocan 'frágiles (xr819, 8188eu, ...); sin forzar, no tocan el hardware'
  t _i18n_help_45 cli.help.consola_whiptail_dialog '--ui <consola|whiptail|dialog|zenity|kdialog> (o AUDITOR_UI=<ui>): menú'
  t _i18n_help_46 cli.help.guided_native_dialogs 'guiado con diálogos nativos además de la terminal; los'
  t _i18n_help_47 cli.help.clones_auditor_whiptail 'clones auditor_whiptail.sh / auditor_dialog.sh /'
  t _i18n_help_48 cli.help.auditor_zenity_sh 'auditor_zenity.sh / auditor_kdialog.sh arrancan cada UI'
  t _i18n_help_49 cli.help.designed_r36s_joystick '(pensados para R36S con joystick o tablets Armbian)'
  t _i18n_help_50 cli.help.es_en_ask '--idioma <es|en|preguntar> (o AUDITOR_IDIOMA=es|en): idioma de la'
  t _i18n_help_51 cli.help.interface_spanish_default 'interfaz; español por defecto. La primera vez que entras por'
  t _i18n_help_52 cli.help.interactive_menu_asked 'el menú interactivo se pregunta y se guarda la preferencia en'
  t _i18n_help_53 cli.help.config_kit_auditoria '~/.config/kit-auditoria-claves/idioma (--idioma preguntar la'
  t _i18n_help_54 cli.help.change_whenever_want 'cambia cuando quieras). Colabora añadiendo i18n/<idioma>.json.'
  t _i18n_help_55 cli.help.cambia_randomiza_mac 'cambia/randomiza la MAC de la interfaz (--mac AA:..|random)'
  t _i18n_help_56 cli.help.restore_factory 'o la restaura de fábrica (--restaurar)'
  t _i18n_help_57 cli.help.live_emanation_scan 'escaneo vivo por emanación con watch+nmcli (sin monitor;'
  t _i18n_help_58 cli.help.ctrl_c_exit 'Ctrl-C para salir); cae al escaneo clásico si faltan'
  t _i18n_help_59 cli.help.restart_wifi_interface 'reinicia la interfaz WiFi (link down/up + reconexión'
  t _i18n_help_60 cli.help.networkmanager_reach_driver 'NetworkManager); con --con-driver llega al rebind del driver'
  t _i18n_help_61 cli.help.pci_hanging_cards 'PCI, para tarjetas colgadas que no responden a un down/up'
  t _i18n_help_62 cli.help.connect_wifi_network 'conecta a una red WiFi con nmcli (--ssid, --pass; sin --pass'
  t _i18n_help_63 cli.help.question_echo_save 'pregunta sin eco) y graba un guion .sh (modo 700) para'
  t _i18n_help_64 cli.help.reconnect_hand_session 'reconectar a mano; si tu sesión va por esa interfaz, avisa'
  t _i18n_help_65 cli.help.ssh_fall_reconnect 'de que SSH caerá y hay que reconectar (el guion ya está en'
  t _i18n_help_66 cli.help.disk_before_trying 'disco antes de intentar la conexión)'
  t _i18n_help_67 cli.help.prints_kit_event 'imprime el diario de eventos del kit (--lineas N, por defecto'
  t _i18n_help_68 cli.help.what_released_what '40): qué se lanzó, cuándo y qué pasó al reconectar, en disco'
  t _i18n_help_69 cli.help.fsync_read_after 'con fsync — se lee tras un reinicio para el post-mortem'
  t _i18n_help_70 cli.help.equivalent_airmon_ng '(equivalente a airmon-ng start/stop; --listar para ver'
  t _i18n_help_71 cli.help.interfaces_enable_disable 'interfaces, --accion activar|desactivar, --forzar para'
  t _i18n_help_72 cli.help.touch_interface_default 'tocar la interfaz de tu ruta por defecto)'
  t _i18n_help_73 cli.help.environment_scanning_numbered 'escaneo del entorno y lista numerada de objetivos; deja el'
  t _i18n_help_74 cli.help.active_monitor_mode 'modo monitor activo (sólo wifi-monitor --accion desactivar'
  t _i18n_help_75 cli.help.remove 'lo quita)'
  t _i18n_help_76 cli.help.wpsplinter_active_footprint 'huella activa de WPSplinter (desbordamiento WPS en monitores'
  t _i18n_help_77 cli.help.broadcom_quentin_kaiser 'Broadcom, Quentin Kaiser oct-2026): envía EAP fragmentados y'
  t _i18n_help_78 cli.help.classify_ap_reassembler 'clasifica el reensamblador del AP sin explotarlo'
  t _i18n_help_79 cli.help.limited_provocation_wpsplinter 'provocación acotada WPSplinter: fragmentos de continuación'
  t _i18n_help_80 cli.help.overflowing_reassembler_ap 'que desbordan el reensamblador y comprobación de salud del AP'
  t _i18n_help_81 cli.help.after_each_hit 'tras cada golpe. RIESGO REAL DE DoS (1-5 golpes)'
  t _i18n_help_82 cli.help.yara_triage_router 'triage YARA de firmwares de router (cualquier modelo y'
  t _i18n_help_83 cli.help.provider_pull_containers 'proveedor): extrae contenedores y aplica las reglas Broadcom'
  t _i18n_help_84 cli.help.wps_quentin_kaiser 'WPS Monitor del toolkit de Quentin Kaiser'
  t _i18n_help_85 cli.help.capturing_ivs_cracking 'captura de IVs y crackeo WEP con aircrack-ng (red legada)'
  t _i18n_help_86 cli.help.capture_sae_eapol 'captura de SAE/EAPOL (WPA3) con hcxdumptool y conversión a'
  t _i18n_help_87 cli.help.format_crack_normal 'formato 22000 para crackearla con el flujo normal'
  t _i18n_help_194 cli.help.kr00k_zero_key 'Kr00k (CVE-2019-15122): deauth + prueba de clave CCMP cero'
  t _i18n_help_195 cli.help.osint_campana 'correlación de campañas de phishing desde .eml: ficheros o'
  t _i18n_help_196 cli.help.osint_campana_2 'directorios [--json] [--enriquecer] [--privado directo|doh] [--dry-run]'
  t _i18n_help_197 cli.help.dirtyfrag 'Dirty Frag (CVE-2026-43284/43500): detección pasiva'
  t _i18n_help_198 cli.help.dirtyfrag_2 'de LPE page-cache write [--json] [--dry-run] [--mitigar|--sin-mitigar]'
  t _i18n_help_199 cli.help.contramedidas 'Contramedidas: zipbomb, honeypot HTTP y'
  t _i18n_help_200 cli.help.contramedidas_2 'DraugrTector, con conteo de caídos [--zipbomb|--servir|--draugrtector|--golpes] [--json]'
  t _i18n_help_88 cli.help.open_clone_ssid 'clon abierto del SSID con hostapd+dnsmasq: cuenta qué'
  t _i18n_help_89 cli.help.devices_associate_themselves 'dispositivos se asocian solos (riesgo KARMA/evil twin)'
  t _i18n_help_90 cli.help.evil_twin_handcapture 'evil twin capturamanos: clona ESSID+BSSID exactos con'
  t _i18n_help_91 cli.help.wpa2_psk_dummy 'WPA2-PSK dummy, desautentica a los clientes del AP real y'
  t _i18n_help_92 cli.help.captures_their_retry 'captura sus handshakes de reintento (ofrece crackear al'
  t _i18n_help_93 cli.help.finish 'terminar)'
  t _i18n_help_94 cli.help.aps_x_auth 'detección de APs 802.1X (AUTH=MGT) y guía de eaphammer'
  t _i18n_help_95 cli.help.client_side_checking 'comprobación lado cliente: versiones wpa_supplicant/hostapd'
  t _i18n_help_96 cli.help.vs_krack_fragattacks 'vs KRACK y FragAttacks (el ataque activo es fuera de ámbito)'
  t _i18n_help_97 cli.help.wps_pins_manufacturer 'PINes WPS por defecto de fabricante (wordlists/'
  t _i18n_help_98 cli.help.wps_pins_fabricante 'wps_pins_fabricante.txt) con Reaver, acotado por intentos'
  t _i18n_help_99 cli.help.bluetooth_ble_discovery 'descubrimiento Bluetooth/BLE acotado con bluetoothctl'
  t _i18n_help_190 cli.help.bt_audit_local_cve 'auditoría local BlueZ/kernel contra tabla de CVEs (sin emitir)'
  t _i18n_help_191 cli.help.bt_scan_incremental 'escaneo BR/EDR+LE con artefacto incremental y tipos de dirección'
  t _i18n_help_192 cli.help.bt_probe_active 'sonda activa a un destino: SDP, LMP/Secure Connections, l2ping'
  t _i18n_help_193 cli.help.bt_gatt_no_pair 'enumeración GATT BLE sin emparejar (qué se lee de la calle)'
  t _i18n_help_100 cli.help.php_version_footprint 'huella de versión PHP + CVE-2026-109618/109619 del core'
  t _i18n_help_101 cli.help.rce_unauthenticated_phpinfo '(RCE sin autenticar, 5.4–8.5.11), phpinfo() expuesto y LFI'
  t _i18n_help_102 cli.help.wrapper_php_filter 'por wrapper php://filter; imprime el checklist clásico'
  t _i18n_help_103 cli.help.checklist_classic_php 'checklist de exploits clásicos de PHP (bugbase, hacktricks,'
  t _i18n_help_104 cli.help.gist_exploitation_functions 'gist de funciones de explotación, netsolutions) sin red'
  t _i18n_help_105 cli.help.cve_session_upload 'primitiva session.upload_progress de CVE-2026-109618/109619'
  t _i18n_help_106 cli.help.masriyan_php2shell_investigation 'con el script de investigación Masriyan/php2shell'
  t _i18n_help_107 cli.help.node2shell_cve_rce 'Node2Shell CVE-2026-111497: RCE por Brotli en Node.js'
  t _i18n_help_108 cli.help.verification_bounded_attack '(<22.23.4/24.22.1/26.12.1); comprobación o ataque acotado'
  t _i18n_help_109 cli.help.litellm_compromised_proxy 'LiteLLM 1.107.0: proxy comprometido (huella remota),'
  t _i18n_help_110 cli.help.python_environment_clean 'entorno Python a fichero limpio o esta máquina (--sistema)'
  t _i18n_help_111 cli.help.java4shell_cve_versions 'Java4Shell CVE-2026-114938: versiones JVM, CPU AVX-512,'
  t _i18n_help_112 cli.help.intrinsic_base64_active 'intrínseca Base64, JVM activas e indicios en el proyecto;'
  t _i18n_help_113 cli.help.local_audit_payload 'auditoría local sin payload que pueda provocar DoS/RCE'
  t _i18n_help_114 cli.help.sshole_cve_password '*sshole CVE-2026-123158: bypass de contraseña en sshd'
  t _i18n_help_115 cli.help.about_musl_alpine 'sobre musl/Alpine (contraseña de 257-1024 bytes en'
  t _i18n_help_116 cli.help.accounts_password_local 'cuentas sin contraseña); local, remoto o explotación'
  t _i18n_help_117 cli.help.third_party_mit '(third_party, MIT): passive=sonda inerte, --activo añade'
  t _i18n_help_118 cli.help.filter_evasion_race 'evasión de filtros + carrera; --sink-scan busca LFI'
  t _i18n_help_119 cli.help.static_analysis_php 'análisis estático de código PHP (reglas de sumideros con'
  t _i18n_help_120 cli.help.network_input_inspired 'entrada de red, inspirado en Vulny/vuln-scan/Cobra):'
  t _i18n_help_121 cli.help.rce_lfi_deserialization 'RCE, LFI, deserialización, XSS, SQLi; fichero:línea'
  t _i18n_help_122 cli.help.fast_owasp_scan 'barrido OWASP rápido (~20 peticiones): cabeceras, cookies,'
  t _i18n_help_123 cli.help.git_env_xss '.git/.env, XSS reflejado, SQLi por error, open redirect,'
  t _i18n_help_124 cli.help.crlf_trace_sensitive 'CRLF, TRACE, datos sensibles y XXE (--xml-url)'
  t _i18n_help_125 cli.help.rtl_sdr_dongle 'comprobación de dongle RTL-SDR y utilidades rtl-sdr'
  t _i18n_help_126 cli.help.bounded_arp_poisoning 'envenenamiento ARP acotado (bettercap) en red propia o autorizada'
  t _i18n_help_127 cli.help.bounded_password_attempts 'intentos acotados de contraseña SSH con sshpass'
  t _i18n_help_128 cli.help.bounded_password_attempts_ftp 'intentos acotados de contraseña FTP con ftplib'
  t _i18n_help_129 cli.help.search_exposed_credentials 'búsqueda de credenciales expuestas en ficheros (enmascarada)'
  t _i18n_help_130 cli.help.static_inventory_imports 'inventario estático de imports y exports'
  t _i18n_help_131 cli.help.launches_run_captura 'lanza run_captura_wifi.sh (captura dirigida; alias: captura)'
  t _i18n_help_132 cli.help.casts_run_captura 'lanza run_captura_wifi_wps.sh (evidencia pasiva WPS)'
  t _i18n_help_133 cli.help.casts_run_reaver 'lanza run_reaver_largo.sh (ataque WPS PIN prolongado)'
  t _i18n_help_134 cli.help.launches_run_mascara 'lanza run_mascara_larga.sh (máscaras largas reanudables)'
  t _i18n_help_135 cli.help.launches_generar_variantes 'lanza generar_variantes.py (listas derivadas de semillas)'
  t _i18n_help_136 cli.help.launch_demo_controles 'lanza demo_controles.py (demostración con datos ficticios)'
  t _i18n_help_137 cli.help.launch_kit_tests 'lanza los tests del kit (python3 -m unittest)'
  t _i18n_help_138 cli.help.levels_range_default 'Niveles (--nivel): 1..5 o rango 1-3 (por defecto 1-3)'
  t _i18n_help_139 cli.help.tested_immediate_common '1) probado inmediato          2) diccionarios comunes'
  t _i18n_help_140 cli.help.big_lists_rules '3) listas grandes + reglas    4) listas masivas, combinaciones'
  t _i18n_help_141 cli.help.masks_rainbow_tables '5) máscaras y rainbow tables'
  t _i18n_help_142 cli.help.options Opciones:
  t _i18n_help_143 cli.help.aliases_short_names 'alias de --tipo con nombres cortos:'
  t _i18n_help_144 cli.help.wps_wps_scan 'wps, wps-scan, pmkid, deauth, monitor, ssh, ftp,'
  t _i18n_help_145 cli.help.cred_web_login 'cred, web-login, web-basic, web-sqli,'
  t _i18n_help_146 cli.help.zip_known_pdf 'zip-conocido, pdf-permisos, wasm, jvm (o el'
  t _i18n_help_147 cli.help.full_long_name 'nombre largo completo)'
  t _i18n_help_148 cli.help.shortcut_depending_mode 'atajo según el modo: segundos para pmkid y'
  t _i18n_help_149 cli.help.wps_scan_bkcrack 'wps-scan; segundos bkcrack para zip-conocido;'
  t _i18n_help_150 cli.help.minutes_offline_targets 'minutos (--max-min) en objetivos offline'
  t _i18n_help_151 cli.help.offline_audits_omits 'en auditorías offline, omite los trabajos del plan'
  t _i18n_help_152 cli.help.before_name_point 'anteriores a NOMBRE (el punto que imprime el auditor al'
  t _i18n_help_153 cli.help.interrupt_ctrl_c 'interrumpir con Ctrl-C); el trabajo nombrado sí se ejecuta'
  t _i18n_help_154 cli.help.main_engine_default 'motor principal (por defecto auto; alias: --tool)'
  t _i18n_help_155 cli.help.n_auto_limit '--cpu N|auto                 limitar los motores a N núcleos de CPU con'
  t _i18n_help_156 cli.help.taskset_default_auto 'taskset (por defecto auto = sin límite)'
  t _i18n_help_157 cli.help.hashcat_load_level 'nivel de carga hashcat (-w; por defecto 4)'
  t _i18n_help_158 cli.help.hashcat_mode_raw 'modo hashcat para hash crudo (ej. 0, 1000)'
  t _i18n_help_159 cli.help.john_format_doubt 'formato john si hay duda (auto por defecto)'
  t _i18n_help_160 cli.help.plan_motores_verificadores 'plan sin motores/verificadores ni archivos nuevos'
  t _i18n_help_161 cli.help.adds_short_pin 'añade PIN cortos y variantes de listas propias'
  t _i18n_help_162 cli.help.preserves_password_potfiles 'conserva contraseña, potfiles y logs locales'
  t _i18n_help_163 cli.help.prints_password_found 'imprime la contraseña hallada (útil sin'
  t _i18n_help_164 cli.help.menu_asks_both '--guardar-secretos; el menú pregunta por ambas)'
  t _i18n_help_165 cli.help.prompt_accept_default 'no pregunta: acepta los valores por defecto'
  t _i18n_help_166 cli.help.measure_speed_rough 'no mide la velocidad (estimaciones aproximadas)'
  t _i18n_help_167 cli.help.skips_jobs_estimated 'omite trabajos estimados en más de N minutos'
  t _i18n_help_168 cli.help.own_lists_replace 'listas propias que sustituyen a los niveles 1 y 2'
  t _i18n_help_169 cli.help.wordlists '(«@todos» = todas las de wordlists/)'
  t _i18n_help_170 cli.help.external_verifier_external 'verificador externo para formato externo'
  t _i18n_help_171 cli.help.p_candidate_f '(%P=candidato, %F=fichero; argumentos independientes)'
  t _i18n_help_172 cli.help.directory_rt_tables 'directorio con tablas .rt para rcrack'
  t _i18n_help_173 cli.help.script_version 'versión del script'
  t _i18n_help_174 cli.help.help_option 'esta ayuda'
  t _i18n_help_175 cli.help.examples Ejemplos:
  t _i18n_help_176 cli.help.environment_variables_optional 'Variables de entorno (opcional):'
  t _i18n_help_177 cli.help.directory_wordlists_default 'directorio con las wordlists (por defecto ./wordlists)'
  t _i18n_help_178 cli.help.certificate_attempts_limit 'tope de intentos en certificados (por defecto'
  t _i18n_help_179 cli.help.limit_read_starting '100000; 0 = sin límite). Se lee al arrancar: para'
  t _i18n_help_180 cli.help.change_relaunch_script 'cambiarlo hay que relanzar el script, no hay forma'
  t _i18n_help_181 cli.help.modify_batch_progress 'de modificar una tanda en marcha.'
  t _i18n_help_182 cli.help.parallel_verification_processes 'procesos de verificación en paralelo (por defecto nproc)'
  t _i18n_help_183 cli.help.path_hashcat_binary 'ruta al binario de hashcat'
  t _i18n_help_184 cli.help.path_john_binary 'ruta al binario de john'
  t _i18n_help_185 cli.help.rules_directory_hashcat 'directorio de reglas hashcat'
  t _i18n_help_186 cli.help.directory_rcrack_rtgen 'directorio con rcrack/rtgen'
  t _i18n_help_187 cli.help.directory_rt_tables_help 'directorio con tablas .rt'
  t _i18n_help_188 cli.help.results_directory_default 'directorio de resultados (por defecto ~/auditoria_logs)'
  printf '%s\n\n%s\n\n%s\n  cert-crack  %s\n              %s\n              %s\n              %s\n              %s\n              %s\n  dni-utils   %s\n              %s\n              %s\n  osint       %s\n              %s\n              %s\n              %s\n              %s\n              %s\n              %s\n              %s\n              %s\n  osint-campana %s\n                %s\n  dirtyfrag  %s\n             %s\n  contramedidas  %s\n                 %s\n  archivo  %s\n  office   %s\n  wifi     %s\n  hash     %s\n  externo  %s\n  auto     %s\n  web-login     %s\n  web-basic     %s\n  web-sqli      %s\n  zip-conocido  %s\n  pdf-permisos  %s\n  wifi-wps-pin  %s\n  wifi-pmkid    %s\n  wifi-deauth   %s\n  wifi-multi    %s\n  wifi-wps-scan %s\n                %s\n                %s\n  wifi-monitor  %s\n                %s\n                %s\n                %s\n                %s\n                %s\n                %s\n  %s\n                %s\n                %s\n                %s\n                %s\n  %s\n                %s\n                %s\n                %s\n                %s\n  wifi-mac      %s\n                %s\n  live-scan     %s\n                %s\n  wifi-reset    %s\n                %s\n                %s\n  wifi-conectar %s\n                %s\n                %s\n                %s\n                %s\n  eventos       %s\n                %s\n                %s\n                %s\n                %s\n                %s\n  wifi-escanear %s\n                %s\n                %s\n  wifi-wpsplinter %s\n                %s\n                %s\n  wpsplinter-probar %s\n                %s\n                %s\n  firmware-yara  %s\n                %s\n                %s\n  wifi-wep      %s\n  wifi-wpa3     %s\n                %s\n  wifi-kr00k    %s\n  wifi-evil-twin %s\n                %s\n  wifi-evil-capture %s\n                %s\n                %s\n                %s\n  wifi-enterprise %s\n  wifi-krack    %s\n                %s\n  wps-pins      %s\n                %s\n  ble-recon     %s\n  bt-audit      %s\n  bt-scan       %s\n  bt-probe      %s\n  bt-gatt       %s\n  php-audit     %s\n                %s\n                %s\n  php-checklist %s\n                %s\n  php-cve       %s\n                %s\n  node2shell    %s\n                %s\n  litellm-check %s\n                %s\n  java-audit   %s\n                %s\n                %s\n  sshole        %s\n                %s\n                %s\n                %s\n                %s\n  php-static    %s\n                %s\n                %s\n  web-owasp     %s\n                %s\n                %s\n  sdr-check     %s\n  mitm-arp      %s\n  ssh-brute     %s\n  ftp-brute     %s\n  cred-scan     %s\n  wasm          %s\n  captura-wifi  %s\n  captura-wps   %s\n  reaver-largo  %s\n  mascara-larga %s\n  variantes     %s\n  demo          %s\n  test          %s\n\n%s\n  %s\n  %s\n  %s\n\n%s\n  --modo NOMBRE                %s\n                               %s\n                               %s\n                               %s\n                               %s\n  --tiempo N                   %s\n                               %s\n                               %s\n  --desde-trabajo NOMBRE  %s\n              %s\n              %s\n  --motor auto|hashcat|john    %s\n  %s\n                               %s\n  --carga 1-4                  %s\n  --modo N                     %s\n  --formato NOMBRE             %s\n  --dry-run                    %s\n  --ampliar                    %s\n  --guardar-secretos           %s\n  --mostrar-secretos           %s\n                               %s\n  --yes                        %s\n  --sin-calibrar               %s\n  --max-min N                  %s\n  --wl A,B,...                 %s\n                               %s\n  --externo-cmd '"'"'CMD %%F %%P'"'"'    %s\n                               %s\n  --rainbow-dir DIR            %s\n  --version                    %s\n  --help                       %s\n\n%s\n  auditor_generico.sh /ruta/este.rar\n  auditor_generico.sh --nivel 1-5 --max-min 240 /ruta/documento.zip\n  auditor_generico.sh --tipo externo --externo-cmd '"'"'/ruta/verificador.sh %%P'"'"' fichero.xdf\n  auditor_generico.sh --tipo hash --modo 0 --nivel 5 hash_md5.txt\n  auditor_generico.sh --tipo web-login --url https://ejemplo.invalid/wp-login.php --usuario demo --dry-run\n  auditor_generico.sh --modo pmkid --interfaz wlan0 --bssid 02:11:22:33:44:55 --canal 6 --tiempo 600 --dry-run\n  auditor_generico.sh --modo ssh --host 192.168.1.50 --usuario ana --limite-intentos 200\n  auditor_generico.sh --tipo zip-conocido examples/extras/zipcrypto_demo.zip --entrada texto_conocido.txt --plano examples/extras/texto_conocido.txt\n\n%s\n  AUDITOR_WORDLISTS        %s\n  AUDITOR_CERT_MAX         %s\n                           %s\n                           %s\n                           %s\n  AUDITOR_CERT_PAR         %s\n  AUDITOR_HASHCAT          %s\n  AUDITOR_JOHN             %s\n  AUDITOR_RULES            %s\n  AUDITOR_RAINBOW          %s\n  AUDITOR_RAINBOW_TABLES   %s\n  AUDITORIA_DIR            %s\n' "$_i18n_help_0" "$_i18n_help_1" "$_i18n_help_2" "$_i18n_help_3" "$_i18n_help_4" "$_i18n_help_5" "$_i18n_help_6" "$_i18n_help_7" "$_i18n_help_8" "$_i18n_help_9" "$_i18n_help_10" "$_i18n_help_11" "$_i18n_help_12" "$_i18n_help_13" "$_i18n_help_14" "$_i18n_help_15" "$_i18n_help_16" "$_i18n_help_17" "$_i18n_help_18" "$_i18n_help_19" "$_i18n_help_20" "$_i18n_help_195" "$_i18n_help_196" "$_i18n_help_197" "$_i18n_help_198" "$_i18n_help_199" "$_i18n_help_200" "$_i18n_help_21" "$_i18n_help_22" "$_i18n_help_23" "$_i18n_help_24" "$_i18n_help_25" "$_i18n_help_26" "$_i18n_help_27" "$_i18n_help_28" "$_i18n_help_29" "$_i18n_help_30" "$_i18n_help_31" "$_i18n_help_32" "$_i18n_help_33" "$_i18n_help_34" "$_i18n_help_189" "$_i18n_help_35" "$_i18n_help_36" "$_i18n_help_37" "$_i18n_help_38" "$_i18n_help_39" "$_i18n_help_40" "$_i18n_help_41" "$_i18n_help_42" "$_i18n_help_43" "$_i18n_help_44" "$_i18n_help_45" "$_i18n_help_46" "$_i18n_help_47" "$_i18n_help_48" "$_i18n_help_49" "$_i18n_help_50" "$_i18n_help_51" "$_i18n_help_52" "$_i18n_help_53" "$_i18n_help_54" "$_i18n_help_55" "$_i18n_help_56" "$_i18n_help_57" "$_i18n_help_58" "$_i18n_help_59" "$_i18n_help_60" "$_i18n_help_61" "$_i18n_help_62" "$_i18n_help_63" "$_i18n_help_64" "$_i18n_help_65" "$_i18n_help_66" "$_i18n_help_67" "$_i18n_help_68" "$_i18n_help_69" "$_i18n_help_70" "$_i18n_help_71" "$_i18n_help_72" "$_i18n_help_73" "$_i18n_help_74" "$_i18n_help_75" "$_i18n_help_76" "$_i18n_help_77" "$_i18n_help_78" "$_i18n_help_79" "$_i18n_help_80" "$_i18n_help_81" "$_i18n_help_82" "$_i18n_help_83" "$_i18n_help_84" "$_i18n_help_85" "$_i18n_help_86" "$_i18n_help_87" "$_i18n_help_194" "$_i18n_help_88" "$_i18n_help_89" "$_i18n_help_90" "$_i18n_help_91" "$_i18n_help_92" "$_i18n_help_93" "$_i18n_help_94" "$_i18n_help_95" "$_i18n_help_96" "$_i18n_help_97" "$_i18n_help_98" "$_i18n_help_99" "$_i18n_help_190" "$_i18n_help_191" "$_i18n_help_192" "$_i18n_help_193" "$_i18n_help_100" "$_i18n_help_101" "$_i18n_help_102" "$_i18n_help_103" "$_i18n_help_104" "$_i18n_help_105" "$_i18n_help_106" "$_i18n_help_107" "$_i18n_help_108" "$_i18n_help_109" "$_i18n_help_110" "$_i18n_help_111" "$_i18n_help_112" "$_i18n_help_113" "$_i18n_help_114" "$_i18n_help_115" "$_i18n_help_116" "$_i18n_help_117" "$_i18n_help_118" "$_i18n_help_119" "$_i18n_help_120" "$_i18n_help_121" "$_i18n_help_122" "$_i18n_help_123" "$_i18n_help_124" "$_i18n_help_125" "$_i18n_help_126" "$_i18n_help_127" "$_i18n_help_128" "$_i18n_help_129" "$_i18n_help_130" "$_i18n_help_131" "$_i18n_help_132" "$_i18n_help_133" "$_i18n_help_134" "$_i18n_help_135" "$_i18n_help_136" "$_i18n_help_137" "$_i18n_help_138" "$_i18n_help_139" "$_i18n_help_140" "$_i18n_help_141" "$_i18n_help_142" "$_i18n_help_143" "$_i18n_help_144" "$_i18n_help_145" "$_i18n_help_146" "$_i18n_help_147" "$_i18n_help_148" "$_i18n_help_149" "$_i18n_help_150" "$_i18n_help_151" "$_i18n_help_152" "$_i18n_help_153" "$_i18n_help_154" "$_i18n_help_155" "$_i18n_help_156" "$_i18n_help_157" "$_i18n_help_158" "$_i18n_help_159" "$_i18n_help_160" "$_i18n_help_161" "$_i18n_help_162" "$_i18n_help_163" "$_i18n_help_164" "$_i18n_help_165" "$_i18n_help_166" "$_i18n_help_167" "$_i18n_help_168" "$_i18n_help_169" "$_i18n_help_170" "$_i18n_help_171" "$_i18n_help_172" "$_i18n_help_173" "$_i18n_help_174" "$_i18n_help_175" "$_i18n_help_176" "$_i18n_help_177" "$_i18n_help_178" "$_i18n_help_179" "$_i18n_help_180" "$_i18n_help_181" "$_i18n_help_182" "$_i18n_help_183" "$_i18n_help_184" "$_i18n_help_185" "$_i18n_help_186" "$_i18n_help_187" "$_i18n_help_188"
}

# --- UI (consola por defecto; whiptail/dialog/zenity/kdialog) --------------
# Los clones auditor_<ui>.sh arrancan el mismo guion con AUDITOR_UI=<ui>. El
# menú se sigue pintando en la terminal (el clon corre dentro de un emulador)
# y cada pregunta se resuelve ADEMÁS con un diálogo nativo navegable con
# flechas/joystick o con el teclado en pantalla (onboard): pensado para la
# R36S (sin teclado) y para auditar en tablet. En modo GUI el stdout se
# espeja a un búfer para que preguntar() reconozca el bloque de opciones
# recién impreso («  N) texto») y lo ofrezca como lista en vez de cajita.
UI="${AUDITOR_UI:-consola}"
AUDITOR_UI_BUF=""

ui_buf_cleanup(){
  [ -n "${AUDITOR_UI_BUF:-}" ] || return
  rm -f -- "$AUDITOR_UI_BUF" "${AUDITOR_UI_BUF}.pos" 2>/dev/null
}

ui_init(){
  case "$UI" in
    consola) return;;
    whiptail|dialog|zenity|kdialog);;
    *) { local _i18n_text=; t _i18n_text ui.backend.unknown_ui_valid 'UI desconocida: {ui} (válida: consola|whiptail|dialog|zenity|kdialog)' ui "$UI"; err "$_i18n_text"; }; exit 2;;
  esac
  command -v "$UI" >/dev/null 2>&1 \
    || { { local _i18n_text=; t _i18n_text ui.backend.ui_installed_install 'la UI «{ui}» no está instalada (instálala o usa --ui consola)' ui "$UI"; err "$_i18n_text"; }; exit 2; }
  AUDITOR_UI_BUF=$(mktemp "${TMPDIR:-/tmp}/auditor-ui.XXXXXX") \
    || { { local _i18n_text=; t _i18n_text ui.backend.cannot_create_menu 'no se puede crear el búfer de menús'; err "$_i18n_text"; }; exit 2; }
  trap ui_buf_cleanup EXIT
  exec > >(tee -a "$AUDITOR_UI_BUF")
  # muchos prompts (plan/prueba, paso, escaneo) imprimen su bloque por
  # stderr porque su stdout se captura con $( ): el stderr se espeja TAMBIÉN
  # al búfer para que esos bloques lleguen como listas seleccionables
  exec 2> >(tee -a "$AUDITOR_UI_BUF" >&2)
}

ui_preguntar(){
  local _i18n_gui_title= _i18n_gui_column= _i18n_gui_back=; t _i18n_gui_title ui.dialog.network_audit 'Auditoría de red'; t _i18n_gui_column menu.tarjeta_wifi.option 'Opción'; t _i18n_gui_back menu.tarjeta_wifi.return Volver
  local prompt=$1 def=${2:-} r pos=0 items="" tries=0 tag txt
  local posf="${AUDITOR_UI_BUF}.pos"
  if [ -n "$AUDITOR_UI_BUF" ]; then
    pos=$(cat "$posf" 2>/dev/null || echo 0)
    # el tee del espejo puede ir milésimas por detrás del guion: reintentos
    # breves antes de rendirse a la cajita de texto
    while :; do
      items=$(tail -c +$((pos + 1)) -- "$AUDITOR_UI_BUF" 2>/dev/null | awk '
        /^  [0-9]+\) / {
          l = substr($0, 3); t = l; sub(/\).*/, "", t)
          x = substr(l, length(t) + 3); gsub(/\t/, " ", x)
          print t "\t" x; next
        }
        /^    / { next }')
      if [ -n "$items" ] || [ $tries -ge 6 ]; then break; fi
      tries=$((tries + 1)); sleep 0.05
    done
    stat -c %s -- "$AUDITOR_UI_BUF" > "$posf" 2>/dev/null
    # el búfer no puede crecer sin límite (un reaver de horas volcando por
    # aquí): al consumir, se poda lo anterior a la posición leída
    if [ "$(stat -c %s -- "$AUDITOR_UI_BUF" 2>/dev/null || echo 0)" -gt 262144 ]; then
      tail -c +$((pos + 1)) -- "$AUDITOR_UI_BUF" > "${AUDITOR_UI_BUF}.poda" 2>/dev/null \
        && mv -f -- "${AUDITOR_UI_BUF}.poda" "$AUDITOR_UI_BUF" \
        && printf '0' > "$posf"
    fi
  fi
  if [ -n "$items" ]; then
    # pregunta de menú: el bloque de opciones recién impreso como lista
    local -a it=()
    while IFS=$'\t' read -r tag txt; do
      case "$UI" in
        zenity) it+=("$tag) $txt");;
        *) it+=("$tag" "$txt");;
      esac
    done <<< "$items"
    case "$UI" in
      whiptail|dialog)
        r=$("$UI" --title "$_i18n_gui_title" --menu "$prompt" 0 0 12 \
            "${it[@]}" 3>&1 1>&2 2>&3) || { printf '0'; return 0; };;
      zenity)
        r=$(zenity --title "$_i18n_gui_title" --text "$prompt" --list \
            --column "$_i18n_gui_column" --hide-header --cancel-text "$_i18n_gui_back" \
            "${it[@]}") || { printf '0'; return 0; }
        r=${r%%)*};;
      kdialog)
        r=$(kdialog --title "$_i18n_gui_title" --menu "$prompt" \
            "${it[@]}") || { printf '0'; return 0; };;
    esac
    printf '%s' "$r"
    return 0
  fi
  case "$UI" in
    whiptail|dialog)
      r=$("$UI" --title "$_i18n_gui_title" --inputbox "$prompt" 10 70 "$def" \
          3>&1 1>&2 2>&3) || { printf '%s' "$def"; return 141; };;
    zenity)
      r=$(zenity --title "$_i18n_gui_title" --text "$prompt" --entry \
          --entry-text "$def") || { printf '%s' "$def"; return 141; };;
    kdialog)
      r=$(kdialog --title "$_i18n_gui_title" --inputbox "$prompt" "$def") \
          || { printf '%s' "$def"; return 141; };;
  esac
  printf '%s' "${r:-$def}"
}

ui_preguntar_password(){
  local _i18n_gui_title=; t _i18n_gui_title ui.dialog.network_audit 'Auditoría de red'
  # caja de contraseña (nunca eco); 141 al cancelar, como preguntar()
  local r
  case "$UI" in
    whiptail|dialog)
      r=$("$UI" --title "$_i18n_gui_title" --passwordbox "$1" 10 70 \
          3>&1 1>&2 2>&3) || { printf ''; return 141; };;
    zenity)
      r=$(zenity --title "$_i18n_gui_title" --text "$1" --entry --hide-text) \
          || { printf ''; return 141; };;
    kdialog)
      r=$(kdialog --title "$_i18n_gui_title" --password "$1") \
          || { printf ''; return 141; };;
  esac
  printf '%s' "$r"
}

ui_confirmar(){
  local _i18n_gui_title=; t _i18n_gui_title ui.dialog.network_audit 'Auditoría de red'
  case "$UI" in
    whiptail|dialog) "$UI" --title "$_i18n_gui_title" --yesno "$1" 10 70;;
    zenity) zenity --title "$_i18n_gui_title" --question --text "$1";;
    kdialog) kdialog --title "$_i18n_gui_title" --yesno "$1";;
  esac
}

preguntar(){
  if [ "$SI" -eq 1 ]; then printf '%s' "$2"; return; fi
  if [ -e "$(sesion_condenada_file)" ]; then printf '%s' "${2:-}"; return 141; fi
  if [ "$UI" != consola ]; then ui_preguntar "$1" "${2:-}"; return; fi
  local r
  # EOF (Ctrl-D) imprime el defecto y devuelve 141: los bucles de validación
  # lo usan para no loopear infinitamente sobre una entrada muerta.
  read -r -p "$1 [$2]: " r || { printf '%s' "$2"; return 141; }
  printf '%s' "${r:-$2}"
}

preguntar_password(){
  # contraseña sin eco: read -rs en consola, caja de contraseña en GUI.
  # Cancelar/EOF devuelve 141 con salida vacía (el llamador decide).
  if [ "$SI" -eq 1 ]; then printf ''; return 0; fi
  if [ -e "$(sesion_condenada_file)" ]; then printf ''; return 141; fi
  if [ "$UI" != consola ]; then ui_preguntar_password "$1"; return; fi
  local r
  read -r -s -p "$1: " r || { printf ''; return 141; }
  printf '\n' >&2
  printf '%s' "$r"
}

imprimir_capturas(){
  # pinta ficheros[] numerado (err) con su endpoint anotado cuando se conoce
  local f i=1
  for f in "${ficheros[@]}"; do
    if [ -n "${ep[$f]:-}" ]; then
      printf '  %d) %s  [%s]\n' "$i" "$f" "${ep[$f]}" >&2
    else
      printf '  %d) %s\n' "$i" "$f" >&2
    fi
    i=$((i+1))
  done
}

listar_capturas(){
  # rellena ficheros[] + ep[] y pinta la lista numerada bajo $1; 1 si vacío
  local dir=$1 f ep_r ep_e ep_b ep_c ep_v
  ficheros=()
  while IFS= read -r f; do ficheros+=("$f"); done < <(
    find "$dir" -type f \( -iname '*.cap' -o -iname '*.pcap' -o -iname '*.pcapng' \
      -o -iname '*.ivs' -o -iname '*.hccapx' -o -iname '*.22000' -o -iname '*.wpacc' \) \
      -printf '%T@\t%p\n' 2>/dev/null | sort -rn | cut -f2-)
  if [ "${#ficheros[@]}" -eq 0 ]; then return 1; fi
  # endpoint (ESSID · BSSID · canal) por captura, leído de sus tramas; lo que
  # no se pueda resolver (ficheros vacíos, bloques hcx sin tramas) sale sin nota
  ep=()
  while IFS=$'\t' read -r ep_r ep_e ep_b ep_c; do
    ep_v=$ep_e
    [ "${ep_b:-}" != "-" ] && [ -n "${ep_b:-}" ] && ep_v="$ep_v · $ep_b"
    [ "${ep_c:-}" != "-" ] && [ -n "${ep_c:-}" ] && ep_v="$ep_v · ch $ep_c"
    ep["$ep_r"]="$ep_v"
  done < <(python3 "$SCRIPT_DIR/extras_wifi.py" wifi-endpoints \
             --directorio "$dir" --recursivo 2>/dev/null)
  { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %s "$dir"; t _i18n_text_a bash.navegar_capturas.captures_most_recent 'Capturas en {value} (más recientes primero):' value "$_i18n_field_value"; printf '%s\n' "$_i18n_text_a"; } >&2
  imprimir_capturas
}

navegar_capturas(){
  # lista numerada de capturas crackables bajo $1 (más recientes primero);
  # tras el filtro de válidas se puede responder «eliminar» para borrar las
  # no válidas y volver a ver la lista, o un número para elegir objetivo
  local dir=$1 f v sel es_v
  local -a ficheros=() validas=() filtradas=() invalidas=()
  local -A ep=()
  listar_capturas "$dir" || { local _i18n_text=; t _i18n_text bash.navegar_capturas.captures_under 'no hay capturas bajo {dir}' dir "$dir"; err "$_i18n_text"; return 1; }
  if { local _i18n_text=; t _i18n_text bash.navegar_capturas.filter_valid '¿Filtrar sólo las que producen hash válido (tarda unos segundos por fichero)?'; confirmar "$_i18n_text" \
; }; then
    while IFS= read -r f; do validas+=("$f"); done < <(
      python3 "$SCRIPT_DIR/extras_wifi.py" wifi-validas --directorio "$dir" --lista --recursivo 2>/dev/null)
    for f in "${ficheros[@]}"; do
      es_v=0
      for v in "${validas[@]}"; do [ "$f" = "$v" ] && { es_v=1; break; }; done
      if [ "$es_v" -eq 1 ]; then filtradas+=("$f"); else invalidas+=("$f"); fi
    done
    if [ "${#filtradas[@]}" -gt 0 ]; then
      ficheros=("${filtradas[@]}")
      { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %s "${#ficheros[@]}"; t _i18n_text_a bash.navegar_capturas.filtered_count 'Sólo {value} producen hash válido:' value "$_i18n_field_value"; printf '%s\n' "$_i18n_text_a"; } >&2
      imprimir_capturas
    else
      { local _i18n_text=; t _i18n_text bash.navegar_capturas.filter_none 'ninguna captura pasó el filtro; mostrando todas'; err "$_i18n_text"; }
    fi
  fi
  while :; do
    sel=$({ local _i18n_text=; t _i18n_text bash.navegar_capturas.capture_number 'Número de captura (o «eliminar» para borrar las no válidas)'; preguntar "$_i18n_text" 1; }) || return 141
    case "$sel" in
      eliminar|Eliminar|e|E)
        if [ "${#invalidas[@]}" -eq 0 ]; then
          { local _i18n_text=; t _i18n_text bash.navegar_capturas.delete_none 'no hay capturas no válidas que eliminar (filtra primero)'; err "$_i18n_text"; }
          continue
        fi
        for f in "${invalidas[@]}"; do rm -f -- "$f"; done
        { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %s "${#invalidas[@]}"; t _i18n_text_a bash.navegar_capturas.deleted_invalid 'eliminadas {value} capturas no válidas' value "$_i18n_field_value"; printf '%s\n' "$_i18n_text_a"; } >&2
        invalidas=()
        listar_capturas "$dir" || return 1
        continue
        ;;
    esac
    break
  done
  if ! [[ "$sel" =~ ^[0-9]+$ ]] || [ "$sel" -lt 1 ] || [ "$sel" -gt "${#ficheros[@]}" ]; then
    { local _i18n_text=; t _i18n_text bash.navegar_capturas.number_out_range 'número fuera de rango'; err "$_i18n_text"; }; return 2
  fi
  printf '%s' "${ficheros[$((sel-1))]}"
}

preguntar_ruta(){
  # como preguntar(), pero responder «navegar» lista las capturas del
  # directorio del kit (~/capturas_wifi por defecto) y deja elegir una
  local r dir inicio=$HOME
  r=$({ local _i18n_text=; t _i18n_text bash.preguntar_ruta.route_navigate '{value} (ruta, o «navegar»)' value "$1"; preguntar "$_i18n_text" "${2:-}"; }) || return 141
  case "$r" in
    navegar|"navegar capturas"|Navegar)
      if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        inicio=$(getent passwd "$SUDO_USER" | cut -d: -f6)
      fi
      dir=$({ local _i18n_text=; t _i18n_text bash.preguntar_ruta.directory_navigate 'Directorio a navegar'; preguntar "$_i18n_text" "$inicio/capturas_wifi"; })
      dir=$(ruta_guiada "$dir")
      navegar_capturas "$dir";;
    *) printf '%s' "$r";;
  esac
}

ruta_guiada(){
  local ruta=$1 inicio
  case "$ruta" in
    '~/'*)
      inicio=$HOME
      if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        inicio=$(getent passwd "$SUDO_USER" | cut -d: -f6)
      fi
      [ -n "$inicio" ] || { { local _i18n_text=; t _i18n_text bash.ruta_guiada.could_locate_user 'no se pudo localizar el directorio del usuario'; err "$_i18n_text"; }; return 2; }
      printf '%s/%s' "${inicio%/}" "${ruta#\~/}";;
    *) printf '%s' "$ruta";;
  esac
}

confirmar(){
  if [ "$SI" -eq 1 ]; then return 0; fi
  if [ -e "$(sesion_condenada_file)" ]; then return 1; fi
  if [ "$UI" != consola ]; then ui_confirmar "$1"; return; fi
  local r=
  if [ "$IDIOMA" = en ]; then
    read -r -p "$1 [y/N]: " r || r=""
    case "$r" in y|Y|yes|YES|Yes) return 0;; *) return 1;; esac
  fi
  read -r -p "$1 [s/N]: " r || r=""
  case "$r" in s|S|si|SI|Si|sí|Sí) return 0;; *) return 1;; esac
}

fmt_tiempo(){
  awk -v s="${1:-0}" 'BEGIN{
    if (s < 0) { print "?"; exit }
    if (s < 60) printf "%ds", s
    else if (s < 3600) printf "%dm%02ds", int(s/60), int(s%60)
    else if (s < 86400) printf "%dh%02dm", int(s/3600), int((s%3600)/60)
    else printf "%dd%02dh", int(s/86400), int((s%86400)/3600)
  }'
}

n_rules(){
  awk 'NF==0 || /^#/ {next} {c++} END{print c+0}' "$1"
}

keyspace(){
  local m=$1 k=1 i c
  for ((i=0;i<${#m};i++)); do
    c=${m:i:1}
    if [ "$c" = "?" ]; then
      i=$((i+1))
      c=${m:i:1}
      case "$c" in
        d) k=$((k*10));;
        l|u) k=$((k*26));;
        s) k=$((k*32));;
        a) k=$((k*95));;
        *) k=$((k*1));;
      esac
    fi
  done
  echo "$k"
}

ext_minuscula(){
  local b=${RUTA##*/}
  printf '%s' "${b##*.}" | tr 'A-Z' 'a-z'
}

magic(){
python3 - "$1" <<'PY'
import sys
p = sys.argv[1]
try:
    b = open(p, 'rb').read(8192)
except Exception:
    print('error'); sys.exit()
if b[:4] in (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08'):
    print('zip'); sys.exit()
if b[:5] == b'%PDF-':
    print('pdf'); sys.exit()
if b[:4] == b'Rar!':
    print('rar'); sys.exit()
if b[:6] == b'7z\xbc\xaf\x27\x1c':
    print('7z'); sys.exit()
if b[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
    print('office'); sys.exit()
if b[:4] == b'WPA*':
    print('wifi22000'); sys.exit()
if b[:6] == b'$WPAPSK' or b'WPAPSK' in b[:64]:
    print('wifi_john'); sys.exit()
if b[:4] == b'\x03\xd9\xa2\x9a':
    print('keepass'); sys.exit()
s = b.decode('latin1', 'replace').strip()
s = s.split()[0] if s.split() else s
if s and all(c in '0123456789abcdefABCDEF' for c in s) and len(s) in (16, 32, 40, 64):
    print('raw'); sys.exit()
if '$' in s:
    print('pre'); sys.exit()
print('desconocido')
PY
}

detectar_fmt(){
  local ext tipo
  ext=$(ext_minuscula)
  if [ "$TIPO_ARG" = externo ]; then FMT=externo; return; fi
  if [ "$TIPO_ARG" = wifi ]; then
    case "$ext" in
      22000) FMT=wifi22000;;
      16800|16801) FMT=wifi16800;;
      hccapx) FMT=wifi_hccapx;;
      *) FMT=wifi_cap;;
    esac
    return
  fi
  if [ "$TIPO_ARG" = hash ]; then
    tipo=$(magic "$RUTA")
    case "$tipo" in
      raw) FMT=raw;;
      pre) FMT=pre;;
      *) FMT=$tipo;;
    esac
    return
  fi
  case "$ext" in
    rar) FMT=rar; return;;
    zip) FMT=zip; return;;
    7z|7zip) FMT=7z; return;;
    pdf) FMT=pdf; return;;
    kdb|kdbx) FMT=keepass; return;;
    doc|xls|ppt|dot|xlsb|docx|xlsx|pptx|docm|xlsm|odt|ods|odp|rtf) FMT=office; return;;
    cap|pcap|pcapng|hccapx) FMT=wifi_cap; return;;
    22000) FMT=wifi22000; return;;
  esac
  tipo=$(magic "$RUTA")
  case "$tipo" in
    raw) FMT=raw;;
    pre) FMT=pre;;
    desconocido) FMT=externo;;
    *) FMT=$tipo;;
  esac
}

conv(){
  local out="$DIR/hash.raw"
  "$@" >"$out" 2>"$DIR/conversion.err"
  if ! grep -qE '[$:]' "$out"; then
    { local _i18n_text=; t _i18n_text bash.conv.converter_did_produce 'el conversor no produjo un hash válido'; err "$_i18n_text"; }
    [ -s "$DIR/conversion.err" ] && sed -n '1,6p' "$DIR/conversion.err" >&2
    return 1
  fi
  awk 'index($0,"$") && substr($0,1,1)!="$" {sub(/^[^$]*/,"")} /[$:]/ {print}' "$out" >"$DIR/hash.hc"
  grep -E '[$:]' "$out" >"$DIR/hash.john"
  if [ ! -s "$DIR/hash.hc" ] || [ ! -s "$DIR/hash.john" ]; then
    { local _i18n_text=; t _i18n_text bash.conv.empty_conversion_after 'conversión vacía tras limpiar etiquetas'; err "$_i18n_text"; }
    return 1
  fi
  HASHHC="$DIR/hash.hc"
  HASHJOHN="$DIR/hash.john"
  return 0
}

convertir(){
  HASHHC=$RUTA
  HASHJOHN=$RUTA
  case "$FMT" in
    raw|pre) return 0;;
    rar) conv "$(john_tool rar2john)" "$RUTA" ;;
    zip) conv "$(john_tool zip2john)" "$RUTA" ;;
    7z)
      if perl -MCompress::Raw::Lzma -e1 2>/dev/null; then
        conv perl "$(john_tool 7z2john.pl)" "$RUTA"
      else
        { local _i18n_text=; t _i18n_text bash.convertir.libcompress_raw_lzma 'falta libcompress-raw-lzma-perl (sudo apt-get install -y libcompress-raw-lzma-perl)'; PISTAS[7z]="$_i18n_text"; }
        return 1
      fi;;
    pdf)
      if [ -x "$(john_tool pdf2john.pl)" ]; then
        conv perl "$(john_tool pdf2john.pl)" "$RUTA"
      else
        conv python3 "$(john_tool pdf2john.py)" "$RUTA"
      fi;;
    keepass) conv "$(john_tool keepass2john)" "$RUTA" ;;
    office)
      if python3 -c 'import olefile' 2>/dev/null; then
        conv python3 "$(john_tool office2john.py)" "$RUTA"
      else
        { local _i18n_text=; t _i18n_text bash.convertir.olefile_missing_sudo 'falta olefile (sudo apt-get install -y python3-olefile)'; PISTAS[office]="$_i18n_text"; }
        return 1
      fi;;
    wifi_cap)
      if command -v hcxpcapngtool >/dev/null 2>&1; then
        if hcxpcapngtool -o "$DIR/hash.22000" "$RUTA" >/dev/null 2>&1 && [ -s "$DIR/hash.22000" ]; then
          FMT=wifi22000
          HASHHC="$DIR/hash.22000"
          HASHJOHN="$DIR/hash.22000"
          return 0
        fi
      fi
      { local _i18n_text=; t _i18n_text bash.convertir.hcxtools_attack_john 'sin hcxtools: sólo se puede atacar con john (lento). sudo apt-get install -y aircrack-ng hcxtools'; PISTAS[wifi]="$_i18n_text"; }
      conv "$(john_tool wpapcap2john)" "$RUTA";;
    wifi22000) return 0;;
    wifi_hccapx)
      # hashcat 7 eliminó el modo 2500: el hccapx se convierte al formato wpapsk de john
      if [ -x "$(john_tool hccap2john)" ]; then
        conv "$(john_tool hccap2john)" "$RUTA" && FMT=wifi_john && return 0
      fi
      { local _i18n_text=; t _i18n_text bash.convertir.hccapx_john_convert 'para .hccapx sin john: conviértelo con hcxpcapngtool desde el .cap original'; PISTAS[wifi]="$_i18n_text"; }
      return 1;;
    wifi16800) return 0;;
    externo) return 0;;
    *)
      { local _i18n_text=; t _i18n_text bash.convertir.unsupported_type 'tipo no soportado: {fmt}' fmt "$FMT"; err "$_i18n_text"; }
      return 1;;
  esac
}

identificar_modos(){
  timeout 240 "${CPU_PREFIX[@]}" "$HC" --identify "$HASHHC" 2>/dev/null \
    | awk -F'|' '/^ *[0-9]+ \|/{gsub(/ /,"",$1); if($1 ~ /^[0-9]+$/) print $1}'
}

probe_modo(){
  local out
  out=$(timeout 300 "${CPU_PREFIX[@]}" "$HC" -m "$1" "$HASHHC" -a 3 '?d' --potfile-path "$POT" --quiet 2>&1)
  if printf '%s' "$out" | grep -qiE 'No hashes loaded|Token length exception|Separator missing|unsupported|Token out of range|Error #'; then
    return 1
  fi
  return 0
}

elegir_modo(){
  MODO=""
  if [ -n "$MODO_ARG" ]; then MODO=$MODO_ARG; return 0; fi
  case "$FMT" in
    wifi22000) MODO=22000; return 0;;
    wifi16800) MODO=16800; return 0;;
  esac
  if [ "$FMT" = raw ]; then
    { local _i18n_text=; t _i18n_text bash.elegir_modo.hash_ambiguous_hexadecimal 'hash hexadecimal ambiguo: indica --modo (por ejemplo, 0=MD5, 100=SHA1, 1000=NTLM)'; err "$_i18n_text"; }
    return 1
  fi
  local cands n m
  cands=$(identificar_modos)
  [ -z "$cands" ] && return 1
  n=$(printf '%s\n' "$cands" | grep -c .)
  if [ "$n" -eq 1 ]; then MODO=$cands; return 0; fi
  while read -r m; do
    [ -z "$m" ] && continue
    if probe_modo "$m"; then MODO=$m; return 0; fi
  done <<<"$cands"
  return 1
}

elegir_motor(){
  if [ "$FMT" = externo ]; then
    if [ -z "$EXT_CMD" ]; then { local _i18n_text=; t _i18n_text bash.elegir_motor.external_type_missing 'tipo externo: falta --externo-cmd '"'"'CMD %P'"'"''; err "$_i18n_text"; }; return 1; fi
    MOTOR=externo
    return 0
  fi
  # en wifi 22000/16800 john no puede leer el hash: no ofrecer la opción CPU
  if [ -z "$MOTOR_ARG" ] && [ -t 0 ] && [ -x "$HC" ] && [ -x "$JOHN" ] \
     && [ "$FMT" != wifi22000 ] && [ "$FMT" != wifi16800 ]; then
    # sin --motor explícito y en terminal: dejar elegir (GPU = hashcat HIP,
    # CPU = john; en esta máquina el john del kit es build OMP sin OpenCL)
    local em
    em=$({ local _i18n_text=; t _i18n_text bash.elegir_motor.engine_gpu_hashcat 'Motor: 1) GPU (hashcat) 2) CPU (john) 3) auto (GPU con repliegue a CPU)'; preguntar "$_i18n_text" 3; }) || em=3
    case "$em" in
      1) MOTOR_ARG=hashcat;;
      2) MOTOR_ARG=john;;
      *) MOTOR_ARG=;;
    esac
  fi
  case "$MOTOR_ARG" in
    hashcat|john) MOTOR=$MOTOR_ARG;;
    *) MOTOR=hashcat;;
  esac
  if [ "$MOTOR" = hashcat ] && [ ! -x "$HC" ]; then
    { local _i18n_text=; t _i18n_text bash.elegir_motor.hashcat_found 'hashcat no encontrado en {hc}' hc "$HC"; aviso "$_i18n_text"; }
    MOTOR=john
  fi
  if [ "$MOTOR" = hashcat ]; then
    if [ -z "$MODO" ]; then
      if ! elegir_modo; then
        [ "$FMT" = raw ] && return 1
        { local _i18n_text=; t _i18n_text bash.elegir_motor.hashcat_recognize_hash 'hashcat no reconoce este hash; se usará john'; aviso "$_i18n_text"; }
        MOTOR=john
      fi
    fi
  fi
  if [ "$MOTOR" = john ]; then
    if [ ! -x "$JOHN" ]; then { local _i18n_text=; t _i18n_text bash.elegir_motor.john_found 'john no encontrado en {john}' john "$JOHN"; err "$_i18n_text"; }; return 1; fi
    case "$FMT" in
      wifi22000|wifi16800)
        { local _i18n_text=; t _i18n_text bash.elegir_motor.john_read_format 'john no lee ese formato de wifi ({fmt}); usa --motor hashcat' fmt "$FMT"; err "$_i18n_text"; }
        return 1;;
    esac
    if [ -z "$MODO" ] && [ -n "$MODO_ARG" ]; then MODO=$MODO_ARG; fi
  fi
  return 0
}

detectar_formato_john(){
  FMTJ=$FMTJ_ARG
  [ -n "$FMTJ" ] && return 0
  [ "$MOTOR" = john ] || return 0
  local out
  out=$(timeout 20 "${CPU_PREFIX[@]}" "$JOHN" --pot="$JPOT" --session="$DIR/ses_detect" --wordlist=/dev/null "$HASHJOHN" 2>&1)
  FMTJ=$(printf '%s\n' "$out" | sed -n 's/.*Loaded [0-9]\+ password hash\{1,2\} (\([^ ,]*\).*/\1/p' | head -1)
  return 0
}

calibrar_hashcat(){
  [ "$SIN_CAL" -eq 1 ] && { MEDIDA=0; return 0; }
  local k="hc_$1" val out med=0
  if [ -n "${TASA_CACHE[$k]:-}" ]; then
    TASA_HC=${TASA_CACHE[$k]%% *}
    MEDIDA=${TASA_CACHE[$k]##* }
    return 0
  fi
  out=$(timeout 300 "${CPU_PREFIX[@]}" "$HC" -b -w "$CARGA" -m "$1" 2>/dev/null)
  val=$(printf '%s\n' "$out" | awk '/Speed\.#/{for(i=1;i<=NF;i++){ if($i ~ /^[0-9]+\.?[0-9]*$/ && $(i+1) ~ /^(k|M|G)?H\/s$/){u=$(i+1); v=$i+0; if(u ~ /^k/) v=v*1000; else if(u ~ /^M/) v=v*1000000; else if(u ~ /^G/) v=v*1000000000; printf "%d", v; exit}}}')
  if [ -n "$val" ] && [ "$val" -gt 0 ]; then
    med=1
  else
    case "$1" in
      12500) val=21000;;
      *) val=10000;;
    esac
  fi
  TASA_CACHE[$k]="$val $med"
  TASA_HC=$val
  MEDIDA=$med
}

calibrar_john(){
  MEDIDA=0
  [ "$SIN_CAL" -eq 1 ] && return 0
  [ -n "$FMTJ" ] || return 0
  local out t
  out=$(timeout 240 "${CPU_PREFIX[@]}" "$JOHN" --test=2 --format="$FMTJ" 2>&1)
  t=$(printf '%s\n' "$out" | awk '
    {
      if (match($0, /[0-9]+(\.[0-9]+)?[ ]?[kKmMgG]?[ ]?[cp]\/s real/)) {
        s = substr($0, RSTART, RLENGTH)
        if (match(s, /[0-9]+(\.[0-9]+)?/)) num = substr(s, RSTART, RLENGTH) + 0
        else next
        if (s ~ /K/) num *= 1000
        else if (s ~ /M/) num *= 1000000
        else if (s ~ /G/) num *= 1000000000
        val = num
      }
    } END { if (val > 0) printf "%d", val; else print 0 }')
  if [ -n "$t" ] && [ "$t" -gt 0 ]; then
    TASA_JOHN=$t
    MEDIDA=1
  fi
  return 0
}

preparar_externo(){
  EXT_ARGV=()
  mapfile -d '' -t EXT_ARGV < <(python3 -c 'import shlex,sys; a=shlex.split(sys.argv[1]); sys.exit(2) if a.count("%P") != 1 or not a else sys.stdout.buffer.write(b"\0".join(x.encode() for x in a)+b"\0")' "$EXT_CMD")
  if [ ${#EXT_ARGV[@]} -eq 0 ]; then
    { local _i18n_text=; t _i18n_text bash.preparar_externo.requires_valid_command '--externo-cmd requiere una orden válida con %P como argumento independiente'; err "$_i18n_text"; }
    return 1
  fi
  local n=0 a
  for a in "${EXT_ARGV[@]}"; do [ "$a" = '%P' ] && n=$((n+1)); done
  [ "$n" -eq 1 ] || { { local _i18n_text=; t _i18n_text bash.preparar_externo.requires_single_p '--externo-cmd requiere un único %P'; err "$_i18n_text"; }; return 1; }
}

ejecutar_externo(){
  local pw=$1 i
  local -a argv=("${EXT_ARGV[@]}")
  for i in "${!argv[@]}"; do
    [ "${argv[$i]}" = '%P' ] && argv[$i]=$pw
    [ "${argv[$i]}" = '%F' ] && argv[$i]=$RUTA
  done
  timeout 15 "${argv[@]}"
}

calibrar_externo(){
  # Un verificador puede tener efectos secundarios; no se invoca para calibrarlo.
  TASA_EXT=100
  MEDIDA=0
  return 0
}

tasa_de(){
  case "$1" in
    hashcat) echo "$TASA_HC";;
    john) echo "$TASA_JOHN";;
    externo) echo "$TASA_EXT";;
    rainbow) echo 40;;
    *) echo 10000;;
  esac
}

agregar_wl(){
  local nom=$1 cand=$2 wl=$3 regla=$4
  case "$MOTOR" in
    hashcat)
      local -a args=("$HC" --restore-disable -w "$CARGA" -m "$MODO" --potfile-path "$POT" -a 0 "$HASHHC" "$wl")
      [ -n "$regla" ] && args+=(-r "$RULES/$regla.rule")
      agregar_job "$nom" hashcat "$cand" "${args[@]}";;
    john)
      local -a args=("$JOHN" "--pot=$JPOT" "--session=$DIR/ses_$nom" "--wordlist=$wl")
      [ -n "$regla" ] && args+=(--rules)
      [ -n "$FMTJ" ] && args+=("--format=$FMTJ")
      args+=("$HASHJOHN")
      agregar_job "$nom" john "$cand" "${args[@]}";;
    externo)
      agregar_job "$nom" externo "$cand" "$wl";;
  esac
}

agregar_mascara(){
  local nom=$1 cand=$2 m=$3
  case "$MOTOR" in
    hashcat) agregar_job "$nom" hashcat "$cand" "$HC" --restore-disable -w "$CARGA" -m "$MODO" --potfile-path "$POT" -a 3 "$HASHHC" "$m";;
    john)
      local -a args=("$JOHN" "--pot=$JPOT" "--session=$DIR/ses_$nom" "--mask=$m")
      [ -n "$FMTJ" ] && args+=("--format=$FMTJ")
      args+=("$HASHJOHN")
      agregar_job "$nom" john "$cand" "${args[@]}";;
  esac
}

agregar_job(){
  local idx=${#JOBS[@]} name="JOB_CMD_${#JOBS[@]}"
  JOBS+=("$1|$2|$3")
  shift 3
  declare -ag "$name=()"
  local -n args_ref="$name"
  args_ref=("$@")
}

wl_o(){
  local wl
  wl=$(buscar_wl "$1") || return 0
  printf '%s|%s\n' "$wl" "$2"
}

lista_nivel(){
  local w
  case $1 in
    1)
      if [ ${#WL_CUSTOM[@]} -gt 0 ]; then
        for w in "${WL_CUSTOM[@]}"; do printf '%s|\n' "$w"; done
      else
        wl_o custom.txt ""
        wl_o stupid-ones-in-production.txt ""
        wl_o unkown-azul.txt ""
        wl_o Spanish_Pwdb_top-150.txt ""
        wl_o lang-spanish.txt ""
      fi;;
    2)
      if [ ${#WL_CUSTOM[@]} -gt 0 ]; then
        for w in "${WL_CUSTOM[@]}"; do printf '%s|best66\n' "$w"; done
      else
        wl_o days.txt best66
        wl_o months.txt best66
        wl_o Most-Popular-Letter-Passes.txt ""
        wl_o scraped-JWT-secrets.txt ""
      fi;;
    3)
      wl_o Merriam-Webster-SCRABBLE-4thEdition.txt best66
      wl_o SCRABBLE-large.txt best66
      wl_o darkc0de.txt best66
      wl_o RAE_spanish_105582_words.txt best66
      wl_o moby-spanish.txt best66
      wl_o Spanish_common-usernames-and-passwords.txt "";;
    4)
      wl_o Pwdb_top-10000000.txt ""
      wl_o rockyou.txt ""
      wl_o rockyou.txt best66;;
  esac
}

preparar_variantes(){
  local -a semillas=("${WL_CUSTOM[@]}")
  local personalizada
  if [ ${#semillas[@]} -eq 0 ]; then
    personalizada=$(buscar_wl custom.txt || true)
    [ -n "$personalizada" ] && semillas=("$personalizada")
  fi
  if [ ${#semillas[@]} -eq 0 ]; then
    { local _i18n_text=; t _i18n_text bash.preparar_variantes.wordlists_custom_txt '--ampliar: usa --wl o wordlists/custom.txt para las variantes; sólo se añadirán máscaras'; aviso "$_i18n_text"; }
    return 0
  fi
  python3 "$SCRIPT_DIR/generar_variantes.py" --salida "$DIR" "${semillas[@]}" >/dev/null || {
    { local _i18n_text=; t _i18n_text bash.preparar_variantes.variants_could_prepared 'no se pudieron preparar las variantes'; err "$_i18n_text"; }
    return 1
  }
}

planificar(){
  JOBS=()
  local nivel wl regla nombre cand lines rl wl_az wl_d wl_c
  for ((nivel=NIVEL_DE; nivel<=NIVEL_HA; nivel++)); do
    if [ "$nivel" -le 4 ]; then
      while IFS='|' read -r wl regla; do
        [ -z "$wl" ] && continue
        [ -f "$wl" ] || continue
        lines=$(wc -l < "$wl")
        rl=0
        if [ -n "$regla" ] && [ -f "$RULES/$regla.rule" ]; then
          rl=$(n_rules "$RULES/$regla.rule")
        else
          regla=
        fi
        if [ "$MOTOR" = externo ]; then
          regla=
          cand=$lines
        elif [ "$MOTOR" = john ]; then
          if [ -n "$regla" ]; then cand=$((lines*36)); else cand=$lines; fi
        else
          if [ -n "$regla" ] && [ "$rl" -gt 0 ]; then cand=$((lines*rl)); else cand=$lines; fi
        fi
        nombre="n${nivel}_$(basename "$wl" .txt)${regla:+_$regla}"
        nombre=$(printf '%s' "$nombre" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-48)
        agregar_wl "$nombre" "$cand" "$wl" "$regla"
      done < <(lista_nivel "$nivel")
    fi
    if [ "$AMPLIAR" -eq 1 ] && [ "$MOTOR" != externo ]; then
      if [ "$nivel" -eq 1 ]; then
        agregar_mascara n1_extra_pin_4d 10000 '?d?d?d?d'
      elif [ "$nivel" -eq 2 ]; then
        for nombre in casos anios sufijos_2d prefijos_2d uniones; do
          wl="$DIR/extra_${nombre}.txt"
          if [ -s "$wl" ]; then
            lines=$(wc -l < "$wl")
            agregar_wl "n2_extra_$nombre" "$lines" "$wl" ""
          fi
        done
        agregar_mascara n2_extra_pin_6d 1000000 '?d?d?d?d?d?d'
      fi
    fi
    if [ "$nivel" -eq 4 ] && [ "$MOTOR" = hashcat ]; then
      wl_az=$(buscar_wl unkown-azul.txt || true)
      wl_d=$(buscar_wl days.txt || true)
      wl_c=$(buscar_wl custom.txt || true)
      if [ -n "$wl_az" ] && [ -n "$wl_d" ]; then
        cand=$(($(wc -l < "$wl_az") * $(wc -l < "$wl_d")))
        agregar_job "n4_comb_azul_x_dias" hashcat "$cand" \
          "$HC" --restore-disable -w "$CARGA" -m "$MODO" --potfile-path "$POT" -a 1 "$HASHHC" "$wl_az" "$wl_d"
      fi
      if [ -n "$wl_c" ]; then
        lines=$(wc -l < "$wl_c")
        agregar_job "n4_hibrido_custom_6digitos" hashcat "$((lines*1000000))" \
          "$HC" --restore-disable -w "$CARGA" -m "$MODO" --potfile-path "$POT" -a 6 "$HASHHC" "$wl_c" '?d?d?d?d?d?d'
      fi
    fi
    if [ "$nivel" -eq 5 ]; then
      local msk nom i=1
      for msk in '?d?d?d?d?d?d?d?d' '?d?d?d?d?l?l?l?l' '?l?l?l?l?l?l?d?d'; do
        if [ "$MOTOR" = externo ]; then continue; fi
        cand=$(keyspace "$msk")
        nom="n5_mascara_$(printf '%s' "$msk" | tr -c 'A-Za-z0-9' '_')"
        agregar_mascara "$nom" "$cand" "$msk"
        i=$((i+1))
      done
      if [ "$FMT" = raw ] && { [ "$MODO" = 0 ] || [ "$MODO" = 100 ]; }; then
        if ls "$RC_TAB"/*.rt >/dev/null 2>&1 && [ -x "$RC_BIN/rcrack" ]; then
          cand=0
          agregar_job "n5_rainbow_tablas" rainbow "$cand" "$RC_BIN/rcrack" "$RC_TAB"/*.rt -l "$HASHHC"
        fi
      fi
    fi
  done
}

imprimir_pistas(){
  local k
  [ ${#PISTAS[@]} -eq 0 ] && return 0
  { local _i18n_text_a=; t _i18n_text_a bash.imprimir_pistas.optional_tools_missing 'Herramientas opcionales que faltan:'; printf '\n%s\n' "$_i18n_text_a"; }
  for k in "${!PISTAS[@]}"; do printf '  - %s\n' "${PISTAS[$k]}"; done
  printf '\n'
}

mostrar_plan(){
  local i=1 idx=0 total=0 t nom mot cand visible
  { local _i18n_text_a= _i18n_field_value= _i18n_field_detail= _i18n_field_context=; printf -v _i18n_field_value %s "$MOTOR"; printf -v _i18n_field_detail %s "${MODO:+, modo $MODO}"; printf -v _i18n_field_context %s "$NIVEL"; t _i18n_text_a bash.mostrar_plan.attack_plan_engine 'Plan de ataque (motor: {value}{detail}) — nivel {context}' value "$_i18n_field_value" detail "$_i18n_field_detail" context "$_i18n_field_context"; printf '\n%s\n' "$_i18n_text_a"; }
  { local _i18n_column_job= _i18n_column_engine= _i18n_column_candidates= _i18n_column_time=; t _i18n_column_job bash.mostrar_plan.job trabajo; t _i18n_column_engine bash.mostrar_plan.engine motor; t _i18n_column_candidates bash.mostrar_plan.candidates candidatos; t _i18n_column_time bash.mostrar_plan.time tiempo; printf '%-3s %-42s %-8s %14s %10s\n' '#' "$_i18n_column_job" "$_i18n_column_engine" "$_i18n_column_candidates" "$_i18n_column_time"; }
  printf '%s\n' '-----------------------------------------------------------------------'
  for job in "${JOBS[@]}"; do
    if [ "${JOB_SKIP[$idx]:-0}" -eq 1 ]; then idx=$((idx+1)); continue; fi
    IFS='|' read -r nom mot cand <<<"$job"
    t=$(awk -v c="$cand" -v r="$(tasa_de "$mot")" 'BEGIN{ if(r<=0 || c<=0) print -1; else printf "%d", c/r }')
    if [ "$t" -lt 0 ]; then
      visible='?'
    else
      total=$((total+t))
      visible=$(fmt_tiempo "$t")
    fi
    printf '%-3s %-42s %-8s %14s %10s\n' "$i" "$nom" "$mot" "$cand" "$visible"
    i=$((i+1))
    idx=$((idx+1))
  done
  printf '%s\n' '-----------------------------------------------------------------------'
  { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %s "$(fmt_tiempo "$total")"; t _i18n_text_a bash.mostrar_plan.estimated_total 'Total estimado: {value}' value "$_i18n_field_value"; printf %s "$_i18n_text_a"; }
  [ "$i" -eq 1 ] && { local _i18n_text_a=; t _i18n_text_a bash.mostrar_plan.jobs '(sin trabajos)'; printf ' %s' "$_i18n_text_a"; }
  printf '\n'
  { local _i18n_text_a=; t _i18n_text_a bash.mostrar_plan.indicative_estimate_jobs 'Estimación orientativa; los trabajos con tiempo ? no entran en el total.'; printf '%s\n' "$_i18n_text_a"; }
  if [ "$MOTOR" = hashcat ]; then
    if [ "$MEDIDA" -eq 1 ]; then
      { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %s "$TASA_HC"; t _i18n_text_a bash.mostrar_plan.measured_speed_h 'Velocidad medida: {value} H/s' value "$_i18n_field_value"; printf '%s\n' "$_i18n_text_a"; }
    else
      { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %s "$TASA_HC"; t _i18n_text_a bash.mostrar_plan.approximate_speed_h 'Velocidad aproximada: {value} H/s (medición omitida o fallida)' value "$_i18n_field_value"; printf '%s\n' "$_i18n_text_a"; }
    fi
  fi
  if [ "$MOTOR" = john ]; then
    if [ "$MEDIDA" -eq 1 ]; then
      { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %s "$TASA_JOHN"; t _i18n_text_a bash.mostrar_plan.measured_speed_john 'Velocidad medida (john): {value} H/s' value "$_i18n_field_value"; printf '%s\n' "$_i18n_text_a"; }
    else
      { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %s "$TASA_JOHN"; t _i18n_text_a bash.mostrar_plan.approximate_speed_john 'Velocidad aproximada (john): {value} H/s' value "$_i18n_field_value"; printf '%s\n' "$_i18n_text_a"; }
    fi
  fi
  [ "$DRY" -eq 1 ] && { local _i18n_text_a=; t _i18n_text_a bash.mostrar_plan.dry_run_nothing '(dry-run: no se ejecuta nada)'; printf '%s\n' "$_i18n_text_a"; }
  imprimir_pistas
  printf '\n'
}

tiempo_trabajo(){
  local cand=$1 mot=$2
  awk -v c="$cand" -v r="$(tasa_de "$mot")" 'BEGIN{ if(r<=0 || c<=0) print 0; else printf "%d", c/r }'
}

bucle_externo(){
  local wl=$1 pw
  while IFS= read -r pw; do
    [ -z "$pw" ] && continue
    if ejecutar_externo "$pw" >>"$DIR/externo.log" 2>&1; then
      printf '%s' "$pw" >"$PASSFILE.tmp"
      mv "$PASSFILE.tmp" "$PASSFILE"
      return 0
    fi
  done < "$wl"
  return 1
}

extraer_pass(){
  local tmp="$PASSFILE.tmp" line pass
  : > "$tmp"
  if [ "$MOTOR" = hashcat ] && [ -s "$POT" ] && [ -n "$MODO" ]; then
    line=$("$HC" -m "$MODO" "$HASHHC" --potfile-path "$POT" --show --outfile-format 2 2>/dev/null | head -1)
    [ -n "$line" ] && printf '%s' "$line" > "$tmp"
  fi
  if [ ! -s "$tmp" ] && [ -s "$JPOT" ]; then
    # El pot de john es "hash:contrasena"; la contrasena puede contener dos puntos,
    # así que se corta sólo en el primero (el hash nunca los lleva).
    python3 - "$JPOT" "$tmp" <<'PY'
import sys
ruta_pot, destino = sys.argv[1], sys.argv[2]
with open(ruta_pot, 'rb') as archivo:
    for linea in archivo:
        if b':' in linea:
            with open(destino, 'wb') as salida:
                salida.write(linea.split(b':', 1)[1].rstrip(b'\r\n'))
            sys.exit(0)
sys.exit(1)
PY
  fi
  if [ -s "$tmp" ]; then
    mv "$tmp" "$PASSFILE"
    return 0
  fi
  rm -f "$tmp"
  return 1
}

extraer_rainbow_pass(){
  python3 - "$RUTA" "$DIR/n5_rainbow_tablas.log" "$PASSFILE.tmp" "$MODO" <<'PY'
import hashlib
import re
import sys

algoritmo = {'0': 'md5', '100': 'sha1'}.get(sys.argv[4])
if not algoritmo:
    sys.exit(1)
objetivo = open(sys.argv[1], encoding='ascii').read().strip().lower()
with open(sys.argv[2], encoding='utf-8', errors='replace') as registro:
    for linea in registro:
        match = re.fullmatch(r'plaintext of ([0-9a-fA-F]+) is (.*)\n?', linea)
        if not match or match.group(1).lower() != objetivo:
            continue
        candidato = match.group(2).rstrip('\r\n')
        if hashlib.new(algoritmo, candidato.encode()).hexdigest() == objetivo:
            with open(sys.argv[3], 'wb') as destino:
                destino.write(candidato.encode())
            sys.exit(0)
sys.exit(1)
PY
  if [ -s "$PASSFILE.tmp" ]; then
    mv "$PASSFILE.tmp" "$PASSFILE"
    return 0
  fi
  return 1
}

ejecutar(){
  local i=1 idx=0 nom mot cand
  for job in "${JOBS[@]}"; do
    if [ "${JOB_SKIP[$idx]:-0}" -eq 1 ]; then idx=$((idx+1)); continue; fi
    IFS='|' read -r nom mot cand <<<"$job"
    local -n args_ref="JOB_CMD_$idx"
    info "[$i/${#JOBS[@]}] $nom · $mot · ~$(fmt_tiempo "$(tiempo_trabajo "$cand" "$mot")")"
    case "$mot" in
      hashcat|john)
        "${CPU_PREFIX[@]}" "${args_ref[@]}" </dev/null >>"$DIR/$nom.log" 2>&1;;
      rainbow)
        (cd "$RC_BIN" && "${args_ref[@]}") >>"$DIR/$nom.log" 2>&1;;
      externo)
        bucle_externo "${args_ref[0]}" || true;;
    esac
    if [ "$mot" = rainbow ] && extraer_rainbow_pass; then
      FASE=$nom
      MOTOR=rainbow
      return 0
    fi
    if [ -s "$PASSFILE" ]; then FASE=$nom; return 0; fi
    if extraer_pass; then FASE=$nom; return 0; fi
    if [ "$INT" -eq 1 ]; then
      FASE_INTERRUMPIDA=$nom
      { local _i18n_text=; t _i18n_text bash.ejecutar.interrupted_user 'interrumpido por el usuario'; aviso "$_i18n_text"; }
      break
    fi
    i=$((i+1))
    idx=$((idx+1))
  done
  return 1
}

verificar(){
  local p=$1 algoritmo=
  case "$FMT" in
    rar|zip|7z)
      if 7z t -p"$p" -y "$RUTA" >/dev/null 2>&1; then
        local _i18n_count= _i18n_contents=
        _i18n_count=$(7z l -p"$p" -y "$RUTA" 2>/dev/null | awk '/^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] / && $0 !~ /[0-9] files$/{c++} END{printf "%d", c+0}')
        t _i18n_contents cli.result.verified_contents 'contenido verificado: {count} ficheros' count "$_i18n_count"
        printf '    %s\n' "$_i18n_contents"
        return 0
      fi
      return 1;;
    pdf)
      pdfinfo -upw "$p" "$RUTA" >/dev/null 2>&1 && return 0
      return 1;;
    office)
      return 2;;
    externo)
      return 0;;
    raw)
      case "$MODO" in
        0) algoritmo=md5;; 100) algoritmo=sha1;; 1400) algoritmo=sha256;;
      esac
      if [ -z "$algoritmo" ]; then
        case "${FMTJ,,}" in
          raw-md5) algoritmo=md5;; raw-sha1) algoritmo=sha1;;
          raw-sha256) algoritmo=sha256;;
        esac
      fi
      [ -n "$algoritmo" ] || return 2
      python3 - "$RUTA" "$PASSFILE" "$algoritmo" <<'PY'
import hashlib
import sys

algoritmo = sys.argv[3]
objetivo = open(sys.argv[1], encoding='ascii').read().strip().lower()
candidato = open(sys.argv[2], 'rb').read()
sys.exit(0 if hashlib.new(algoritmo, candidato).hexdigest() == objetivo else 1)
PY
      return $?;;
    *)
      return 2;;
  esac
}

guardar_resultado(){
  local pass=$1 ver=$2 tmp fase_publica
  fase_publica=${FASE%%_*}
  case "$FASE" in n1_extra_*|n2_extra_*) fase_publica=$FASE;; esac
  tmp=$(mktemp "$DIR/.res.XXXXXX")
  {
    printf 'fecha=%s\n' "$(date -Is)"
    if [ "$GUARDAR_SECRETOS" -eq 1 ]; then
      printf 'objetivo=%s\n' "$RUTA"
      printf 'fase=%s\n' "$FASE"
    else
      printf 'objetivo=omitido\n'
      printf 'fase=%s\n' "$fase_publica"
    fi
    printf 'objetivo_id=%s\n' "$OBJ_ID"
    printf 'tipo=%s\n' "$FMT"
    printf 'motor=%s\n' "$MOTOR"
    printf 'modo=%s\n' "${MODO:-n/a}"
    if [ "$GUARDAR_SECRETOS" -eq 1 ]; then
      printf 'contrasena=%s\n' "$pass"
    else
      printf 'contrasena=omitida\n'
    fi
    printf 'verificacion=%s\n' "$ver"
  } > "$tmp"
  mv "$tmp" "$DIR/resultado.txt"
}

resumen_final(){
  local pass ver rc ver_txt fase_publica
  pass=$(cat "$PASSFILE" 2>/dev/null || true)
  if [ -n "$pass" ]; then
    if [ "$GUARDAR_SECRETOS" -eq 1 ] || [ "$MOSTRAR_SECRETOS" -eq 1 ]; then
      { local _i18n_text=; t _i18n_text bash.resumen_final.candidate_found 'CANDIDATO ENCONTRADO'; ok "$_i18n_text: $pass"; }
    else
      { local _i18n_text=; t _i18n_text bash.resumen_final.candidate_found_hidden 'CANDIDATO ENCONTRADO (oculto; usa --mostrar-secretos o --guardar-secretos; el menú lo pregunta)'; ok "$_i18n_text"; }
    fi
    fase_publica=${FASE%%_*}
    case "$FASE" in n1_extra_*|n2_extra_*) fase_publica=$FASE;; esac
    { local _i18n_text_a= _i18n_text_b= _i18n_field_value= _i18n_field_detail=; printf -v _i18n_field_value %s "$fase_publica"; printf -v _i18n_field_detail %s "$MOTOR"; t _i18n_text_a bash.resumen_final.phase 'fase: {value}' value "$_i18n_field_value"; t _i18n_text_b bash.resumen_final.engine 'motor: {detail}' detail "$_i18n_field_detail"; printf '    %s · %s\n' "$_i18n_text_a" "$_i18n_text_b"; }
    verificar "$pass"
    rc=$?
    case $rc in
      0) ver="ok"; { local _i18n_text=; t _i18n_text bash.resumen_final.correct_external_verification 'verificación externa correcta'; ver_txt="$_i18n_text"; };;
      1) ver="rechazado"; { local _i18n_text=; t _i18n_text bash.resumen_final.external_verification_rejects 'la verificación externa RECHAZA el candidato'; ver_txt="$_i18n_text"; };;
      *) ver="motor"; { local _i18n_text=; t _i18n_text bash.resumen_final.match_depending_engine 'coincidencia según el motor; sin verificación independiente'; ver_txt="$_i18n_text"; };;
    esac
    printf '    %s\n' "$ver_txt"
    guardar_resultado "$pass" "$ver"
    { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %s "$DIR"; t _i18n_text_a bash.resumen_final.job 'trabajo: {value}' value "$_i18n_field_value"; printf '    %s\n' "$_i18n_text_a"; }
    [ "$rc" -eq 1 ] && return 2
    return 0
  fi
  { local _i18n_text=; t _i18n_text bash.resumen_final.password_found_levels 'no se encontró la contraseña con los niveles {nivel}' nivel "$NIVEL"; err "$_i18n_text"; }
  { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %d "${#JOBS[@]}"; t _i18n_text_a bash.resumen_final.executed_jobs 'trabajos ejecutados: {value}' value "$_i18n_field_value"; printf '    %s\n' "$_i18n_text_a"; }
  { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %s "$DIR"; t _i18n_text_a bash.resumen_final.logs 'logs: {value}' value "$_i18n_field_value"; printf '    %s\n' "$_i18n_text_a"; }
  { local _i18n_text_a=; t _i18n_text_a bash.resumen_final.suggests_install_optional 'sugiere: --nivel 4-5, --max-min 0, o instalar herramientas opcionales'; printf '    %s\n' "$_i18n_text_a"; }
  return 1
}

mostrar_equivalente(){
  { local _i18n_text_a=; t _i18n_text_a bash.mostrar_equivalente.equivalent_command_repeat 'Comando equivalente para repetir sin el menú:'; printf '\n%s\n' "$_i18n_text_a"; }
  printf '  '
  local a ocultar=0
  for a in "$@"; do
    if [ "$ocultar" -eq 1 ]; then { local _i18n_text_a=; t _i18n_text_a bash.mostrar_equivalente.password 'contraseña'; printf '«%s» ' "$_i18n_text_a"; }; ocultar=0; continue; fi
    if [ "$a" = --pass ]; then printf '%s ' "$a"; ocultar=1; continue; fi
    case "$a" in
      *[!A-Za-z0-9._/:=@%+-]*) printf '%q ' "$a";;
      *) printf '%s ' "$a";;
    esac
  done
  printf '\n\n'
}

# --- objetivo en memoria -------------------------------------------------
# El objetivo elegido (BSSID/ESSID/canal) y la interfaz monitor activa se
# guardan en variables globales y se sincronizan con un fichero de estado
# para que sobrevivan a las rondas que corren en subshell. Lo borra todo
# "Desactivar modo monitor" en lo relativo a la interfaz; el objetivo se
# mantiene hasta elegir otro.
OBJ_BSSID=""
OBJ_ESSID=""
OBJ_CANAL=""
OBJ_MON=""
OBJ_FILE="${XDG_STATE_HOME:-$HOME/.local/state}/kit-auditoria-claves/objetivo.env"

guardar_objetivo(){
  mkdir -p -- "$(dirname -- "$OBJ_FILE")" 2>/dev/null || return 0
  { printf 'OBJ_BSSID=%q\n' "$OBJ_BSSID"
    printf 'OBJ_ESSID=%q\n' "$OBJ_ESSID"
    printf 'OBJ_CANAL=%q\n' "$OBJ_CANAL"
    printf 'OBJ_MON=%q\n' "$OBJ_MON"; } > "$OBJ_FILE" 2>/dev/null || true
}

cargar_objetivo(){
  # shellcheck disable=SC1090
  [ -f "$OBJ_FILE" ] && . "$OBJ_FILE" 2>/dev/null
  return 0
}

monitor_activo(){
  iw dev 2>/dev/null | awk '$1=="Interface"{n=$2} $1=="type" && $2=="monitor"{print n; exit}'
}

refrescar_monitor(){
  local m
  m=$(monitor_activo)
  if [ -n "$m" ] && [ "$m" != "$OBJ_MON" ]; then
    OBJ_MON=$m
    guardar_objetivo
  elif [ -z "$m" ] && [ -n "$OBJ_MON" ]; then
    OBJ_MON=""
    guardar_objetivo
  fi
}

mostrar_objetivo(){
  if [ -z "$OBJ_BSSID" ] && [ -z "$OBJ_ESSID" ]; then
    { local _i18n_text_a=; t _i18n_text_a bash.mostrar_objetivo.target_scan_choose '(sin objetivo: usa "Escanear y elegir")'; printf '    %s\n' "$_i18n_text_a"; }
  else
    { local _i18n_text_a= _i18n_text_b= _i18n_text_c= _i18n_field_value= _i18n_field_detail= _i18n_field_context=; printf -v _i18n_field_value %s "${OBJ_ESSID:-?}"; printf -v _i18n_field_detail %s "${OBJ_BSSID:-?}"; printf -v _i18n_field_context %s "${OBJ_CANAL:-?}"; t _i18n_text_a bash.mostrar_objetivo.essid 'ESSID: {value}' value "$_i18n_field_value"; t _i18n_text_b bash.mostrar_objetivo.bssid 'BSSID: {detail}' detail "$_i18n_field_detail"; t _i18n_text_c bash.mostrar_objetivo.channel 'canal: {context}' context "$_i18n_field_context"; printf '    %s · %s · %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c"; }
  fi
  if [ -n "$OBJ_MON" ]; then
    { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %s "$OBJ_MON"; t _i18n_text_a bash.mostrar_objetivo.active_monitor 'monitor activo: {value}' value "$_i18n_field_value"; printf '    %s\n' "$_i18n_text_a"; }
  else
    { local _i18n_text_a=; t _i18n_text_a bash.mostrar_objetivo.monitor_disabled 'monitor: desactivado'; printf '    %s\n' "$_i18n_text_a"; }
  fi
}

escanear_diferido_reciente(){
  # imprime "<min>|<log>" si hay un escaneo diferido de menos de 10 min con
  # líneas AP: tras un escaneo diferido la red vuelve sola; al reconectar,
  # la lista guardada permite elegir objetivo sin reescanear (y sin volver
  # a tumbar el SSH)
  local dir f m
  dir=$(mon_diferido_dir)
  f=$(ls -t "$dir"/wifi-escanear_*.log 2>/dev/null | head -1)
  [ -n "$f" ] || return 1
  m=$(( ( $(date +%s) - $(stat -c %Y -- "$f" 2>/dev/null || echo 0) ) / 60 ))
  { [ "$m" -ge 0 ] && [ "$m" -lt 10 ]; } || return 1
  grep -q 'restaurado' "$f" || return 1
  grep -q '^AP ' "$f" || return 1
  printf '%s|%s' "$m" "$f"
}

escanear_ultima_lista(){
  # la última lista de APs guardada (diferida o clásica), sin límite de
  # edad: tras un ciclo diferido vuelves al menú sin objetivo elegido y
  # reescanear costaría otra caída de red; aquí se elige sin tocar hardware
  local dir f
  dir=$(mon_diferido_dir)
  while IFS= read -r f; do
    grep -q '^AP ' "$f" 2>/dev/null && { printf '%s' "$f"; return 0; }
  done < <(ls -t "$dir"/wifi-escanear_*.log 2>/dev/null)
  return 1
}

escanear_elegir(){
  # presenta la lista de APs (formato del módulo wifi-escanear) y guarda el
  # objetivo elegido en memoria; con MULTI_OBJETIVOS=1 admite varios números
  # separados por comas (espacios ignorados) y rellena OBJ_BSSID_LISTA/
  # OBJ_CANAL_LISTA además del objetivo único (el primero, para memoria)
  local salida=$1 interfaz=$2 numero linea bssid canal resto
  OBJ_BSSID_LISTA=""; OBJ_CANAL_LISTA=""
  while true; do
    { local _i18n_text_a=; t _i18n_text_a bash.escanear_elegir.targets_seen_signal 'Objetivos vistos (por señal):'; printf '\n%s\n' "$_i18n_text_a"; }
    local _i18n_channel=
    t _i18n_channel wifi.scan.channel_column canal
    printf '%s\n' "$salida" | awk -v channel="$_i18n_channel" '$1=="AP"{printf "  %s) %s  BSSID %s  %s %s  %s dBm\n", $2, substr($0, index($0,$6)), $3, channel, $4, $5}'
    if [ "${MULTI_OBJETIVOS:-0}" = 1 ]; then
      numero=$({ local _i18n_text=; t _i18n_text bash.escanear_elegir.target_numbers_choose 'Número de los objetivos (0 = no elegir, varios = separar por comas)'; preguntar "$_i18n_text" '1'; })
      numero=${numero//[[:space:]]/}
      [ "$numero" = 0 ] && return 1
      local nn primera=""
      for nn in ${numero//,/ }; do
        linea=$(printf '%s\n' "$salida" | awk -v n="$nn" '$1=="AP" && $2==n {print; exit}')
        [ -n "$linea" ] || { { local _i18n_text=; t _i18n_text bash.escanear_elegir.number_listed 'número fuera de la lista'; err "$_i18n_text"; }; continue; }
        [ -n "$primera" ] || primera="$linea"
        OBJ_BSSID_LISTA+="${OBJ_BSSID_LISTA:+,}$(printf '%s' "$linea" | awk '{print $3}')"
        OBJ_CANAL_LISTA+="${OBJ_CANAL_LISTA:+,}$(printf '%s' "$linea" | awk '{print $4}')"
      done
      [ -n "$OBJ_BSSID_LISTA" ] || continue
      linea="$primera"
    else
    numero=$({ local _i18n_text=; t _i18n_text bash.escanear_elegir.target_number_choose 'Número del objetivo (0 = no elegir)'; preguntar "$_i18n_text" '1'; })
    [ "$numero" = 0 ] && return 1
    linea=$(printf '%s\n' "$salida" | awk -v n="$numero" '$1=="AP" && $2==n {print; exit}')
    [ -n "$linea" ] || { { local _i18n_text=; t _i18n_text bash.escanear_elegir.number_listed 'número fuera de la lista'; err "$_i18n_text"; }; continue; }
    fi
    bssid=$(printf '%s' "$linea" | awk '{print $3}')
    canal=$(printf '%s' "$linea" | awk '{print $4}')
    resto=$(printf '%s' "$linea" | awk '{out=""; for(i=6;i<=NF;i++) out=out (i>6?" ":"") $i; print out}')
    OBJ_BSSID=$bssid
    OBJ_CANAL=$canal
    OBJ_ESSID=$resto
    guardar_objetivo
    { local _i18n_text=; t _i18n_text bash.escanear_elegir.target_memory_essid 'objetivo en memoria: ESSID='"'"'{obj_essid}'"'"' BSSID={obj_bssid} canal={obj_canal} (monitor: {obj_mon})' obj_essid "$OBJ_ESSID" obj_bssid "$OBJ_BSSID" obj_canal "$OBJ_CANAL" obj_mon "${OBJ_MON:-$interfaz}"; ok "$_i18n_text"; }
    return 0
  done
}

escanear_objetivo(){
  local interfaz por_defecto salida rc r guardado mon_fallido
  cargar_objetivo
  refrescar_monitor
  por_defecto=${OBJ_MON:-$(iw dev 2>/dev/null | awk '$1=="Interface"{print $2; exit}')}
  # ¿hay un escaneo diferido reciente? ofrecer la lista guardada antes de
  # volver a tocar el hardware
  if guardado=$(escanear_diferido_reciente); then
    if { local _i18n_text=; t _i18n_text bash.escanear_objetivo.lazy_scan_ago 'hay un escaneo diferido de hace {guardado} min en {guardado_next} (la red ya volvió): ¿usar su lista? (n = escanear de nuevo)' guardado "${guardado%%|*}" guardado_next "${guardado#*|}"; confirmar "$_i18n_text"; }; then
      salida=$(grep '^AP ' "${guardado#*|}")
      refrescar_monitor
      escanear_elegir "$salida" "${OBJ_MON:-la guardada en el log}"
      return
    fi
  fi
  interfaz=$({ local _i18n_text=; t _i18n_text bash.escanear_objetivo.wifi_interface_scanning 'Interfaz WiFi para escanear'; preguntar_interfaz_wifi "$_i18n_text" "$por_defecto"; })
  # la última lista guardada (diferida o clásica, sin límite de edad) también
  # vale aquí: reelegir objetivo no debería obligar a salir al menú de escaneo
  local ultima
  { local _i18n_text_a= _i18n_text_b= _i18n_text_c=; t _i18n_text_a bash.escanear_objetivo.scan_mode 'Modo de escaneo:'; t _i18n_text_b bash.escanear_objetivo.now_monitor_remains 'ahora (el monitor queda ACTIVO al terminar; si es tu interfaz de internet tu SSH caerá y no volverá hasta desactivarlo)'; t _i18n_text_c bash.escanear_objetivo.delayed_monitor_during 'diferido (monitor solo durante el escaneo; la red vuelve sola: reconecta y vuelve aquí a usar la lista)'; printf '%s\n  1) %s\n  2) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c"; } >&2
  if ultima=$(escanear_ultima_lista); then
    { local _i18n_text_a= _i18n_field_value= _i18n_field_detail=; printf -v _i18n_field_value %s "$(date -r "$ultima" '+%d/%m %H:%M')"; printf -v _i18n_field_detail %s "$(grep -c '^AP ' -- "$ultima")"; t _i18n_text_a bash.escanear_objetivo.last_saved_list 'usar la última lista guardada ({value}, {detail} AP sin reescanear)' value "$_i18n_field_value" detail "$_i18n_field_detail"; printf '  3) %s\n' "$_i18n_text_a"; } >&2
  fi
  { local _i18n_text_a=; t _i18n_text_a bash.escanear_objetivo.cancel cancelar; printf '  0) %s\n' "$_i18n_text_a"; } >&2
  r=$({ local _i18n_text=; t _i18n_text bash.escanear_objetivo.scan 'Escaneo (1/2{ultima}/0)' ultima "${ultima:+/3}"; preguntar "$_i18n_text" 1; }) || return 1
  case "$r" in
    3) [ -n "${ultima:-}" ] || { { local _i18n_text=; t _i18n_text bash.escanear_objetivo.saved_list_reuse 'no hay ninguna lista guardada que reutilizar'; err "$_i18n_text"; }; return 1; }
       refrescar_monitor
       escanear_elegir "$(grep '^AP ' -- "$ultima")" "${OBJ_MON:-la guardada en el log}"
       return;;
    2) if [ -n "$(monitor_activo)" ]; then
         { local _i18n_text=; t _i18n_text bash.escanear_objetivo.interface_already_monitor 'la interfaz ya está en modo monitor: el diferido no puede armar el suyo; usa 1=ahora o desactiva el monitor antes'; err "$_i18n_text"; }
         return 1
       fi
       lanzar_monitor_diferido wifi-escanear "$interfaz" \
         --interfaz "@retrasar@$interfaz" --forzar
       return 1;;
    1) ;;
    *) return 1;;
  esac
  local dir_guardado log_guardado
  dir_guardado=$(mon_diferido_dir)
  mkdir -p "$dir_guardado" 2>/dev/null
  log_guardado="$dir_guardado/wifi-escanear_clasico_$(date +%Y%m%d-%H%M%S)_$$_${RANDOM}.log"
  local -a orden=(python3 "$SCRIPT_DIR/extras_wifi.py" wifi-escanear --interfaz "$interfaz" --forzar
                  --guardar-en "$log_guardado")
  { local _i18n_text=; t _i18n_text bash.escanear_objetivo.scanning_environment_about 'escaneando el entorno (unos 20 s; la lista se guarda cada 10 s y al interrumpir)...'; info "$_i18n_text"; }
  salida=$("${orden[@]}" 2>&1)
  rc=$?
  printf '%s\n' "$salida"
  if [ $rc -ne 0 ]; then
    { local _i18n_text=; t _i18n_text bash.escanear_objetivo.scan_results 'escaneo sin resultados'; err "$_i18n_text"; }
    [ -s "$log_guardado" ] && { local _i18n_text=; t _i18n_text bash.escanear_objetivo.partial_list_saved 'lista parcial guardada en {log_guardado} (reelegible con la opción 3)' log_guardado "$log_guardado"; info "$_i18n_text"; }
    # no dejar tirado al que audita por SSH: si el escaneo falló, el monitor
    # no sirve para nada y la red no va a volver sola
    if [ "$(id -u)" = 0 ] && mon_fallido=$(monitor_activo) && [ -n "$mon_fallido" ]; then
      { local _i18n_text=; t _i18n_text bash.escanear_objetivo.disabling_monitor_so 'desactivando el monitor para que la red vuelva (el escaneo falló)'; aviso "$_i18n_text"; }
      python3 "$SCRIPT_DIR/extras_wifi.py" wifi-monitor \
        --interfaz "$mon_fallido" --accion desactivar >/dev/null 2>&1
      refrescar_monitor
    fi
    return 1
  fi
  refrescar_monitor
  # la lista del escaneo se guarda para poder reelegir objetivo sin reescanear
  # (opción 4 del menú y opción 3 del propio escaneo; el log final pisa al
  # parcial que el módulo fue volcando cada 10 s en esta misma ruta)
  if printf '%s\n' "$salida" > "$log_guardado" 2>/dev/null; then
    { local _i18n_text=; t _i18n_text bash.escanear_objetivo.list_saved_re 'lista guardada en {log_guardado} (reelegible con la opción 4)' log_guardado "$log_guardado"; info "$_i18n_text"; }
  fi
  escanear_elegir "$salida" "$interfaz"
}

preguntar_bssid(){
  local r
  while true; do
    r=$({ local _i18n_text=; t _i18n_text bash.preguntar_bssid.bssid_authorized_ap 'BSSID del AP autorizado (o "escanear" para elegir objetivo)'; preguntar "$_i18n_text" "$OBJ_BSSID"; }) || {
      printf '%s' "$r"; return 0; }
    case "$r" in
      # 1>&2: si quien llama captura con $( ), la lista de APs acababa
      # siendo el valor del SSID/BSSID (y el usuario no veia los objetivos)
      escanear|ESCANEAR|E) escanear_objetivo 1>&2; continue;;
    esac
    if [[ "$r" =~ ^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$ ]]; then
      OBJ_BSSID=$(printf '%s' "$r" | tr '[:lower:]' '[:upper:]')
      guardar_objetivo
      printf '%s' "$OBJ_BSSID"
      return 0
    fi
    { local _i18n_text=; t _i18n_text bash.preguntar_bssid.invalid_bssid_aa 'BSSID inválido: usa AA:BB:CC:DD:EE:FF, deja vacío para reutilizar el objetivo en memoria o escribe '"'"'escanear'"'"''; err "$_i18n_text"; }
  done
}

preguntar_bssids(){
  # variante multi de preguntar_bssid: lista separada por comas (espacios
  # ignorados). Devuelve «BSSID@canal,...» cuando los canales vienen del
  # escaneo y «BSSID,...» en la entrada manual (quien llama preguntará los
  # canales en ese caso)
  local r b ok out
  while true; do
    r=$({ local _i18n_text=; t _i18n_text bash.preguntar_bssids.bssids_authorized_aps 'BSSID de los APs autorizados, separados por comas ("escanear" para elegir objetivos)'; preguntar "$_i18n_text" "$OBJ_BSSID"; }) || {
      printf '%s' "$r"; return 0; }
    r=${r//[[:space:]]/}
    case "$r" in
      escanear|ESCANEAR|E)
        MULTI_OBJETIVOS=1
        escanear_objetivo 1>&2 || true
        MULTI_OBJETIVOS=0
        if [ -n "${OBJ_BSSID_LISTA:-}" ]; then
          printf '%s' "$(paste -sd, - < <(paste -d'@' <(printf '%s' "$OBJ_BSSID_LISTA" | tr ',' '\n') <(printf '%s' "$OBJ_CANAL_LISTA" | tr ',' '\n')))"
          return 0
        fi
        continue;;
    esac
    ok=1; out=""
    local -a _parts
    IFS=',' read -ra _parts <<< "$r"
    for b in "${_parts[@]}"; do
      [ -n "$b" ] || continue
      if [[ "$b" =~ ^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$ ]]; then
        out+="${out:+,}${b^^}"
      else
        ok=0; break
      fi
    done
    if [ "$ok" = 1 ] && [ -n "$out" ]; then
      OBJ_BSSID=${out%%,*}
      guardar_objetivo
      printf '%s' "$out"
      return 0
    fi
    { local _i18n_text=; t _i18n_text bash.preguntar_bssids.invalid_bssids_aa 'BSSID(s) inválido(s): usa AA:BB:CC:DD:EE:FF separados por comas, deja vacío para reutilizar el objetivo en memoria o escribe '"'"'escanear'"'"''; err "$_i18n_text"; }
  done
}

preguntar_ssid(){
  local r
  while true; do
    r=$({ local _i18n_text=; t _i18n_text bash.preguntar_ssid.ssid_authorized_network 'SSID de la red autorizada (o "escanear" para elegir objetivo)'; preguntar "$_i18n_text" "$OBJ_ESSID"; }) || {
      printf '%s' "$r"; return 0; }
    case "$r" in
      # 1>&2: si quien llama captura con $( ), la lista de APs acababa
      # siendo el valor del SSID/BSSID (y el usuario no veia los objetivos)
      escanear|ESCANEAR|E) escanear_objetivo 1>&2; continue;;
    esac
    if [ -n "$r" ]; then
      OBJ_ESSID=$r
      guardar_objetivo
      printf '%s' "$r"
      return 0
    fi
    { local _i18n_text=; t _i18n_text bash.preguntar_ssid.i_need_ssid 'necesito un SSID, o escribe '"'"'escanear'"'"' para elegir objetivo'; err "$_i18n_text"; }
  done
}

preguntar_canal(){
  local r
  while true; do
    r=$({ local _i18n_text=; t _i18n_text bash.preguntar_canal.ap_channel 'Canal del AP'; preguntar "$_i18n_text" "$OBJ_CANAL"; }) || { printf '%s' "$r"; return 0; }
    if [[ "$r" =~ ^[0-9]+$ ]] && [ "$r" -ge 1 ] && [ "$r" -le 233 ]; then
      OBJ_CANAL=$r
      guardar_objetivo
      printf '%s' "$r"
      return 0
    fi
    { local _i18n_text=; t _i18n_text bash.preguntar_canal.invalid_channel_scan 'canal inválido (1..233); '"'"'escanear'"'"' en el BSSID también lo rellena'; err "$_i18n_text"; }
  done
}

preguntar_interfaz_wifi(){
  local _i18n_interface=
  t _i18n_interface wifi.interface.prompt Interfaz
  # lista numerada de interfaces WiFi; se responde con el número
  local -a ifaces=()
  local i r linea def
  while IFS= read -r linea; do
    [ -n "$linea" ] && ifaces+=("$linea")
  done < <(ls -d /sys/class/net/*/wireless 2>/dev/null \
           | sed 's|/sys/class/net/||;s|/wireless||')
  if [ "${#ifaces[@]}" -eq 0 ]; then
    { local _i18n_text=; t _i18n_text bash.preguntar_interfaz_wifi.wifi_interface_sys 'no hay ninguna interfaz WiFi en /sys/class/net'; err "$_i18n_text"; }; return 2
  fi
  def=$(ip -o route show default 2>/dev/null \
        | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
  { local _i18n_text_a=; t _i18n_text_a bash.preguntar_interfaz_wifi.wifi_interfaces 'Interfaces WiFi:'; printf '%s\n' "$_i18n_text_a"; } >&2
  for ((i=0; i<${#ifaces[@]}; i++)); do
    local marca=""
    [ "${ifaces[$i]}" = "$def" ] && { local _i18n_text=; t _i18n_text bash.preguntar_interfaz_wifi.default_route 'ruta por defecto'; marca="  ← $_i18n_text"; }
    printf '  %d) %s%s\n' "$((i+1))" "${ifaces[$i]}" "$marca" >&2
  done
  local por_defecto=${2:-} i_def=1
  if [ -n "$por_defecto" ]; then
    for ((i=0; i<${#ifaces[@]}; i++)); do
      [ "${ifaces[$i]}" = "$por_defecto" ] && i_def=$((i+1))
    done
  fi
  r=$({ local _i18n_text=; t _i18n_text bash.preguntar_interfaz_wifi.number_name '{value} (número o nombre)' value "${1:-$_i18n_interface}"; preguntar "$_i18n_text" \
    "${por_defecto:-${OBJ_MON:-$i_def}}"; }) || return 141
  if [[ "$r" =~ ^[0-9]+$ ]] && [ "$r" -ge 1 ] && [ "$r" -le "${#ifaces[@]}" ]; then
    printf '%s' "${ifaces[$((r-1))]}"
  else
    printf '%s' "$r"
  fi
}

preguntar_interfaz_red(){
  # como preguntar_interfaz_wifi pero con TODAS las interfaces (el MITM
  # ARP también funciona por cable)
  local -a ifaces=()
  local i r linea def
  while IFS= read -r linea; do
    [ -n "$linea" ] && ifaces+=("$linea")
  done < <(ls /sys/class/net 2>/dev/null | grep -v '^lo$')
  if [ "${#ifaces[@]}" -eq 0 ]; then
    { local _i18n_text=; t _i18n_text bash.preguntar_interfaz_red.network_interfaces 'no hay interfaces de red'; err "$_i18n_text"; }; return 2
  fi
  def=$(ip -o route show default 2>/dev/null \
        | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
  { local _i18n_text_a=; t _i18n_text_a bash.preguntar_interfaz_red.network_interfaces_mitm 'Interfaces de red (el MITM ARP va por la gestionada, NO hace'; printf '%s\n' "$_i18n_text_a"; } >&2
  { local _i18n_text_a=; t _i18n_text_a bash.preguntar_interfaz_red.monitor_mode_missing 'falta modo monitor; por cable también vale):'; printf '%s\n' "$_i18n_text_a"; } >&2
  for ((i=0; i<${#ifaces[@]}; i++)); do
    local marca=""
    [ "${ifaces[$i]}" = "$def" ] && { local _i18n_text=; t _i18n_text bash.preguntar_interfaz_wifi.default_route 'ruta por defecto'; marca="  ← $_i18n_text"; }
    [ -e "/sys/class/net/${ifaces[$i]}/wireless" ] && { local _i18n_text=; t _i18n_text bash.preguntar_interfaz_red.wifi '{marca} (wifi)' marca "$marca"; marca="$_i18n_text"; }
    printf '  %d) %s%s\n' "$((i+1))" "${ifaces[$i]}" "$marca" >&2
  done
  local i_def=1
  for ((i=0; i<${#ifaces[@]}; i++)); do
    [ "${ifaces[$i]}" = "$def" ] && i_def=$((i+1))
  done
  r=$({ local _i18n_text=; t _i18n_text bash.preguntar_interfaz_red.interface_number_name 'Interfaz (número o nombre)'; preguntar "$_i18n_text" "$i_def"; }) || return 141
  if [[ "$r" =~ ^[0-9]+$ ]] && [ "$r" -ge 1 ] && [ "$r" -le "${#ifaces[@]}" ]; then
    printf '%s' "${ifaces[$((r-1))]}"
  else
    printf '%s' "$r"
  fi
}

preguntar_fase_ataque(){
  # ultimo paso en modos de exploit: 0) comprobacion  1) ataque
  local r
  { local _i18n_text_a= _i18n_text_b= _i18n_text_c=; t _i18n_text_a bash.preguntar_fase_ataque.last_step 'Último paso:'; t _i18n_text_b bash.preguntar_fase_ataque.checking_malformed_payloads 'Comprobación (sin payloads malformados: solo exposición)'; t _i18n_text_c bash.preguntar_fase_ataque.attack_bounded_malformed 'Ataque (payloads malformados acotados; PUEDE tumbar el servicio unos segundos)'; printf '%s\n  0) %s\n  1) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c"; } >&2
  r=$({ local _i18n_text=; t _i18n_text bash.preguntar_fase_ataque.step Paso; preguntar "$_i18n_text" 0; }) || { printf '%s' "$r"; return 0; }
  case "$r" in
    0|comprobacion) printf comprobacion;;
    1|ataque) printf ataque;;
    *) { local _i18n_text=; t _i18n_text bash.preguntar_fase_ataque.unknown_step 'paso desconocido: {r}' r "$r"; err "$_i18n_text"; }; return 2;;
  esac
}

preguntar_accion(){
  # 1) plan  2) prueba — se aceptan también las palabras por compatibilidad
  local r
  { local _i18n_text_a= _i18n_text_b= _i18n_text_c=; t _i18n_text_a bash.preguntar_accion.action 'Acción:'; t _i18n_text_b bash.preguntar_accion.plan_test_validates 'plan (ensayo: valida sin tocar el objetivo)'; t _i18n_text_c bash.preguntar_accion.test_actually_run 'prueba (ejecuta de verdad)'; printf '%s\n  1) %s\n  2) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c"; } >&2
  r=$({ local _i18n_text=; t _i18n_text ui.action.prompt 'Acción'; preguntar "$_i18n_text" 1; })
  # en EOF preguntar imprime el defecto (1) y devuelve 141: se tolera,
  # el plan es el camino seguro
  case "$r" in
    1|plan) printf plan;;
    2|prueba) printf prueba;;
    *) { local _i18n_text=; t _i18n_text bash.preguntar_accion.unknown_action 'acción desconocida: {r}' r "$r"; err "$_i18n_text"; }; return 2;;
  esac
}

activar_monitor_aqui(){
  # pone en modo monitor la interfaz WiFi por defecto y devuelve la monitora
  local base
  base=$(ip -o route show default 2>/dev/null \
         | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
  if [ -z "$base" ] || [ ! -e "/sys/class/net/$base/wireless" ]; then
    base=$(ls -d /sys/class/net/*/wireless 2>/dev/null \
           | sed 's|/sys/class/net/||;s|/wireless||' | head -1)
  fi
  if [ -z "$base" ]; then
    { local _i18n_text=; t _i18n_text bash.activar_monitor_aqui.wifi_interface_activate 'no hay interfaz WiFi que activar'; err "$_i18n_text"; }; return 2
  fi
  # 1>&2: el mensaje «wlpXmon en modo monitor. Úsala tal cual...» del
  # módulo iría a parar al $( ) del llamador y se pegaría a la interfaz
  if ! python3 "$SCRIPT_DIR/extras_wifi.py" wifi-monitor --interfaz "$base" \
       --accion activar --forzar 1>&2; then
    { local _i18n_text=; t _i18n_text bash.activar_monitor_aqui.could_activate_monitor 'no se pudo activar el modo monitor (¿ejecutado sin sudo?)'; err "$_i18n_text"; }
    return 2
  fi
  refrescar_monitor
  printf '%s' "${OBJ_MON:-$base}"
}

mon_base_por_defecto(){
  # interfaz WiFi sobre la que armar el monitor diferido, en orden:
  # AUDITOR_MON_BASE (tests/forzar) > base de la monitora en memoria >
  # ruta por defecto wireless > primera wireless. Con dos adaptadores el
  # usuario fuerza el bueno con «retrasar:<interfaz>».
  local b
  if [ -n "${AUDITOR_MON_BASE:-}" ]; then printf '%s' "$AUDITOR_MON_BASE"; return 0; fi
  if [ -n "$OBJ_MON" ]; then
    b=${OBJ_MON%mon}
    [ -e "/sys/class/net/$b/wireless" ] && { printf '%s' "$b"; return 0; }
  fi
  b=$(ip -o route show default 2>/dev/null \
      | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
  if [ -n "$b" ] && [ -e "/sys/class/net/$b/wireless" ]; then printf '%s' "$b"; return 0; fi
  b=$(ls -d /sys/class/net/*/wireless 2>/dev/null \
      | sed 's|/sys/class/net/||;s|/wireless||' | head -1)
  [ -n "$b" ] && { printf '%s' "$b"; return 0; }
  return 1
}

mon_retrasar_marcar(){
  # «retrasar» / «retrasar:<iface>» en preguntar_interfaz_mon: NO toca el
  # hardware; devuelve el centinela @retrasar@<base> y la prueba real lo
  # ejecutará en el ciclo desasado (activar -> prueba -> desactivar+reconectar)
  local r=$1 base=
  case "$r" in
    retrasar:*)
      base=${r#retrasar:}
      if [ ! -e "/sys/class/net/$base/wireless" ]; then
        { local _i18n_text=; t _i18n_text bash.mon_retrasar_marcar.wifi_interface_sys '«{base}» no es una interfaz WiFi en /sys/class/net' base "$base"; err "$_i18n_text"; }; return 2
      fi
      ;;
    *)
      base=$(mon_base_por_defecto) \
        || { { local _i18n_text=; t _i18n_text bash.mon_retrasar_marcar.base_wifi_interface 'no hay interfaz WiFi base para el monitor diferido (usa «retrasar:<interfaz>»)'; err "$_i18n_text"; }; return 2; }
      ;;
  esac
  if [ "$(monitor_activo)" = "$base" ]; then
    { local _i18n_text=; t _i18n_text bash.mon_retrasar_marcar.already_monitor_mode '«{base}» ya está en modo monitor: úsala por su nombre o desactívala antes de retrasar' base "$base"; err "$_i18n_text"; }
    return 2
  fi
  printf '@retrasar@%s' "$base"
}

mon_diferido_dir(){
  # logs del ciclo diferido: bajo AUDITORIA_DIR si existe; como root, la
  # casa del SUDO_USER (el ~ de root haría el log ilegible para el usuario)
  printf '%s/monitor_diferido' "$(dir_base_defecto)"
}

eventos_log(){ printf '%s/eventos.log' "$(dirname -- "$(mon_diferido_dir)")"; }

evento(){
  # diario de eventos en disco (fsync lo hace python; aquí basta append):
  # tras una caída dura o un SSH perdido, el post-mortem se lee con
  # --tipo eventos incluso después de reiniciar la máquina
  local f
  f=$(eventos_log)
  mkdir -p -- "$(dirname -- "$f")" 2>/dev/null
  printf '%s pid=%s %s\n' "$(date '+%F %T')" "$$" "$*" >> "$f" 2>/dev/null || true
}

diferido_faltan_destino(){
  # ¿el tipo diferido exige destino y los argumentos no traen ni --bssid ni
  # --canal con valor? (wifi-escanear y el escaneo WPS pasivo no lo exigen)
  local tipo=$1; shift
  case "$tipo" in wifi-escanear|wifi-wps-scan) return 1;; esac
  local prev= v_bssid= v_canal= a
  for a in "$@"; do
    case "$prev" in
      --bssid) v_bssid=$a;;
      --canal) v_canal=$a;;
    esac
    prev=$a
  done
  [ -z "$v_bssid" ] && [ -z "$v_canal" ]
}

param_set(){
  # param_set <flag> <valor>: fija o reemplaza un parámetro en los
  # parametros[] de guia_extra (visible por ámbito dinámico de bash); si la
  # bandera no existe, la añade
  local flag=$1 valor=$2 k
  for k in "${!parametros[@]}"; do
    if [ "${parametros[$k]}" = "$flag" ]; then
      parametros[$((k+1))]="$valor"
      return
    fi
  done
  parametros+=("$flag" "$valor")
}

lanzar_monitor_diferido(){
  # ciclo activar -> prueba -> desactivar+reconectar en proceso DESASADO:
  # al activar el monitor sobre la interfaz que sostiene el SSH, la propia
  # sesión cae; setsid+nohup sobrevive y el trap EXIT del runner restaura
  # la gestionada y la reconexión aunque la prueba falle o se atragante
  # (tope duro AUDITOR_MON_DIFERIDO_MAXS, por defecto 24 h).
  local tipo=$1 base=$2; shift 2
  local -a args=("$@")
  local dir ts runner log rc=0
  local maxs="${AUDITOR_MON_DIFERIDO_MAXS:-86400}"
  # antes de tumbar la red, validar lo que el módulo exigirá después: un
  # ataque sin BSSID ni canal fallaría HABIENDO puesto el monitor (el SSH
  # caído y la red perdida para nada). El menú guiado ofrece rellenar el
  # destino antes de llegar aquí; la CLI pura se cancela sin tocar nada.
  if diferido_faltan_destino "$tipo" "${args[@]}"; then
    { local _i18n_text=; t _i18n_text bash.lanzar_monitor_diferido.delayed_launch_canceled 'lanzamiento diferido cancelado: «{tipo}» necesita --bssid o --canal (usa Escanear → elegir objetivo); no se ha tocado el monitor' tipo "$tipo"; err "$_i18n_text"; }
    return 2
  fi
  # controladores notoriamente inestables al pasar a monitor (pánicos de
  # firmware que tumban la máquina entera: el trap EXIT del runner no puede
  # salvar un kernel muerto). En ellos el diferido es OPT-IN: sin forzar,
  # no se toca el hardware y el equipo sigue accesible. AUDITOR_MON_DRIVER
  # permite inyectar el nombre en tests.
  local driver="${AUDITOR_MON_DRIVER:-}"
  if [ -z "$driver" ] && [ -e "/sys/class/net/${base}/device/driver" ]; then
    driver=$(basename -- "$(readlink -f -- "/sys/class/net/${base}/device/driver")" 2>/dev/null)
  fi
  case " ${AUDITOR_MON_FRAGILES:-xradio_wlan xr819 8188eu 8188es 8192eu 8821cu 88x2bu bcmdhd} " in
    *" $driver "*)
      if [ "${AUDITOR_MON_FORZAR_FRAGIL:-}" != 1 ]; then
        { local _i18n_text=; t _i18n_text bash.lanzar_monitor_diferido.fragil_refusa 'el controlador {driver} es notoriamente inestable al pasar a modo monitor (puede tumbar la máquina entera): el diferido no ha tocado el hardware; usa el modo «ahora» con consola local o repite con AUDITOR_MON_FORZAR_FRAGIL=1 si confías en él' driver "$driver"; err "$_i18n_text"; }
        return 2
      fi
      { local _i18n_text=; t _i18n_text bash.lanzar_monitor_diferido.fragil_forzado 'aviso: diferido forzado sobre {driver}, un controlador conocido por tumbar equipos al pasar a monitor' driver "$driver"; err "$_i18n_text"; } ;;
  esac
  dir=$(mon_diferido_dir)
  mkdir -p "$dir" 2>/dev/null || { { local _i18n_text=; t _i18n_text bash.lanzar_monitor_diferido.cannot_create_log 'no se puede crear el directorio de logs {dir}' dir "$dir"; err "$_i18n_text"; }; return 2; }
  # el runner lo ejecuta root: mktemp -d da directorio 0700 del ejecutor
  # (bajo sudo, de root) — un usuario no puede sustituir el script; el log,
  # nombre único (segundo+pid+aleatorio) y noclobber para no pisar/enlazarse
  local rundir
  rundir=$(mktemp -d 2>/dev/null) || { { local _i18n_text=; t _i18n_text bash.lanzar_monitor_diferido.cannot_create_runner 'no se puede crear el directorio del runner'; err "$_i18n_text"; }; return 2; }
  ts=$(date +%Y%m%d-%H%M%S)_$$_${RANDOM}
  runner="$rundir/${tipo}_${ts}.sh"
  log="$dir/${tipo}_${ts}.log"
  { printf '#!/usr/bin/env bash\nset -u\n'
    printf 'SCRIPT=%q\n' "$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")"
    printf 'EXTRAS=%q\n' "$SCRIPT_DIR/extras_wifi.py"
    printf 'BASE=%q\nTIPO=%q\nSENTINELA=%q\nMAXS=%q\nPIDFILE=%q\nLOG=%q\n' "$base" "$tipo" "@retrasar@$base" "$maxs" "${log%.log}.pid" "$log"
    printf 'ARGS=(' ; printf '%q ' "${args[@]}"; printf ')\n'
    printf '%s\n' \
'SCRIPT_DIR=${SCRIPT%/*}
source "$SCRIPT_DIR/i18n.sh"
if [ "${AUDITOR_MON_DIFERIDO:-}" != sync ]; then exec >>"$LOG" 2>&1 </dev/null; fi
echo $$ > "$PIDFILE" 2>/dev/null
t _i18n_runner wifi.deferred.activate "activando modo monitor en {interface}" interface "$BASE"
printf "[diferido] %s %s\n" "$(date "+%F %T")" "$_i18n_runner"
if ! act=$(timeout 180 python3 "$EXTRAS" wifi-monitor --interfaz "$BASE" --accion activar --forzar); then
  printf "%s\n" "$act"
  t _i18n_runner wifi.deferred.activate_failed "ERROR: no se pudo activar el modo monitor"
  printf "[diferido] %s\n" "$_i18n_runner"
  # airmon-ng check kill ya tumbó NetworkManager ANTES de fallar el start:
  # resucítalo y reconecta, o el equipo se queda sin red sin nada que restaurar
  t _i18n_runner wifi.deferred.network_recovery "reaseguro: intentando resucitar NetworkManager y reconectar {interface}" interface "$BASE"
  printf "[diferido] %s\n" "$_i18n_runner"
  python3 "$EXTRAS" wifi-monitor --interfaz "$BASE" --accion desactivar || true
  rm -f -- "$PIDFILE"
  exit 2
fi
MON=$(printf "%s\n" "$act" | sed -n "s/^MONITOR=//p" | head -1)
[ -n "$MON" ] || MON=$(printf "%s\n" "$act" | awk "/en modo monitor/{print \$1; exit}")
if [ -z "$MON" ]; then
  t _i18n_runner wifi.deferred.missing_monitor "AVISO: el módulo no devolvió la interfaz monitor; se restaurará la base a ciegas"
  printf "[diferido] %s\n" "$_i18n_runner"
  MON="$BASE"
fi
restaurar(){
  t _i18n_runner wifi.deferred.restore "desactivando monitor en {interface} y reconectando WiFi" interface "$MON"
  printf "[diferido] %s %s\n" "$(date "+%F %T")" "$_i18n_runner"
  # limpieza segura DENTRO del trap: al ejecutarse, bash ya ha terminado de
  # leer el guion (borrarse a sí mismo antes de exit es una carrera)
  rm -f -- "$0" "$PIDFILE"
  rmdir -- "$(dirname -- "$0")" 2>/dev/null
  if python3 "$EXTRAS" wifi-monitor --interfaz "$MON" --accion desactivar; then
    t _i18n_runner wifi.deferred.restored "monitor desactivado y reconexión pedida a NetworkManager; prueba a reconectar el SSH"
    printf "[diferido] %s restaurado: %s\n" "$(date "+%F %T")" "$_i18n_runner"
  else
    t _i18n_runner wifi.deferred.restore_failed "AVISO: la restauración NO se verificó; usa wifi-reset o reconecta a mano"
    printf "[diferido] %s\n" "$_i18n_runner"
    exit 3
  fi
}
trap restaurar EXIT
for i in "${!ARGS[@]}"; do
  [ "${ARGS[$i]}" = "$SENTINELA" ] && ARGS[$i]="$MON"
done
t _i18n_runner wifi.deferred.test_label "prueba:"
t _i18n_limit wifi.deferred.limit_label "tope"
printf "[diferido] %s %s bash %s --tipo %s %s (%s %ss)\n" "$(date "+%F %T")" "$_i18n_runner" "$SCRIPT" "$TIPO" "${ARGS[*]}" "$_i18n_limit" "$MAXS"
timeout -k 30 "$MAXS" bash "$SCRIPT" --tipo "$TIPO" "${ARGS[@]}"
rc=$?
t _i18n_runner wifi.deferred.finished "prueba terminada (rc={status})" status "$rc"
printf "[diferido] %s %s\n" "$(date "+%F %T")" "$_i18n_runner"
exit $rc'
  } > "$runner" || { { _i18n_text=; t _i18n_text cli.startup.could_write_runner 'no se pudo escribir el runner {runner}' runner "$runner"; err "$_i18n_text"; }; return 2; }
  if [ "${AUDITOR_MON_DIFERIDO:-}" = sync ]; then
    # modo tests/depuración: el ciclo corre en primer plano, sin desasarse
    bash "$runner"
    rc=$?
  else
    # validar el log ANTES de desasarse: si la apertura falla (noclobber ante
    # un enlace plantado, directorio ilegible), el padre debe decirlo ya, no
    # anunciar un lanzamiento que murió al redirigir
    if ! ( set -C; : >> "$log" ) 2>/dev/null; then
      { _i18n_text=; t _i18n_text cli.startup.cannot_create_log 'no se puede crear el log {log} (¿enlace o fichero existente?)' log "$log"; err "$_i18n_text"; }
      rm -f -- "$runner"; rmdir -- "$rundir" 2>/dev/null
      return 2
    fi
    # setsid NO escapa el cgroup de la sesión SSH: si systemd limpia la sesión
    # al morir el cliente (KillUserProcesses, o el final normal del login), se
    # lleva al runner por delante y el equipo se queda en monitor sin nadie
    # que restaure (así murió la Orange Pi). systemd-run lo lanza en el
    # manager (de sistema si eres root) y sobrevive a la limpieza.
    local lanzado=0
    if [ "${AUDITOR_MON_SYSTEMD:-1}" = 1 ] && command -v systemd-run >/dev/null 2>&1; then
      if systemd-run --quiet --collect --unit "auditor-diferido-$$-${RANDOM}" \
           --description="kit-auditoria monitor diferido ($tipo)" \
           --setenv=HOME="${HOME:-/root}" --setenv=SUDO_USER="${SUDO_USER:-}" \
           --setenv=PATH="$PATH" --setenv=AUDITORIA_DIR="${AUDITORIA_DIR:-}" \
           bash "$runner" >/dev/null 2>&1; then
        lanzado=1
      fi
    fi
    if [ "$lanzado" -eq 0 ]; then
      setsid nohup bash "$runner" >> "$log" 2>&1 < /dev/null &
    fi
    evento "ciclo diferido LANZADO tipo=$tipo base=$base systemd=$lanzado log=$log"
    { _i18n_text=; t _i18n_text cli.startup.delayed_monitor_go 'monitor diferido: {base} pasará a modo monitor SOLO durante la prueba y volverá a gestionada + reconexión al terminar' base "$base"; aviso "$_i18n_text"; }
    { _i18n_text=; t _i18n_text cli.startup.ssh_internet_goes 'si tu SSH o tu internet van por {base}, esta sesión caerá al activar: reconéctate cuando el log diga «restaurado»' base "$base"; aviso "$_i18n_text"; }
    if [ "$lanzado" -eq 1 ]; then
      { _i18n_text=; t _i18n_text cli.startup.cycle_launched_unit 'ciclo lanzado como unidad systemd (sobrevive a la limpieza de esta sesión)'; info "$_i18n_text"; }
    else
      { _i18n_text=; t _i18n_text cli.startup.loop_launched_background 'ciclo lanzado en segundo plano (pid {value})' value "$!"; info "$_i18n_text"; }
    fi
    { _i18n_text=; t _i18n_text cli.startup.follow_tail_f 'síguelo con: tail -f {log}' log "$log"; info "$_i18n_text"; }
    # si esta sesión vive en la base que va a pasar a monitor, está condenada
    # a caer en segundos: salir del menú evita dejar prompts colgados y, sobre
    # todo, que el trap HUP entre en carrera con el runner (dos airmon-ng
    # concurrentes han dejado equipos sin red y sin dueño)
    if [ -t 0 ]; then
      local ruta_dev
      ruta_dev=$(ip -o route show default 2>/dev/null \
                 | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
      if [ -n "$ruta_dev" ] && [ "$ruta_dev" = "$base" ]; then
        { _i18n_text=; t _i18n_text cli.startup.session_lives_i 'tu sesión vive por {base}: salgo del menú; la sesión caerá en segundos y la red volverá sola — reconecta cuando el log diga «restaurado»' base "$base"; aviso "$_i18n_text"; }
        if [ "${BASH_SUBSHELL:-0}" -gt 0 ]; then
          # dentro de $( ) el exit solo mataría el subshell (y el ataque
          # seguiría preguntando): dejo centinela para que el menú aborte
          : > "$(sesion_condenada_file)" 2>/dev/null
          return 0
        fi
        exit 0
      fi
    fi
  fi
  return $rc
}

listar_interfaces_red(){
  # opción 4 de los prompts de interfaz: nadie debería tener que recordar
  # el nombre de su segunda tarjeta de memoria
  { local _i18n_text=; t _i18n_text bash.listar_interfaces.network_interfaces_title 'Interfaces de red:'; printf '\n%s\n' "$_i18n_text"; } >&2
  ip -br link show 2>/dev/null | sed 's/^/  /' >&2
  { local _i18n_text=; t _i18n_text bash.listar_interfaces.wifi_modes_title 'Modos WiFi (iw dev):'; printf '%s\n' "$_i18n_text"; } >&2
  iw dev 2>/dev/null | awk '$1=="Interface"{n=$2} $1=="type"{print "  " n " -> " $2}' >&2
  printf '\n' >&2
}

preguntar_interfaz_mon(){
  local r def
  while true; do
  refrescar_monitor
  if [ -n "$OBJ_MON" ]; then
    def="$OBJ_MON"
    { local _i18n_text_a= _i18n_text_b= _i18n_text_c= _i18n_text_d= _i18n_text_e= _i18n_field_value=; printf -v _i18n_field_value %s "$def"; t _i18n_text_a bash.preguntar_interfaz_mon.monitor_interface 'Interfaz monitor:'; t _i18n_text_b wifi.monitor.current_interface 'usar «{value}»' value "$_i18n_field_value"; t _i18n_text_c bash.preguntar_interfaz_mon.activate_puts_monitor 'activar (la pone en monitor ahora)'; t _i18n_text_d bash.preguntar_interfaz_mon.delay_monitor_during 'retrasar (monitor solo durante la prueba; la red vuelve sola)'; t _i18n_text_e bash.preguntar_interfaz_mon.list_network_interfaces 'listar interfaces de red'; printf '%s\n  1) %s\n  2) %s\n  3) %s\n  4) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c" "$_i18n_text_d" "$_i18n_text_e"; } >&2
    r=$({ local _i18n_text=; t _i18n_text bash.preguntar_interfaz_mon.interface_name '{value} (1/2/3/4 o nombre de interfaz)' value "$1"; preguntar "$_i18n_text" "$def"; })
  else
    def=wlan0mon
    { local _i18n_text_a= _i18n_text_b= _i18n_text_c= _i18n_text_d= _i18n_text_e= _i18n_field_value=; printf -v _i18n_field_value %s "$def"; t _i18n_text_a bash.preguntar_interfaz_mon.monitor_interface_active 'Interfaz monitor — sin monitor activo:'; t _i18n_text_b wifi.monitor.current_interface 'usar «{value}»' value "$_i18n_field_value"; t _i18n_text_c bash.preguntar_interfaz_mon.activate_puts_monitor 'activar (la pone en monitor ahora)'; t _i18n_text_d bash.preguntar_interfaz_mon.delay_monitor_during 'retrasar (monitor solo durante la prueba; la red vuelve sola)'; t _i18n_text_e bash.preguntar_interfaz_mon.list_network_interfaces 'listar interfaces de red'; printf '%s\n  1) %s\n  2) %s\n  3) %s\n  4) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c" "$_i18n_text_d" "$_i18n_text_e"; } >&2
    r=$({ local _i18n_text=; t _i18n_text wifi.monitor.inactive_interface_prompt '{value} — 1/2/3/4 o nombre de interfaz' value "$1"; preguntar "$_i18n_text" "$def"; })
  fi
  case "$r" in
    1) r=$def;;
    2) r=activar;;
    3) r=retrasar;;
    4) listar_interfaces_red; continue;;
  esac
  break
  done
  case "$r" in
    activar) activar_monitor_aqui; return;;
    # el centinela @retrasar@<base> viaja dentro del valor devuelto porque
    # este prompt se captura siempre con $( ) y el subshell no puede
    # asignar variables del padre
    retrasar|retrasar:*) mon_retrasar_marcar "$r"; return;;
  esac
  printf '%s' "$r"
}

# --- menús ---------------------------------------------------------------
# Cada operación se ejecuta en un subshell (ningún exit suelta el menú) y
# al terminar se recarga el estado del objetivo y se VUELVE AL SUBMENÚ
# anterior, no al menú principal.

ejecutar_ronda(){
  ( OP_GUIA=$1 ronda_guiada )
  cargar_objetivo
  refrescar_monitor
  printf '\n'
}

menu_tarjeta_wifi(){
  local opcion
  while true; do
    { local _i18n_text_a= _i18n_text_b=; t _i18n_text_a menu.tarjeta_wifi.wi_fi WiFi; t _i18n_text_b menu.tarjeta_wifi.network_card 'Tarjeta de red'; printf '\n=== %s · %s ===\n' "$_i18n_text_a" "$_i18n_text_b"; }
    { local _i18n_text_a= _i18n_text_b= _i18n_text_c= _i18n_text_d= _i18n_text_e= _i18n_text_f= _i18n_text_g= _i18n_text_h=; t _i18n_text_a menu.tarjeta_wifi.list_wifi_interfaces 'Listar interfaces WiFi y su modo'; t _i18n_text_b menu.tarjeta_wifi.activate_monitor_mode 'Activar modo monitor'; t _i18n_text_c menu.tarjeta_wifi.disable_monitor_mode 'Desactivar modo monitor'; t _i18n_text_d menu.tarjeta_wifi.reiniciar_resetear_interface 'Reiniciar/resetear interfaz (down/up + NM; opcional rebind de driver)'; t _i18n_text_e menu.tarjeta_wifi.cambiar_randomizar_restaurar 'Cambiar/randomizar/restaurar la MAC'; t _i18n_text_f menu.tarjeta_wifi.connect_wifi_network 'Conectar a una red WiFi (manual; deja guion .sh de reconexión)'; t _i18n_text_g menu.tarjeta_wifi.view_kit_event 'Ver diario de eventos del kit (post-mortem tras caídas)'; t _i18n_text_h menu.tarjeta_wifi.return Volver; printf '  1) %s\n  2) %s\n  3) %s\n  4) %s\n  5) %s\n  6) %s\n  7) %s\n  0) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c" "$_i18n_text_d" "$_i18n_text_e" "$_i18n_text_f" "$_i18n_text_g" "$_i18n_text_h"; }
    opcion=$({ local _i18n_text=; t _i18n_text menu.tarjeta_wifi.option 'Opción'; preguntar "$_i18n_text" 0; })
    case "$opcion" in
      0) return 0;;
      1) ejecutar_ronda 25;;
      2) ejecutar_ronda 26;;
      3) ejecutar_ronda 27;;
      4) ejecutar_ronda 42;;
      5) ejecutar_ronda 44;;
      6) ejecutar_ronda 52;;
      7) local f_ev; f_ev=$(eventos_log); [ -s "$f_ev" ] && tail -n 40 -- "$f_ev" || { local _i18n_text=; t _i18n_text menu.tarjeta_wifi.events_recorded_yet 'sin eventos registrados todavía ({f_ev})' f_ev "$f_ev"; info "$_i18n_text"; };;
      *) { local _i18n_text=; t _i18n_text menu.tarjeta_wifi.unknown_option 'opción desconocida: {opcion}' opcion "$opcion"; err "$_i18n_text"; };;
    esac
  done
}

menu_wifi(){
  local opcion
  while true; do
    { local _i18n_text_a=; t _i18n_text_a menu.wifi.wifi_audit 'Auditoría WiFi'; printf '\n=== %s ===\n' "$_i18n_text_a"; }
    { local _i18n_text_a= _i18n_text_b= _i18n_text_c= _i18n_text_d= _i18n_text_e= _i18n_text_f=; t _i18n_text_a menu.wifi.network_card_interfaces 'Tarjeta de red (interfaces, modo monitor)'; t _i18n_text_b menu.wifi.target_scan 'Escaneo de objetivos'; t _i18n_text_c menu.wifi.wpa_attack 'Ataque WPA'; t _i18n_text_d menu.wifi.wps_attack 'Ataque WPS'; t _i18n_text_e menu.wifi.other_attacks_wep 'Otros ataques (WEP, WPA3, evil twin, 802.1X, KRACK, PINes, BLE, SDR)'; t _i18n_text_f menu.tarjeta_wifi.return Volver; printf '  1) %s\n  2) %s\n  3) %s\n  4) %s\n  5) %s\n  0) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c" "$_i18n_text_d" "$_i18n_text_e" "$_i18n_text_f"; }
    mostrar_objetivo
    opcion=$({ local _i18n_text=; t _i18n_text menu.wifi.block Bloque; preguntar "$_i18n_text" 0; })
    case "$opcion" in
      0) return 0;;
      1) menu_tarjeta_wifi;;
      2) menu_escaneo;;
      3) menu_wpa;;
      4) menu_wps;;
      5) menu_otros_ataques;;
      *) { local _i18n_text=; t _i18n_text menu.tarjeta_wifi.unknown_option 'opción desconocida: {opcion}' opcion "$opcion"; err "$_i18n_text"; };;
    esac
  done
}

menu_otros_ataques(){
  local opcion
  while true; do
    { local _i18n_text_a= _i18n_text_b=; t _i18n_text_a menu.tarjeta_wifi.wi_fi WiFi; t _i18n_text_b menu.otros_ataques.other_attacks 'Otros ataques'; printf '\n=== %s · %s ===\n' "$_i18n_text_a" "$_i18n_text_b"; }
    { local _i18n_text_a= _i18n_text_b= _i18n_text_c= _i18n_text_d= _i18n_text_e= _i18n_text_f= _i18n_text_g= _i18n_text_h= _i18n_text_i= _i18n_text_j= _i18n_text_k= _i18n_text_l= _i18n_text_m= _i18n_text_n=; t _i18n_text_a menu.otros_ataques.wep_capture_ivs 'WEP: capturar IVs y crackear'; t _i18n_text_b menu.otros_ataques.wpa3_sae_capture 'WPA3-SAE: captura y conversión a 22000'; t _i18n_text_c menu.otros_ataques.evil_twin_open 'Evil twin: clon abierto y conteo de asociaciones'; t _i18n_text_d menu.otros_ataques.evil_twin_handcapturer 'Evil twin capturamanos: clonar BSSID, deauth y capturar handshakes'; t _i18n_text_e menu.otros_ataques.enterprise_detect_aps 'Enterprise: detectar APs 802.1X (MGT)'; t _i18n_text_f menu.otros_ataques.krack_fragattacks_client 'KRACK/FragAttacks: comprobación del cliente'; t _i18n_text_g menu.otros_ataques.wps_manufacturer_default 'WPS: PINes por defecto de fabricante'; t _i18n_text_h menu.otros_ataques.bluetooth_ble_discovery 'Bluetooth/BLE: descubrimiento'; t _i18n_text_i menu.otros_ataques.sdr_rtl_sdr 'SDR: comprobación de hardware RTL-SDR'; t _i18n_text_j menu.otros_ataques.bt_audit 'Bluetooth: auditoría local de CVEs (sin emitir)'; t _i18n_text_k menu.otros_ataques.bt_scan 'Bluetooth: escaneo BR/EDR+LE con lista'; t _i18n_text_l menu.otros_ataques.bt_probe 'Bluetooth: sonda activa a un destino (SDP/LMP)'; t _i18n_text_m menu.otros_ataques.bt_gatt 'BLE: enumeración GATT sin emparejar'; t _i18n_text_n menu.tarjeta_wifi.return Volver; printf '  1) %s\n  2) %s\n  3) %s\n  4) %s\n  5) %s\n  6) %s\n  7) %s\n  8) %s\n  9) %s\n  10) %s\n  11) %s\n  12) %s\n  13) %s\n  0) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c" "$_i18n_text_d" "$_i18n_text_e" "$_i18n_text_f" "$_i18n_text_g" "$_i18n_text_h" "$_i18n_text_i" "$_i18n_text_j" "$_i18n_text_k" "$_i18n_text_l" "$_i18n_text_m" "$_i18n_text_n"; }
    mostrar_objetivo
    opcion=$({ local _i18n_text=; t _i18n_text menu.tarjeta_wifi.option 'Opción'; preguntar "$_i18n_text" 0; })
    case "$opcion" in
      0) return 0;;
      1) ejecutar_ronda 31;;
      2) ejecutar_ronda 32;;
      3) ejecutar_ronda 33;;
      4) ejecutar_ronda 39;;
      5) ejecutar_ronda 34;;
      6) ejecutar_ronda 35;;
      7) ejecutar_ronda 36;;
      8) ejecutar_ronda 37;;
      9) ejecutar_ronda 38;;
      10) ejecutar_ronda 54;;
      11) ejecutar_ronda 55;;
      12) ejecutar_ronda 56;;
      13) ejecutar_ronda 57;;
      *) { local _i18n_text=; t _i18n_text menu.tarjeta_wifi.unknown_option 'opción desconocida: {opcion}' opcion "$opcion"; err "$_i18n_text"; };;
    esac
  done
}

menu_escaneo(){
  local opcion f_ultima
  while true; do
    { local _i18n_text_a= _i18n_text_b=; t _i18n_text_a menu.tarjeta_wifi.wi_fi WiFi; t _i18n_text_b menu.wifi.target_scan 'Escaneo de objetivos'; printf '\n=== %s · %s ===\n' "$_i18n_text_a" "$_i18n_text_b"; }
    { local _i18n_text_a= _i18n_text_b= _i18n_text_c= _i18n_text_d= _i18n_text_e=; t _i18n_text_a menu.escaneo.scan_choose_target 'Escanear y elegir objetivo (deja el monitor activo)'; t _i18n_text_b menu.escaneo.view_target_memory 'Ver objetivo en memoria'; t _i18n_text_c menu.escaneo.emanation_live_scan 'Escaneo vivo por emanación (watch + nmcli, sin monitor; Ctrl-C sale)'; t _i18n_text_d menu.escaneo.reselect_target_last 'Reelegir objetivo del último escaneo (lista guardada, sin reescanear)'; t _i18n_text_e menu.tarjeta_wifi.return Volver; printf '  1) %s\n  2) %s\n  3) %s\n  4) %s\n  0) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c" "$_i18n_text_d" "$_i18n_text_e"; }
    mostrar_objetivo
    opcion=$({ local _i18n_text=; t _i18n_text menu.tarjeta_wifi.option 'Opción'; preguntar "$_i18n_text" 0; })
    case "$opcion" in
      0) return 0;;
      1) escanear_objetivo;;
      2) mostrar_objetivo;;
      3) ejecutar_ronda 43;;
      4) if f_ultima=$(escanear_ultima_lista); then
           escanear_elegir "$(grep '^AP ' "$f_ultima")" "${OBJ_MON:-la guardada en el log}"
         else
           { local _i18n_text=; t _i18n_text menu.escaneo.scan_list_saved 'aún no hay ninguna lista de escaneo guardada: lanza primero un escaneo (1)'; err "$_i18n_text"; }
         fi;;
      *) { local _i18n_text=; t _i18n_text menu.tarjeta_wifi.unknown_option 'opción desconocida: {opcion}' opcion "$opcion"; err "$_i18n_text"; };;
    esac
  done
}

menu_wpa(){
  local opcion
  while true; do
    { local _i18n_text_a= _i18n_text_b=; t _i18n_text_a menu.tarjeta_wifi.wi_fi WiFi; t _i18n_text_b menu.wifi.wpa_attack 'Ataque WPA'; printf '\n=== %s · %s ===\n' "$_i18n_text_a" "$_i18n_text_b"; }
    { local _i18n_text_a= _i18n_text_b= _i18n_text_c= _i18n_text_d= _i18n_text_e= _i18n_text_f= _i18n_text_g= _i18n_text_h=; t _i18n_text_a menu.wpa.analyze_capture_hash 'Analizar captura o hash WPA'; t _i18n_text_b menu.wpa.directed_capture_deauthentication 'Captura dirigida (con desautenticación)'; t _i18n_text_c menu.wpa.targeted_pmkid_capture 'Captura PMKID dirigida'; t _i18n_text_d menu.wpa.deauthentication 'Desautenticación'; t _i18n_text_e menu.wpa.multi_attack 'Multi-ataque: captura aquí + deauth desde otra interfaz o por SSH'; t _i18n_text_f menu.wpa.super_multi_attack 'Super-multiataque: elige fases (deauth, dirigido, PMKID, MITM clon, SAE/WPA3, Kr00k)'; t _i18n_text_h menu.wpa.kr00k 'Kr00k: prueba de clave CCMP cero (CVE-2019-15122)'; t _i18n_text_g menu.tarjeta_wifi.return Volver; printf '  1) %s\n  2) %s\n  3) %s\n  4) %s\n  5) %s\n  6) %s\n  7) %s\n  0) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c" "$_i18n_text_d" "$_i18n_text_e" "$_i18n_text_f" "$_i18n_text_h" "$_i18n_text_g"; }
    mostrar_objetivo
    opcion=$({ local _i18n_text=; t _i18n_text menu.tarjeta_wifi.option 'Opción'; preguntar "$_i18n_text" 0; })
    case "$opcion" in
      0) return 0;;
      1) ejecutar_ronda 3;;
      2) ejecutar_ronda 19;;
      3) ejecutar_ronda 7;;
      4) ejecutar_ronda 13;;
      5) ejecutar_ronda 53;;
      6) ejecutar_ronda 59;;
      7) ejecutar_ronda 60;;
      *) { local _i18n_text=; t _i18n_text menu.tarjeta_wifi.unknown_option 'opción desconocida: {opcion}' opcion "$opcion"; err "$_i18n_text"; };;
    esac
  done
}

menu_wps(){
  local opcion
  while true; do
    { local _i18n_text_a= _i18n_text_b=; t _i18n_text_a menu.tarjeta_wifi.wi_fi WiFi; t _i18n_text_b menu.wifi.wps_attack 'Ataque WPS'; printf '\n=== %s · %s ===\n' "$_i18n_text_a" "$_i18n_text_b"; }
    { local _i18n_text_a= _i18n_text_b= _i18n_text_c= _i18n_text_d= _i18n_text_e= _i18n_text_f= _i18n_text_g= _i18n_text_h=; t _i18n_text_a menu.wps.passive_scan_wps 'Escaneo pasivo WPS (wash)'; t _i18n_text_b menu.wps.passive_evidence_wps 'Evidencia pasiva WPS (pcap)'; t _i18n_text_c menu.wps.wps_pin_bounded 'WPS PIN: prueba acotada (Reaver; admite Pixie Dust)'; t _i18n_text_d menu.wps.wps_pin_long 'WPS PIN: prueba prolongada (Reaver)'; t _i18n_text_e menu.wps.wpsplinter_broadcom_fingerprint 'WPSplinter: huella Broadcom (fingerprinter)'; t _i18n_text_f menu.wps.wpsplinter_limited_provocation 'WPSplinter: provocación acotada (RIESGO DoS)'; t _i18n_text_g menu.wps.wpsplinter_yara_about 'WPSplinter: YARA sobre firmware del router'; t _i18n_text_h menu.tarjeta_wifi.return Volver; printf '  1) %s\n  2) %s\n  3) %s\n  4) %s\n  5) %s\n  6) %s\n  7) %s\n  0) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c" "$_i18n_text_d" "$_i18n_text_e" "$_i18n_text_f" "$_i18n_text_g" "$_i18n_text_h"; }
    mostrar_objetivo
    opcion=$({ local _i18n_text=; t _i18n_text menu.tarjeta_wifi.option 'Opción'; preguntar "$_i18n_text" 0; })
    case "$opcion" in
      0) return 0;;
      1) ejecutar_ronda 14;;
      2) ejecutar_ronda 20;;
      3) ejecutar_ronda 6;;
      4) ejecutar_ronda 21;;
      5) ejecutar_ronda 28;;
      6) ejecutar_ronda 29;;
      7) ejecutar_ronda 30;;
      *) { local _i18n_text=; t _i18n_text menu.tarjeta_wifi.unknown_option 'opción desconocida: {opcion}' opcion "$opcion"; err "$_i18n_text"; };;
    esac
  done
}

# --- Certificados y claves cifradas: comprobar contraseña (v1.14.0) ---
CERT_MAX_INTENTOS=${AUDITOR_CERT_MAX:-100000}
[[ "$CERT_MAX_INTENTOS" =~ ^[0-9]+$ ]] || {
  { _i18n_text=; t _i18n_text cli.startup.auditor_cert_max 'AUDITOR_CERT_MAX='"'"'{auditor_cert_max}'"'"' no es un entero; uso 100000 (0 = sin límite)' auditor_cert_max "$AUDITOR_CERT_MAX"; aviso "$_i18n_text"; }
  CERT_MAX_INTENTOS=100000; }
CERT_MSG=''

cert_desc_tipo(){
  case $1 in
    pkcs12) { local _i18n_text_a=; t _i18n_text_a bash.cert_desc_tipo.pkcs_p12_pfx 'PKCS#12 (.p12 / .pfx)'; printf %s "$_i18n_text_a"; };;
    x509_pem) { local _i18n_text_a=; t _i18n_text_a bash.cert_desc_tipo.x_certificate_pem 'certificado X.509 en PEM'; printf %s "$_i18n_text_a"; };;
    x509_der) { local _i18n_text_a=; t _i18n_text_a bash.cert_desc_tipo.x_certificate_der 'certificado X.509 en DER'; printf %s "$_i18n_text_a"; };;
    pkcs7) { local _i18n_text_a=; t _i18n_text_a bash.cert_desc_tipo.pkcs_cms_password 'PKCS#7/CMS cifrado con contraseña'; printf %s "$_i18n_text_a"; };;
    pkcs7-plain) { local _i18n_text_a=; t _i18n_text_a bash.cert_desc_tipo.pkcs_p7b_certificates 'PKCS#7 (.p7b) sólo con certificados'; printf %s "$_i18n_text_a"; };;
    pemkey) { local _i18n_text_a=; t _i18n_text_a bash.cert_desc_tipo.private_key_encrypted 'clave privada cifrada en PEM'; printf %s "$_i18n_text_a"; };;
    pemkey-abierto) { local _i18n_text_a=; t _i18n_text_a bash.cert_desc_tipo.unencrypted_private_key 'clave privada sin cifrar'; printf %s "$_i18n_text_a"; };;
    openssh) { local _i18n_text_a=; t _i18n_text_a bash.cert_desc_tipo.private_key_openssh 'clave privada OpenSSH'; printf %s "$_i18n_text_a"; };;
    jks) { local _i18n_text_a=; t _i18n_text_a bash.cert_desc_tipo.java_keystore_jks 'Java KeyStore (.jks)'; printf %s "$_i18n_text_a"; };;
    *) printf '%s' "$1";;
  esac
}

cert_detectar(){
  # Adivina el formato real por cabecera y sondas OpenSSL (honesta: unknown si duda)
  local ruta=$1 cab s
  cab=$(head -c 15 "$ruta" | od -An -tx1 | tr -d ' \n')
  case "$cab" in
    feedfeed*) printf 'jks'; return 0;;
    6f70656e7373682d6b65792d7631*) printf 'openssh'; return 0;;
  esac
  if head -c 512 "$ruta" | grep -aq -- '-----BEGIN'; then
    if grep -aq 'BEGIN ENCRYPTED PRIVATE KEY\|Proc-Type: 4,ENCRYPTED' "$ruta"; then printf 'pemkey'
    elif grep -aq 'BEGIN PKCS7' "$ruta"; then
      if openssl pkcs7 -in "$ruta" -noout >/dev/null 2>&1; then printf 'pkcs7-plain'
      else printf 'pkcs7'; fi
    elif grep -aq 'BEGIN CMS' "$ruta"; then printf 'pkcs7'
    elif grep -aq 'BEGIN OPENSSH PRIVATE KEY' "$ruta"; then printf 'openssh'
    elif grep -aq 'PRIVATE KEY' "$ruta"; then printf 'pemkey-abierto'
    elif grep -aq 'BEGIN CERTIFICATE' "$ruta"; then printf 'x509_pem'
    else printf 'unknown'; fi
    return 0
  fi
  s=$(openssl pkcs12 -in "$ruta" -noout -passin pass: 2>&1)
  if [ $? -eq 0 ] || [[ "$s" = *'Mac verify error'* || "$s" = *unsupported* ]]; then
    printf 'pkcs12'; return 0
  fi
  if openssl x509 -in "$ruta" -inform DER -noout -passin pass: >/dev/null 2>&1; then printf 'x509_der'; return 0; fi
  if openssl pkcs7 -in "$ruta" -inform DER -noout >/dev/null 2>&1; then printf 'pkcs7-plain'; return 0; fi
  if openssl asn1parse -inform DER -in "$ruta" 2>/dev/null | head -6 | grep -q 'pkcs7-envelopedData'; then printf 'pkcs7'; return 0; fi
  printf 'unknown'
}

cert_openssh_cifrada(){
  # 0 si la clave OpenSSH (PEM o magic) trae cifrado != none
  python3 - "$1" <<'PY'
import base64, re, sys
raw = open(sys.argv[1], 'rb').read()
m = re.search(rb'-----BEGIN OPENSSH PRIVATE KEY-----(.*?)-----END', raw, re.S)
if m:
    raw = base64.b64decode(b''.join(m.group(1).split()))
if not raw.startswith(b'openssh-key-v1\x00'):
    sys.exit(2)
i = len(b'openssh-key-v1\x00')
n = int.from_bytes(raw[i:i+4], 'big')
sys.exit(0 if raw[i+4:i+4+n] != b'none' else 1)
PY
}

cert_analizar(){
  # Veredictos honestos y dependencias antes de lanzar ningún método.
  # 0 = hay contraseña verificable; 1 = seguir de largo (ya explicado)
  local tipo=$1
  case $tipo in
    x509_pem|x509_der)
      { local _i18n_text=; t _i18n_text bash.cert_analizar.x_certificate_public 'Un certificado X.509 es dato público: no lleva contraseña.'; aviso "$_i18n_text"; }
      { local _i18n_text=; t _i18n_text bash.cert_analizar.password_protect_private 'La contraseña protege la CLAVE PRIVADA: usa «Clave privada cifrada» con su .key/.pem'; aviso "$_i18n_text"; }
      return 1;;
    pkcs7-plain)
      { local _i18n_text=; t _i18n_text bash.cert_analizar.pkcs_contains_certificates 'Este PKCS#7 sólo contiene certificados (el .p7b habitual): no lleva contraseña.'; aviso "$_i18n_text"; }
      { local _i18n_text=; t _i18n_text bash.cert_analizar.were_expecting_encrypted 'Si esperabas un fichero cifrado (.p7m/CMS con destinatario de contraseña), comprueba el fichero'; aviso "$_i18n_text"; }
      return 1;;
    pemkey-abierto)
      { local _i18n_text=; t _i18n_text bash.cert_analizar.private_key_encrypted 'La clave privada no está cifrada: no hay contraseña que comprobar'; aviso "$_i18n_text"; }
      return 1;;
    unknown)
      { local _i18n_text=; t _i18n_text bash.cert_analizar.i_don_t 'No reconozco el formato. Soportados: .p12/.pfx, .cer/.crt (PEM o DER), .p7b/.p7c/.p7m, claves PEM cifradas, claves OpenSSH y .jks'; err "$_i18n_text"; }
      return 1;;
    jks)
      command -v keytool >/dev/null 2>&1 || { { local _i18n_text=; t _i18n_text bash.cert_analizar.jks_option_requires 'La opción .jks requiere keytool (JDK)'; err "$_i18n_text"; }; return 1; }
      { local _i18n_text=; t _i18n_text bash.cert_analizar.jks_password_travels 'En .jks la contraseña viaja como argumento de keytool (visible en ps para otros usuarios locales)'; aviso "$_i18n_text"; }
      ;;
    openssh)
      command -v ssh-keygen >/dev/null 2>&1 || { { local _i18n_text=; t _i18n_text bash.cert_analizar.option_openssh_requires 'La opción OpenSSH requiere ssh-keygen'; err "$_i18n_text"; }; return 1; }
      cert_openssh_cifrada "$2"
      case $? in
        0) { local _i18n_text=; t _i18n_text bash.cert_analizar.openssh_keys_passphrase 'En claves OpenSSH la passphrase viaja como argumento de ssh-keygen (visible en ps)'; aviso "$_i18n_text"; };;
        1) { local _i18n_text=; t _i18n_text bash.cert_analizar.openssh_key_encrypted 'La clave OpenSSH no está cifrada: no hay contraseña que comprobar'; aviso "$_i18n_text"; }; return 1;;
        *) { local _i18n_text=; t _i18n_text bash.cert_analizar.valid_key_openssh 'No es una clave OpenSSH válida'; err "$_i18n_text"; }; return 1;;
      esac
      ;;
    pkcs7)
      { local _i18n_text=; t _i18n_text bash.cert_analizar.cms_password_recipient 'En CMS con destinatario de contraseña la contraseña viaja como argumento de openssl (visible en ps)'; aviso "$_i18n_text"; }
      ;;
  esac
  return 0
}

cert_verificar(){
  # cert_verificar TIPO RUTA CLAVE → 0 coincide / 1 no coincide / 2 error (CERT_MSG)
  local tipo=$1 ruta=$2 clave=$3 s
  case $tipo in
    pkcs12)
      s=$(printf '%s\n' "$clave" | openssl pkcs12 -in "$ruta" -noout -passin stdin 2>&1)
      if [ $? -ne 0 ] && [[ "$s" = *unsupported* ]]; then
        s=$(printf '%s\n' "$clave" | openssl pkcs12 -legacy -in "$ruta" -noout -passin stdin 2>&1)
        [ $? -eq 0 ] && return 0
      fi
      [ -z "$s" ] && return 0
      if [[ "$s" = *'MAC is absent'* ]]; then CERT_MSG='sin-MAC'; return 2; fi
      if [[ "$s" = *'Mac verify error'* || "$s" = *'pkcs12 demac'* || "$s" = *'wrong password'* ]]; then return 1; fi
      CERT_MSG='formato'; return 2;;
    pemkey)
      printf '%s\n' "$clave" | openssl pkey -in "$ruta" -noout -passin stdin >/dev/null 2>&1 && return 0
      printf '%s\n' "$clave" | openssl rsa -in "$ruta" -noout -passin stdin >/dev/null 2>&1 && return 0
      printf '%s\n' "$clave" | openssl ec -in "$ruta" -noout -passin stdin >/dev/null 2>&1 && return 0
      return 1;;
    openssh)
      s=$(ssh-keygen -y -f "$ruta" -P "$clave" 2>&1) && return 0
      if [[ "$s" = *'incorrect passphrase'* ]]; then return 1; fi
      CERT_MSG='formato'; return 2;;
    jks)
      s=$(keytool -list -keystore "$ruta" -storepass "$clave" 2>&1)
      if [[ "$s" = *'password was incorrect'* ]]; then return 1; fi
      if [[ "$s" = *'Your keystore contains'* ]]; then return 0; fi
      CERT_MSG='formato'; return 2;;
    pkcs7)
      openssl cms -decrypt -in "$ruta" -pwri_password "$clave" >/dev/null 2>&1 && return 0
      openssl cms -decrypt -inform DER -in "$ruta" -pwri_password "$clave" >/dev/null 2>&1 && return 0
      return 1;;
    *) CERT_MSG='sin-password'; return 2;;
  esac
}

hint_reanudar(){
  # imprime el comando de continuación usando el punto que dejó el motor
  # (CERT_REANUDA lo rellena bucle_cert / los lanzadores GPU). En los
  # lanzadores GPU --max cota el ÍNDICE global (no los intentos de esta
  # tanda como en CPU): si el tope se agotó, repetir el mismo AUDITOR_CERT_MAX
  # sería un no-op y CERT_HINT_MAX=0 imprime el comando que sí avanza.
  [ -n "${CERT_REANUDA:-}" ] || return 0
  { local _i18n_text=; t _i18n_text cert.resume.command 'Continúa la búsqueda con:'; info "$_i18n_text AUDITOR_CERT_MAX=${CERT_HINT_MAX-$CERT_MAX_INTENTOS} $SCRIPT_DIR/auditor_generico.sh --tipo cert-crack $1 --ultima-palabra '$CERT_REANUDA'"; }
}

_decode_idx_bf(){
  # cs longitud candidato -> índice global 1-based (inverso del orden de
  # itertools.product); sale 1 si la palabra no pertenece al espacio
  python3 - "$1" "$2" "$3" <<'PY'
import sys
cs, n, w = sys.argv[1], int(sys.argv[2]), sys.argv[3]
idx = 0
for l in range(1, n + 1):
    if len(w) == l:
        val = 0
        for ch in w:
            j = cs.find(ch)
            if j < 0:
                sys.exit(1)
            val = val * len(cs) + j
        print(idx + val + 1)
        sys.exit(0)
    idx += len(cs) ** l
sys.exit(1)
PY
}

_juego_a_cs(){
  # «%s» obligatorio: el juego 8 contiene «%&» y printf lo tomaría como
  # especificador de formato (truncaba el juego y rompía la reanudación)
  case "${1:-}" in
    1) printf '%s' '0123456789';;
    2) printf '%s' 'abcdefghijklmnopqrstuvwxyz';;
    3) printf '%s' 'abcdefghijklmnopqrstuvwxyz0123456789';;
    4) printf '%s' 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';;
    5) printf '%s' 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';;
    6) printf '%s' 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';;
    7) printf '%s' 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';;
    8) printf '%s' 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !"#$%&()*+,-./:;<=>?@[]^_{|}~';;
    *) return 1;;
  esac
}

_cs_a_juego(){
  case "$1" in
    0123456789) printf '1';;
    abcdefghijklmnopqrstuvwxyz) printf '2';;
    abcdefghijklmnopqrstuvwxyz0123456789) printf '3';;
    ABCDEFGHIJKLMNOPQRSTUVWXYZ) printf '4';;
    ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789) printf '5';;
    abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ) printf '6';;
    abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789) printf '7';;
    'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !"#$%&()*+,-./:;<=>?@[]^_{|}~') printf '8';;
    *) printf '';;
  esac
}

_dni_desde(){
  # --ultima-palabra de un espacio DNI -> índice de reanudación (el del
  # candidato siguiente al probado; el índice global de un DNI es su número)
  local dig
  dig=$(printf '%s' "$1" | tr -cd '0-9')
  [[ "$dig" =~ ^[0-9]{1,8}$ ]] || return 1
  printf '%s' "$((10#$dig + 1))"
}

gen_dni(){
  # imprime candidatos DNI desde el índice $1 hasta $2 (exclusivo), en el
  # mismo orden que el kernel GPU (--dni): n -> %08d(n) + guion? + letra(n%23)
  python3 - "$1" "$2" "$3" <<'PY'
import os
import sys
desde, hasta, fmt = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
LET = "TRWAGMYFPDXBNJZSQVHLCKE"


def _emit(s):
    # el consumidor (cert_bucle) puede morir antes (hallazgo/Ctrl-C):
    # un BrokenPipe aquí no debe imprimir un traceback
    try:
        sys.stdout.write(s)
    except BrokenPipeError:
        os._exit(0)


def _gen():
    buf = []
    for i in range(desde, hasta):
        L = LET[i % 23]
        if fmt in (2, 4):
            L = L.lower()
        buf.append(f"{i:08d}" + ("-" if fmt >= 3 else "") + L)
        if len(buf) >= 8192:
            _emit("\n".join(buf) + "\n"); buf.clear()
    if buf:
        _emit("\n".join(buf) + "\n")


try:
    _gen()
except KeyboardInterrupt:
    # Ctrl-C: el auditor imprime el aviso y el punto de reanudación; aquí
    # solo evitar el traceback
    os._exit(130)
PY
}

_dni_fmt_num(){
  case "$1" in
    mayus) printf '1';; min) printf '2';;
    guion-mayus) printf '3';; guion-min) printf '4';;
    *) return 1;;
  esac
}

_dni_comprobar(){
  # Verifica la letra oficial (tabla TRWAGMYFPDXBNJZSQVHLCKE sobre n%23) de
  # los cuatro formatos admitidos: 12345678Z, 12345678-Z, 12345678z,
  # 12345678-z. Imprime el veredicto; sale 0 válido / 1 letra incorrecta /
  # 2 formato no reconocido.
  python3 - "$1" "$SCRIPT_DIR" <<'PY'
import re
import sys
sys.path.insert(0, sys.argv[2])
from i18n import t
v = sys.argv[1].strip()
m = re.fullmatch(r"(\d{8})-?([A-Za-z])", v)
if not m:
    print(t("dni.check.invalid_format", "formato no reconocido: se espera 12345678Z, 12345678-Z, 12345678z o 12345678-z"))
    sys.exit(2)
num, letra = m.group(1), m.group(2).upper()
ok = "TRWAGMYFPDXBNJZSQVHLCKE"[int(num) % 23]
if letra == ok:
    print(t("dni.check.valid_letter", "DNI válido: la letra oficial de {number} es {letter}", number=num, letter=ok))
    sys.exit(0)
print(t("dni.check.invalid_letter", "DNI NO válido: a {number} le corresponde {expected}, no {actual}", number=num, expected=ok, actual=letra))
sys.exit(1)
PY
}

_dni_aleatorio(){
  # $1 DNIs aleatorios (0..99 999 999, ocho dígitos con ceros a la
  # izquierda + letra oficial); secrets, no random: sin semilla predecible
  python3 - "${1:-1}" <<'PY'
import secrets
import sys
LET = "TRWAGMYFPDXBNJZSQVHLCKE"
for _ in range(int(sys.argv[1])):
    n = secrets.randbelow(10**8)
    print(f"{n:08d}{LET[n % 23]}")
PY
}

bucle_cert_gpu_wl(){
  # Diccionario por GPU (sólo PKCS#12 compatible): el binario lee las líneas
  # (--wl ruta o «-» = stdin), salta --desde y reporta el índice de línea,
  # comparable con la ruta CPU. Deja CERT_REANUDA como bucle_cert.
  local ruta=$1 wl=$2 desde=${3:-0} bin rf rc
  bin=$(bin_gpu) || return 2
  CERT_REANUDA= CERT_HINT_MAX=
  rf=$(mktemp)
  if [ "$wl" = - ]; then
    CERT_RESUME_FILE="$rf" "$bin" --ruta "$ruta" --wl - \
        --max "$CERT_MAX_INTENTOS" --desde "$desde" >/dev/null
  else
    CERT_RESUME_FILE="$rf" "$bin" --ruta "$ruta" --wl "$wl" \
        --max "$CERT_MAX_INTENTOS" --desde "$desde" >/dev/null
  fi
  rc=$?
  CERT_REANUDA=$(head -n1 "$rf" 2>/dev/null)
  rm -f "$rf"
  # rc==1 con tope = el índice llegó a la cota (una interrupción sale con
  # señal, no con 1): reanudar con el mismo tope sería un rango vacío
  [ "$rc" = 1 ] && [ "$CERT_MAX_INTENTOS" != 0 ] && CERT_HINT_MAX=0 || CERT_HINT_MAX=
  return $rc
}

bucle_cert(){
  # Delegado a cert_bucle.py: CPU en paralelo (ningún motor tiene kernel GPU
  # para PKCS#12/JKS/OpenSSH/PKCS#7; el cuello es el arranque de proceso).
  # El driver imprime sus mensajes por stderr y devuelve 0 hallada / 1 agotada / 2 error
  # $3 = desplazamiento de índice global (reanudación / modo híbrido); deja
  # en CERT_REANUDA la última palabra probada si el motor se quedó sin éxito.
  local tipo=$1 ruta=$2 desde=${3:-0} clave rc rf
  CERT_REANUDA= CERT_HINT_MAX=
  rf=$(mktemp)
  clave=$(CERT_RESUME_FILE="$rf" python3 "$SCRIPT_DIR/cert_bucle.py" --tipo "$tipo" --ruta "$ruta" \
          --max "$CERT_MAX_INTENTOS" --desde "$desde" --par "${AUDITOR_CERT_PAR:-$(nproc)}")
  rc=$?
  CERT_REANUDA=$(head -n1 "$rf" 2>/dev/null)
  rm -f "$rf"
  unset clave
  return $rc
}

preguntar_wordlist(){
  # Ruta de wordlist; responder «listar» muestra las del kit (WL_DIR) y elige
  # por número; la última opción (o responder «todos») usa TODAS las del kit
  # y devuelve el centinela @todos, que cada consumidor sabe expandir.
  local r f i=1 sel rc=0
  local -a wls=()
  r=$({ local _i18n_text=; t _i18n_text bash.preguntar_wordlist.wordlist_path_list 'Ruta de la wordlist (o «listar» para ver las del kit)'; preguntar "$_i18n_text" ''; }) || return 141
  case "$r" in
    @todos|todos|TODOS|Todos)
      printf '@todos';;
    listar|Lista|lista|LISTAR)
      while IFS= read -r f; do wls+=("$f"); done < <(
        find "$WL_DIR" -maxdepth 1 -type f -name '*.txt' -printf '%f\n' 2>/dev/null | sort)
      if [ "${#wls[@]}" -eq 0 ]; then { local _i18n_text=; t _i18n_text bash.preguntar_wordlist.wordlists 'no hay wordlists en {wl_dir}' wl_dir "$WL_DIR"; err "$_i18n_text"; }; return 2; fi
      { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %s "$WL_DIR"; t _i18n_text_a cert.wordlist.directory_heading 'Wordlists en {value}:' value "$_i18n_field_value"; printf '%s\n' "$_i18n_text_a"; } >&2
      for f in "${wls[@]}"; do
        { local _i18n_text_a= _i18n_field_value= _i18n_field_detail= _i18n_field_context=; printf -v _i18n_field_value %d "$i"; printf -v _i18n_field_detail %s "$f"; printf -v _i18n_field_context %s "$(wc -l < "$WL_DIR/$f" 2>/dev/null || echo '?')"; t _i18n_text_a bash.preguntar_wordlist.lines '{detail} ({context} líneas)' detail "$_i18n_field_detail" context "$_i18n_field_context"; printf '  %s) %s\n' "$_i18n_field_value" "$_i18n_text_a"; } >&2
        i=$((i+1))
      done
      { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %d "$i"; t _i18n_text_a bash.preguntar_wordlist.dictionaries 'Usar todos los diccionarios'; printf '  %s) %s\n' "$_i18n_field_value" "$_i18n_text_a"; } >&2
      sel=$({ local _i18n_text=; t _i18n_text bash.preguntar_wordlist.wordlist_number 'Número de wordlist'; preguntar "$_i18n_text" 1; }) || return 141
      if ! [[ "$sel" =~ ^[0-9]+$ ]] || [ "$sel" -lt 1 ] || [ "$sel" -gt "$i" ]; then
        { local _i18n_text=; t _i18n_text bash.navegar_capturas.number_out_range 'número fuera de rango'; err "$_i18n_text"; }; return 2
      fi
      if [ "$sel" = "$i" ]; then printf '@todos'
      else printf '%s' "$WL_DIR/${wls[$((sel-1))]}"; fi;;
    *)
      r=$(ruta_guiada "$r") || return 2
      printf '%s' "$r";;
  esac
}

probar_clave_manual(){
  local tipo=$1 ruta=$2 clave estado
  if [ ! -t 0 ]; then
    { local _i18n_text=; t _i18n_text bash.probar_clave_manual.enter_password_interactive 'Introduce la contraseña desde un terminal interactivo'; err "$_i18n_text"; }
    return 0
  fi
  local _i18n_secret_prompt=; t _i18n_secret_prompt bash.probar_clave_manual.password_checked_entering 'Contraseña (se comprueba al dar Intro)'
  IFS= read -r -s -p "$_i18n_secret_prompt: " clave
  estado=$?
  printf '\n' >&2
  [ "$estado" -eq 0 ] || return 0
  cert_verificar "$tipo" "$ruta" "$clave"; estado=$?
  unset clave
  case $estado in
    0) { local _i18n_text=; t _i18n_text bash.probar_clave_manual.password_matches 'La contraseña coincide'; ok "$_i18n_text"; };;
    1) { local _i18n_text=; t _i18n_text bash.probar_clave_manual.password_match_file 'La contraseña no coincide o el archivo está dañado'; aviso "$_i18n_text"; };;
    2) if [ "$CERT_MSG" = 'sin-MAC' ]; then
         { local _i18n_text=; t _i18n_text bash.probar_clave_manual.file_contain_integrity 'El archivo no contiene un código de integridad (MAC) para verificar la contraseña'; aviso "$_i18n_text"; }
       else
         { local _i18n_text=; t _i18n_text bash.probar_clave_manual.could_verify_check 'No se pudo verificar: revisa el formato y la compatibilidad de OpenSSL'; err "$_i18n_text"; }
       fi;;
  esac
}

probar_clave_diccionario(){
  # $3 = wordlist ya elegida (CLI; vacío → preguntar), $4 = --ultima-palabra,
  # $5 = motor (cpu|gpu; vacío = preguntar en terminal si hay GPU y el
  # fichero es PKCS#12, con CPU por defecto)
  local tipo=$1 ruta=$2 wl=${3:-} ultima=${4:-} motor=${5:-} rc=0 f j k desde
  if [ -z "$wl" ]; then
    wl=$(preguntar_wordlist) || rc=$?
    [ "$rc" -eq 0 ] || return 0
  fi
  if [ -z "$motor" ] && [ "$tipo" = pkcs12 ] && [ -t 0 ] \
     && [ -n "$(bin_gpu 2>/dev/null)" ]; then
    local mp
    mp=$({ local _i18n_text=; t _i18n_text bash.probar_clave_diccionario.engine_cpu_gpu 'Motor: 1) CPU 2) GPU (PKCS#12)'; preguntar "$_i18n_text" 1; }) || mp=1
    [ "$mp" = 2 ] && motor=gpu || motor=cpu
  fi
  if [ "$motor" = gpu ]; then
    local bing
    bing=$(bin_gpu) || { { local _i18n_text=; t _i18n_text bash.probar_clave_diccionario.gpu_engine_available 'motor GPU no disponible'; err "$_i18n_text"; }; return 2; }
    "$bing" --ruta "$ruta" --comprobar >/dev/null 2>&1 || {
      { local _i18n_text=; t _i18n_text bash.probar_clave_diccionario.file_compatible_gpu 'este fichero no es compatible con la GPU (PBMAC1, sin MAC u otro digest); usa el motor CPU'; err "$_i18n_text"; }
      return 2; }
  fi
  local motor_flag=
  [ "$motor" = gpu ] && motor_flag=' --motor gpu'
  if [ "$wl" = "@todos" ]; then
    local -a todas=()
    while IFS= read -r f; do todas+=("$WL_DIR/$f"); done < <(
      find "$WL_DIR" -maxdepth 1 -type f -name '*.txt' -printf '%f\n' 2>/dev/null | sort)
    if [ "${#todas[@]}" -eq 0 ]; then { local _i18n_text=; t _i18n_text bash.preguntar_wordlist.wordlists 'no hay wordlists en {wl_dir}' wl_dir "$WL_DIR"; err "$_i18n_text"; }; return 0; fi
    j=0; k=0; desde=0
    if [ -n "$ultima" ]; then
      for ((j=0; j<${#todas[@]}; j++)); do
        k=$(grep -n -F -x -m1 -- "$ultima" "${todas[$j]}" 2>/dev/null | cut -d: -f1)
        [ -n "$k" ] && break
      done
      if [ "$j" -ge "${#todas[@]}" ]; then
        { local _i18n_text=; t _i18n_text bash.probar_clave_diccionario.last_word_any 'la última palabra no está en ninguna lista; no se puede reanudar'; err "$_i18n_text"; }
        return 2
      fi
      desde=0
      for ((f=0; f<j; f++)); do desde=$((desde + $(wc -l < "${todas[$f]}"))); done
      desde=$((desde + k))
      { local _i18n_text=; t _i18n_text bash.probar_clave_diccionario.resuming_after_list 'Reanudando tras la lista {j1}/{todas} línea {k} (índice global {desde})' j1 "$((j+1))" todas "${#todas[@]}" k "$k" desde "$desde"; info "$_i18n_text"; }
    fi
    { local _i18n_text=; t _i18n_text bash.probar_clave_diccionario.dictionary_against_concatenated 'Diccionario contra {basenameruta}: {todas} listas concatenadas de {wl_dir} · límite {cert_max_intentos} intentos' basenameruta "$(basename -- "$ruta")" todas "${#todas[@]}" wl_dir "$WL_DIR" cert_max_intentos "$CERT_MAX_INTENTOS"; info "$_i18n_text"; }
    # sustitución de procesos: si bucle_cert halla pronto, el cat muere por
    # SIGPIPE sin contaminar el código de salida (pipefail)
    if [ "$motor" = gpu ]; then
      bucle_cert_gpu_wl "$ruta" - "$desde" < <(
        if [ "$desde" -gt 0 ]; then tail -n +"$((k+1))" -- "${todas[$j]}"
        else cat -- "${todas[0]}"; fi
        for ((f=j+1; f<${#todas[@]}; f++)); do cat -- "${todas[$f]}"; done)
    else
      bucle_cert "$tipo" "$ruta" "$desde" < <(
        if [ "$desde" -gt 0 ]; then tail -n +"$((k+1))" -- "${todas[$j]}"
        else cat -- "${todas[0]}"; fi
        for ((f=j+1; f<${#todas[@]}; f++)); do cat -- "${todas[$f]}"; done)
    fi
    rc=$?
    [ "$rc" != 0 ] && hint_reanudar "--modo dictionary --ruta '$ruta' --wl all$motor_flag"
    return $rc
  fi
  [[ "$wl" = /* ]] || wl="$PWD/$wl"
  if [ ! -f "$wl" ] || [ ! -r "$wl" ]; then
    { local _i18n_text=; t _i18n_text bash.probar_clave_diccionario.wordlist_exist_cannot 'La wordlist no existe o no se puede leer'; err "$_i18n_text"; }
    return 0
  fi
  desde=0
  if [ -n "$ultima" ]; then
    desde=$(grep -n -F -x -m1 -- "$ultima" "$wl" | cut -d: -f1)
    [ -n "$desde" ] || { { local _i18n_text=; t _i18n_text bash.probar_clave_diccionario.last_word_wordlist 'la última palabra no está en la wordlist; no se puede reanudar'; err "$_i18n_text"; }; return 2; }
    { local _i18n_text=; t _i18n_text bash.probar_clave_diccionario.resuming_after_line 'Reanudando tras la línea {desde} de {basenamewl}' desde "$desde" basenamewl "$(basename -- "$wl")"; info "$_i18n_text"; }
  fi
  { local _i18n_text=; t _i18n_text bash.probar_clave_diccionario.dictionary_against_limit 'Diccionario contra {basenameruta}: límite {cert_max_intentos} intentos' basenameruta "$(basename -- "$ruta")" cert_max_intentos "$CERT_MAX_INTENTOS"; info "$_i18n_text"; }
  if [ "$motor" = gpu ]; then
    # el binario salta las líneas él mismo (--desde), mismo índice de línea
    bucle_cert_gpu_wl "$ruta" "$wl" "$desde"
  elif [ "$desde" -gt 0 ]; then
    bucle_cert "$tipo" "$ruta" "$desde" < <(tail -n +"$((desde+1))" -- "$wl")
  else
    bucle_cert "$tipo" "$ruta" 0 < "$wl"
  fi
  rc=$?
  [ "$rc" != 0 ] && hint_reanudar "--modo dictionary --ruta '$ruta' --wl '$wl'$motor_flag"
  return $rc
}

preguntar_juego_bruta(){
  # define CS_BF y LONG_BF (compartido por fuerza bruta CPU y GPU)
  local conjunto
  { local _i18n_text_a= _i18n_text_b= _i18n_text_c= _i18n_text_d= _i18n_text_e= _i18n_text_f= _i18n_text_g= _i18n_text_h= _i18n_text_i=; t _i18n_text_a bash.preguntar_juego_bruta.character_sets_bounded 'Juegos de caracteres (fuerza bruta acotada):'; t _i18n_text_b bash.preguntar_juego_bruta.digits 'dígitos (0-9)'; t _i18n_text_c bash.preguntar_juego_bruta.lowercase_z 'minúsculas (a-z)'; t _i18n_text_d bash.preguntar_juego_bruta.lowercase_digits 'minúsculas + dígitos'; t _i18n_text_e bash.preguntar_juego_bruta.uppercase_z 'mayúsculas (A-Z)'; t _i18n_text_f bash.preguntar_juego_bruta.uppercase_digits 'mayúsculas + dígitos'; t _i18n_text_g bash.preguntar_juego_bruta.uppercase_lowercase 'mayúsculas + minúsculas'; t _i18n_text_h bash.preguntar_juego_bruta.uppercase_lowercase_digits 'mayúsculas + minúsculas + dígitos'; t _i18n_text_i bash.preguntar_juego_bruta.uppercase_lowercase_digits_symbols 'mayúsculas + minúsculas + dígitos + símbolos'; printf '%s\n  1) %s\n  2) %s\n  3) %s\n  4) %s\n  5) %s\n  6) %s\n  7) %s\n  8) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c" "$_i18n_text_d" "$_i18n_text_e" "$_i18n_text_f" "$_i18n_text_g" "$_i18n_text_h" "$_i18n_text_i"; }
  conjunto=$({ local _i18n_text=; t _i18n_text cert.brute_force.charset_prompt Juego; preguntar "$_i18n_text" 2; }) || return 1
  case $conjunto in
    1) CS_BF='0123456789';;
    2) CS_BF='abcdefghijklmnopqrstuvwxyz';;
    3) CS_BF='abcdefghijklmnopqrstuvwxyz0123456789';;
    4) CS_BF='ABCDEFGHIJKLMNOPQRSTUVWXYZ';;
    5) CS_BF='ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';;
    6) CS_BF='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';;
    7) CS_BF='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';;
    8) CS_BF='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !"#$%&()*+,-./:;<=>?@[]^_{|}~';;
    *) { local _i18n_text=; t _i18n_text bash.preguntar_juego_bruta.unknown_game 'juego desconocido'; err "$_i18n_text"; }; return 1;;
  esac
  LONG_BF=$({ local _i18n_text=; t _i18n_text bash.preguntar_juego_bruta.maximum_length 'Longitud máxima (1-24)'; preguntar "$_i18n_text" 4; }) || return 1
  if ! [[ "$LONG_BF" =~ ^([1-9]|1[0-9]|2[0-4])$ ]]; then { local _i18n_text=; t _i18n_text bash.preguntar_juego_bruta.length_between 'longitud entre 1 y 24'; err "$_i18n_text"; }; return 1; fi
}

probar_clave_bruta(){
  # $3/$4 = cs y longitud ya resueltas (CLI), $5 = --ultima-palabra
  local tipo=$1 ruta=$2 cs=${3:-} longitud=${4:-} ultima=${5:-} espacio espacio_txt desde=0
  if [ -z "$cs" ]; then
    preguntar_juego_bruta || return 0
    cs=$CS_BF; longitud=$LONG_BF
  fi
  espacio=$(python3 - "$cs" "$longitud" <<'PY'
import sys
print(sum(len(sys.argv[1]) ** i for i in range(1, int(sys.argv[2]) + 1)))
PY
)
  espacio_txt=$(python3 - "$espacio" <<'PY'
import sys
k = int(sys.argv[1])
print(f"{k:.2e}" if k >= 10**9 else f"{k:,}")
PY
)
  { local _i18n_text=; t _i18n_text bash.probar_clave_bruta.search_space_candidates 'Espacio de búsqueda: {espacio_txt} candidatos (longitudes 1-{longitud})' espacio_txt "$espacio_txt" longitud "$longitud"; info "$_i18n_text"; }
  # bash -gt desborda int64 con espacios de 10^19+; la comparación va en Python
  if [ "$CERT_MAX_INTENTOS" != 0 ] && python3 -c 'import sys; sys.exit(0 if int(sys.argv[1]) > int(sys.argv[2]) else 1)' \
       "$espacio" "$CERT_MAX_INTENTOS"; then
    { local _i18n_text=; t _i18n_text bash.probar_clave_bruta.cut_off_attempts 'Se cortará en {cert_max_intentos} intentos (ajusta con AUDITOR_CERT_MAX)' cert_max_intentos "$CERT_MAX_INTENTOS"; aviso "$_i18n_text"; }
  fi
  if [ -n "$ultima" ]; then
    desde=$(_decode_idx_bf "$cs" "$longitud" "$ultima") \
      || { { local _i18n_text=; t _i18n_text bash.probar_clave_bruta.last_word_belong 'la última palabra no pertenece a este espacio; no se puede reanudar'; err "$_i18n_text"; }; return 2; }
    { local _i18n_text=; t _i18n_text bash.probar_clave_bruta.resuming_after_candidate 'Reanudando tras el candidato {desde}' desde "$desde"; info "$_i18n_text"; }
  fi
  python3 - "$cs" "$longitud" "$CERT_MAX_INTENTOS" "$desde" <<'PY' | bucle_cert "$tipo" "$ruta" "$desde"
import itertools, sys
cs, n, maxn, desde = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
it = itertools.chain.from_iterable(
    itertools.product(cs, repeat=i) for i in range(1, n + 1))
total = 0
for t in itertools.islice(it, desde, None):
    print(''.join(t))
    total += 1
    if maxn and total >= maxn:
        break
PY
  local rc=$?
  if [ "$rc" != 0 ]; then
    local j; j=$(_cs_a_juego "$cs")
    [ -n "$j" ] && hint_reanudar "--modo brute-cpu --ruta '$ruta' --juego $j --longitud $longitud"
  fi
  return $rc
}

bin_gpu(){
  # Imprime la ruta del motor GPU HIP (resuelta o compilada bajo demanda) o
  # avisa y devuelve 1. AUDITOR_GPU_CRACK fuerza una ruta alternativa.
  local bin="${AUDITOR_GPU_CRACK:-}" c home hip
  hip="$SCRIPT_DIR/gpu/pkcs12_bf.hip"
  # bajo sudo $HOME=/root: compartir la caché del usuario real (un solo
  # binario, siempre el más reciente, no uno rancio compilado como root)
  home="$HOME"
  if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
    [ -n "$home" ] || home="$HOME"
  fi
  if [ -z "$bin" ]; then
    for c in "$SCRIPT_DIR/gpu/pkcs12_bf" "$home/.cache/kit-auditoria-claves/pkcs12_bf"; do
      [ -x "$c" ] || continue
      # binario obsoleto (fuente HIP más reciente): recompilar si se puede
      if command -v hipcc >/dev/null 2>&1 && [ -f "$hip" ] && [ "$hip" -nt "$c" ]; then
        continue
      fi
      printf '%s' "$c"; return 0
    done
  fi
  if [ -z "$bin" ] && [ -f "$hip" ] && command -v hipcc >/dev/null 2>&1; then
    local gfx out="$home/.cache/kit-auditoria-claves/pkcs12_bf"
    gfx=$(rocminfo 2>/dev/null | grep -oE 'gfx[0-9a-z]+' | head -1)
    mkdir -p "$home/.cache/kit-auditoria-claves"
    { local _i18n_text=; t _i18n_text bash.bin_gpu.compiling_gpu_engine 'compilando el motor GPU (una sola vez)…'; info "$_i18n_text" 1; }>&2
    if hipcc -O2 ${gfx:+--offload-arch=$gfx} -Wl,-rpath,/opt/rocm/lib \
         -o "$out" "$hip" 2>"$out.compile.log"; then
      bin=$out
      # compilado bajo sudo: que pueda recompilarlo el usuario sin permisos root
      [ -n "${SUDO_UID:-}" ] && chown "$SUDO_UID":"${SUDO_GID:-$SUDO_UID}" \
        "$out" "$out.compile.log" 2>/dev/null
    else
      { local _i18n_text=; t _i18n_text bash.bin_gpu.gpu_engine_build 'la compilación del motor GPU falló; usa la fuerza bruta de CPU (opción 3)'; aviso "$_i18n_text" 1; }>&2
      tail -2 "$out.compile.log" >&2
      return 1
    fi
  fi
  if [ -z "$bin" ]; then
    { local _i18n_text=; t _i18n_text bash.bin_gpu.gpu_engine_available 'motor GPU no disponible (hipcc/ROCm ausentes); usa la fuerza bruta de CPU (opción 3)'; aviso "$_i18n_text" 1; }>&2
    return 1
  fi
  printf '%s' "$bin"
}

probar_clave_gpu(){
  # Fuerza bruta PKCS#12 en GPU (kernel HIP: MAC-only, mismo orden de
  # candidatos que la ruta CPU). $3 = formato DNI (espacio DNI en vez de
  # juego/longitud), $4 = --ultima-palabra para reanudar, $5/$6 = cs y
  # longitud ya resueltas por la CLI (sin ellas se pregunta en el menú).
  local tipo=$1 ruta=$2 bin dnifmt=${3:-} ultima=${4:-} cs=${5:-} longitud=${6:-} desde=0 rf rc j
  if [ "$tipo" != "pkcs12" ]; then
    { local _i18n_text=; t _i18n_text bash.probar_clave_gpu.route_gpu_covers 'la ruta GPU sólo cubre PKCS#12 (.p12/.pfx); para los demás tipos usa la fuerza bruta de CPU'; err "$_i18n_text"; }
    return 0
  fi
  bin=$(bin_gpu) || return 0
  local -a args=()
  if [ -n "$dnifmt" ]; then
    _dni_fmt_num "$dnifmt" >/dev/null || { { local _i18n_text=; t _i18n_text bash.probar_clave_gpu.invalid_dni_format 'formato DNI inválido: {dnifmt}' dnifmt "$dnifmt"; err "$_i18n_text"; }; return 2; }
    args+=(--dni "$dnifmt")
    if [ -n "$ultima" ]; then
      desde=$(_dni_desde "$ultima") || { { local _i18n_text=; t _i18n_text bash.probar_clave_gpu.last_word_valid 'la última palabra no es un DNI válido; no se puede reanudar'; err "$_i18n_text"; }; return 2; }
    fi
  else
    if [ -z "$cs" ] || [ -z "$longitud" ]; then
      preguntar_juego_bruta || return 0
      cs=$CS_BF; longitud=$LONG_BF
    fi
    args+=(--cs "$cs" --longitud "$longitud")
    if [ -n "$ultima" ]; then
      desde=$(_decode_idx_bf "$cs" "$longitud" "$ultima") \
        || { { local _i18n_text=; t _i18n_text bash.probar_clave_bruta.last_word_belong 'la última palabra no pertenece a este espacio; no se puede reanudar'; err "$_i18n_text"; }; return 2; }
    fi
  fi
  [ "$desde" != 0 ] && { local _i18n_text=; t _i18n_text bash.probar_clave_gpu.resuming_index 'Reanudando desde el índice {desde}' desde "$desde"; info "$_i18n_text"; }
  rf=$(mktemp)
  CERT_RESUME_FILE="$rf" "$bin" --ruta "$ruta" "${args[@]}" \
      --max "$CERT_MAX_INTENTOS" --desde "$desde" >/dev/null
  rc=$?
  CERT_REANUDA=$(head -n1 "$rf" 2>/dev/null)
  rm -f "$rf"
  CERT_HINT_MAX=
  [ "$rc" = 1 ] && [ "$CERT_MAX_INTENTOS" != 0 ] && CERT_HINT_MAX=0
  if [ "$rc" != 0 ] && [ -n "$CERT_REANUDA" ]; then
    if [ -n "$dnifmt" ]; then
      hint_reanudar "--modo brute-gpu --ruta '$ruta' --dni-formato $dnifmt"
    else
      j=$(_cs_a_juego "$cs")
      [ -n "$j" ] && hint_reanudar "--modo brute-gpu --ruta '$ruta' --juego $j --longitud $longitud"
    fi
  fi
  return $rc
}

probar_clave_dni_cpu(){
  # Espacio DNI (100 000 000 números, letra oficial n%23) en CPU. Mismo
  # orden de candidatos que el kernel GPU (--dni): índice global = número.
  local tipo=$1 ruta=$2 fmt=$3 ultima=${4:-} desde=0 rc f
  f=$(_dni_fmt_num "$fmt") || { { local _i18n_text=; t _i18n_text bash.probar_clave_dni_cpu.invalid_dni_format 'formato DNI inválido: {fmt}' fmt "$fmt"; err "$_i18n_text"; }; return 2; }
  if [ -n "$ultima" ]; then
    desde=$(_dni_desde "$ultima") || { { local _i18n_text=; t _i18n_text bash.probar_clave_gpu.last_word_valid 'la última palabra no es un DNI válido; no se puede reanudar'; err "$_i18n_text"; }; return 2; }
    { local _i18n_text=; t _i18n_text bash.probar_clave_gpu.resuming_index 'Reanudando desde el índice {desde}' desde "$desde"; info "$_i18n_text"; }
  fi
  { local _i18n_text=; t _i18n_text bash.probar_clave_dni_cpu.dni_against_format 'DNI contra {basenameruta}: formato {fmt} · espacio 100 000 000 candidatos · límite {cert_max_intentos} intentos' basenameruta "$(basename -- "$ruta")" fmt "$fmt" cert_max_intentos "$CERT_MAX_INTENTOS"; info "$_i18n_text"; }
  # OJO: con `gen_dni | bucle_cert` el CERT_REANUDA se escribiría en el
  # subshell de la tubería y el hint final no lo vería; sustitución de
  # procesos para que bucle_cert corra en el shell principal.
  bucle_cert "$tipo" "$ruta" "$desde" < <(gen_dni "$desde" 100000000 "$f")
  rc=$?
  [ "$rc" != 0 ] && hint_reanudar "--modo brute-cpu --ruta '$ruta' --dni-formato $fmt"
  return $rc
}

probar_clave_hibrida(){
  # Fuerza bruta CPU+GPU particionando el espacio por índice global: GPU
  # [1..x], CPU [x+1..total]. El ratio 84/16 sale de los rendimientos
  # medidos (GPU ~760k c/s, CPU ~146k c/s), de modo que ambos rangos se
  # agotan a la vez. El primero que halla mata al otro; el índice reportado
  # es global y comparable con las opciones 3 y 4.
  local tipo=$1 ruta=$2 bin cs= longitud= total x gpu_d cpu_d pid_g pid_c rc_g= rc_c= rc
  local dnifmt=${3:-} cs_cli=${4:-} long_cli=${5:-} _hib_int=0
  if [ "$tipo" != "pkcs12" ]; then
    { local _i18n_text=; t _i18n_text bash.probar_clave_hibrida.route_cpu_gpu 'la ruta CPU+GPU sólo cubre PKCS#12 (.p12/.pfx); para los demás tipos usa la fuerza bruta de CPU'; err "$_i18n_text"; }
    return 0
  fi
  bin=$(bin_gpu) || return 0
  if [ -z "$dnifmt" ]; then
    if [ -n "$cs_cli" ] && [ -n "$long_cli" ]; then
      cs=$cs_cli; longitud=$long_cli
    else
      preguntar_juego_bruta || return 0
      cs=$CS_BF; longitud=$LONG_BF
    fi
  fi
  read -r total x x1 < <(python3 - "$cs" "$longitud" "$CERT_MAX_INTENTOS" "$dnifmt" <<'PY'
import sys
cs, n, maxn, dnifmt = (sys.argv[1], int(sys.argv[2] or 0), int(sys.argv[3]),
                       sys.argv[4])
total = 10**8 if dnifmt else sum(len(cs) ** i for i in range(1, n + 1))
if maxn:
    total = min(total, maxn)
x = total * 84 // 100
print(total, x, x + 1)
PY
)
  # x puede tener más dígitos que intmax (espacios >2^63): comparar como
  # cadena; x == 0 es el unico caso «demasiado pequeño para partirlo»
  if [ "$x" = "0" ]; then
    { local _i18n_text=; t _i18n_text bash.probar_clave_hibrida.space_small_split 'espacio demasiado pequeño para partirlo; usa la opción 3 o 4'; aviso "$_i18n_text"; }
    return 0
  fi
  # criba previa: si el fichero no es compatible con la GPU (PBMAC1, BER
  # raro, sin MAC), la CPU recorre el espacio COMPLETO — partirlo dejaría
  # el 84 % sin probar y un «no hallada» engañoso
  local rc_g=
  if ! "$bin" --ruta "$ruta" --comprobar 2>/dev/null; then
    { local _i18n_text=; t _i18n_text bash.probar_clave_hibrida.gpu_compatible_file 'la GPU no es compatible con este fichero; la CPU recorrerá el espacio completo'; aviso "$_i18n_text"; }
    x=0; rc_g=2
  fi
  gpu_d=$(mktemp -d); cpu_d=$(mktemp -d)
  local pid_g=
  # job control SOLO alrededor de los dos lanzamientos: cada motor (y la
  # tubería generador|cert_bucle entera, workers incluidos) queda en su
  # propio grupo de procesos y se puede matar de golpe; sin esto, matar a
  # cert_bucle deja al generador bloqueado escribiendo en la tubería llena
  # y el wait final no vuelve (con espacios >2^64 el CPU nunca se acaba
  # solo, que es lo que ocultaba el bug en espacios pequeños).
  set -m
  trap '_hib_int=1' INT
  if [ "$x" != "0" ]; then
    { local _i18n_text=; t _i18n_text bash.probar_clave_hibrida.partition_gpu_candidates 'partición: GPU candidatos 1..{x} · CPU candidatos {x1}..{total}' x "$x" x1 "$x1" total "$total"; info "$_i18n_text"; }
    if [ -n "$dnifmt" ]; then
      CERT_RESUME_FILE="$gpu_d/resume" "$bin" --ruta "$ruta" --dni "$dnifmt" \
          --max "$x" >"$gpu_d/out" 2>"$gpu_d/err" & pid_g=$!
    else
      CERT_RESUME_FILE="$gpu_d/resume" "$bin" --ruta "$ruta" --cs "$cs" \
          --longitud "$longitud" --max "$x" >"$gpu_d/out" 2>"$gpu_d/err" & pid_g=$!
    fi
  else
    { local _i18n_text=; t _i18n_text bash.probar_clave_hibrida.cpu_runs_through 'CPU recorre el espacio completo 1..{total}' total "$total"; info "$_i18n_text"; }
  fi
  if [ -n "$dnifmt" ]; then
    gen_dni "$x" "$total" "$(_dni_fmt_num "$dnifmt")" | \
  CERT_RESUME_FILE="$cpu_d/resume" python3 "$SCRIPT_DIR/cert_bucle.py" --tipo pkcs12 --ruta "$ruta" --max 0 \
      --par "${AUDITOR_CERT_PAR:-$(( $(nproc) > 1 ? $(nproc) - 1 : 1 ))}" \
      --desde "$x" >"$cpu_d/out" 2>"$cpu_d/err" & pid_c=$!
  else
  python3 - "$cs" "$longitud" "$x" "$total" <<'PY' | \
  CERT_RESUME_FILE="$cpu_d/resume" python3 "$SCRIPT_DIR/cert_bucle.py" --tipo pkcs12 --ruta "$ruta" --max 0 \
      --par "${AUDITOR_CERT_PAR:-$(( $(nproc) > 1 ? $(nproc) - 1 : 1 ))}" \
      --desde "$x" >"$cpu_d/out" 2>"$cpu_d/err" & pid_c=$!
import sys
cs, n, desde, hasta = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
cnt, acc = [], 1
for _ in range(n):
    acc *= len(cs)
    cnt.append(acc)
buf = []
for i in range(desde, hasta):
    x, l = i, 0
    while l < n and x >= cnt[l]:
        x -= cnt[l]; l += 1
    if l >= n:
        break
    l += 1
    digs = []
    for _ in range(l):
        digs.append(cs[x % len(cs)]); x //= len(cs)
    buf.append(''.join(reversed(digs)))
    if len(buf) >= 8192:
        sys.stdout.write('\n'.join(buf) + '\n'); buf.clear()
if buf:
    sys.stdout.write('\n'.join(buf) + '\n')
PY
  fi
  while :; do
    if [ "$_hib_int" = 1 ]; then
      { local _i18n_text=; t _i18n_text bash.probar_clave_hibrida.interrupted_ctrl_c 'interrumpido (Ctrl-C): deteniendo ambos motores…'; aviso "$_i18n_text"; }
      break
    fi
    [ -n "$rc_g" ] || { kill -0 "$pid_g" 2>/dev/null || { wait "$pid_g"; rc_g=$?; }; }
    [ -n "$rc_c" ] || { kill -0 "$pid_c" 2>/dev/null || { wait "$pid_c"; rc_c=$?; }; }
    { [ "$rc_g" = 0 ] || [ "$rc_c" = 0 ]; } && break
    [ -n "$rc_g" ] && [ -n "$rc_c" ] && break
    sleep 1
  done
  # $! de «gen | cert_bucle &» es el último elemento de la tubería: hay que
  # matar el GRUPO entero (generador, cert_bucle y sus workers). Con set -m
  # activo arriba cada lanzamiento tiene pgid propio; se comprueba que no sea
  # el del propio shell antes de matar por grupo.
  _mata_familia(){
    local p=$1 g self
    [ -n "$p" ] || return 0
    self=$(ps -o pgid= -p $$ 2>/dev/null | tr -d '[:space:]')
    g=$(ps -o pgid= -p "$p" 2>/dev/null | tr -d '[:space:]')
    [ -n "$g" ] && [ "$g" != "$self" ] && kill -- "-$g" 2>/dev/null
    kill "$p" 2>/dev/null
  }
  [ "$rc_g" != 0 ] && _mata_familia "$pid_g"
  _mata_familia "$pid_c"
  wait "$pid_g" 2>/dev/null; wait "$pid_c" 2>/dev/null
  set +m
  trap 'INT=1' INT
  if [ "$_hib_int" = 1 ]; then
    local uv j2
    if [ -s "$gpu_d/resume" ]; then
      uv=$(head -n1 "$gpu_d/resume")
      { local _i18n_text=; t _i18n_text cert.resume.gpu_stopped 'La GPU paró en'; info "$_i18n_text '$uv': AUDITOR_CERT_MAX=$CERT_MAX_INTENTOS $SCRIPT_DIR/auditor_generico.sh --tipo cert-crack --modo brute-gpu --ruta '$ruta' ${dnifmt:+--dni-formato $dnifmt} --ultima-palabra '$uv'"; }
    fi
    if [ -s "$cpu_d/resume" ]; then
      uv=$(head -n1 "$cpu_d/resume")
      j2=$(_cs_a_juego "$cs")
      { local _i18n_text=; t _i18n_text cert.resume.cpu_stopped 'La CPU paró en'; info "$_i18n_text '$uv': AUDITOR_CERT_MAX=$CERT_MAX_INTENTOS $SCRIPT_DIR/auditor_generico.sh --tipo cert-crack --modo brute-cpu --ruta '$ruta' ${dnifmt:+--dni-formato $dnifmt}${j2:+ --juego $j2 --longitud $longitud} --ultima-palabra '$uv'"; }
    fi
    rm -rf "$gpu_d" "$cpu_d"
    return 130
  fi
  if [ "$rc_g" = 0 ] || [ "$rc_c" = 0 ]; then
    # el «Ninguna coincide» del rango que no halló solo confunde tras el hallazgo
    cat "$gpu_d/err" "$cpu_d/err" | grep -v '^\[!\] Ninguna' 1>&2 || true
    if [ "${AUDITOR_MOSTRAR_SECRETOS:-0}" = 1 ]; then
      [ "$rc_g" = 0 ] && cat "$gpu_d/out" || cat "$cpu_d/out"
    fi
    rc=0
  else
    cat "$gpu_d/err" "$cpu_d/err" >&2
    [ "$rc_g" = 2 ] && [ "$rc_c" != 2 ] && [ "$x" -gt 0 ] && { local _i18n_text=; t _i18n_text bash.probar_clave_hibrida.range_gpu_left 'el rango GPU quedó sin probar (fichero o GPU no compatible): resultado parcial'; aviso "$_i18n_text"; }
    [ "$rc_c" = 2 ] && [ "$rc_g" != 2 ] && { local _i18n_text=; t _i18n_text bash.probar_clave_hibrida.cpu_range_left 'el rango CPU quedó sin probar: resultado parcial'; aviso "$_i18n_text"; }
    if [ "$rc_g" = 2 ] && [ "$rc_c" = 2 ]; then rc=2; else rc=1; fi
  fi
  rm -rf "$gpu_d" "$cpu_d"
  return $rc
}

probar_clave_dni(){
  # submenú DNI: formato del candidato y motor
  local tipo=$1 ruta=$2 fmt motor
  { local _i18n_text_a=; t _i18n_text_a bash.probar_clave_dni.dni_format_official 'Formato del DNI (letra oficial = tabla[n%23]):'; printf '%s\n  1) 00000000T\n  2) 00000000t\n  3) 00000000-T\n  4) 00000000-t\n' "$_i18n_text_a"; }
  fmt=$({ local _i18n_text=; t _i18n_text bash.probar_clave_dni.format Formato; preguntar "$_i18n_text" 1; }) || return 0
  case $fmt in
    1) fmt=mayus;; 2) fmt=min;; 3) fmt=guion-mayus;; 4) fmt=guion-min;;
    *) { local _i18n_text=; t _i18n_text bash.probar_clave_dni.unknown_format 'formato desconocido'; err "$_i18n_text"; }; return 0;;
  esac
  motor=$({ local _i18n_text=; t _i18n_text bash.probar_clave_dni.engine_cpu_gpu 'Motor: 1) CPU 2) GPU (PKCS#12) 3) CPU+GPU (PKCS#12)'; preguntar "$_i18n_text" 1; }) || return 0
  case $motor in
    1) probar_clave_dni_cpu "$tipo" "$ruta" "$fmt";;
    2) probar_clave_gpu "$tipo" "$ruta" "$fmt";;
    3) probar_clave_hibrida "$tipo" "$ruta" "$fmt";;
    *) { local _i18n_text=; t _i18n_text bash.probar_clave_dni.unknown_engine 'motor desconocido'; err "$_i18n_text"; };;
  esac
}

menu_metodo_cert(){
  local tipo=$1 ruta=$2 opcion
  while true; do
    { local _i18n_text_a= _i18n_field_value= _i18n_field_detail=; printf -v _i18n_field_value %s "$(basename -- "$ruta")"; printf -v _i18n_field_detail %s "$(cert_desc_tipo "$tipo")"; t _i18n_text_a menu.metodo_cert.method 'Método'; printf '\n=== %s · %s (%s) ===\n' "$_i18n_text_a" "$_i18n_field_value" "$_i18n_field_detail"; }
    { local _i18n_text_a= _i18n_text_b= _i18n_text_c= _i18n_text_d= _i18n_text_e= _i18n_text_f= _i18n_text_g=; t _i18n_text_a menu.metodo_cert.enter_password_manually 'Introducir la contraseña manualmente'; t _i18n_text_b menu.metodo_cert.dictionary_wordlist 'Diccionario / wordlist'; t _i18n_text_c menu.metodo_cert.brute_force_limited 'Fuerza bruta (acotada)'; t _i18n_text_d menu.metodo_cert.brute_force_gpu 'Fuerza bruta por GPU (PKCS#12)'; t _i18n_text_e menu.metodo_cert.brute_force_cpu 'Fuerza bruta CPU+GPU (particionada, PKCS#12)'; t _i18n_text_f menu.metodo_cert.brute_force_dni 'Fuerza bruta DNI (00000000T y variantes)'; t _i18n_text_g menu.tarjeta_wifi.return Volver; printf '  1) %s\n  2) %s\n  3) %s\n  4) %s\n  5) %s\n  6) %s\n  0) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c" "$_i18n_text_d" "$_i18n_text_e" "$_i18n_text_f" "$_i18n_text_g"; }
    opcion=$({ local _i18n_text=; t _i18n_text menu.metodo_cert.method 'Método'; preguntar "$_i18n_text" 0; })
    case $opcion in
      0) return 0;;
      1) probar_clave_manual "$tipo" "$ruta";;
      2) probar_clave_diccionario "$tipo" "$ruta";;
      3) probar_clave_bruta "$tipo" "$ruta";;
      4) probar_clave_gpu "$tipo" "$ruta";;
      5) probar_clave_hibrida "$tipo" "$ruta";;
      6) probar_clave_dni "$tipo" "$ruta";;
      *) { local _i18n_text=; t _i18n_text menu.tarjeta_wifi.unknown_option 'opción desconocida: {opcion}' opcion "$opcion"; err "$_i18n_text"; };;
    esac
  done
}

menu_certificados(){
  local _i18n_label_a= _i18n_label_b= _i18n_label_c= _i18n_label_d= _i18n_label_e= _i18n_label_f= _i18n_label_g=
  t _i18n_label_a bash.cert_desc_tipo.pkcs_p12_pfx 'PKCS#12 (.p12 / .pfx)'
  t _i18n_label_b menu.certificados.x_certificate_pem 'Certificado X.509 en PEM (.cer/.crt/.pem)'
  t _i18n_label_c menu.certificados.x_certificate_der 'Certificado X.509 en DER (.cer/.crt)'
  t _i18n_label_d menu.certificados.pkcs_cms_password 'PKCS#7/CMS cifrado con contraseña (.p7b/.p7c/.p7m)'
  t _i18n_label_e menu.certificados.pem_encrypted_private 'Clave privada cifrada en PEM (PKCS#8 o RSA/EC tradicional)'
  t _i18n_label_f menu.certificados.openssh_private_key 'Clave privada OpenSSH con passphrase'
  t _i18n_label_g bash.cert_desc_tipo.java_keystore_jks 'Java KeyStore (.jks)'
  local -a nombres=("$_i18n_label_a" "$_i18n_label_b" "$_i18n_label_c" "$_i18n_label_d" "$_i18n_label_e" "$_i18n_label_f" "$_i18n_label_g")
  local -a ids=(pkcs12 x509_pem x509_der pkcs7 pemkey openssh jks)
  local opcion tipo ruta detectado rc i
  if ! command -v openssl >/dev/null 2>&1; then
    { local _i18n_text=; t _i18n_text menu.certificados.option_requires_openssl 'Esta opción requiere OpenSSL'; err "$_i18n_text"; }
    return 0
  fi
  while true; do
    { local _i18n_text_a=; t _i18n_text_a menu.certificados.certificates_encrypted_keys 'Certificados y claves cifradas'; printf '\n=== %s ===\n' "$_i18n_text_a"; }
    for ((i=0; i<${#nombres[@]}; i++)); do printf '  %d) %s\n' "$((i+1))" "${nombres[$i]}"; done
    { local _i18n_text_a=; t _i18n_text_a menu.tarjeta_wifi.return Volver; printf '  0) %s\n' "$_i18n_text_a"; }
    opcion=$({ local _i18n_text=; t _i18n_text menu.certificados.type Tipo; preguntar "$_i18n_text" 0; })
    [ "$opcion" = 0 ] && return 0
    if ! [[ "$opcion" =~ ^[1-9][0-9]*$ ]] || [ "$opcion" -gt "${#ids[@]}" ]; then
      { local _i18n_text=; t _i18n_text menu.tarjeta_wifi.unknown_option 'opción desconocida: {opcion}' opcion "$opcion"; err "$_i18n_text"; }
      continue
    fi
    tipo="${ids[$((opcion-1))]}"
    rc=0
    ruta=$({ local _i18n_text=; t _i18n_text menu.certificados.file_path 'Ruta del fichero ({cert_desc_tipotipo})' cert_desc_tipotipo "$(cert_desc_tipo "$tipo")"; preguntar "$_i18n_text" ''; }) || rc=$?
    [ "$rc" -eq 0 ] || continue
    [ -n "$ruta" ] || continue
    rc=0
    ruta=$(ruta_guiada "$ruta") || rc=$?
    [ "$rc" -eq 0 ] || continue
    [[ "$ruta" = /* ]] || ruta="$PWD/$ruta"
    if [ ! -f "$ruta" ] || [ ! -r "$ruta" ]; then
      { local _i18n_text=; t _i18n_text menu.certificados.file_exist_cannot 'El fichero no existe o no se puede leer'; err "$_i18n_text"; }
      continue
    fi
    if [ "$DRY" -eq 1 ]; then
      { local _i18n_text=; t _i18n_text menu.certificados.simulation_passwords_would 'Simulación: se comprobarían contraseñas contra {ruta}' ruta "$ruta"; info "$_i18n_text"; }
      continue
    fi
    detectado=$(cert_detectar "$ruta")
    if [ "$detectado" != "$tipo" ] && [ "$detectado" != unknown ]; then
      { local _i18n_text=; t _i18n_text menu.certificados.file_looks_like 'El fichero tiene pinta de {cert_desc_tipodetectado}: se verificará como tal' cert_desc_tipodetectado "$(cert_desc_tipo "$detectado")"; aviso "$_i18n_text"; }
      tipo="$detectado"
    fi
    if ! cert_analizar "$tipo" "$ruta"; then continue; fi
    menu_metodo_cert "$tipo" "$ruta"
  done
}

menu_ficheros(){
  local _i18n_label_a= _i18n_label_b= _i18n_label_c= _i18n_label_d= _i18n_label_e= _i18n_label_f= _i18n_label_g=
  t _i18n_label_a menu.ficheros.encrypted_file_rar 'Fichero cifrado (rar/zip/7z/pdf/keepass)'
  t _i18n_label_b menu.ficheros.office_excel 'Office / Excel'
  t _i18n_label_c menu.ficheros.loose_hash 'Hash suelto'
  t _i18n_label_d menu.ficheros.own_format_external 'Formato propio con verificador externo'
  t _i18n_label_e menu.ficheros.zip_zipcrypto_known 'ZIP ZipCrypto: texto conocido'
  t _i18n_label_f menu.ficheros.pdf_permissions_opening 'PDF: permisos y clave de apertura'
  t _i18n_label_g menu.ficheros.renewable_long_masks 'Máscaras largas reanudables'
  local -a nombres=("$_i18n_label_a" "$_i18n_label_b" "$_i18n_label_c" "$_i18n_label_d" "$_i18n_label_e" "$_i18n_label_f" "$_i18n_label_g")
  local -a ids=(1 2 4 5 8 9 22)
  local opcion
  while true; do
    { local _i18n_text_a=; t _i18n_text_a menu.ficheros.file_audit 'Auditoría de ficheros'; printf '\n=== %s ===\n' "$_i18n_text_a"; }
    local i
    for ((i=0; i<${#nombres[@]}; i++)); do printf '  %d) %s\n' "$((i+1))" "${nombres[$i]}"; done
    { local _i18n_text_a= _i18n_text_b= _i18n_field_value=; printf -v _i18n_field_value %d "$((${#nombres[@]}+1))"; t _i18n_text_a menu.ficheros.certificates_encrypted_keys 'Certificados y claves cifradas: comprobar contraseña (.p12/.pfx, .cer, .p7b, PEM, OpenSSH, .jks)'; t _i18n_text_b menu.tarjeta_wifi.return Volver; printf '  %s) %s\n  0) %s\n' "$_i18n_field_value" "$_i18n_text_a" "$_i18n_text_b"; }
    opcion=$({ local _i18n_text=; t _i18n_text menu.ficheros.audit 'Auditoría'; preguntar "$_i18n_text" 0; })
    [ "$opcion" = 0 ] && return 0
    if [ "$opcion" = "$((${#nombres[@]}+1))" ]; then
      ( set +x +a; menu_certificados )
    elif [[ "$opcion" =~ ^[1-9][0-9]*$ ]] && [ "$opcion" -le "${#ids[@]}" ]; then
      ejecutar_ronda "${ids[$((opcion-1))]}"
    else
      { local _i18n_text=; t _i18n_text menu.tarjeta_wifi.unknown_option 'opción desconocida: {opcion}' opcion "$opcion"; err "$_i18n_text"; }
    fi
  done
}

menu_php(){
  local opcion
  while true; do
    { local _i18n_text_a= _i18n_text_b=; t _i18n_text_a menu.php.web_audit 'Auditoría Web'; t _i18n_text_b menu.php.php PHP; printf '\n=== %s · %s ===\n' "$_i18n_text_a" "$_i18n_text_b"; }
    { local _i18n_text_a= _i18n_text_b= _i18n_text_c= _i18n_text_d= _i18n_text_e=; t _i18n_text_a menu.php.php_audit_version 'Auditoría PHP: versión, CVE-2026-109618/109619, phpinfo, LFI php://filter'; t _i18n_text_b menu.php.checklist_classic_php 'Checklist de exploits clásicos de PHP'; t _i18n_text_c menu.php.php2shell_cve_primitive 'php2shell: sonda de la primitiva CVE-2026-109618/109619 (vendor Masriyan)'; t _i18n_text_d menu.php.static_analysis_php 'Análisis estático de código PHP (fuentes propias)'; t _i18n_text_e menu.tarjeta_wifi.return Volver; printf '  1) %s\n  2) %s\n  3) %s\n  4) %s\n  0) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c" "$_i18n_text_d" "$_i18n_text_e"; }
    opcion=$({ local _i18n_text=; t _i18n_text menu.tarjeta_wifi.option 'Opción'; preguntar "$_i18n_text" 0; })
    case "$opcion" in
      0) return 0;;
      1) ejecutar_ronda 40;;
      2) ejecutar_ronda 41;;
      3) ejecutar_ronda 45;;
      4) ejecutar_ronda 46;;
      *) { local _i18n_text=; t _i18n_text menu.tarjeta_wifi.unknown_option 'opción desconocida: {opcion}' opcion "$opcion"; err "$_i18n_text"; };;
    esac
  done
}

menu_web(){
  local _i18n_label_a= _i18n_label_b= _i18n_label_c= _i18n_label_d= _i18n_label_e= _i18n_label_f= _i18n_label_g=
  t _i18n_label_a menu.web.wordpress_type_access 'Acceso tipo WordPress'
  t _i18n_label_b menu.web.http_basic_authentication 'Autenticación HTTP Basic'
  t _i18n_label_c menu.web.sqli_boolean_get 'SQLi booleana en formulario GET'
  t _i18n_label_d menu.web.php_own_section 'PHP: apartado propio (auditoría y exploits clásicos)'
  t _i18n_label_e menu.web.fast_owasp_sweep 'Barrido OWASP rápido (cabeceras, XSS, SQLi, redirect, CRLF, XXE…)'
  t _i18n_label_f menu.web.node2shell_rce_brotli 'Node2Shell: RCE por Brotli en Node.js (CVE-2026-111497)'
  t _i18n_label_g menu.web.litellm_supply_chain 'LiteLLM 1.107.0: cadena de suministro (cook.pth/PRIVCOLLECT)'
  local -a nombres=("$_i18n_label_a" "$_i18n_label_b" "$_i18n_label_c" "$_i18n_label_d" "$_i18n_label_e" "$_i18n_label_f" "$_i18n_label_g")
  local -a ids=(10 17 11 menu_php 47 48 49)
  local opcion i
  while true; do
    { local _i18n_text_a=; t _i18n_text_a menu.php.web_audit 'Auditoría Web'; printf '\n=== %s ===\n' "$_i18n_text_a"; }
    for ((i=0; i<${#nombres[@]}; i++)); do printf '  %d) %s\n' "$((i+1))" "${nombres[$i]}"; done
    { local _i18n_text_a=; t _i18n_text_a menu.tarjeta_wifi.return Volver; printf '  0) %s\n' "$_i18n_text_a"; }
    opcion=$({ local _i18n_text=; t _i18n_text menu.ficheros.audit 'Auditoría'; preguntar "$_i18n_text" 0; })
    [ "$opcion" = 0 ] && return 0
    if [[ "$opcion" =~ ^[1-9][0-9]*$ ]] && [ "$opcion" -le "${#ids[@]}" ]; then
      if [ "${ids[$((opcion-1))]}" = menu_php ]; then menu_php
      else ejecutar_ronda "${ids[$((opcion-1))]}"; fi
    else
      { local _i18n_text=; t _i18n_text menu.tarjeta_wifi.unknown_option 'opción desconocida: {opcion}' opcion "$opcion"; err "$_i18n_text"; }
    fi
  done
}

menu_osint_url(){
  # Otros → OSINT: análisis de URL (phishing). Delega en osint_url.sh.
  local url priv extra
  url=$({ local _i18n_text=; t _i18n_text menu.osint_url.url_domain_analyze 'URL o dominio a analizar (ej. https://bito.li/ELV2Z)'; preguntar "$_i18n_text" ''; }) || return 0
  [ -n "$url" ] || return 0
  priv=$({ local _i18n_text=; t _i18n_text menu.osint_url.privacy_direct_dns 'Privacidad: 1) directo 2) DNS cifrado (DoH) 3) Tor (el destino no ve tu IP)'; preguntar "$_i18n_text" 1; }) || priv=1
  case "$priv" in 2) priv=doh;; 3) priv=tor;; *) priv=directo;; esac
  extra=$({ local _i18n_text=; t _i18n_text menu.osint_url.include_ping_traceroute '¿Incluir ping y traceroute (más lento)? 1) sí 2) no'; preguntar "$_i18n_text" 2; }) || extra=2
  local -a args=()
  [ "$extra" = 1 ] && args=(--todo)
  bash "$SCRIPT_DIR/osint_url.sh" "$url" --privado "$priv" "${args[@]}"
}

menu_osint_campana(){
  # Otros → OSINT campaña: correlación de phishing desde .eml. Delega en osint_campana.py.
  local ruta enr
  ruta=$({ local _i18n_text=; t _i18n_text menu.osint_campana.eml_path 'Fichero(s) .eml o carpeta con los correos de la campaña'; preguntar "$_i18n_text" "$HOME/Descargas"; }) || return 0
  [ -n "$ruta" ] || return 0
  enr=$({ local _i18n_text=; t _i18n_text menu.osint_campana.enrich '¿Enriquecer con RDAP/crt.sh/rDNS (rdap.org y crt.sh ven tu IP)? 1) sí 2) no'; preguntar "$_i18n_text" 1; }) || enr=1
  local -a args=()
  [ "$enr" = 1 ] && args=(--enriquecer)
  python3 "$SCRIPT_DIR/osint_campana.py" "$ruta" "${args[@]}"
}

menu_dni_utilidades(){
  # submenú nativo (sin objetivo ni red): comprobación de la letra oficial
  # y generación aleatoria. CLI equivalente: --tipo dni-utils.
  local opcion valor salida rc
  while true; do
    { local _i18n_text_a= _i18n_text_b= _i18n_text_c= _i18n_text_d=; t _i18n_text_a menu.dni_utilidades.dni_utilities 'Utilidades DNI'; t _i18n_text_b menu.dni_utilidades.dni_check 'Comprobación de DNI'; t _i18n_text_c menu.dni_utilidades.random_generation_dni 'Generación aleatoria de DNI'; t _i18n_text_d menu.tarjeta_wifi.return Volver; printf '\n=== %s ===\n  1) %s\n  2) %s\n  0) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c" "$_i18n_text_d"; }
    opcion=$({ local _i18n_text=; t _i18n_text menu.dni_utilidades.utility Utilidad; preguntar "$_i18n_text" 0; })
    case $opcion in
      0) return 0;;
      1)
        valor=$({ local _i18n_text=; t _i18n_text menu.dni_utilidades.dni_z_z 'DNI (12345678Z, 12345678-Z, 12345678z, 12345678-z)'; preguntar "$_i18n_text" ''; })
        [ -z "$valor" ] && continue
        rc=0; salida=$(_dni_comprobar "$valor") || rc=$?
        case $rc in
          0) info "$salida";;
          1) err "$salida";;
          *) err "$salida";;
        esac;;
      2) { local _i18n_text=; t _i18n_text menu.dni_utilidades.dni_random 'DNI aleatorio: {value}' value "$(_dni_aleatorio 1)"; info "$_i18n_text"; };;
      *) { local _i18n_text=; t _i18n_text menu.tarjeta_wifi.unknown_option 'opción desconocida: {opcion}' opcion "$opcion"; err "$_i18n_text"; };;
    esac
  done
}

menu_otros(){
  local _i18n_label_a= _i18n_label_b= _i18n_label_c= _i18n_label_d= _i18n_label_e= _i18n_label_f= _i18n_label_g= _i18n_label_h=
  t _i18n_label_a menu.otros.ssh_password_test 'SSH: prueba de contraseña'
  t _i18n_label_b menu.otros.ftp_password_test 'FTP: prueba de contraseña'
  t _i18n_label_c menu.otros.find_exposed_credentials 'Buscar credenciales expuestas'
  t _i18n_label_d menu.otros.wasm_inventory 'Inventario WASM'
  t _i18n_label_e menu.otros.mitm_arp 'MITM ARP'
  t _i18n_label_f menu.otros.sshole_sshd_bypass '*sshole: bypass sshd en Alpine/musl (CVE-2026-123158)'
  t _i18n_label_g menu.otros.utilities_demo_variants 'Utilidades: demo / variantes / tests'
  t _i18n_label_h menu.otros.java4shell_jvm_local 'Java4Shell: auditoría local de JVM (CVE-2026-114938)'
  local -a nombres=("$_i18n_label_a" "$_i18n_label_b" "$_i18n_label_c" "$_i18n_label_d" "$_i18n_label_e" "$_i18n_label_f" "$_i18n_label_g" "$_i18n_label_h")
  local -a ids=(15 24 16 12 18 50 23 51)
  local opcion i
  while true; do
    { local _i18n_text_a=; t _i18n_text_a menu.otros.others Otros; printf '\n=== %s ===\n' "$_i18n_text_a"; }
    for ((i=0; i<${#nombres[@]}; i++)); do printf '  %d) %s\n' "$((i+1))" "${nombres[$i]}"; done
    { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %d "$((${#nombres[@]}+1))"; t _i18n_text_a menu.otros.dni_utilities_check 'Utilidades DNI (comprobación y aleatorio)'; printf '  %s) %s\n' "$_i18n_field_value" "$_i18n_text_a"; }
    { local _i18n_text_a= _i18n_field_value=; printf -v _i18n_field_value %d "$((${#nombres[@]}+2))"; t _i18n_text_a menu.otros.osint_url_domain 'OSINT: análisis de URL / dominio (phishing)'; printf '  %s) %s\n' "$_i18n_field_value" "$_i18n_text_a"; }
    { local _i18n_text_a= _i18n_text_b= _i18n_field_value=; printf -v _i18n_field_value %d "$((${#nombres[@]}+3))"; t _i18n_text_a menu.otros.osint_campana_eml 'OSINT campaña: correlación de phishing desde .eml'; t _i18n_text_b menu.tarjeta_wifi.return Volver; printf '  %s) %s\n  0) %s\n' "$_i18n_field_value" "$_i18n_text_a" "$_i18n_text_b"; }
    opcion=$({ local _i18n_text=; t _i18n_text menu.ficheros.audit 'Auditoría'; preguntar "$_i18n_text" 0; })
    [ "$opcion" = 0 ] && return 0
    if [ "$opcion" = "$((${#nombres[@]}+1))" ]; then
      ( set +x +a; menu_dni_utilidades )
    elif [ "$opcion" = "$((${#nombres[@]}+2))" ]; then
      ( set +x +a; menu_osint_url )
    elif [ "$opcion" = "$((${#nombres[@]}+3))" ]; then
      ( set +x +a; menu_osint_campana )
    elif [[ "$opcion" =~ ^[1-9][0-9]*$ ]] && [ "$opcion" -le "${#ids[@]}" ]; then
      ejecutar_ronda "${ids[$((opcion-1))]}"
    else
      { local _i18n_text=; t _i18n_text menu.tarjeta_wifi.unknown_option 'opción desconocida: {opcion}' opcion "$opcion"; err "$_i18n_text"; }
    fi
  done
}

seleccionar_objetivo(){
  # centinela de una ejecución anterior: el menú principal es el punto de
  # entrada interactivo y lo limpia AQUÍ (en guia() ya sería tarde: el primer
  # prompt del menú vería el centinela viejo y despacharía el defecto sin
  # abrir ningún diálogo — así se «murieron» los accesores GUI de la R36S)
  rm -f -- "$(sesion_condenada_file)" 2>/dev/null
  # idioma: la primera vez (sin flag, sin entorno y sin preferencia guardada)
  # se pregunta al entrar por el menú interactivo; con stdin pipeado no se
  # consume ni una línea y manda español
  if [ "$IDIOMA_EXPLICITO" -eq 0 ] && [ ! -f "$IDIOMA_FILE" ] && \
     { [ -t 0 ] || [ "$UI" != consola ]; }; then
    seleccionar_idioma
  fi
  # política de secretos: se pregunta SIEMPRE al entrar en el menú (tty real o
  # diálogos GUI); con stdin pipeado o --yes manda la CLI. Se responde una vez
  # por sesión y aplica a todos los ataques de esta ejecución.
  if [ "$SI" -eq 0 ] && { [ -t 0 ] || [ "$UI" != consola ]; }; then
    if { local _i18n_text=; t _i18n_text menu.main.show_password_screen '¿MOSTRAR la contraseña en pantalla cuando se encuentre? (cuidado si alguien mira la sesión)'; confirmar "$_i18n_text"; }; then
      MOSTRAR_SECRETOS=1
    fi
    if { local _i18n_text=; t _i18n_text menu.main.save_password_found '¿GUARDAR la contraseña hallada en el registro (resultado.txt y pot)? Sólo en entorno privado'; confirmar "$_i18n_text"; }; then
      GUARDAR_SECRETOS=1
    fi
  fi
  if [ "$GUARDAR_SECRETOS" -eq 1 ] || [ "$MOSTRAR_SECRETOS" -eq 1 ]; then
    export AUDITOR_MOSTRAR_SECRETOS=1
  fi
  local grupo _gt _gf _gw _gweb _go _g0 _gg
  while true; do
    t _gt menu.main.title 'Auditoría guiada'
    t _gf menu.main.files 'Auditoría de ficheros'
    t _gw menu.main.wifi 'Auditoría WiFi'
    t _gweb menu.main.web 'Auditoría Web'
    t _go menu.main.other 'Otros'
    t _g0 menu.main.exit 'Salir'
    printf '=== %s ===\n' "$_gt"
    printf '  1) %s\n  2) %s\n  3) %s\n  4) %s\n  0) %s\n' \
      "$_gf" "$_gw" "$_gweb" "$_go" "$_g0"
    t _gg menu.main.group 'Grupo'
    grupo=$(preguntar "$_gg" 0)
    case "$grupo" in
      0) exit 0;;
      1) menu_ficheros;;
      2) menu_wifi;;
      3) menu_web;;
      4) menu_otros;;
      *) t _gt menu.main.unknown 'grupo desconocido: {group}' group "$grupo"
         err "$_gt";;
    esac
  done
}

guia(){
  # Requiere que el llamador ya haya fijado OP_GUIA (vía seleccionar_objetivo).
  local op=$OP_GUIA
  case "$op" in
    6|7|8|9|10|11|12|13|14|15|16|17|18|19|20|21|22|23|24|25|26|27|28|29|30|31|32|33|34|35|36|37|38|39|40|41|42|43|44|45|46|47|48|49|50|51|52|53|54|55|56|57|58|59|60)
      guia_extra "$op"
      return 0;;
  esac
  case "$op" in
    1) TIPO_ARG=archivo;;
    2) TIPO_ARG=office;;
    3) TIPO_ARG=wifi;;
    4) TIPO_ARG=hash;;
    5) TIPO_ARG=externo;;
    *) { local _i18n_text=; t _i18n_text bash.guia.unknown_menu_option 'opción de menú desconocida: {op}' op "$op"; err "$_i18n_text"; }; exit 2;;
  esac
  RUTA=$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia.file_path 'Ruta del fichero'; preguntar_ruta "$_i18n_text" ''; })") || RUTA=
  while [ -n "$RUTA" ] && { [ -z "$RUTA" ] || [ ! -f "$RUTA" ]; }; do
    { local _i18n_text=; t _i18n_text bash.guia.file_exist 'el fichero no existe'; err "$_i18n_text"; }
    RUTA=$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia.file_path 'Ruta del fichero'; preguntar_ruta "$_i18n_text" ''; })") || RUTA=
  done
  [ -n "$RUTA" ] && [ -f "$RUTA" ] || { { local _i18n_text=; t _i18n_text bash.guia.file_audit 'sin fichero que auditar'; err "$_i18n_text"; }; exit 1; }
  NIVEL=$({ local _i18n_text=; t _i18n_text bash.guia.levels 'Niveles (1, 1-3, 1-5)'; preguntar "$_i18n_text" "1-3"; })
  MOTOR_ARG=$({ local _i18n_text=; t _i18n_text bash.guia.engine_auto_hashcat 'Motor (auto/hashcat/john)'; preguntar "$_i18n_text" "auto"; })
  if [ "$TIPO_ARG" = externo ]; then
    EXT_CMD=$({ local _i18n_text=; t _i18n_text bash.guia.verifier_cmd_p 'Verificador (CMD con %P para la contraseña)'; preguntar "$_i18n_text" ""; }) || EXT_CMD=
    while [ -z "$EXT_CMD" ]; do
      { local _i18n_text=; t _i18n_text bash.guia.verifier_needed 'hace falta un verificador'; err "$_i18n_text"; }
      EXT_CMD=$({ local _i18n_text=; t _i18n_text cli.verifier.command_prompt 'Verificador (CMD con %P)'; preguntar "$_i18n_text" ""; }) || { EXT_CMD=; break; }
    done
    [ -n "$EXT_CMD" ] || { { local _i18n_text=; t _i18n_text bash.guia.verifier 'sin verificador'; err "$_i18n_text"; }; exit 1; }
  fi
}

guia_extra(){
  local opcion=$1 tipo= accion= valor= ruta_java=
  local -a parametros=()
  case "$opcion" in
    6|7)
      if [ "$opcion" = 6 ]; then
        tipo=wifi-wps-pin
        parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.interface_already_monitor 'Interfaz ya en modo monitor'; preguntar_interfaz_mon "$_i18n_text"; })")
      else
        tipo=wifi-pmkid
        parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.interface_already_monitor_mode 'Interfaz ya en modo monitor (la necesita pmkid)'; preguntar_interfaz_mon "$_i18n_text"; })")
      fi
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)")
      if [ "$opcion" = 6 ]; then
        if { local _i18n_text=; t _i18n_text bash.guia_extra.pixie_dust_offline '¿Pixie Dust (captura de nonces y crack offline, sin fuerza bruta)?'; confirmar "$_i18n_text"; }; then
          parametros+=(--pixie)
        else
          parametros+=(--limite-intentos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.maximum_attempts_pin 'Máximo de intentos PIN (1-50)'; preguntar "$_i18n_text" 3; })")
        fi
      else
        parametros+=(--segundos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.duration_seconds 'Duración en segundos (5-600)'; preguntar "$_i18n_text" 30; })")
      fi;;
    8)
      tipo=zip-conocido
      parametros+=("$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.zip_path 'Ruta del ZIP'; preguntar "$_i18n_text" "$SCRIPT_DIR/examples/extras/zipcrypto_demo.zip"; })")")
      parametros+=(--entrada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.encrypted_entry_name 'Nombre de la entrada cifrada'; preguntar "$_i18n_text" texto_conocido.txt; })")
      parametros+=(--plano "$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.known_text_path 'Ruta del texto conocido'; preguntar "$_i18n_text" "$SCRIPT_DIR/examples/extras/texto_conocido.txt"; })")");;
    9)
      tipo=pdf-permisos
      parametros+=("$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.pdf_path 'Ruta del PDF'; preguntar "$_i18n_text" "$SCRIPT_DIR/examples/extras/pdf_restringido_demo.pdf"; })")");;
    10)
      tipo=web-login
      parametros+=(--url "$({ local _i18n_text=; t _i18n_text bash.guia_extra.wp_login_php 'URL de wp-login.php'; preguntar "$_i18n_text" http://127.0.0.1:8769/wp-login.php; })")
      parametros+=(--usuario "$({ local _i18n_text=; t _i18n_text bash.guia_extra.authorized_user 'Usuario autorizado'; preguntar "$_i18n_text" demo; })")
      parametros+=(--wl "$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.list_fictitious_authorized 'Lista de candidatos ficticios o autorizados'; preguntar "$_i18n_text" "$SCRIPT_DIR/examples/candidatos_web_ficticios.txt"; })")")
      parametros+=(--limite-intentos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.maximum_attempts 'Máximo de intentos (1-50)'; preguntar "$_i18n_text" 3; })");;
    11)
      tipo=web-sqli
      parametros+=(--url "$({ local _i18n_text=; t _i18n_text bash.guia_extra.get_form_url 'URL del formulario GET'; preguntar "$_i18n_text" http://127.0.0.1:8769/buscar-vulnerable; })")
      parametros+=(--param "$({ local _i18n_text=; t _i18n_text bash.guia_extra.parameter_name 'Nombre del parámetro'; preguntar "$_i18n_text" q; })")
      parametros+=(--valor "$({ local _i18n_text=; t _i18n_text bash.guia_extra.fictitious_base_value 'Valor base ficticio'; preguntar "$_i18n_text" libro_ficticio; })")
      parametros+=(--indicador "$({ local _i18n_text=; t _i18n_text bash.guia_extra.text_identifies_result 'Texto que identifica el resultado'; preguntar "$_i18n_text" RESULTADO_FICTICIO; })");;
    12)
      tipo=wasm
      parametros+=("$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.wasm_module_path 'Ruta del módulo WASM'; preguntar "$_i18n_text" "$SCRIPT_DIR/examples/extras/modulo_ficticio.wasm"; })")");;
    13)
      tipo=wifi-deauth
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.interface_already_monitor 'Interfaz ya en modo monitor'; preguntar_interfaz_mon "$_i18n_text"; })")
      parametros+=(--bssid "$(preguntar_bssid)")
      valor=$({ local _i18n_text=; t _i18n_text bash.guia_extra.mac_client_empty 'MAC del cliente (vacío = todos)'; preguntar "$_i18n_text" ''; })
      [ -n "$valor" ] && parametros+=(--cliente "$valor")
      parametros+=(--golpes "$({ local _i18n_text=; t _i18n_text bash.guia_extra.deauthentications_send 'Desautenticaciones a enviar (1-200)'; preguntar "$_i18n_text" 10; })");;
    14)
      tipo=wifi-wps-scan
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.interface_already_monitor 'Interfaz ya en modo monitor'; preguntar_interfaz_mon "$_i18n_text"; })")
      valor=$({ local _i18n_text=; t _i18n_text bash.guia_extra.channel_empty_swept 'Canal (vacío = barrido)'; preguntar "$_i18n_text" ''; })
      [ -n "$valor" ] && parametros+=(--canal "$valor")
      parametros+=(--segundos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.observation_seconds 'Segundos de observación (10-1200)'; preguntar "$_i18n_text" 20; })");;
    15)
      tipo=ssh-brute
      parametros+=(--host "$({ local _i18n_text=; t _i18n_text bash.guia_extra.destination_ssh_host 'Destino SSH (host o host:puerto) autorizado'; preguntar "$_i18n_text" 127.0.0.1; })")
      parametros+=(--usuario "$({ local _i18n_text=; t _i18n_text bash.guia_extra.user Usuario; preguntar "$_i18n_text" demo; })")
      parametros+=(--wl "$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.list_fictitious_authorized 'Lista de candidatos ficticios o autorizados'; preguntar "$_i18n_text" "$SCRIPT_DIR/examples/candidatos_web_ficticios.txt"; })")")
      parametros+=(--limite-intentos "$({ local _i18n_text=; t _i18n_text cli.attempts.extended_limit_prompt 'Máximo de intentos (1-200)'; preguntar "$_i18n_text" 3; })");;
    24)
      tipo=ftp-brute
      parametros+=(--host "$({ local _i18n_text=; t _i18n_text bash.guia_extra.destination_ftp_host 'Destino FTP (host o host:puerto) autorizado'; preguntar "$_i18n_text" 127.0.0.1; })")
      parametros+=(--usuario "$({ local _i18n_text=; t _i18n_text bash.guia_extra.user Usuario; preguntar "$_i18n_text" anonymous; })")
      parametros+=(--wl "$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.list_fictitious_authorized 'Lista de candidatos ficticios o autorizados'; preguntar "$_i18n_text" "$SCRIPT_DIR/examples/candidatos_web_ficticios.txt"; })")")
      parametros+=(--limite-intentos "$({ local _i18n_text=; t _i18n_text cli.attempts.extended_limit_prompt 'Máximo de intentos (1-200)'; preguntar "$_i18n_text" 3; })");;
    16)
      tipo=cred-scan
      parametros+=("$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.path_scan_file 'Ruta a escanear (fichero o carpeta)'; preguntar "$_i18n_text" "$SCRIPT_DIR/examples"; })")")
      valor=$({ local _i18n_text=; t _i18n_text bash.guia_extra.save_candidates_file 'Guardar candidatos en fichero (ruta o vacío)'; preguntar "$_i18n_text" ''; })
      [ -n "$valor" ] && parametros+=(--generar "$(ruta_guiada "$valor")");;
    17)
      tipo=web-basic
      parametros+=(--url "$({ local _i18n_text=; t _i18n_text bash.guia_extra.url_protected_http 'URL protegida con HTTP Basic'; preguntar "$_i18n_text" http://127.0.0.1:8769/admin; })")
      parametros+=(--usuario "$({ local _i18n_text=; t _i18n_text bash.guia_extra.authorized_user 'Usuario autorizado'; preguntar "$_i18n_text" demo; })")
      parametros+=(--wl "$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.list_fictitious_authorized 'Lista de candidatos ficticios o autorizados'; preguntar "$_i18n_text" "$SCRIPT_DIR/examples/candidatos_web_ficticios.txt"; })")")
      parametros+=(--limite-intentos "$({ local _i18n_text=; t _i18n_text cli.attempts.extended_limit_prompt 'Máximo de intentos (1-200)'; preguntar "$_i18n_text" 3; })");;
    18)
      tipo=mitm-arp
      parametros+=(--interfaz "$(preguntar_interfaz_red)" )
      valor=$({ local _i18n_text=; t _i18n_text bash.guia_extra.ipv4_target_computer 'IPv4 del equipo objetivo (vacío = toda la LAN)'; preguntar "$_i18n_text" ''; })
      [ -n "$valor" ] && parametros+=(--objetivo "$valor")
      valor=$({ local _i18n_text=; t _i18n_text bash.guia_extra.gateway_ipv4_empty 'IPv4 del gateway (vacío = el por defecto del sistema)'; preguntar "$_i18n_text" ''; })
      [ -n "$valor" ] && parametros+=(--gateway "$valor")
      parametros+=(--segundos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.poisoning_duration_seconds 'Duración del envenenamiento en segundos (10-3600)'; preguntar "$_i18n_text" 60; })");;
    19)
      tipo=captura-wifi
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.wifi_interface_monitor 'Interfaz WiFi (monitor o gestionada)'; preguntar_interfaz_mon "$_i18n_text"; })")
      parametros+=(--ssid "$(preguntar_ssid)")
      parametros+=(--minutos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.capture_minutes 'Minutos de captura (1-600)'; preguntar "$_i18n_text" 10; })")
      parametros+=(--mantener-monitor);;
    20)
      tipo=captura-wps
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.wifi_interface_monitor 'Interfaz WiFi (monitor o gestionada)'; preguntar_interfaz_mon "$_i18n_text"; })")
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)");;
    21)
      tipo=reaver-largo
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.interface_already_monitor 'Interfaz ya en modo monitor'; preguntar_interfaz_mon "$_i18n_text"; })")
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)")
      parametros+=(--intentos-ronda "$({ local _i18n_text=; t _i18n_text bash.guia_extra.pins_per_round 'PINs por ronda'; preguntar "$_i18n_text" 10; })")
      parametros+=(--retardo "$({ local _i18n_text=; t _i18n_text bash.guia_extra.seconds_between_pins 'Segundos entre PINs'; preguntar "$_i18n_text" 15; })");;
    22)
      tipo=mascara-larga
      parametros+=(--hash "$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.hash_file_path 'Ruta del archivo de hash (.22000 u otro modo)'; preguntar_ruta "$_i18n_text" ''; })")")
      parametros+=(--modo "$({ local _i18n_text=; t _i18n_text bash.guia_extra.hashcat_numeric_mode 'Modo numérico de hashcat'; preguntar "$_i18n_text" 22000; })");;
    23)
      case "$({ local _i18n_text=; t _i18n_text bash.guia_extra.utility_demo_variants 'Utilidad (demo / variantes / test)'; preguntar "$_i18n_text" demo; })" in
        demo) tipo=demo;;
        test) tipo=test;;
        variantes)
          tipo=variantes
          parametros+=(--salida "$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.variant_output_directory 'Directorio de salida de variantes'; preguntar "$_i18n_text" '~/auditoria_variantes'; })")")
          parametros+=("$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.seed_list 'Lista semilla'; preguntar "$_i18n_text" "$SCRIPT_DIR/examples/semillas_ficticias.txt"; })")");;
        *) { local _i18n_text=; t _i18n_text bash.guia_extra.unknown_utility 'utilidad desconocida'; err "$_i18n_text"; }; exit 2;;
      esac;;
    28)
      tipo=wifi-wpsplinter
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.interface_already_monitor 'Interfaz ya en modo monitor'; preguntar_interfaz_mon "$_i18n_text"; })")
      parametros+=(--ssid "$(preguntar_ssid)");;
    29)
      tipo=wpsplinter-probar
      { local _i18n_text=; t _i18n_text bash.guia_extra.risk_each_hit 'RIESGO: cada golpe puede tumbar el WPS Monitor o reiniciar el AP'; aviso "$_i18n_text"; }
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.interface_already_monitor 'Interfaz ya en modo monitor'; preguntar_interfaz_mon "$_i18n_text"; })")
      parametros+=(--ssid "$(preguntar_ssid)")
      parametros+=(--golpes "$({ local _i18n_text=; t _i18n_text bash.guia_extra.hits 'Golpes (1-5)'; preguntar "$_i18n_text" 2; })")
      parametros+=(--fragmentos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.hit_continuation_fragments 'Fragmentos de continuación por golpe (2-48)'; preguntar "$_i18n_text" 12; })")
      parametros+=(--espera "$({ local _i18n_text=; t _i18n_text bash.guia_extra.wait_seconds_check 'Segundos de espera para comprobar salud (5-120)'; preguntar "$_i18n_text" 25; })");;
    31)
      tipo=wifi-wep
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.interface_already_monitor 'Interfaz ya en modo monitor'; preguntar_interfaz_mon "$_i18n_text"; })")
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)")
      parametros+=(--segundos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.seconds_capturing_ivs 'Segundos capturando IVs (15-900)'; preguntar "$_i18n_text" 90; })");;
    32)
      tipo=wifi-wpa3
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.interface_already_monitor 'Interfaz ya en modo monitor'; preguntar_interfaz_mon "$_i18n_text"; })")
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)")
      parametros+=(--segundos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.sae_capture_seconds 'Segundos de captura SAE (10-600)'; preguntar "$_i18n_text" 60; })");;
    33)
      tipo=wifi-evil-twin
      { local _i18n_text=; t _i18n_text bash.guia_extra.clone_uses_managed 'El clon usa la interfaz gestionada: perderás el WiFi durante la prueba'; aviso "$_i18n_text"; }
      interfaz_def=$(ip -o route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
      [ -z "$interfaz_def" ] && interfaz_def=$(ls -d /sys/class/net/*/wireless 2>/dev/null | head -1 | cut -d/ -f5)
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.wifi_interface_managed 'Interfaz WiFi en modo gestionado (el clon AP no usa monitor)'; preguntar_interfaz_wifi "$_i18n_text" "$interfaz_def"; })")
      parametros+=(--ssid "$(preguntar_ssid)")
      parametros+=(--canal "$(preguntar_canal)")
      parametros+=(--segundos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.seconds_open_listening 'Segundos abierto escuchando asociaciones (10-600)'; preguntar "$_i18n_text" 60; })");;
    34)
      tipo=wifi-enterprise
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.interface_already_monitor 'Interfaz ya en modo monitor'; preguntar_interfaz_mon "$_i18n_text"; })")
      parametros+=(--segundos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.sweep_seconds 'Segundos de barrido (10-120)'; preguntar "$_i18n_text" 20; })");;
    35)
      tipo=wifi-krack;;
    36)
      tipo=wps-pins
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.interface_already_monitor 'Interfaz ya en modo monitor'; preguntar_interfaz_mon "$_i18n_text"; })")
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)")
      parametros+=(--limite-intentos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.maximum_pins_test 'Máximo de PINes a probar (1-18)'; preguntar "$_i18n_text" 10; })");;
    37)
      tipo=ble-recon
      parametros+=(--segundos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.ble_scan_seconds 'Segundos de escaneo BLE (5-300)'; preguntar "$_i18n_text" 30; })");;
    38)
      tipo=sdr-check;;
    54)
      tipo=bt-audit;;
    55)
      tipo=bt-scan
      parametros+=(--segundos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.bt_scan_seconds 'Segundos de escaneo BT (5-300)'; preguntar "$_i18n_text" 30; })");;
    56)
      tipo=bt-probe
      parametros+=(--mac "$({ local _i18n_text=; t _i18n_text bash.guia_extra.bt_mac_target 'MAC del destino (AA:BB:CC:DD:EE:FF)'; preguntar "$_i18n_text" ''; })");;
    57)
      tipo=bt-gatt
      parametros+=(--mac "$({ local _i18n_text=; t _i18n_text bash.guia_extra.bt_mac_target 'MAC del destino (AA:BB:CC:DD:EE:FF)'; preguntar "$_i18n_text" ''; })");;
    42)
      tipo=wifi-reset
      interfaz_reset=$(preguntar_interfaz_wifi)
      [ -n "$interfaz_reset" ] && parametros+=(--interfaz "$interfaz_reset")
      { local _i18n_text=; t _i18n_text bash.guia_extra.complete_rebind_pci '¿Rebind completo del driver PCI (tarjeta entera apaga y enciende)?'; confirmar "$_i18n_text" \
; }        && parametros+=(--con-driver);;
    52)
      tipo=wifi-conectar
      interfaz_conex=$(preguntar_interfaz_wifi)
      [ -n "$interfaz_conex" ] && parametros+=(--interfaz "$interfaz_conex")
      ssid_red=$(preguntar_ssid)
      [ -n "$ssid_red" ] && parametros+=(--ssid "$ssid_red")
      clave_wifi=$({ local _i18n_text=; t _i18n_text bash.guia_extra.wifi_password_visible 'Contraseña WiFi (no se ve al escribirla)'; preguntar_password "$_i18n_text"; }) || clave_wifi=
      [ -n "$clave_wifi" ] && parametros+=(--pass "$clave_wifi")
      ruta_guion=$({ local _i18n_text=; t _i18n_text bash.guia_extra.sh_script_generate 'Guion .sh a generar (vacío = ~/wifi-<ssid>.sh)'; preguntar "$_i18n_text" ''; })
      [ -n "$ruta_guion" ] && parametros+=(--script "$ruta_guion");;
    58)
      tipo=wifi-validas
      parametros+=(--directorio "$({ local _i18n_text=; t _i18n_text bash.guia_extra.validas_directory 'Directorio de capturas a filtrar'; preguntar "$_i18n_text" "$HOME/capturas_wifi"; })")
      ;;
    53)
      tipo=wifi-multi
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.multi_capture_iface 'Interfaz de CAPTURA (monitor en el canal del AP)'; preguntar_interfaz_mon "$_i18n_text"; })")
      pares_multi=$(preguntar_bssids)
      bssids_multi=""; canales_multi=""; todos_con_canal=1
      local -a _pares
      IFS=',' read -ra _pares <<< "$pares_multi"
      for par in "${_pares[@]}"; do
        [ -n "$par" ] || continue
        if [[ "$par" == *@* ]]; then
          bssids_multi+="${bssids_multi:+,}${par%@*}"
          canales_multi+="${canales_multi:+,}${par##*@}"
        else
          bssids_multi+="${bssids_multi:+,}$par"
          todos_con_canal=0
        fi
      done
      parametros+=(--bssid "$bssids_multi")
      if [ "$todos_con_canal" = 1 ] && [ -n "$canales_multi" ]; then
        parametros+=(--canal "$canales_multi")
      else
        parametros+=(--canal "$({ local _i18n_text=; t _i18n_text bash.guia_extra.multi_channel_list 'Canal de cada AP, separados por comas (mismo orden que los BSSID)'; preguntar "$_i18n_text" "$OBJ_CANAL"; })")
      fi
      eleccion_inyector=$({ local _i18n_text=; t _i18n_text bash.guia_extra.multi_injector_choice 'Plano inyector: 1) segunda interfaz local en monitor 2) equipo remoto con el auditor (SSH)'; preguntar "$_i18n_text" 1; })
      case "$eleccion_inyector" in
        2)
          parametros+=(--remoto "$({ local _i18n_text=; t _i18n_text bash.guia_extra.multi_ssh_host 'Equipo remoto (usuario@host, con el auditor instalado)'; preguntar "$_i18n_text" 'root@192.168.1.74'; })")
          parametros+=(--remoto-interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.multi_ssh_iface 'Interfaz WiFi del remoto (monitor en el canal del AP)'; preguntar "$_i18n_text" 'wlan0'; })")
          ruta_remota=$({ local _i18n_text=; t _i18n_text bash.guia_extra.multi_ssh_path 'Ruta del auditor en el remoto (vacío = /root/auditoria_generica/auditor_generico.sh)'; preguntar "$_i18n_text" ''; })
          [ -n "$ruta_remota" ] && parametros+=(--remoto-ruta "$ruta_remota")
          clave_ssh=$({ local _i18n_text=; t _i18n_text bash.guia_extra.multi_ssh_pass 'Contraseña SSH (vacía = clave pública; viaja por SSHPASS, nunca se muestra)'; preguntar_password "$_i18n_text"; }) || clave_ssh=;;
        *)
          parametros+=(--inyector "$({ local _i18n_text=; t _i18n_text bash.guia_extra.multi_injector_iface 'Interfaz INYECTORA (monitor, distinta de la de captura)'; preguntar_interfaz_mon "$_i18n_text"; })");;
      esac
      parametros+=(--golpes "$({ local _i18n_text=; t _i18n_text bash.guia_extra.multi_total_bursts 'Desautenticaciones totales por objetivo (0 = repetir cada intervalo hasta el final de la captura)'; preguntar "$_i18n_text" 0; })")
      parametros+=(--segundos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.multi_capture_seconds 'Segundos de captura por objetivo (10-1800)'; preguntar "$_i18n_text" 120; })");;
    59)
      tipo=wifi-super
      ataques_super=$({ local _i18n_text=; t _i18n_text bash.guia_extra.super_phases 'Fases a lanzar, separadas por comas: 1) deauth+captura 2) deauth dirigido+captura 3) PMKID 4) MITM clon+deauth 5) SAE/WPA3 dirigido 6) Kr00k'; preguntar "$_i18n_text" '1,2,3,4'; })
      parametros+=(--ataques "$ataques_super")
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.multi_capture_iface 'Interfaz de CAPTURA (monitor en el canal del AP)'; preguntar_interfaz_mon "$_i18n_text"; })")
      parametros+=(--bssid "$({ local _i18n_text=; t _i18n_text bash.guia_extra.super_bssid 'BSSID del objetivo (uno solo)'; preguntar "$_i18n_text" "$OBJ_BSSID"; })")
      parametros+=(--canal "$({ local _i18n_text=; t _i18n_text bash.preguntar_canal.ap_channel 'Canal del AP'; preguntar "$_i18n_text" "$OBJ_CANAL"; })")
      parametros+=(--inyector "$({ local _i18n_text=; t _i18n_text bash.guia_extra.multi_injector_iface 'Interfaz INYECTORA (monitor, distinta de la de captura)'; preguntar_interfaz_mon "$_i18n_text"; })")
      parametros+=(--segundos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.super_seconds 'Segundos POR fase (10-1800)'; preguntar "$_i18n_text" 600; })")
      cliente_super=$({ local _i18n_text=; t _i18n_text bash.guia_extra.super_client 'MAC del cliente para el deauth dirigido (vacío = autodetectar del CSV)'; preguntar "$_i18n_text" ''; })
      [ -n "$cliente_super" ] && parametros+=(--cliente "$cliente_super")
      case ",${ataques_super// /}," in
        *,4,*)
          parametros+=(--twin-interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.super_twin_iface 'Interfaz del CLON (managed; puede ser la base de la de captura: su monitor se desactiva solo)'; preguntar_interfaz_wifi "$_i18n_text"; })")
          twin_ssid=$({ local _i18n_text=; t _i18n_text bash.guia_extra.super_twin_ssid 'SSID del clon (vacío = deducir del escaneo)'; preguntar "$_i18n_text" ''; })
          [ -n "$twin_ssid" ] && parametros+=(--twin-ssid "$twin_ssid")
          twin_clave=$({ local _i18n_text=; t _i18n_text bash.guia_extra.super_twin_key 'Clave WPA2 del clon, 8-63 (vacía = inventada; viaja por el entorno, nunca se muestra)'; preguntar_password "$_i18n_text"; }) || twin_clave=
          [ -n "$twin_clave" ] && parametros+=(--twin-clave "$twin_clave");;
      esac;;
    60)
      tipo=wifi-kr00k
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.interface_already_monitor 'Interfaz ya en modo monitor'; preguntar_interfaz_mon "$_i18n_text"; })")
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)")
      cliente_kr=$({ local _i18n_text=; t _i18n_text bash.guia_extra.kr00k_client 'MAC del cliente a probar (vacía = todos los que emitan en la captura)'; preguntar "$_i18n_text" ''; })
      [ -n "$cliente_kr" ] && parametros+=(--cliente "$cliente_kr")
      iny_kr=$({ local _i18n_text=; t _i18n_text bash.guia_extra.kr00k_injector_iface 'Interfaz INYECTORA para el deauth previo (vacía = captura pasiva, sin deauth)'; preguntar "$_i18n_text" ''; })
      [ -n "$iny_kr" ] && parametros+=(--inyector "$iny_kr")
      parametros+=(--segundos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.kr00k_seconds 'Segundos de captura tras el deauth (10-600)'; preguntar "$_i18n_text" 60; })");;
    44)
      tipo=wifi-mac
      parametros+=(--interfaz "$(preguntar_interfaz_wifi)")
      mac_nueva=$({ local _i18n_text=; t _i18n_text bash.guia_extra.mac_new_empty 'MAC nueva (vacía = aleatoria, «original» = la de fábrica)'; preguntar "$_i18n_text" ''; })
      case "$mac_nueva" in
        original|restaurar) parametros+=(--restaurar);;
        '') ;;
        *) parametros+=(--mac "$mac_nueva");;
      esac;;
    43)
      tipo=live-scan;;
    45)
      tipo=php-cve
      parametros+=(--url "$({ local _i18n_text=; t _i18n_text bash.guia_extra.target_url_http 'URL objetivo (http(s)://…)'; preguntar "$_i18n_text" 'http://127.0.0.1/'; })")
      { local _i18n_text=; t _i18n_text bash.guia_extra.vendor_active_mode '¿Modo active del vendor (evasión de filtros + carrera, sigue sin ejecutar código)?'; confirmar "$_i18n_text" \
; }        && parametros+=(--activo)
      { local _i18n_text=; t _i18n_text bash.guia_extra.also_look_include '¿Buscar también sumideros include()/LFI (--sink-scan)?'; confirmar "$_i18n_text" \
; }        && parametros+=(--sink-scan);;
    50)
      tipo=sshole
      { local _i18n_text=; t _i18n_text bash.guia_extra.check_machine_musl '¿Comprobar ESTA máquina (musl/Alpine, sshd -T, shadow)?'; confirmar "$_i18n_text" \
; }        && parametros+=(--sistema)
      h=$({ local _i18n_text=; t _i18n_text bash.guia_extra.remote_ssh_host 'Host SSH remoto (vacío = no)'; preguntar "$_i18n_text" ''; })
      if [ -n "$h" ]; then
        parametros+=(--host "$h")
        v=$({ local _i18n_text=; t _i18n_text bash.guia_extra.ssh_port 'Puerto SSH'; preguntar "$_i18n_text" 22; }); parametros+=(--puerto "$v")
        v=$({ local _i18n_text=; t _i18n_text bash.guia_extra.user_test_account 'Usuario a probar (cuenta sin contraseña: root, alpine, deploy…)'; preguntar "$_i18n_text" root; })
        parametros+=(--usuario "$v")
        fase=$(preguntar_fase_ataque)
        [ "$fase" = ataque ] && parametros+=(--explotar)
      fi
      [ ${#parametros[@]} -eq 0 ] && parametros+=(--sistema);;
    51)
      tipo=java-audit
      ruta_java=$({ local _i18n_text=; t _i18n_text bash.guia_extra.java_project_path 'Ruta del proyecto Java a inspeccionar (vacía = sólo JVM del sistema)'; preguntar "$_i18n_text" ''; })
      [ -n "$ruta_java" ] && parametros+=(--ruta "$(ruta_guiada "$ruta_java")");;
    49)
      tipo=litellm-check
      url_l=$({ local _i18n_text=; t _i18n_text bash.guia_extra.litellm_proxy_url 'URL del proxy LiteLLM (vacío = no)'; preguntar "$_i18n_text" ''; })
      [ -n "$url_l" ] && parametros+=(--url "$url_l")
      ruta_l=$({ local _i18n_text=; t _i18n_text bash.guia_extra.python_environment_path 'Ruta del entorno Python a inspeccionar (vacío = no)'; preguntar "$_i18n_text" ''; })
      [ -n "$ruta_l" ] && parametros+=(--ruta "$ruta_l")
      { local _i18n_text=; t _i18n_text bash.guia_extra.also_check_site '¿Comprobar también los site-packages y /tmp de ESTA máquina?'; confirmar "$_i18n_text" \
; }        && parametros+=(--sistema)
      [ ${#parametros[@]} -eq 0 ] && parametros+=(--sistema);;
    48)
      tipo=node2shell
      parametros+=(--url "$({ local _i18n_text=; t _i18n_text bash.guia_extra.endpoint_processes_bodies 'Endpoint que procesa cuerpos (http(s)://…:3000/submit-form)'; preguntar "$_i18n_text" 'http://127.0.0.1/'; })")
      fase=$(preguntar_fase_ataque)
      parametros+=(--accion "$fase");;
    46)
      tipo=php-static
      parametros+=(--ruta "$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.root_php_code 'Raíz del código PHP a analizar'; preguntar "$_i18n_text" "$HOME"; })")");;
    47)
      tipo=web-owasp
      parametros+=(--url "$({ local _i18n_text=; t _i18n_text bash.guia_extra.target_url_http 'URL objetivo (http(s)://…)'; preguntar "$_i18n_text" 'http://127.0.0.1/'; })")
      valor=$({ local _i18n_text=; t _i18n_text bash.guia_extra.parameter_poll_empty 'Parámetro a sondear (vacío = id,q,page)'; preguntar "$_i18n_text" ''; })
      [ -n "$valor" ] && parametros+=(--param "$valor")
      valor=$({ local _i18n_text=; t _i18n_text bash.guia_extra.endpoint_xml_xxe 'Endpoint XML para XXE (vacío = omitir)'; preguntar "$_i18n_text" ''; })
      [ -n "$valor" ] && parametros+=(--xml-url "$valor");;
    40)
      tipo=php-audit
      parametros+=(--url "$({ local _i18n_text=; t _i18n_text bash.guia_extra.target_url_http 'URL objetivo (http(s)://…)'; preguntar "$_i18n_text" 'http://127.0.0.1/'; })");;
    41)
      tipo=php-checklist;;
    39)
      tipo=wifi-evil-capture
      { local _i18n_text=; t _i18n_text bash.guia_extra.clone_impersonates_real 'El clon suplanta al AP real (mismo BSSID): los clientes pueden desconectarse un momento'; aviso "$_i18n_text"; }
      interfaz_def=$(ip -o route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
      [ -z "$interfaz_def" ] && interfaz_def=$(ls -d /sys/class/net/*/wireless 2>/dev/null | head -1 | cut -d/ -f5)
      parametros+=(--interfaz "$({ local _i18n_text=; t _i18n_text bash.guia_extra.wifi_interface_managed 'Interfaz WiFi en modo gestionado (el clon AP no usa monitor)'; preguntar_interfaz_wifi "$_i18n_text" "$interfaz_def"; })")
      parametros+=(--ssid "$(preguntar_ssid)")
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)")
      parametros+=(--segundos "$({ local _i18n_text=; t _i18n_text bash.guia_extra.handshakes_hunting_seconds 'Segundos de caza de handshakes (30-300)'; preguntar "$_i18n_text" 90; })");;
    30)
      tipo=firmware-yara
      ruta=$(ruta_guiada "$({ local _i18n_text=; t _i18n_text bash.guia_extra.firmware_path_save 'Ruta del firmware (o guárdalo luego con --url)'; preguntar "$_i18n_text" './firmware.bin'; })")
      parametros+=("$ruta")
      valor=$({ local _i18n_text=; t _i18n_text bash.guia_extra.download_url_file 'URL de descarga si el fichero no existe (vacío = no)'; preguntar "$_i18n_text" ''; })
      [ -n "$valor" ] && parametros+=(--url "$valor")
      if { local _i18n_text=; t _i18n_text bash.guia_extra.extract_containers_zip '¿Extraer contenedores (zip/7z/squashfs) antes de escanear?'; confirmar "$_i18n_text"; }; then
        parametros+=(--extraer)
      fi;;
    25)
      tipo=wifi-monitor
      python3 "$SCRIPT_DIR/extras_wifi.py" wifi-monitor --listar
      mostrar_equivalente "$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")" --tipo "$tipo" --listar
      exit 0;;
    26|27)
      tipo=wifi-monitor
      parametros+=(--interfaz "$(preguntar_interfaz_wifi)")
      if [ "$opcion" = 26 ]; then
        parametros+=(--accion activar)
        if { local _i18n_text=; t _i18n_text bash.guia_extra.sure_internet_ssh '¿Seguro? si es tu interfaz de internet/SSH se desconectará'; confirmar "$_i18n_text"; }; then
          parametros+=(--forzar)
        fi
      else
        parametros+=(--accion desactivar)
      fi;;
  esac
  if [ "$DRY" -eq 1 ]; then
    accion=plan
  else
    accion=$(preguntar_accion) || exit 2
  fi
  case "$accion" in
    plan) parametros+=(--dry-run);;
    prueba) ;;
    *) { local _i18n_text=; t _i18n_text bash.guia_extra.unknown_action 'acción desconocida: {accion}' accion "$accion"; err "$_i18n_text"; }; exit 2;;
  esac
  # --- monitor diferido («retrasar» en preguntar_interfaz_mon) ------------
  # el centinela @retrasar@<base> solo se resuelve aquí, cuando ya se sabe
  # si es plan (ensayo con la base en gestionada, sin tocar hardware) o
  # prueba (ciclo desasado activar -> ataque -> desactivar + reconectar)
  local mon_diferido=0 mon_base= idx_p
  for idx_p in "${!parametros[@]}"; do
    case "${parametros[$idx_p]}" in
      @retrasar@*) mon_diferido=1; mon_base=${parametros[$idx_p]#@retrasar@};;
    esac
  done
  if [ "$mon_diferido" -eq 1 ]; then
    if [ "$accion" = plan ]; then
      for idx_p in "${!parametros[@]}"; do
        case "${parametros[$idx_p]}" in
          @retrasar@*) parametros[$idx_p]=$mon_base;;
        esac
      done
      { local _i18n_text=; t _i18n_text bash.guia_extra.deferred_monitor_plan 'monitor diferido: el plan ensaya con {mon_base} en gestionada; la prueba la pondrá en monitor SOLO durante el ataque y la restaurará al terminar' mon_base "$mon_base"; aviso "$_i18n_text"; }
    else
      # destino pendiente: ofrecer rellenarlo en el sitio (o volver) en vez
      # de cancelar en seco — el error duro de lanzar_monitor_diferido queda
      # como red de seguridad para la CLI no interactiva
      local r_dest nuevo
      while diferido_faltan_destino "$tipo" "${parametros[@]}"; do
        { local _i18n_text_a= _i18n_text_b= _i18n_text_c= _i18n_text_d= _i18n_text_e= _i18n_field_value=; printf -v _i18n_field_value %s "$tipo"; t _i18n_text_a bash.guia_extra.delayed_launch_requires 'El lanzamiento diferido necesita un destino («{value}» exige BSSID o canal):' value "$_i18n_field_value"; t _i18n_text_b bash.guia_extra.enter_bssid_scan 'Introducir BSSID (o «escanear» para escanear y elegir)'; t _i18n_text_c bash.guia_extra.enter_channel 'Introducir canal'; t _i18n_text_d bash.guia_extra.choose_last_saved 'Elegir de la última lista guardada (sin reescanear)'; t _i18n_text_e bash.guia_extra.go_back_throw 'Volver atrás (no lanzar)'; printf '%s\n  1) %s\n  2) %s\n  3) %s\n  0) %s\n' "$_i18n_text_a" "$_i18n_text_b" "$_i18n_text_c" "$_i18n_text_d" "$_i18n_text_e"; } >&2
        r_dest=$({ local _i18n_text=; t _i18n_text bash.guia_extra.destination 'Destino (1/2/3/0)'; preguntar "$_i18n_text" 0; }) || break
        case "$r_dest" in
          1) nuevo=$(preguntar_bssid); [ -n "$nuevo" ] && param_set --bssid "$nuevo";;
          2) nuevo=$(preguntar_canal); [ -n "$nuevo" ] && param_set --canal "$nuevo";;
          3) if nuevo=$(escanear_ultima_lista); then
               escanear_elegir "$(grep '^AP ' "$nuevo")" "${OBJ_MON:-la guardada en el log}"
               [ -n "$OBJ_BSSID" ] && param_set --bssid "$OBJ_BSSID"
               [ -n "$OBJ_CANAL" ] && param_set --canal "$OBJ_CANAL"
             else
               { local _i18n_text=; t _i18n_text bash.guia_extra.saved_list_launch 'no hay ninguna lista guardada: lanza antes un escaneo (Escaneo → 1 o 2)'; err "$_i18n_text"; }
               break
             fi;;
          *) break;;
        esac
      done
      if diferido_faltan_destino "$tipo" "${parametros[@]}"; then
        { local _i18n_text=; t _i18n_text bash.guia_extra.deferred_launch_canceled 'lanzamiento diferido cancelado: sin destino; vuelvo al menú sin haber tocado el monitor'; aviso "$_i18n_text"; }
        return 1
      fi
      lanzar_monitor_diferido "$tipo" "$mon_base" "${parametros[@]}"
      exit $?
    fi
  fi
  mostrar_equivalente "$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")" --tipo "$tipo" "${parametros[@]}"
  if [ -e "$(sesion_condenada_file)" ]; then
    { local _i18n_text=; t _i18n_text bash.guia_extra.deferred_cycle_running 'ciclo diferido en marcha: cancelo este ataque. Al reconectar: Escaneo → 4) reelegir objetivo del último escaneo, y repite el ataque (verás además la opción 3 del bloque de destino)'; aviso "$_i18n_text"; }
    return 1
  fi
  # La contraseña SSH vive solo en el entorno del despacho wifi-multi:
  # ni el plan previo ni ningún otro hijo del script la hereda visible.
  if [ "$tipo" = wifi-multi ] && [ -n "${clave_ssh:-}" ]; then
    ( export SSHPASS="$clave_ssh"; despachar_extra --tipo "$tipo" "${parametros[@]}" )
  else
    despachar_extra --tipo "$tipo" "${parametros[@]}"
  fi
}

parsear_nivel(){
  case "$NIVEL" in
    *-*) NIVEL_DE=${NIVEL%-*}; NIVEL_HA=${NIVEL#*-};;
    *) NIVEL_DE=$NIVEL; NIVEL_HA=$NIVEL;;
  esac
  if ! [[ "$NIVEL_DE" =~ ^[1-5]$ && "$NIVEL_HA" =~ ^[1-5]$ ]]; then
    { local _i18n_text=; t _i18n_text bash.parsear_nivel.invalid_level 'nivel inválido: {nivel} (usa 1..5 o 1-3)' nivel "$NIVEL"; err "$_i18n_text"; }; exit 2
  fi
  [ "$NIVEL_DE" -le "$NIVEL_HA" ] || { { local _i18n_text=; t _i18n_text bash.parsear_nivel.inverted_level_range 'rango de niveles invertido'; err "$_i18n_text"; }; exit 2; }
  return 0
}

parsear(){
  while [ $# -gt 0 ]; do
    case "$1" in
      --version) printf 'auditor_generico %s\n' "$VERSION"; exit 0;;
      --help|-h) uso; exit 0;;
      --modo)
        [ $# -ge 2 ] && [[ "$2" != --* ]] || { { local _i18n_text=; t _i18n_text cli.options.missing_value 'falta valor para {value}' value "$1"; err "$_i18n_text"; }; exit 2; }
        if [[ "$2" =~ ^[0-9]+$ ]]; then MODO_ARG=$2; else TIPO_ARG=$(alias_modo "$2"); fi
        shift 2;;
      --tiempo)
        [ $# -ge 2 ] && [[ "$2" != --* ]] || { { local _i18n_text=; t _i18n_text cli.options.missing_value 'falta valor para {value}' value "$1"; err "$_i18n_text"; }; exit 2; }
        [[ "$2" =~ ^[0-9]+$ ]] || { { local _i18n_text=; t _i18n_text cli.options.must_integer '--tiempo debe ser un entero'; err "$_i18n_text"; }; exit 2; }
        TIEMPO_ARG=$2; shift 2;;
      --tipo|--nivel|--motor|--tool|--formato|--max-min|--wl|--externo-cmd|--rainbow-dir|--cpu|--carga|--desde-trabajo)
        [ $# -ge 2 ] && [[ "$2" != --* ]] || { { local _i18n_text=; t _i18n_text cli.options.missing_value 'falta valor para {value}' value "$1"; err "$_i18n_text"; }; exit 2; }
        case "$1" in
          --tipo) TIPO_ARG=$2;; --nivel) NIVEL=$2;;
          --motor|--tool) MOTOR_ARG=$2;;
          --formato) FMTJ_ARG=$2;;
          --max-min) MAXMIN=$2;; --wl) WL_ARG=$2;;
          --externo-cmd) EXT_CMD=$2;; --rainbow-dir) RC_TAB=$2;;
          --cpu) CPU_LIMIT=$2;;
          --carga) CARGA=$2;;
          --desde-trabajo) DESDE_TRABAJO=$2;;
        esac
        shift 2;;
      --dry-run) DRY=1; shift;;
      --ampliar) AMPLIAR=1; shift;;
      --guardar-secretos) GUARDAR_SECRETOS=1; shift;;
      --mostrar-secretos) MOSTRAR_SECRETOS=1; shift;;
      --yes|-y) SI=1; shift;;
      --sin-calibrar) SIN_CAL=1; shift;;
      --) shift; break;;
      -*) { local _i18n_text=; t _i18n_text cli.options.unknown_option 'opción desconocida: {value}' value "$1"; err "$_i18n_text"; }; uso; exit 2;;
      *) RUTA=$1; shift;;
    esac
  done
  if [ $# -gt 0 ]; then RUTA=$1; fi
  [[ "$MAXMIN" =~ ^[0-9]+$ ]] || { { local _i18n_text=; t _i18n_text cli.options.must_non_negative '--max-min debe ser un entero no negativo'; err "$_i18n_text"; }; exit 2; }
  [ "${#MAXMIN}" -le 7 ] || { { local _i18n_text=; t _i18n_text cli.options.invalid_value_max_min '--max-min demasiado grande'; err "$_i18n_text"; }; exit 2; }
  MAXMIN=$((10#$MAXMIN))
  if [ -n "$TIEMPO_ARG" ]; then
    if [ "$MAXMIN" -gt 0 ]; then { local _i18n_text=; t _i18n_text cli.options.incompatible '--tiempo y --max-min son incompatibles'; err "$_i18n_text"; }; exit 2; fi
    MAXMIN=$((10#$TIEMPO_ARG))
  fi
  [ -z "$MODO_ARG" ] || [[ "$MODO_ARG" =~ ^[0-9]+$ ]] || { { local _i18n_text=; t _i18n_text cli.options.must_numeric '--modo debe ser numérico'; err "$_i18n_text"; }; exit 2; }
  case "$TIPO_ARG" in auto|archivo|office|wifi|hash|externo) ;; *) { local _i18n_text=; t _i18n_text cli.options.invalid_value_tipo '--tipo desconocido: {tipo_arg}' tipo_arg "$TIPO_ARG"; err "$_i18n_text"; }; exit 2;; esac
  case "$MOTOR_ARG" in auto|hashcat|john) ;; *) { local _i18n_text=; t _i18n_text cli.options.invalid_value_motor '--motor desconocido: {motor_arg}' motor_arg "$MOTOR_ARG"; err "$_i18n_text"; }; exit 2;; esac
  case "$CPU_LIMIT" in auto) ;; *[!0-9]*|'') { local _i18n_text=; t _i18n_text cli.options.must_auto_integer '--cpu debe ser auto o un entero'; err "$_i18n_text"; }; exit 2;; esac
  if [[ "$CPU_LIMIT" =~ ^[0-9]+$ ]]; then
    [ "${#CPU_LIMIT}" -le 5 ] || { { local _i18n_text=; t _i18n_text cli.options.invalid_value_cpu '--cpu demasiado grande'; err "$_i18n_text"; }; exit 2; }
    CPU_LIMIT=$((10#$CPU_LIMIT))
    if ! command -v taskset >/dev/null 2>&1; then
      { local _i18n_text=; t _i18n_text cli.options.ignored_taskset_installed '--cpu ignorado: taskset no está instalado'; aviso "$_i18n_text"; }
    else
      local cpus
      cpus=$(python3 - "$CPU_LIMIT" <<'PY'
import os, sys
disponibles = sorted(os.sched_getaffinity(0))
n = int(sys.argv[1])
if not 1 <= n <= len(disponibles):
    sys.exit(f'--cpu debe estar entre 1 y {len(disponibles)}')
print(','.join(map(str, disponibles[:n])))
PY
      ) || exit 2
      CPU_PREFIX=(taskset -c "$cpus")
    fi
  fi
  case "$CARGA" in [1-4]) ;; *) { local _i18n_text=; t _i18n_text cli.options.invalid_value_carga '--carga debe ser 1..4'; err "$_i18n_text"; }; exit 2;; esac
  parsear_nivel
  WL_CUSTOM=()
  if [ -n "$WL_ARG" ]; then
    IFS=',' read -r -a WL_CUSTOM <<<"$WL_ARG"
    local -a wexp=()
    local wl
    for wl in "${WL_CUSTOM[@]}"; do
      if [ "$wl" = "@todos" ]; then
        # todas las wordlists del kit, en orden alfabético
        local f
        while IFS= read -r f; do wexp+=("$WL_DIR/$f"); done < <(
          find "$WL_DIR" -maxdepth 1 -type f -name '*.txt' -printf '%f\n' 2>/dev/null | sort)
      else
        wexp+=("$wl")
      fi
    done
    WL_CUSTOM=("${wexp[@]}")
    for wl in "${WL_CUSTOM[@]}"; do
      [ -f "$wl" ] || { { local _i18n_text=; t _i18n_text cli.options.list_found 'lista no encontrada: {wl}' wl "$wl"; err "$_i18n_text"; }; exit 2; }
      [[ "$wl" != *'|'* && "$wl" != *$'\n'* ]] || { { local _i18n_text=; t _i18n_text cli.options.unsupported_list_path 'ruta de lista no admitida: {wl}' wl "$wl"; err "$_i18n_text"; }; exit 2; }
    done
  fi
}

mostrar_plan_seco(){
  local nivel wl regla
  { local _i18n_text_a= _i18n_text_b= _i18n_field_value= _i18n_field_detail=; printf -v _i18n_field_value %s "$FMT"; printf -v _i18n_field_detail %s "$NIVEL"; t _i18n_text_a bash.mostrar_plan_seco.indicative_plan_engines 'Plan orientativo (sin motores, verificadores ni archivos nuevos): {value}' value "$_i18n_field_value"; t _i18n_text_b bash.mostrar_plan_seco.levels 'niveles {detail}' detail "$_i18n_field_detail"; printf '%s · %s\n' "$_i18n_text_a" "$_i18n_text_b"; }
  for ((nivel=NIVEL_DE; nivel<=NIVEL_HA; nivel++)); do
    if [ "$nivel" -le 4 ]; then
      while IFS='|' read -r wl regla; do
        [ -n "$wl" ] && { local _i18n_text_a= _i18n_field_value= _i18n_field_detail= _i18n_field_context=; printf -v _i18n_field_value %s "$nivel"; printf -v _i18n_field_detail %s "$(basename "$wl")"; printf -v _i18n_field_context %s "${regla:+ + regla $regla}"; t _i18n_text_a bash.mostrar_plan_seco.level 'nivel {value}: {detail}{context}' value "$_i18n_field_value" detail "$_i18n_field_detail" context "$_i18n_field_context"; printf '  %s\n' "$_i18n_text_a"; }
      done < <(lista_nivel "$nivel")
    else
      { local _i18n_text_a=; t _i18n_text_a bash.mostrar_plan_seco.level_masks_rainbow 'nivel 5: máscaras; tablas rainbow sólo para MD5/SHA1 sin salt'; printf '  %s\n' "$_i18n_text_a"; }
    fi
    if [ "$AMPLIAR" -eq 1 ] && [ "$FMT" != externo ]; then
      case "$nivel" in
        1) { local _i18n_text_a=; t _i18n_text_a bash.mostrar_plan_seco.extra_figure_pin 'extra: máscara de PIN de 4 cifras (offline)'; printf '  %s\n' "$_i18n_text_a"; };;
        2) { local _i18n_text_a=; t _i18n_text_a bash.mostrar_plan_seco.extra_case_changes 'extra: cambios de caso, años, dos cifras, uniones y PIN de 6 cifras (offline)'; printf '  %s\n' "$_i18n_text_a"; };;
      esac
    fi
  done
  { local _i18n_text_a=; t _i18n_text_a bash.mostrar_plan_seco.mode_speeds_compatibility 'El modo, las velocidades y la compatibilidad se comprueban al ejecutar.'; printf '%s\n' "$_i18n_text_a"; }
  imprimir_pistas
}

limpiar_sensibles(){
  if [ "$GUARDAR_SECRETOS" -eq 0 ] && [ -n "${DIR:-}" ] && [ -d "$DIR" ]; then
    find "$DIR" -maxdepth 1 -type f ! -name resultado.txt -delete
  fi
}

cert_crack_cli(){
  # CLI del bloque certificados (opción 8 del menú) para poder reanudar y
  # automatizar: --modo dictionary|brute-cpu|brute-gpu|brute-both, con
  # --wl (diccionario), --dni-formato (espacio DNI) o --juego/--longitud.
  local ruta= modo= wl= ultima= dnifmt= juego= long= motor= seco=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --ruta) [ $# -ge 2 ] || { { local _i18n_text=; t _i18n_text cli.options.missing_value_ruta 'falta valor para --ruta'; err "$_i18n_text"; }; return 2; }; ruta=$2; shift 2;;
      --modo) [ $# -ge 2 ] || { { local _i18n_text=; t _i18n_text cli.options.missing_value_modo 'falta valor para --modo'; err "$_i18n_text"; }; return 2; }; modo=$2; shift 2;;
      --wl|--word-list|--wordlist) [ $# -ge 2 ] || { { local _i18n_text=; t _i18n_text cli.options.missing_value_wl 'falta valor para --wl'; err "$_i18n_text"; }; return 2; }; wl=$2; shift 2;;
      --motor) [ $# -ge 2 ] || { { local _i18n_text=; t _i18n_text cli.options.missing_value_motor 'falta valor para --motor'; err "$_i18n_text"; }; return 2; }; motor=$2; shift 2;;
      --ultima-palabra) [ $# -ge 2 ] || { { local _i18n_text=; t _i18n_text cli.options.missing_value_ultima_palabra 'falta valor para --ultima-palabra'; err "$_i18n_text"; }; return 2; }; ultima=$2; shift 2;;
      --dni-formato) [ $# -ge 2 ] || { { local _i18n_text=; t _i18n_text cli.options.missing_value_dni_formato 'falta valor para --dni-formato'; err "$_i18n_text"; }; return 2; }; dnifmt=$2; shift 2;;
      --juego) [ $# -ge 2 ] || { { local _i18n_text=; t _i18n_text cli.options.missing_value_juego 'falta valor para --juego'; err "$_i18n_text"; }; return 2; }; juego=$2; shift 2;;
      --longitud) [ $# -ge 2 ] || { { local _i18n_text=; t _i18n_text cli.options.missing_value_longitud 'falta valor para --longitud'; err "$_i18n_text"; }; return 2; }; long=$2; shift 2;;
      --yes|-y) shift;;
      --dry-run) seco=1; shift;;
      *) { local _i18n_text=; t _i18n_text cli.options.unknown_option 'opción desconocida: {value}' value "$1"; err "$_i18n_text"; }; return 2;;
    esac
  done
  if [ -z "$ruta" ] || [ ! -f "$ruta" ]; then
    { local _i18n_text=; t _i18n_text bash.cert_crack_cli.missing_file_exist 'falta --ruta o el fichero no existe'; err "$_i18n_text"; }
    return 2
  fi
  if [ -n "$dnifmt" ]; then
    _dni_fmt_num "$dnifmt" >/dev/null || { { local _i18n_text=; t _i18n_text bash.cert_crack_cli.mayus_min_guion '--dni-formato: mayus|min|guion-mayus|guion-min'; err "$_i18n_text"; }; return 2; }
  fi
  local tipo cs=
  tipo=$(cert_detectar "$ruta")
  case "$modo" in
    dictionary)
      [ -n "$wl" ] || { { local _i18n_text=; t _i18n_text bash.cert_crack_cli.wordlist_path_missing 'falta --wl (ruta de wordlist o «all»)'; err "$_i18n_text"; }; return 2; }
      [ "$wl" = all ] && wl=@todos
      if [ "$seco" = 1 ]; then
        { local _i18n_text=; t _i18n_text bash.cert_crack_cli.dictionary_vs_detected 'diccionario {wl} contra {ruta} (detectado: {tipo}, límite {cert_max_intentos})' wl "$wl" ruta "$ruta" tipo "$tipo" cert_max_intentos "$CERT_MAX_INTENTOS"; printf 'Plan: %s\n' "$_i18n_text"; }
        return 0
      fi
      case "$motor" in cpu|gpu) ;; "") ;; *) { local _i18n_text=; t _i18n_text bash.cert_crack_cli.cpu_gpu '--motor: cpu|gpu'; err "$_i18n_text"; }; return 2;; esac
      probar_clave_diccionario "$tipo" "$ruta" "$wl" "$ultima" "$motor";;
    brute-cpu|brute-gpu|brute-both)
      if [ -z "$dnifmt" ]; then
        cs=$(_juego_a_cs "$juego") || { { local _i18n_text=; t _i18n_text cli.options.invalid_value_juego 'falta --juego (1-8) o --dni-formato'; err "$_i18n_text"; }; return 2; }
        [[ "$long" =~ ^([1-9]|1[0-9]|2[0-4])$ ]] || { { local _i18n_text=; t _i18n_text cli.options.invalid_value_longitud 'falta --longitud (1-24)'; err "$_i18n_text"; }; return 2; }
      fi
      if [ "$seco" = 1 ]; then
        { local _i18n_text=; t _i18n_text bash.cert_crack_cli.vs_detected_limit '{modo} contra {ruta} (detectado: {tipo}, límite {cert_max_intentos})' modo "$modo" ruta "$ruta" tipo "$tipo" cert_max_intentos "$CERT_MAX_INTENTOS"; printf 'Plan: %s\n' "$_i18n_text"; }
        return 0
      fi
      case "$modo" in
        brute-cpu)
          if [ -n "$dnifmt" ]; then
            probar_clave_dni_cpu "$tipo" "$ruta" "$dnifmt" "$ultima"
          else
            probar_clave_bruta "$tipo" "$ruta" "$cs" "$long" "$ultima"
          fi;;
        brute-gpu) probar_clave_gpu "$tipo" "$ruta" "$dnifmt" "$ultima" "$cs" "$long";;
        brute-both) probar_clave_hibrida "$tipo" "$ruta" "$dnifmt" "$cs" "$long";;
      esac;;
    *) { local _i18n_text=; t _i18n_text bash.cert_crack_cli.dictionary_brute_cpu '--modo: dictionary|brute-cpu|brute-gpu|brute-both'; err "$_i18n_text"; }; return 2;;
  esac
}

dni_utils_cli(){
  # CLI del submenú «Utilidades DNI» (Otros → Utilidades DNI)
  local modo= valor= cantidad=1 seco=0 salida rc
  while [ $# -gt 0 ]; do
    case "$1" in
      --modo) [ $# -ge 2 ] || { { local _i18n_text=; t _i18n_text cli.options.missing_value_modo 'falta valor para --modo'; err "$_i18n_text"; }; return 2; }; modo=$2; shift 2;;
      --dni) [ $# -ge 2 ] || { { local _i18n_text=; t _i18n_text cli.options.missing_value_dni 'falta valor para --dni'; err "$_i18n_text"; }; return 2; }; valor=$2; shift 2;;
      --cantidad) [ $# -ge 2 ] || { { local _i18n_text=; t _i18n_text cli.options.missing_value_cantidad 'falta valor para --cantidad'; err "$_i18n_text"; }; return 2; }; cantidad=$2; shift 2;;
      --yes|-y) shift;;
      --dry-run) seco=1; shift;;
      *) { local _i18n_text=; t _i18n_text cli.options.unknown_option 'opción desconocida: {value}' value "$1"; err "$_i18n_text"; }; return 2;;
    esac
  done
  # `--modo dni --dni X` (alias sin modo interno) comprueba; `--modo dni`
  # a secas genera uno aleatorio
  if [ -z "$modo" ]; then
    if [ -n "$valor" ]; then modo=comprobar; else modo=aleatorio; fi
  fi
  case "$modo" in
    comprobar)
      [ -n "$valor" ] || { { local _i18n_text=; t _i18n_text bash.dni_utils_cli.missing_e_g 'falta --dni (p. ej. 12345678Z)'; err "$_i18n_text"; }; return 2; }
      if [ "$seco" = 1 ]; then { local _i18n_text=; t _i18n_text cli.dni.check_plan 'comprobar la letra oficial de {value}' value "$valor"; printf 'Plan: %s\n' "$_i18n_text"; }; return 0; fi
      rc=0; salida=$(_dni_comprobar "$valor") || rc=$?
      if [ "$rc" = 0 ]; then info "$salida"; else err "$salida"; fi
      return "$rc";;
    aleatorio)
      [[ "$cantidad" =~ ^[1-9][0-9]{0,3}$ ]] || { { local _i18n_text=; t _i18n_text bash.dni_utils_cli.supports '--cantidad admite 1-10000'; err "$_i18n_text"; }; return 2; }
      if [ "$seco" = 1 ]; then { local _i18n_text=; t _i18n_text cli.dni.generate_plan 'generar {cantidad} DNI(s) aleatorio(s) con letra oficial' cantidad "$cantidad"; printf 'Plan: %s\n' "$_i18n_text"; }; return 0; fi
      local d
      while IFS= read -r d; do { local _i18n_text=; t _i18n_text bash.dni_utils_cli.dni 'DNI: {d}' d "$d"; info "$_i18n_text"; }; done < <(_dni_aleatorio "$cantidad")
      return 0;;
    *) { local _i18n_text=; t _i18n_text bash.dni_utils_cli.check_random '--modo: comprobar|aleatorio'; err "$_i18n_text"; }; return 2;;
  esac
}

despachar_extra(){
  local tipo= modulo= arg tiempo= modo_val=
  local -a restantes=()
  while [ $# -gt 0 ]; do
    if [ "$1" = --tipo ]; then
      [ $# -ge 2 ] || { { local _i18n_text=; t _i18n_text cli.options.missing_value_tipo 'falta valor para --tipo'; err "$_i18n_text"; }; exit 2; }
      tipo=$2
      shift 2
    elif [ "$1" = --modo ] && [[ "${2:-}" != [0-9]* ]]; then
      [ $# -ge 2 ] || { { local _i18n_text=; t _i18n_text cli.options.missing_value_modo 'falta valor para --modo'; err "$_i18n_text"; }; exit 2; }
      # igual que en main: solo pisa el tipo si el nombre es un modo extra
      modo_val=$2
      if es_modo_extra "$2"; then tipo=$(alias_modo "$2"); fi
      shift 2
    elif [ "$1" = --tiempo ]; then
      [ $# -ge 2 ] || { { local _i18n_text=; t _i18n_text cli.options.missing_value_tiempo 'falta valor para --tiempo'; err "$_i18n_text"; }; exit 2; }
      tiempo=$2
      shift 2
    elif [ "$1" = --guardar-secretos ]; then
      GUARDAR_SECRETOS=1; shift
    elif [ "$1" = --yes ] || [ "$1" = -y ]; then
      # flag de confirmación del wrapper: los módulos Python no lo conocen y
      # lo rechazaban en su argparse (--tipo wifi-* directo con --yes)
      shift
    elif [ "$1" = --mostrar-secretos ]; then
      MOSTRAR_SECRETOS=1; shift
    else
      restantes+=("$1")
      shift
    fi
  done
  tipo=$(alias_modo "$tipo")
  # los módulos leen la política de secretos por entorno (no conocen las
  # banderas del auditor; mostrar y guardar se responden igual que en el menú)
  if [ "$GUARDAR_SECRETOS" -eq 1 ] || [ "$MOSTRAR_SECRETOS" -eq 1 ]; then
    export AUDITOR_MOSTRAR_SECRETOS=1
  fi
  # --- «--interfaz retrasar[:iface]»: paridad CLI del «retrasar» del menú --
  # solo en modos WiFi que van con monitor; con --dry-run se sustituye por
  # la base resuelta (el módulo valida y imprime su Plan:); sin dry-run el
  # ciclo se desasa (la activación puede tumbar el propio SSH)
  local i_if
  for i_if in "${!restantes[@]}"; do
    if [ "$i_if" -gt 0 ] && [ "${restantes[$((i_if-1))]}" = --interfaz ]; then
      case "${restantes[$i_if]}" in
        retrasar|retrasar:*)
          local t_ok=0 t
          for t in wifi-wps-pin wifi-pmkid wifi-deauth wifi-wps-scan wifi-escanear \
                   captura-wifi captura-wps reaver-largo wpsplinter-probar \
                   wifi-wpsplinter wifi-wep wifi-wpa3 wifi-kr00k wifi-enterprise wps-pins; do
            [ "$tipo" = "$t" ] && t_ok=1
          done
          [ "$t_ok" -eq 1 ] || { { local _i18n_text=; t _i18n_text cli.dispatch.delay_valid_monitor '--interfaz retrasar vale solo en los modos WiFi de monitor (no en «{tipo}»)' tipo "$tipo"; err "$_i18n_text"; }; exit 2; }
          local base_dry=
          case "${restantes[$i_if]}" in
            retrasar:*)
              base_dry=${restantes[$i_if]#retrasar:}
              [ -e "/sys/class/net/$base_dry/wireless" ] \
                || { { local _i18n_text=; t _i18n_text cli.dispatch.wifi_interface_sys '«{base_dry}» no es una interfaz WiFi en /sys/class/net' base_dry "$base_dry"; err "$_i18n_text"; }; exit 2; }
              ;;
            *)
              base_dry=$(mon_base_por_defecto) \
                || { { local _i18n_text=; t _i18n_text cli.dispatch.base_wifi_interface 'sin interfaz WiFi base para --interfaz retrasar (usa retrasar:<interfaz> o AUDITOR_MON_BASE)'; err "$_i18n_text"; }; exit 2; }
              ;;
          esac
          # misma guarda que el menú (mon_retrasar_marcar): no armar sobre una
          # base que ya está en monitor (no sería NUESTRA monitora que
          # restaurar)
          if [ "$(monitor_activo)" = "$base_dry" ]; then
            { local _i18n_text=; t _i18n_text cli.dispatch.already_monitor_mode '«{base_dry}» ya está en modo monitor: usa su nombre o desactívala antes de usar retrasar' base_dry "$base_dry"; err "$_i18n_text"; }
            exit 2
          fi
          local seco_dry=0 a_dry
          for a_dry in "${restantes[@]}"; do
            [ "$a_dry" = --dry-run ] && seco_dry=1
          done
          if [ "$seco_dry" -eq 1 ]; then
            restantes[$i_if]="$base_dry"
            { local _i18n_text=; t _i18n_text cli.dispatch.deferred_monitor_plan 'monitor diferido: el plan ensaya con {base_dry} en gestionada; sin --dry-run la prueba se lanzará en diferido (activar -> prueba -> desactivar + reconectar)' base_dry "$base_dry"; aviso "$_i18n_text"; }
          else
            restantes[$i_if]="@retrasar@$base_dry"
            lanzar_monitor_diferido "$tipo" "$base_dry" "${restantes[@]}"
            exit $?
          fi
          ;;
      esac
    fi
  done
  if [ "$tipo" = cert-crack ]; then
    # --modo se consume arriba: reinyectárselo al CLI (dictionary|brute-*)
    local -a re=()
    [ -n "$modo_val" ] && re=(--modo "$modo_val")
    cert_crack_cli "${re[@]}" "${restantes[@]}"
    exit $?
  fi
  if [ "$tipo" = osint ]; then
    bash "$SCRIPT_DIR/osint_url.sh" "${restantes[@]}"
    exit $?
  fi
  if [ "$tipo" = osint-campana ]; then
    python3 "$SCRIPT_DIR/osint_campana.py" "${restantes[@]}"
    exit $?
  fi
  if [ "$tipo" = dirtyfrag ]; then
    # --tiempo se consume arriba y no existe en dirtyfrag: mejor rechazarlo
    # que perder un --dry-run acompañado y ejecutar la acción real (root).
    [ -z "$tiempo" ] || { { local _i18n_text=; t _i18n_text cli.options.dirtyfrag_no_tiempo 'dirtyfrag no acepta --tiempo'; err "$_i18n_text"; }; exit 2; }
    python3 "$SCRIPT_DIR/extras_dirtyfrag.py" "${restantes[@]}"
    exit $?
  fi
  if [ "$tipo" = contramedidas ]; then
    # --tiempo tiene sentido solo como duración del honeypot: se traduce.
    local -a cm_extra=()
    [ -z "$tiempo" ] || cm_extra=(--duracion-seg "$tiempo")
    python3 "$SCRIPT_DIR/extras_contramedidas.py" "${cm_extra[@]}" "${restantes[@]}"
    exit $?
  fi
  if [ "$tipo" = dni-utils ]; then
    # --modo dni es el alias del TIPO (no un modo interno): solo se reinyecta
    # si es comprobar|aleatorio
    local -a re=()
    case "$modo_val" in
      comprobar|aleatorio) re=(--modo "$modo_val");;
    esac
    dni_utils_cli "${re[@]}" "${restantes[@]}"
    exit $?
  fi
  if [ "$tipo" = live-scan ]; then
    local seco=0
    for arg in "${restantes[@]}"; do
      [ "$arg" = --dry-run ] && seco=1
    done
    if ! command -v watch >/dev/null 2>&1 || ! command -v nmcli >/dev/null 2>&1; then
      { local _i18n_text=; t _i18n_text cli.dispatch.missing_watch_nmcli 'falta watch o nmcli: usa --tipo wifi-escanear (airodump, necesita monitor)'; err "$_i18n_text"; }
      exit 2
    fi
    if [ "$seco" -eq 1 ]; then
      { local _i18n_text=; t _i18n_text cli.live_scan.exit_hint 'Ctrl-C para salir'; printf 'Plan: %s (%s)\n' 'watch -n 5 --color -d '"'"'nmcli --colors yes -f IN-USE,NAME,SSID,BSSID,MODE,CHAN,FREQ,RATE,SIGNAL,BARS,SECURITY,DEVICE,ACTIVE device wifi list --rescan yes'"'"'' "$_i18n_text"; }
      exit 0
    fi
    if [ -n "$(monitor_activo)" ]; then
      { local _i18n_text=; t _i18n_text cli.dispatch.interface_monitor_mode 'hay una interfaz en modo monitor: nmcli no ve redes así; desactívala primero o usa wifi-escanear'; err "$_i18n_text"; }
      exit 3
    fi
    if [ ! -t 1 ]; then
      { local _i18n_text=; t _i18n_text cli.dispatch.interactive_terminal_watch 'sin terminal interactiva para watch: usa --tipo wifi-escanear'; err "$_i18n_text"; }
      exit 2
    fi
    exec watch -n 5 --color -d 'nmcli --colors yes -f IN-USE,NAME,SSID,BSSID,MODE,CHAN,FREQ,RATE,SIGNAL,BARS,SECURITY,DEVICE,ACTIVE device wifi list --rescan yes'
  fi
  case "$tipo" in
    captura-wifi|captura-wps|reaver-largo|mascara-larga|variantes|demo|test)
      # estos lanzadores no conocen --dry-run: se intercepta aquí
      local -a sin_dry=() target=()
      local seco=0
      for arg in "${restantes[@]}"; do
        if [ "$arg" = --dry-run ]; then seco=1; else sin_dry+=("$arg"); fi
      done
      case "$tipo" in
        captura-wifi) target=(bash "$SCRIPT_DIR/run_captura_wifi.sh");;
        captura-wps) target=(bash "$SCRIPT_DIR/run_captura_wifi_wps.sh");;
        reaver-largo) target=(bash "$SCRIPT_DIR/run_reaver_largo.sh");;
        mascara-larga) target=(bash "$SCRIPT_DIR/run_mascara_larga.sh");;
        variantes) target=(python3 "$SCRIPT_DIR/generar_variantes.py");;
        demo) target=(python3 "$SCRIPT_DIR/demo_controles.py");;
        test) target=(python3 -m unittest -v test_kit test_extras
                       test_extras_web test_wifi_capture test_wps_capture
                       test_wifi_monitor test_escaneo_wpsplinter
                       test_oui_lookup test_regresiones);;
      esac
      if [ "$seco" -eq 1 ]; then
        printf 'Plan: %s %s\n' "${target[*]}" "${sin_dry[*]}"
        exit 0
      fi
      [ "$tipo" != test ] || cd "$SCRIPT_DIR" || exit 2
      exec "${target[@]}" ${sin_dry[@]+"${sin_dry[@]}"};;
  esac
  if [ -n "$tiempo" ]; then
    case "$tipo" in
      wifi-pmkid|wifi-wps-scan|mitm-arp)
        [[ "$tiempo" =~ ^[0-9]+$ ]] || { { local _i18n_text=; t _i18n_text cli.options.must_integer '--tiempo debe ser un entero'; err "$_i18n_text"; }; exit 2; }
        restantes+=(--segundos "$tiempo");;
      zip-conocido)
        [[ "$tiempo" =~ ^[0-9]+$ ]] || { { local _i18n_text=; t _i18n_text cli.options.must_integer '--tiempo debe ser un entero'; err "$_i18n_text"; }; exit 2; }
        restantes+=(--max-seg "$tiempo");;
      *) { local _i18n_text=; t _i18n_text cli.dispatch.apply_mode '--tiempo no aplica al modo {tipo}' tipo "$tipo"; err "$_i18n_text"; }; exit 2;;
    esac
  fi
  case "$tipo" in
    eventos)
      # post-mortem: las últimas líneas del diario de eventos del kit
      local lineas=40 i
      for ((i=0; i<${#restantes[@]}-1; i++)); do
        [ "${restantes[i]}" = "--lineas" ] && lineas="${restantes[i+1]}"
      done
      [[ "$lineas" =~ ^[0-9]+$ ]] || lineas=40
      local f; f=$(eventos_log)
      if [ -s "$f" ]; then
        { local _i18n_text_a= _i18n_field_value= _i18n_field_detail=; printf -v _i18n_field_value %s "$f"; printf -v _i18n_field_detail %s "$lineas"; t _i18n_text_a cli.dispatch.event_log_last 'Diario de eventos ({value}, últimas {detail} líneas):' value "$_i18n_field_value" detail "$_i18n_field_detail"; printf '%s\n' "$_i18n_text_a"; }
        tail -n "$lineas" -- "$f"
      else
        { local _i18n_text=; t _i18n_text cli.dispatch.events_recorded_yet 'sin eventos registrados todavía ({f})' f "$f"; info "$_i18n_text"; }
      fi
      return 0;;
    web-login|web-sqli|web-basic) modulo=extras_web.py;;
    zip-conocido|pdf-permisos) modulo=extras_archivos.py;;
    wifi-multi) modulo=extras_multi.py;;
    wifi-super) modulo=extras_super.py;;
    wifi-wps-pin|wifi-pmkid|wifi-validas|wifi-deauth|wifi-wps-scan|wifi-monitor|wifi-reset|wifi-conectar|wifi-mac|wifi-escanear|wifi-wpsplinter|wifi-wep|wifi-wpa3|wifi-kr00k|wifi-evil-twin|wifi-evil-capture|wifi-enterprise|wifi-krack|wps-pins) modulo=extras_wifi.py;;
    ble-recon|sdr-check) modulo=extras_rf.py;;
    bt-audit|bt-scan|bt-probe|bt-gatt) modulo=extras_bluetooth.py;;
    php-audit|php-checklist|php-cve|php-static) modulo=extras_php.py;;
    node2shell) modulo=extras_node.py;;
    litellm-check) modulo=extras_litellm.py;;
    java-audit) modulo=extras_java.py;;
    sshole) modulo=extras_sshole.py;;
    web-owasp) modulo=extras_web.py;;
    wpsplinter-probar) exec python3 "$SCRIPT_DIR/wpsplinter_probe.py" "${restantes[@]}";;
    firmware-yara) exec python3 "$SCRIPT_DIR/extras_firmware.py" "${restantes[@]}";;
    mitm-arp) modulo=extras_mitm.py;;
    ssh-brute) modulo=extras_ssh.py;;
    ftp-brute) modulo=extras_ftp.py;;
    cred-scan) modulo=extras_credenciales.py;;
    wasm) modulo=extras_wasm.py;;
    *) return 1;;
  esac
  # en modo guiado, una captura con artefacto crackable se ofrece al motor
  # offline en el sitio: sin volver a navegar el menú
  case "$tipo" in
    wifi-pmkid|wifi-wpa3|wifi-evil-capture)
      if [ -n "${OP_GUIA:-}" ] && [[ " ${restantes[*]-} " != *" --dry-run "* ]]; then
        local bitacora arte rc
        bitacora=$(mktemp)
        python3 "$SCRIPT_DIR/$modulo" "$tipo" "${restantes[@]}" | tee "$bitacora"
        rc=${PIPESTATUS[0]}
        arte=$(grep -oE '^ARTEFACTO=.*' "$bitacora" | tail -1 | cut -s -d= -f2-)
        rm -f "$bitacora"
        if [ -n "$arte" ] && [ -f "$arte" ] \
            && { local _i18n_text=; t _i18n_text cli.dispatch.crack_now_offline '¿Crackear ahora con el motor offline (hashcat/john)?'; confirmar "$_i18n_text"; }; then
          bash "${BASH_SOURCE[0]}" --tipo wifi --yes "$arte"
        fi
        return "$rc"
      fi;;
  esac
  if [ "$tipo" = wasm ]; then
    exec python3 "$SCRIPT_DIR/$modulo" "${restantes[@]}"
  elif [ "$tipo" = ssh-brute ]; then
    exec python3 "$SCRIPT_DIR/$modulo" ssh-brute "${restantes[@]}"
  elif [ "$tipo" = ftp-brute ]; then
    exec python3 "$SCRIPT_DIR/$modulo" ftp-brute "${restantes[@]}"
  elif [ "$tipo" = cred-scan ]; then
    exec python3 "$SCRIPT_DIR/$modulo" cred-scan "${restantes[@]}"
  else
    exec python3 "$SCRIPT_DIR/$modulo" "$tipo" "${restantes[@]}"
  fi
}

# Pipeline de fichero/hash (niveles, conversión, motores, ejecución). La
# usan tanto la invocación directa por CLI (--tipo archivo ... ruta) como
# el menú guiado (vía ronda_guiada); en ambos casos un `exit N` aquí sólo
# termina la ronda actual cuando se llama dentro de un subshell.
ejecutar_archivo(){
  if [ ! -f "$RUTA" ]; then { local _i18n_text=; t _i18n_text bash.ejecutar_archivo.file_exist 'no existe el fichero: {ruta}' ruta "$RUTA"; err "$_i18n_text"; }; exit 2; fi
  RUTA=$(readlink -f "$RUTA")
  OBJ_ID=$(python3 -c 'import secrets; print(secrets.token_hex(8))')
  detectar_fmt
  if [ "$DRY" -eq 1 ]; then
    mostrar_plan_seco
    return 0
  fi
  case "$FMT" in
    office) TIPO=office;;
    wifi*) TIPO=wifi;;
    raw|pre) TIPO=hash;;
    externo) TIPO=externo;;
    *) TIPO=archivo;;
  esac
  if [ "$FMT" = externo ]; then
    if [ -z "$EXT_CMD" ] && [ "$SI" -eq 0 ] && [ -t 0 ]; then
      EXT_CMD=$({ local _i18n_text=; t _i18n_text bash.ejecutar_archivo.unrecognized_format_verifier 'Formato no reconocido. Verificador (CMD con %P)'; preguntar "$_i18n_text" ""; })
    fi
    if [ -z "$EXT_CMD" ]; then
      { local _i18n_text=; t _i18n_text bash.ejecutar_archivo.unrecognized_format 'formato no reconocido: {ruta}' ruta "$RUTA"; err "$_i18n_text"; }
      { local _i18n_text=; t _i18n_text bash.ejecutar_archivo.defines_checker_tool 'define un verificador: --externo-cmd '"'"'herramienta %F %P'"'"''; err "$_i18n_text"; }
      exit 2
    fi
  fi
  if ! { local _i18n_text=; t _i18n_text bash.ejecutar_archivo.prepare_execute_audit '¿Preparar y ejecutar la auditoría?'; confirmar "$_i18n_text"; }; then
    { local _i18n_text=; t _i18n_text bash.ejecutar_archivo.canceled cancelado; info "$_i18n_text"; }
    exit 0
  fi

  umask 077
  mkdir -p "$DIR_BASE"
  DIR=$(mktemp -d "$DIR_BASE/$(date +%Y%m%d_%H%M%S)_objetivo_${OBJ_ID}.XXXXXX") || exit 2
  trap 'limpiar_sensibles; ui_buf_cleanup' EXIT
  POT="$DIR/hashcat.pot"
  JPOT="$DIR/john.pot"
  PASSFILE="$DIR/password.txt"
  touch "$POT" "$JPOT"
  { local _i18n_text=; t _i18n_text bash.ejecutar_archivo.target_id_type 'objetivo ID: {obj_id} · tipo: {fmt} · trabajo: {dir}' obj_id "$OBJ_ID" fmt "$FMT" dir "$DIR"; info "$_i18n_text"; }

  if ! convertir; then
    exit 1
  fi
  if ! elegir_motor; then
    exit 1
  fi
  if [ "$MOTOR" = externo ]; then preparar_externo || exit 2; fi
  if [ "$AMPLIAR" -eq 1 ] && [ "$MOTOR" != externo ] && [ "$NIVEL_DE" -le 2 ] && [ "$NIVEL_HA" -ge 2 ]; then
    preparar_variantes || exit 1
  fi
  detectar_formato_john

  if [ "$MOTOR" = hashcat ]; then calibrar_hashcat "$MODO"; fi
  if [ "$MOTOR" = john ]; then calibrar_john; fi
  if [ "$MOTOR" = externo ]; then calibrar_externo; fi

  planificar

  if [ "$MAXMIN" -gt 0 ]; then
    local j nom mot cand idx=0
    for j in "${JOBS[@]}"; do
      IFS='|' read -r nom mot cand <<<"$j"
      if [ "$(tiempo_trabajo "$cand" "$mot")" -gt $((MAXMIN*60)) ]; then
        { local _i18n_text=; t _i18n_text bash.ejecutar_archivo.omitted 'omitido por --max-min: {nom}' nom "$nom"; info "$_i18n_text"; }
        JOB_SKIP[$idx]=1
      elif [ "$cand" -eq 0 ]; then
        { local _i18n_text=; t _i18n_text bash.ejecutar_archivo.cannot_estimate_stays '--max-min no puede estimar {nom}; permanece en el plan' nom "$nom"; aviso "$_i18n_text"; }
      fi
      idx=$((idx+1))
    done
  fi

  if [ -n "$DESDE_TRABAJO" ]; then
    local j nom mot cand idx=0 omitidos=0
    for j in "${JOBS[@]}"; do
      IFS='|' read -r nom mot cand <<<"$j"
      [ "$nom" = "$DESDE_TRABAJO" ] && break
      JOB_SKIP[$idx]=1
      idx=$((idx+1))
      omitidos=$((omitidos+1))
    done
    if [ "$idx" -eq "${#JOBS[@]}" ]; then
      { local _i18n_text=; t _i18n_text bash.ejecutar_archivo.job_plan_called '--desde-trabajo: ningún trabajo del plan se llama {desde_trabajo}' desde_trabajo "$DESDE_TRABAJO"; err "$_i18n_text"; }
      exit 2
    fi
    { local _i18n_text=; t _i18n_text bash.ejecutar_archivo.resuming_jobs_already 'reanudando desde {desde_trabajo} ({omitidos} trabajos ya omitidos)' desde_trabajo "$DESDE_TRABAJO" omitidos "$omitidos"; info "$_i18n_text"; }
  fi

  mostrar_plan
  local activos=0 idx
  for idx in "${!JOBS[@]}"; do
    [ "${JOB_SKIP[$idx]:-0}" -eq 0 ] && activos=$((activos+1))
  done
  if [ "$activos" -eq 0 ]; then
    { local _i18n_text=; t _i18n_text bash.ejecutar_archivo.jobs_execute 'no hay trabajos que ejecutar'; err "$_i18n_text"; }
    exit 1
  fi
  if ejecutar && [ -s "$PASSFILE" ]; then
    resumen_final
    exit $?
  fi
  if [ "$INT" -eq 1 ] && [ -n "$FASE_INTERRUMPIDA" ]; then
    # el equivalente reconstruye el plan: mismos niveles, motor y wordlists
    local -a c=("$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")" --tipo "$TIPO_ARG"
                --motor "$MOTOR" --nivel "$NIVEL_DE-$NIVEL_HA")
    [ "$MAXMIN" -gt 0 ] && c+=(--max-min "$MAXMIN")
    local w
    for w in "${WL_CUSTOM[@]}"; do c+=(--wl "$w"); done
    c+=(--desde-trabajo "$FASE_INTERRUMPIDA" "$RUTA")
    { local _i18n_text_a=; t _i18n_text_a bash.ejecutar_archivo.continue_search 'Continúa la búsqueda con:'; printf '\n[i] %s' "$_i18n_text_a"; }
    local a
    for a in "${c[@]}"; do
      case "$a" in
        *[!A-Za-z0-9._/:=@%+-]*) printf ' %q' "$a";;
        *) printf ' %s' "$a";;
      esac
    done
    printf '\n'
  fi
  resumen_final
  exit $?
}

# Una ronda completa del menú guiado, para la opción ya elegida en OP_GUIA.
# Se invoca siempre dentro de un subshell: cualquier `exit` de aquí abajo
# (incluido el de ejecutar_archivo o el de despachar_extra/guia_extra) sólo
# termina esa ronda, nunca el proceso principal ni el menú.
ronda_guiada(){
  guia
  [ -n "$RUTA" ] || return 0
  parsear_nivel
  local -a equivalente=(--tipo "$TIPO_ARG" --nivel "$NIVEL" --motor "$MOTOR_ARG")
  [ "$DRY" -eq 1 ] && equivalente+=(--dry-run)
  [ "$SI" -eq 1 ] && equivalente+=(--yes)
  [ -n "$EXT_CMD" ] && equivalente+=(--externo-cmd "$EXT_CMD")
  equivalente+=("$RUTA")
  mostrar_equivalente "$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")" "${equivalente[@]}"
  ejecutar_archivo
}

main(){
  local modo_extra= i
  local -a entrada=("$@")
  for ((i=0; i+1<${#entrada[@]}; i++)); do
    case "${entrada[$i]}" in
      --tipo) modo_extra=${entrada[$((i+1))]};;
      # --modo sólo reemplaza el modo si el nombre ES un modo extra conocido
      # (así `--tipo cert-crack --modo dictionary` no se pisa a sí mismo)
      --modo) [[ "${entrada[$((i+1))]}" =~ ^[0-9]+$ ]] || {
                es_modo_extra "${entrada[$((i+1))]}" && modo_extra=${entrada[$((i+1))]}; };;
    esac
  done
  # --ui <consola|whiptail|dialog|zenity|kdialog>: se retira de los argumentos
  # (los módulos no lo conocen) y se queda sólo en UI; AUDITOR_UI hace lo
  # mismo para los clones sin pasar argumentos
  local ui_cli=0 idioma_cli=0
  for ((i=0; i+1<${#entrada[@]}; i++)); do
    [ "${entrada[$i]}" = --ui ] && { UI=${entrada[$((i+1))]}; ui_cli=1; }
    [ "${entrada[$i]}" = --idioma ] && { IDIOMA_CLI=${entrada[$((i+1))]}; idioma_cli=1; }
  done
  # --idioma preguntar: fuerza el selector aunque exista entorno/preferencia
  if [ "${IDIOMA_CLI:-}" = preguntar ]; then IDIOMA_FORZAR=1; IDIOMA_CLI=; fi
  if [ "$ui_cli" -eq 1 ] || [ "$idioma_cli" -eq 1 ]; then
    local -a filtrado=()
    for ((i=0; i<${#entrada[@]}; i++)); do
      case "${entrada[$i]}" in
        --ui|--idioma) i=$((i+1)); continue;;
      esac
      filtrado+=("${entrada[$i]}")
    done
    set -- "${filtrado[@]}"
  fi
  case "$UI" in
    consola|whiptail|dialog|zenity|kdialog) ;;
    *) { local _i18n_text=; t _i18n_text ui.backend.unknown_ui_valid 'UI desconocida: {ui} (válida: consola|whiptail|dialog|zenity|kdialog)' ui "$UI"; err "$_i18n_text"; }; exit 2;;
  esac
  # el idioma se resuelve ANTES de cualquier mensaje, ayuda o despacho a
  # módulos (AUDITOR_IDIOMA exportado es el canal hacia los extras_*.py)
  resolver_idioma
  if [ "$IDIOMA_FORZAR" -eq 1 ]; then
    if [ "$UI" != consola ] || [ -t 0 ]; then
      seleccionar_idioma
    else
      { local _i18n_text=; t _i18n_text bash.main.ask_need_terminal '--idioma preguntar necesita terminal o interfaz gráfica'; err "$_i18n_text"; }; exit 2
    fi
  fi
  if es_modo_extra "$modo_extra"; then
    despachar_extra "$@"
    exit $?
  fi
  parsear "$@"
  if [ -z "$RUTA" ]; then
    if [ "$SI" -eq 1 ]; then uso; exit 2; fi
    # Menú guiado: vuelve a mostrarse tras cada ronda. Sólo "0) Salir" en
    # seleccionar_objetivo termina el proceso (exit 0); todo lo demás ocurre
    # en un subshell para que ningún `exit` de la ronda cierre el menú.
    ui_init
    cargar_objetivo
    refrescar_monitor
    seleccionar_objetivo
  fi
  ejecutar_archivo
}

main "$@"
