# kit-auditoria-claves
[Español](README_es.md) · [English](README.md)

Apache-2.0 license (see `LICENSE` and `NOTICE`) · `auditor_generico.sh --version` ·
change history in [CHANGELOG.md](CHANGELOG.md)
## Sibling projects (other operating systems)

| Project | OS | Scope |
|---|---|---|
| generic-auditor (this repo) | Linux | full audit suite |
| [generic-auditor-win](https://github.com/nachobh/generic-auditor-win) | Windows 10+ (x86 and x64) | defensive v1: file info, checksums, own-Wi-Fi status |
| [generic-auditor-mac](https://github.com/nachobh/generic-auditor-mac) | macOS | defensive v1: same core, POSIX adapter |

Media forge family: [forge-media](https://github.com/nachobh/forge-media) (Linux) ·
[forge-media-win](https://github.com/nachobh/forge-media-win) ·
[forge-media-mac](https://github.com/nachobh/forge-media-mac)

A common foundation for password audits: one guided script (`auditor_generico.sh`)
that progresses from simple to complex methods, with wordlists, attack rules and,
optionally, RainbowCrack built from the included source.

> **Authorized use.** This material is for auditing systems and files you own or
> have explicit written authorization to test. By default, recovered candidates
> are hidden and potfiles and logs are deleted when the run finishes. On entry,
> the guided menu asks whether to **show** and/or **save** a recovered password
> (CLI: `--mostrar-secretos` / `--guardar-secretos`, independently).

To present the project without anyone else's credentials or any downloads, run
`python3 demo_controles.py`. It uses eight fictional strings defined in its source;
it does not read private files or access the network. It compares unsalted SHA-256,
SHA-256 with a unique salt, and PBKDF2-HMAC-SHA256 with 100,000 iterations. If
`argon2-cffi` is installed, it also benchmarks Argon2id with 19 MiB and two iterations.
It includes a small precomputed table and a local simulator of attempt limits and
a second factor. Its timings illustrate this machine only.
For a small audit of several patterns, see
[the eight fictional cases](examples/README.md).

## Structure
```text
kit-auditoria-claves/
├── auditor_generico.sh          main script (guided menu or CLI)
├── LICENSE                      Apache-2.0
├── NOTICE                       attributions (Apache 4d) and third parties
├── CHANGELOG.md                 change log (Keep a Changelog)
├── demo_controles.py            small demo with fictitious data
├── generar_variantes.py         bounded variants of authorized seeds
├── run_captura_wifi.sh          targeted, configurable WiFi capture
├── run_captura_wifi_wps.sh      WPS observation and brief evidence capture
├── run_reaver_largo.sh          prolonged WPS PIN attack with retries
├── run_mascara_larga.sh         resumable long masks (10-12) with hashcat
├── osint_url.sh                 URL infrastructure analysis (phishing)
├── osint_campana.py             phishing-campaign correlation from .eml (OSINT)
├── extras_dirtyfrag.py          Dirty Frag LPE detection/mitigation (CVE-2026-43284/43500)
├── extras_contramedidas.py      countermeasures: zipbomb, HTTP honeypot, DraugrTector, victim count
├── third_party/broadcom-wps/    WPSplinter fingerprinter (Quentin Kaiser, MIT)
├── extras_wifi.py               bounded WPS PIN, PMKID, deauth injection and WPS scan
├── extras_multi.py              multi-attack: capture + deauth from another interface or over SSH
├── extras_mitm.py               bounded ARP poisoning with bettercap (own network)
├── extras_archivos.py           ZipCrypto and PDF permissions
├── extras_web.py                bounded WordPress login, HTTP Basic and boolean SQLi
├── extras_ssh.py                bounded SSH attempts with sshpass
├── extras_ftp.py                bounded FTP attempts with ftplib
├── extras_credenciales.py       search for secrets exposed in files
├── extras_wasm.py               static inventory of WASM modules
├── wifi_capture_utils.py        AP selection and WPA 22000 filtering
├── wps_capture_utils.py         extracts only the chosen AP's WPS state
├── test_wifi_capture.py         tests with fictitious networks and hashes
├── test_wps_capture.py          WPS observation tests
├── test_extras.py               extra-mode tests without a radio
├── test_wifi_multi.py           multi-attack tests with capture/converter stubs
├── test_extras_web.py           local web lab tests
├── test_regresiones.py          guards the fixes of past regressions
├── test_kit.py                  tests without real credentials
├── PRESENTACION.md              brief script for the team
├── README.md                    this file (English; see README_es.md for Spanish)
├── .gitignore                   downloaded wordlists and results are not versioned
├── wordlists/
│   ├── manifest.tsv             name, lines, sha256, SecLists origin
│   ├── descargar_wordlists.sh   fetches the lists and verifies sha256
│   └── (your own lists: .gitignore keeps them out of the repo)
├── examples/                  eight MD5 hashes and generable fictitious seeds
└── rainbowcrack/
    ├── build.sh                 compiles the source into rainbowcrack/bin/
    ├── src/                     patched RainbowCrack 1.2 (current g++ and openssl)
    ├── disclaimer.txt           terms of the original author (Zhu Shuanglei)
    └── readme_src.txt           original build instructions
```

## Requirements
```bash
sudo apt-get update
sudo apt-get install -y p7zip-full python3 curl tar john hashcat \
  python3-olefile libcompress-raw-lzma-perl poppler-utils \
  hcxtools aircrack-ng iw reaver sshpass build-essential libssl-dev \
  yara squashfs-tools
```

- **Cracking engine:** `hashcat` (GPU) and/or `john`. The script prefers hashcat and
  falls back to john automatically. Check that john is the *jumbo* variant with
  `command -v zip2john`; otherwise install jumbo from <https://www.openwall.com/john/>.
- **AMD/ROCm GPU:** apt's `hashcat` sees only the CPU OpenCL backend (pocl). The GPU
  requires the HIP 7.1.2 binary from <https://hashcat.net/hashcat/> (`.7z` → rename
  `hashcat.bin` to `hashcat`) and `LD_LIBRARY_PATH=/opt/rocm/lib`, which the script
  exports automatically. GPU binary lookup order:
  `AUDITOR_HASHCAT` → `~/.local/share/hashcat-7.1.2/hashcat` → scratch → apt.
  One-time installation:

```bash
  mkdir -p ~/.local/share && cd /tmp
  curl -LO https://hashcat.net/files/hashcat-7.1.2.7z
  7z x -y hashcat-7.1.2.7z && cp hashcat-7.1.2/hashcat.bin hashcat-7.1.2/hashcat
  chmod +x hashcat-7.1.2/hashcat && mv hashcat-7.1.2 ~/.local/share/
  LD_LIBRARY_PATH=/opt/rocm/lib ~/.local/share/hashcat-7.1.2/hashcat -I | grep -i hip
  ```

  With the GPU active, `hashcat -b -m 0` reports `Device #01: AMD Radeon 8060S…`
  at about 9000 MH/s, versus about 2000 MH/s on the CPU. The script uses `-w 4`
  (high workload) for attacks and calibration. Measuring with the same `-w 4`
  as the jobs makes GPU selection automatic: the fastest engine wins calibration.
- **`p7zip-full`** verifies candidates against rar/zip/7z files.
- **Office:** `python3-olefile` for `office2john.py`.
- **PDF 7z/LZMA:** `libcompress-raw-lzma-perl` for `7z2john.pl`.
- **WiFi:** `hcxtools` converts `.cap/.pcap` to hashcat's `22000` format. Without it,
  the script warns and uses john, which is slower.
- **WiFi capture:** `aircrack-ng`, `iw`, `hcxtools` and a monitor-mode-capable adapter.
  Capture requires `sudo`; `--dry-run` needs only Bash.
- **Other attacks:** `wifi-evil-twin` requires `hostapd` and `dnsmasq`
  (`sudo apt-get install -y hostapd dnsmasq`) and uses the managed interface,
  interrupting WiFi during the test. `ble-recon` needs `bluez` and an adapter not
  blocked by rfkill; `sdr-check` recommends `rtl-sdr` only when it detects a dongle.
  `wifi-enterprise` documents eaphammer installation without automating it.
  WPSplinter needs scapy installed **for root**:
  `sudo python3 -m pip install --break-system-packages scapy` (root cannot see a
  normal user's `--user` installation). The probe (`wpsplinter-probar`) uses the
  same dependency. Firmware triage (`firmware-yara`) needs `yara`
  (`sudo apt-get install -y yara`) and `squashfs-tools` for squashfs images.
- **WPS observation:** `reaver` provides `wash`, which reads WPS advertisements
  without testing PINs. The WPS script also needs `aircrack-ng`, `iw` and monitor
  mode. If `wash` is installed in `~/.local/bin/wash`, the script also finds it
  under `sudo`, even if that directory is absent from root's `PATH`.
- **ZipCrypto:** optional `bkcrack`;
  [source and installation](https://github.com/kimci86/bkcrack).
- **PDF permissions:** optional `qpdf` (`sudo apt-get install qpdf`).
- **Targeted PMKID:** `hcxdumptool` and `hcxpcapngtool`; a dedicated WiFi interface
  is required because `hcxdumptool` changes its mode, MAC and channel during capture.
- **Web and WASM:** standard Python only, with no additional packages required.
- **Rainbow (level 5):** available only if you build `rainbowcrack/build.sh`.

## Getting started
```bash
git clone <la-url-del-repo> kit-auditoria-claves
cd kit-auditoria-claves

wordlists/descargar_wordlists.sh          # 17 lists, with sha256
rainbowcrack/build.sh                     # optional: level 5 tables
```

The demo requires no downloads: `python3 demo_controles.py`.
Downloading lists and building RainbowCrack are optional.
`descargar_wordlists.sh` downloads only missing files; `--comprobar` revalidates
sha256, `--fuerza` downloads again, and `wordlists/descargar_wordlists.sh rockyou.txt`
downloads one specific list. Downloads are in `.gitignore`: each teammate runs the
command in their own copy. An unknown name aborts the entire selection before any
download. The downloader rejects symlinks or directories as destination files and
returns an error if it cannot save a verified list.

## Usage
Guided mode (target type, path and levels):

```bash
./auditor_generico.sh
```

### Dialog menus (whiptail/dialog/zenity/kdialog)
For machines without a physical keyboard (R36S with joystick, Armbian tablets), or
for showing an audit live to a client, the same script can display every question
as a native dialog as well as in the terminal:

```bash
./auditor_whiptail.sh    # newt dialogs in the terminal (no X required)
./auditor_dialog.sh      # ncurses dialogs in the terminal (no X required)
./auditor_zenity.sh      # GTK dialogs (requires DISPLAY)
./auditor_kdialog.sh     # Qt/KDE dialogs (requires DISPLAY)
# equivalent without a wrapper: ./auditor_generico.sh --ui whiptail
```

Option blocks become **lists navigable with arrows/joystick** (the `onboard`
on-screen keyboard can also enter text). Cancelling a menu means `0) Back`;
cancelling a text box leaves the default value. The wrappers run the same
`auditor_generico.sh` with `AUDITOR_UI=<ui>`: they share menus, remembered targets,
deferred monitor mode and every operation. R36S has desktop shortcuts;
whiptail/dialog work without X inside a terminal, while zenity/kdialog need an
installed graphical session (`apt install zenity` / `kde-cli-tools`).

The parent menu groups all options into **1) File audit**, **2) WiFi audit**,
**3) Web audit** and **4) Others**. Each submenu returns with `0`; in the parent
menu, `0` ends the session. Files includes Office, hashes, ZipCrypto, PDF
permissions, masks, and certificates and encrypted keys. Others includes SSH,
credentials, WASM, MITM and utilities (demo, variants and tests).

Within **WiFi audit**, the sections are **Network adapter** (list interfaces,
enable/disable monitor mode, reset, MAC and **connect to a WiFi network**, saving
a reconnection `.sh` script), **Target scanning**, **WPA attack** (analyze a capture,
targeted capture, PMKID, deauthentication), **WPS attack** (passive scan, evidence,
bounded PIN test with Pixie Dust support, extended PIN test, WPSplinter fingerprint,
bounded probe and firmware YARA triage), and **Other attacks** (WEP, WPA3-SAE,
evil twin with association counts, 802.1X detection, client KRACK/FragAttacks check,
default manufacturer PINs, BLE discovery and SDR check). Since v1.5.0, the
**handshake-capturing evil twin** (`wifi-evil-capture`) clones the target ESSID
*and BSSID* with a dummy WPA2-PSK, deauthenticates its clients and collects their
retry handshakes through a monitor VIF on the same phy while the clone transmits.

**Capture → crack immediately:** when a menu capture produces a crackable artifact
(PMKID, WPA3/SAE or evil-twin handshakes), the auditor offers to crack it immediately
with the offline engine. You no longer need to navigate back to “Analyze capture”.
The CLI workflow remains `--tipo wifi <archivo>`, with your chosen level.

**Other attacks** covers wireless-spectrum families encountered beyond domestic
WPA2/WPS. Each is bounded and explicit about its scope: `wifi-enterprise` and
`wifi-krack` **detect and guide**. The actual active attack (eaphammer,
client-attack) targets clients or starts by setting up your own AP and is outside
the kit's scope. `wifi-evil-twin` does run: it creates an open SSID clone with
hostapd+dnsmasq for N seconds and counts devices that associate unprompted, a metric
that predicts KARMA evil-twin exposure. `ble-recon` discovers visible Bluetooth
devices; `sdr-check` checks for RTL-SDR hardware before claiming anything. The
Bluetooth family is completed by `bt-audit` (local CVE-table check with no radio:
unpatched AVRCP/OBEX/PBAP, KNOB/BLUFFS via `SecureConnections`,
BleedingTooth/BlueBorne by version), `bt-scan` (BR/EDR+LE list with address
types) and `bt-probe`/`bt-gatt` (active probes at one target: SDP services,
LMP/Secure Connections and what GATT leaks without pairing). Every Bluetooth
mode accepts `--hci hciN` to pick the adapter (default: the system default) and
`bt-audit` audits every detected controller, not just the default one.
`bt-probe` tells flaky old BR/EDR devices from absent ones: it retries short
pages after the inquiry sweep, so rc 3 means *visible but not connectable*
(old or flaky hardware) while rc 1 means *not there*. Each
operation returns to its previous submenu, not the main menu.

**Remembered target.** `Target scanning → Scan and select` scans the environment,
numbers networks by signal strength and selects a target (ESSID, BSSID, channel)
remembered for the entire session and through
`~/.local/state/kit-auditoria-claves/objetivo.env`. Any BSSID/SSID/channel prompt
accepts it with Enter. Typing `escanear` at any BSSID/SSID prompt starts a scan
there and returns to the same point. **Monitor mode no longer disables itself**
after scans or targeted captures (`--mantener-monitor`); only
`Network adapter → Disable monitor mode` removes it and reconnects WiFi.

**Exception: deferred monitor mode.** At any monitor-interface prompt, enter
`retrasar`, or `retrasar:<interfaz>` to force an adapter (dialog UI list option
**3) retrasar**). Answering does not touch hardware. If you select **prueba**, the
kit starts a detached cycle that enables monitor mode, runs only that test,
disables it and reconnects WiFi when done, even if the test kills its own SSH
session. The cycle survives the disconnected session and logs to
`~/auditoria_logs/monitor_diferido/`; `AUDITOR_MON_DIFERIDO_MAXS` is the hard limit
in seconds, default 24 h. **plan** changes nothing: the dry run uses the managed
base interface. CLI: `--interfaz retrasar`.
Before launch, the kit **prevalidates** what the module will need. If the target
is missing, the menu offers `1) Enter BSSID (or «escanear») 2) Enter channel
0) Go back`: fill it in and continue, or return without touching monitor mode.
Noninteractive CLI cancels with an error without changing hardware, rather than
disconnecting the network only to fail afterward.

**Scanning can also be deferred.** `Scan and select target` asks
`1) now / 2) deferred / 0) cancel` as a selectable UI list. If an earlier saved
scan exists, it also offers `3) use the last saved list (date, N APs, no new scan)`.
Option `3` selects from it without touching hardware, even if the log is old and
from any flow where you enter `escanear`; you need not go to Scanning → 4.
Option `2` runs airodump in the deferred cycle: monitor mode only during the scan,
about 20 s, and networking restored afterward.

**The list is saved as soon as each new AP is seen (about 1 s maximum loss), at
least every 10 s, and on interruption**. Ctrl+C or SSH loss triggers a `SIGHUP`
flush; the on-disk file exists from second 0 and survives a hard reboot such as
an Orange Pi Zero entering monitor mode. The snapshot is
`~/auditoria_logs/monitor_diferido/wifi-escanear_parcial_*.log`. On reconnection,
that complete or partial list appears as option 3, preserving the scan. The menu
also offers the saved cycle log list when it is under 10 minutes old, letting you
select without rescanning.

The cycle remains the monitor's sole owner. If your session uses the scanned
interface, the menu **exits automatically** just after launch, because the session
will disconnect within seconds anyway. The dead-session trap does not interfere
with the cycle, even if the session survives. Starting a deferred scan **inside
an attack**, by entering `escanear` at the SSID prompt, condemns the session too:
the attack cancels with guidance (“reconnect → Scanning → 4) select again → repeat
the attack”), rather than asking more questions in a dead terminal. If the missing
piece is the target (an ambiguous SSID without BSSID/channel), the target block
also offers `3) Choose from the last saved list`, so you can scan and attack
without disconnecting again.

Every classic or deferred scan list is retained. Scanning menu
**`4) Select a target from the last scan`** reuses it at any time, without an age
limit or touching hardware, useful after a deferred cycle without a selected
target. If the menu session dies (SSH loss or terminal closed) while its monitor
is active, the script disables it and requests reconnection before exiting, so
you do not have an unreachable machine to reboot by hand.

Additional modes ask for parameters and default to **plan**, which sends no
attempts or captures. Choose **prueba** to run with the stated limits. File and
web examples are initial values; replace them only with authorized targets.

Command-line usage:

```bash
./auditor_generico.sh documento.zip                        # autodetect
./auditor_generico.sh --nivel 1-5 --max-min 120 respaldo.7z
./auditor_generico.sh --tipo office --nivel 1-3 informe.xlsx
./auditor_generico.sh --tipo hash --modo 0 --nivel 5 hash_md5_ficticio.txt
./auditor_generico.sh --tipo wifi captura.cap
./auditor_generico.sh --motor john --dry-run objetivo.rar   # plan only
./auditor_generico.sh --tipo externo --externo-cmd './verificador.sh %F %P' fichero.xdf
```

**Types (`--tipo`):** `archivo` (rar/zip/7z/pdf/keepass, autodetected), `office`,
`wifi`, `hash`, `externo` (unrecognized format) and `auto` (default).

**Short modes (`--modo`):** `--tipo` aliases for attack modes: `wps`, `wps-scan`,
`pmkid`, `deauth`, `wpsplinter`, `probe`, `firmware`, `escanear`, `ssh`, `cred`, and
all full mode names. A numeric `--modo` is still the hashcat mode (`--modo 0` = MD5).
`--tiempo N` is mode-dependent: seconds for `pmkid` and `wps-scan`, bkcrack seconds
for `zip-conocido`, and minutes (equivalent to `--max-min`) for offline targets.

```bash
./auditor_generico.sh --modo pmkid --interfaz wlan0 \
  --bssid 02:11:22:33:44:55 --canal 6 --tiempo 600
./auditor_generico.sh --modo ssh --host 192.168.1.50 --usuario ana --limite-intentos 200
```

At the end of the guided workflow, immediately before running the test, the
**equivalent command with flags** is printed so you can repeat it without menus.

The guided menu does not end the script after an audit, cancellation or failure:
it displays `=== Guided audit ===` again. It exits only when you choose
**“0) Exit”** in the main menu.

**Levels (`--nivel` 1..5 or a range, default `1-3`):**

| Level | What it does |
|-------|--------------|
| 1 | immediate attempts: `stupid-ones`, `unkown-azul` and `custom.txt` if present |
| 2 | common lists with rules: `days`, `months`, `Most-Popular`, `JWT` (+best66) |
| 3 | large lists with rules: Merriam-Webster SCRABBLE, SCRABBLE-large, darkc0de |
| 4 | massive lists and combinations: Pwdb 10M, rockyou (plain and best66), azul×days, custom list+6-digit hybrid if a custom list exists |
| 5 | masks (`?d?d?d?d?d?d?d?d`, …) and rainbow tables (unsalted MD5/SHA1) |

`--ampliar` adds bounded **offline** methods: 4-digit PINs at level 1; 6-digit
PINs, case changes, year plus symbol, 2-digit prefixes/suffixes and two joined
seeds at level 2. It uses `--wl` or `wordlists/custom.txt` for variants, reads at
most 24 seeds of 3–40 characters, and generates fewer than 6,000 candidates per
batch. Six-digit PINs mean up to a million attempts: review the plan and use
`--max-min` for slow formats. These methods are not added to the external verifier.
Text variants are private temporary lists, deleted afterward unless
`--guardar-secretos` is set.

Jobs run **sequentially**. For a candidate, the auditor distinguishes independent
verification (`ok`), rejection (`rechazado`), and an engine match without
independent verification (`motor`). Hex MD5, SHA-1 and SHA-256 are recomputed to
check the candidate. Office, other hashes and WiFi are not claimed independently
verified: `7z t` can test an ordinary Office document without verifying a password.

Other options: `--dry-run` (indicative plan without engines or new files),
`--ampliar`, `--yes` (no prompts), `--guardar-secretos` (retain sensitive output),
`--mostrar-secretos` (print the recovered password without retaining it),
`--max-min N` (skip jobs estimated above N minutes), `--sin-calibrar` (unmeasured
estimates), `--wl lista1,lista2` (replace levels 1–2; `@todos` selects every list
in `wordlists/`), `--formato NOMBRE` (john format when uncertain),
`--rainbow-dir DIR`, and `--desde-trabajo NOMBRE` (v1.27.0: skip offline jobs before
the named point printed on Ctrl-C, and start with that job).

On Ctrl-C during an offline batch, the auditor stops launching jobs and prints
the exact continuation command, for example
`… --motor X --nivel Y --desde-trabajo n3_darkc0de_best66 objetivo.rar`.

Engine and resource limits: `--motor auto|hashcat|john` forces the engine
(default `auto`; alias `--tool`). In the guided menu, with no explicit `--motor`
and both engines installed, it asks “1) GPU (hashcat) 2) CPU (john) 3) auto”
(v1.27.0). For WiFi 22000/16800 it does not offer john, which cannot read those
hashes. `--cpu N` confines engines and calibration with `taskset` to N available
cores in the process affinity (default `auto`, unlimited), useful while the machine
is doing other work. `--carga 1-4` sets hashcat's `-w` workload (default 4; reduce
to 1–2 if the desktop becomes unresponsive). John has no equivalent of `-w`;
limit it with `--cpu`.

Integrated launchers: `--modo` also starts kit scripts with their own arguments:
`captura`/`captura-wifi` (`run_captura_wifi.sh`), `captura-wps`, `reaver-largo`,
`mascara-larga`, `variantes` (`generar_variantes.py`), `demo` (`demo_controles.py`)
and `test` (the unittest modules). With `--dry-run`, they display the command
without executing it. Captures and extended WPS are under WiFi; masks under Files;
utilities under Others. Variants asks for a seed and output directory. The test
launcher works from any directory.

`run_mascara_larga.sh` is included in the kit. It separates sessions by hash path
and content, mode, charset, workload and working directory. Logs and potfiles are
private, outside the repository. Repeat the same parameters to resume. Older
states named like `m22000_l10` are not reused automatically: retain them if you
need to recover earlier work.

`--help` prints the full help. A hex hash without metadata is ambiguous: always
specify hashcat's `--modo` instead of assuming MD5 from its length.

### Targeted WiFi capture
`run_captura_wifi.sh` prepares a capture of your own or an explicitly authorized
WiFi network. `/home/ignacia/run_captura_wifi.sh` remains a compatibility launcher
on this machine; use the kit's script when sharing the project. No real SSID,
BSSID, password or interface is embedded in the repository.

```bash
# Check the plan without root, hardware or output files.
./run_captura_wifi.sh --interfaz wlan0 --ssid 'Red de laboratorio' --dry-run

# Network selected by SSID: passive scan, exact match and 2-minute capture.
sudo ./run_captura_wifi.sh --interfaz wlan0 --ssid 'Red de laboratorio' \
  --escaneo-seg 20 --minutos 2

# Known AP and channel: skip scanning. Accepts an interface already in monitor mode.
sudo ./run_captura_wifi.sh --interfaz wlan0mon \
  --bssid 02:11:22:33:44:55 --canal 6 --minutos 2

# Same SSID on 2.4 and 5 GHz: the channel determines which AP to capture.
sudo ./run_captura_wifi.sh --interfaz wlan0 --ssid 'Red de laboratorio' \
  --canal 36 --escaneo-seg 45 --minutos 3

# Keep only the original capture, without converting it to 22000 yet.
sudo ./run_captura_wifi.sh --interfaz wlan0 --ssid 'Red de laboratorio' \
  --canal 6 --minutos 2 --solo-captura
```

The scan matches the SSID exactly. If several APs advertise the same name (for
example on 2.4 and 5 GHz), select one with `--canal` or `--bssid`; a single interface
cannot capture both channels at once. `--banda bg` limits scanning to 2.4 GHz,
`--banda a` to 5 GHz, and default `--banda abg` searches both. With `--canal`, it
listens only on that channel and ignores `--banda`. A known BSSID and channel skip
scanning. `--salida DIR` is also supported; `--help` lists every option. If you
specify only a BSSID, also add `--canal`.

Capture is passive by default and may finish without useful PMKID or handshake
material. `--deauth 1` through `--deauth 3` explicitly enable deauthentication and
require an operator-supplied `--bssid`. They may disconnect clients; use them only
when this test is authorized.

Output is private in `~/capturas_wifi/<fecha>_wifi.<id>/`, or `AUDITOR_CAPTURAS_DIR`.
If WPA material exists for the selected AP, the files are `captura-01.cap` and
`objetivo.22000`; the script prints the command for analyzing the latter with
`auditor_generico.sh`. Default capture is 10 minutes; `--minutos N` accepts 1–60.
`22000` is hashcat's WPA format, not an attack type or duration. `--solo-captura`
saves only `.cap` and postpones conversion; when analyzing it, the auditor can
convert to `22000` if `hcxtools` is installed. Choose methods with `--nivel`, lists
with `--wl` and a per-job time estimate limit with `--max-min`, for example:

```bash
./auditor_generico.sh --tipo wifi --motor hashcat --nivel 1-2 --max-min 5 \
  /ruta/a/objetivo.22000
```

Captures can contain device identifiers and third-party traffic: review and delete
them before sharing the project or presentation. Dynamic `airodump-ng` screen
output is discarded, avoiding unbounded `scan.log` and `captura.log` files. The
`.cap` can still grow with observed traffic: check free space before capturing.
`.gitignore` excludes captures and hashes. The script stops only the monitor
interface it created, without restarting NetworkManager.

### WPS PIN: exposure and evidence
The **Wi-Fi Protected Setup (WPS)** PIN is a registration mechanism distinct from
the WPA/WPA2 password and `22000` hashes.
[CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755/) documented that checking
the PIN in halves reduces the effective search space to around 11,000 tests, and
that some routers' lack of lockout made abuse viable. An AP advertising WPS does
not itself demonstrate that PIN registration is enabled or attempts are unlimited.

**Pixie Dust (`--pixie`):** instead of testing PINs, Reaver captures enrollee nonces
and cracks them offline. This is instantaneous if the AP is vulnerable to Pixie
and does not consume an attempt allowance. Enable it with `--pixie` in
`wifi-wps-pin` or WPS menu option 3 (the confirmation prompt).

`run_captura_wifi_wps.sh` passively observes **one specific BSSID and channel**
with [`wash`](https://github.com/t6x/reaver-wps-fork-t6x/blob/master/docs/README.WASH).
If WPS is observed, it saves a short `airodump-ng` capture of that AP, reports the
advertised WPS version and lock state, and checks whether the advertisement is
also in the `.cap`. It sends no PIN, attempts no registration, recovers no WPA
password and does not infer vulnerability from the advertisement. No WPS observed
within the window means inconclusive. Also inspect the router configuration to
confirm WPS PIN is active. Disabling WPS is the mitigation recommended by
[CERT/CC](https://www.kb.cert.org/vuls/id/723755/).

```bash
# Use the BSSID and channel of your own or an authorized AP; do not add real data to the repo.
./run_captura_wifi_wps.sh --interfaz wlan0 --bssid 02:11:22:33:44:55 \
  --canal 6 --dry-run
sudo ./run_captura_wifi_wps.sh --interfaz wlan0 --bssid 02:11:22:33:44:55 \
  --canal 6 --observar-seg 20 --captura-seg 15
```

For an SSID on 2.4 and 5 GHz, run each BSSID/channel separately. The script creates
a private `~/capturas_wifi/` directory, keeps the selected AP's state and, if WPS
is advertised, `wps_evidencia-01.cap`. `monitor.log` may remain if it enabled
monitor mode. A capture can include other devices' frames: inspect before sharing.
`wash` and `airodump-ng` screen output is not saved in growing logs.

### Unrecognized formats (`.xdf`, custom signatures…)
The `externo` type needs a verifier: a command receiving `%P` for the candidate
and optionally `%F` for the file, as **independent arguments**, exiting 0 only for
a correct candidate. Quoting is supported, but pipes, variables, redirections and
command substitution are not. Plan timings use a rough estimate; calibration does
not call the verifier.

```bash
./auditor_generico.sh --tipo externo --externo-cmd '/ruta/verificar.sh %F %P' fichero.xdf
```

Without a verifier, the kit cannot audit that target.

## Results
Each run creates `~/auditoria_logs/<fecha>_objetivo_<id>.XXXXXX/`. By default only
`resultado.txt` remains, with a random ID, type, general phase and verification
state. It does not retain the path or candidate. The directory is private
(`umask 077`).

With `--guardar-secretos`, the following are retained locally only:

- `password.txt` — recovered password.
- `resultado.txt` — date, target, type, engine, mode, phase, candidate and verification.
- `hashcat.pot` / `john.pot` — engine potfiles.
- `*.log` — log for each planned job.
- `extra_*.txt` — generated variants if `--ampliar` was used.

These are outside the repository (see `.gitignore`): **never upload** these
directories. Even in default mode, the process temporarily handles candidates and
potfiles. Inspect metadata before sharing a report.

## Environment variables
| Variable | Effect |
|----------|--------|
| `AUDITOR_WORDLISTS` | wordlist directory (default `./wordlists`) |
| `AUDITOR_HASHCAT` / `AUDITOR_JOHN` | engine paths |
| `AUDITOR_RULES` | hashcat rules directory |
| `AUDITOR_RAINBOW` / `AUDITOR_RAINBOW_TABLES` | `rcrack` binaries and `.rt` tables |
| `AUDITORIA_DIR` | where results are stored |
| `AUDITOR_PERL5LIB` | extra path if `Compress::Raw::Lzma` is missing |
| `SECLISTS_RAW` | alternate raw base URL for `descargar_wordlists.sh` |

The old name `RC_TABLAS` is also accepted for tables.

## Additional audits
Every mode below is invoked through `auditor_generico.sh`.
`/home/ignacia/auditor_generico.sh` links to the same file. Each test receives its
target as an argument: the repository contains no real URLs, accounts, BSSIDs or
passwords as test targets. `--dry-run` validates the plan without connecting.

| Mode | Test | Scope of the result |
|------|------|---------------------|
| `wifi-wps-pin` | passive `wash` and up to 50 Reaver attempts | detects lockout or WPS registration; a few inconclusive attempts do not prove security |
| `wifi-pmkid` | targeted `hcxdumptool` capture and PMKID filtering | only some APs provide PMKID; later analysis uses `22000` |
| `wifi-deauth` | `aireplay-ng -0` targeting a BSSID and optional client | disconnects clients to force a 4-way handshake; interrupts service for seconds |
| `wifi-validas` | `hcxpcapngtool` over every .cap/.pcap/.pcapng in a directory (subdirs included by default, `--no-recursivo` for the root only; `--lista` for machine-readable valid paths; results printed as paths relative to the scanned directory) | lists only the captures that yield a usable 22000 (PMKID/handshake counts per file), so the analyzer is never fed Raw 802.11 dead ends; rc 3 when none are analyzable. The guided menu runs it automatically inside "browse" (WPA capture analysis): after listing the files it offers to keep only the valid ones. `wifi-endpoints --directorio D --recursivo` prints `path\tESSID\tBSSID\tchannel` per capture (native frame parser: pcap/pcapng EPB+SPB/hccapx/22000) and browse annotates every file with `[ESSID · BSSID · ch]` |
| `wifi-multi` | `airodump-ng` capture on one interface while a second local interface or a remote host over SSH fires the deauths | multi-attack: comma-separated `--bssid`/`--canal` lists attack several APs one after another; `--golpes 0` repeats bursts until the per-target capture window (`--segundos`) closes; the handshake is converted to `22000` automatically |
| `wifi-super` | super-multiattack: 6-phase campaign over one AP chosen with `--ataques` (1 broadcast deauth+capture, 2 targeted deauth+capture, 3 PMKID, 4 MITM evil-twin+deauth, 5 targeted SAE/WPA3, 6 Kr00k) | phases run in order with a per-phase `--segundos` budget; phase 4 clones the network on a third (managed) interface — WPA2 with an invented key, no PMF — while the injector keeps deauthing the real AP; handshakes on the clone are captured and converted to `22000` |
| `wifi-wps-scan` | passive `wash -a -j` for 10–1200 s | lists WPS APs, advertised lockout and manufacturer/model via WPS or MAC; sends no packets |
| `wifi-monitor` | `airmon-ng`, or `ip`/`iw` if unavailable, on your own interface | enables/disables monitor mode; `--listar` lists interfaces and the default-route interface, which cannot be enabled without `--forzar`; disabling revives NetworkManager and reconnects, checking the final mode and returning 3 rather than success if still monitor; `--interfaz retrasar` (menu: `retrasar`) enables monitor mode only during the test, then restores/reconnects in a detached cycle surviving SSH loss |
| `wifi-escanear` | `airodump-ng` for 5–1200 s, numbered by signal strength | leaves monitor mode enabled and remembers ESSID/BSSID/channel for every menu prompt |
| `wifi-wpsplinter` | EAP fingerprinter from `third_party/broadcom-wps` (scapy) | classifies WPS reassembly (LIKELY_VULNERABLE/NOT/INCONCLUSIVE), without exploitation; needs root, monitor mode and scapy |
| `wpsplinter-probar` | continuation fragments overflowing reassembly, 1–5 strikes | generic probe with real DoS risk; classifies HEALTHY/WPS_SILENT/SIN_BALIZAS after each strike |
| `firmware-yara` | Kaiser rules on router firmware, extracting zip/7z/squashfs | static model/vendor triage; VULN_ points to a vulnerable path, not proof of absence |
| `wifi-wep` | IV capture (airodump) + crack (aircrack-ng -a 1) | legacy WEP; full report in the capture directory |
| `wifi-kr00k` | Kr00k (CVE-2019-15122): deauth + capture, then test every protected frame against an all-zero CCMP key with MIC verification (native `ccmp.py`, validated against the IEEE Annex G.3 vector) | per-device verdict, no offline hash; `--captura F` analyzes an existing pcap without touching the air; also reachable as option 7 of the WPA submenu |
| `wifi-wpa3` | targeted (BPF filter `wlan addr3 BSSID` via `--bpf=`; hcxdumptool ≥ 6.x has no `-o`) SAE/EAPOL capture + hcxpcapngtool | produces `.22000` for `--tipo wifi`; reports whether SAE was seen. hcxdumptool performs its own SAE handshake against the AP, so a PMF-protected client that ignores deauths (WPA3 transition mode) can still be cracked offline with `hashcat -m 22000` — the practical answer when `wifi-deauth` bounces off 802.11w. PMKID capture (`wifi-pmkid`) also works on SAE APs |
| `wifi-evil-twin` | open clone with hostapd+dnsmasq on the managed interface | counts unsolicited associations (KARMA/evil-twin exposure); interrupts this machine's WiFi |
| `wifi-evil-capture` | clones ESSID+**BSSID** with dummy WPA2-PSK, deauthenticates with aireplay and captures in a simultaneous monitor VIF | collects clients' retry handshakes as `.22000`; offers immediate cracking |
| `wifi-enterprise` | airodump sweep filtering AUTH=MGT | detects 802.1X APs and guides eaphammer (hashcat -m 5500), without automation |
| `wifi-krack` | local wpa_supplicant/hostapd versions against 2.7 | passive client-side KRACK/FragAttacks check; active client attacks are outside scope |
| `wps-pins` | `wordlists/wps_pins_fabricante.txt` with Reaver | default manufacturer PINs, bounded by `--limite-intentos` |
| `ble-recon` | bounded bluetoothctl scan | BLE/BR-EDR discovery (wearables, locks, sensors) |
| `bt-audit` | BlueZ/kernel versions + main.conf + adapter state vs CVE table | audits every detected controller; local check, no radio: unpatched AVRCP/OBEX/PBAP family, KNOB/BLUFFS (SecureConnections), BleedingTooth, BlueBorne, discoverability, paired list |
| `bt-scan` | bounded `hcitool inq` + `bluetoothctl scan le` | incremental list with fsync per device and address classification (public = tracking fingerprint) |
| `bt-probe` | `sdptool browse` + `hcitool info` + `l2ping` at ONE target, page retries included | exposed SDP services mapped to CVEs, LMP version and Secure Connections (KNOB/BLUFFS surface); rc 3 = visible but not connectable (flaky old BR/EDR), rc 1 = absent; active probe |
| `bt-gatt` | `gatttool` without pairing, operation cap | what a passing BLE leaks: name, battery, firmware, manufacturer |
| `sdr-check` | lsusb RTL2832U + rtl_test | checks SDR hardware/tools; without a dongle this family does not apply |
| `mitm-arp` | `bettercap` ARP poisoning, 10–3600 s | redirects target traffic through this machine; disrupts the LAN and is visible to users |
| `ssh-brute` | up to 200 SSH password attempts with `sshpass` | one attempt per candidate, `NumberOfPasswordPrompts=1`; stops on rate limiting |
| `ftp-brute` | up to 200 FTP password attempts with `ftplib` | one per candidate; stops on 421 or a connection error |
| `cred-scan` | secret patterns in text files | masked output; `--generar` exports candidates; detects `github_pat_`, `glpat-`, `npm_`, `dckr_pat_` |
| `zip-conocido` | known plaintext against ZipCrypto | does not apply to AES ZIP |
| `pdf-permisos` | open a PDF with copy restrictions | does not bypass a password required to open it |
| `web-login` | up to 50 WordPress-style login attempts | does not store or print candidates; stops on HTTP 403/429 |
| `web-basic` | up to 200 HTTP Basic attempts | 401/403/407 are failures; any other status is confirmed as access |
| `web-sqli` | three Boolean queries to a GET parameter | differential evidence requiring manual review; extracts no data |
| `wasm` | binary module imports and exports | static inventory, not an exploitation test |

### WPA3: what is covered, and what is deliberately not

Covered by the kit: **SAE handshake capture** (`wifi-wpa3`, now targeted with
`--bpf=` target filter) and **SAE PMKID** (`wifi-pmkid`) — both feed `hashcat -m
22000`, which also cracks WPA3-SAE (slower than WPA2: each candidate costs
several group operations). This is the practical route against a WPA3
transition-mode network whose client negotiates PMF and ignores every
unencrypted deauth: hcxdumptool performs its own SAE handshake against the AP,
so no client needs to be kicked off.

Deliberately not automated (research-grade or client-side, documented so
nobody re-investigates it twice):

- **Dragonblood** (CVE-2019-9494/9495/9496/9497, CVE-2019-13377): cache- and
  timing-side channels over SAE, group downgrade and reflected
  commit-scalar. Requires instrumented hostapd/wpa_supplicant tooling from
  the paper's authors, not an aircrack-style workflow.
- **mfpfuzz** (Airbus): PMF-protected deauth with a valid MIC — requires
  knowing the KCK, i.e. the password already. A PMF robustness test, not an
  unlock.
- **FragAttacks** (CVE-2020-24586..88): client-side fragment/aggregation
  injection; the official suite needs the client to associate with a test AP,
  so it stays a manual lab exercise.
- **Kr00k** (CVE-2019-15122): automated since v1.50.0 as `wifi-kr00k`
  (and super phase 6) — zero-key CCMP test with MIC verification.
- **WPA3→WPA2 downgrade in transition mode**: covered by `wifi-wpa3` /
  super phase 5 — hcxdumptool's active probing exercises it opportunistically
  (a client that falls back yields a classic EAPOL in the same capture).

### Four WiFi tests
```bash
./auditor_generico.sh --tipo wifi-wps-pin --interfaz wlan0mon \
  --bssid 02:11:22:33:44:55 --canal 6 --limite-intentos 3 --dry-run
sudo ./auditor_generico.sh --tipo wifi-wps-pin --interfaz wlan0mon \
  --bssid 02:11:22:33:44:55 --canal 6 --limite-intentos 3

./auditor_generico.sh --tipo wifi-pmkid --interfaz wlan0 \
  --bssid 02:11:22:33:44:55 --canal 6 --segundos 20 --dry-run
sudo ./auditor_generico.sh --tipo wifi-pmkid --interfaz wlan0 \
  --bssid 02:11:22:33:44:55 --canal 6 --segundos 20

./auditor_generico.sh --tipo wifi-deauth --interfaz wlan0mon \
  --bssid 02:11:22:33:44:55 --golpes 10 --dry-run
sudo ./auditor_generico.sh --tipo wifi-deauth --interfaz wlan0mon \
  --bssid 02:11:22:33:44:55 --cliente 02:AA:BB:CC:DD:EE --golpes 10

./auditor_generico.sh --tipo wifi-wps-scan --interfaz wlan0mon --dry-run
sudo ./auditor_generico.sh --tipo wifi-wps-scan --interfaz wlan0mon --canal 6 --segundos 30

./auditor_generico.sh --tipo wifi-monitor --listar
sudo ./auditor_generico.sh --tipo wifi-monitor --interfaz wlan0 --accion activar --dry-run
sudo ./auditor_generico.sh --tipo wifi-monitor --interfaz wlan0 --accion activar
sudo ./auditor_generico.sh --tipo wifi-monitor --interfaz wlan0 --accion desactivar

# deferred monitor mode: monitor mode lasts only for the test and the adapter
# recovers automatically (useful over SSH, where enabling monitor mode would kill the session)
sudo ./auditor_generico.sh --tipo wifi-deauth --interfaz retrasar \
  --bssid 02:11:22:33:44:55 --golpes 10
```

`wifi-monitor` enables/disables monitor mode on your own WiFi interface
(`ip link set ... down`, `iw dev ... set type monitor|managed`, `ip link set ... up`)
and requires `iw` and `iproute2`. `--listar` shows detected WiFi interfaces, their
mode if `iw` is installed, and marks the default-route interface. Enabling monitor
mode there disconnects the machine and any SSH session on it, so it refuses
unless `--forzar` is supplied. Disabling needs no such confirmation. It attempts
reconnection with `nmcli device connect` when NetworkManager exists; otherwise
manual reconnection may be needed.

The monitor interface is not always named `<base>mon`: with long base names
(USB adapters appear as `wlx<mac>`, 15 chars) the suffixed name exceeds the
kernel's IFNAMSIZ and airmon-ng falls back to `wlan0mon`. Scripts must not
guess the name: `--accion activar` prints a machine-readable `MONITOR=<name>`
line (like `ARTEFACTO=` elsewhere) — parse that, and to re-find a live monitor
for a `wlx<mac>` adapter match by MAC, not by name.

`wifi-deauth` sends 1–200 deauthentications (`aireplay-ng -0 N -a BSSID [-c CLIENTE]`)
to one authorized AP. This temporarily disconnects legitimate clients, forcing a
new 4-way handshake for a concurrent `airodump-ng` or `hcxdumptool` capture. Pass
`--canal` so the injector pins the AP's channel before firing (`iw dev ... set
channel`): a monitor left on another channel injects into thin air. A
kernel “send failed” means the interface is not actually in injection-capable
monitor mode.

`wifi-multi` attacks one or more APs: `--bssid`/`--canal` accept comma-separated
lists (spaces ignored; a single channel is broadcast to every BSSID) and are
worked through one after another with the same budget per target. `--segundos`
is the capture DURATION per target; `--golpes 0` (the guided-menu default) keeps
firing a burst of `--rafaga` deauths every `--intervalo` seconds until the window
closes, making the capture time the only knob. A per-target `BSSID=rc` summary is
printed at the end.

`wifi-super` (alias `super-multiattack`) runs a phased campaign against one AP:
`--ataques 1,2,3,4,5,6` picks which phases to run (comma separated, in the given order)
and each phase behaves like its standalone mode with its own `--segundos` budget.
Phase 1 is `wifi-multi` (broadcast deauth + capture). Phase 2 targets one client
(`--cliente`, or auto-detected from the newest capture CSV) — PMF clients ignore
broadcast deauths, targeted ones less easily. Phase 3 runs `wifi-pmkid` from the
injector plane (hcxdumptool's protected frames are the PMF-aware path). Phase 4 is
an evil-twin MITM: a third managed interface broadcasts a WPA2 clone of the network
(invented key, `ieee80211w=0` — the clone never negotiates PMF) while the injector
keeps firing broadcast and targeted deauths at the real AP; clients that roam to the
clone negotiate a 4-way handshake captured on the clone's own interface (M1+M2 are
convertible to `22000` even without knowing the real PSK). Phase 5 runs the targeted
`wifi-wpa3` (hcxdumptool negotiates its own SAE with the AP, so it captures SAE M1/M2
→ `22000` even when the real client has PMF and ignores every deauth; the WPA3→WPA2
downgrade is probed along the way). Phase 6 runs `wifi-kr00k` (zero-key CCMP test on
the client's frames after a deauth). aireplay-ng can only send
unencrypted deauths, so PMF coverage comes from phases 3, 4 and 5, not from aireplay.

`wifi-wps-scan` is passive. It marks APs as `sin bloqueo anunciado` (no advertised
lockout) or `bloqueado` (locked), and suggests `wifi-wps-pin` for candidates. When
available, it adds the router-advertised WPS manufacturer/model
(`wps_manufacturer`/`wps_model_name`/`wps_model_number` in `wash -j`). Otherwise it
estimates the network-chip manufacturer from the MAC OUI through local
`ieee-data`, without internet access, and labels it an estimate rather than an
exact model. If the vendor is on the public
[“WPSplinter”](https://quentinkaiser.be/security/2026/10/16/one-parser-two-bugs/)
list (a Broadcom WPS EAP reassembly overflow, no assigned CVE or public PoC), it
shows an informational warning. The scan does not test or exploit it; it advises
disabling unused WPS and asking the provider for fixed firmware.

The first mode requires an interface **already in monitor mode**. It observes WPS
before testing a PIN and respects advertised lockout. It is an online test that
can affect the AP. The second uses the WiFi interface directly, filters by BSSID,
saves a private `.pcapng`, and exports only that AP's PMKID to
`pmkid_objetivo.22000`; specify `--banda 2g|5g` if required by the channel. Capture
is limited to 32 MiB and screen output is suppressed to avoid large logs. Hitting
the limit may leave no PMKID. Do not use either mode on the interface supporting
your working connection. See
[CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755/) for WPS PIN weaknesses
and lockout importance.

### If wash sees no APs: adapter-specific fixes
Symptom: live `wash` or `wps-scan` reports no WPS APs while `airodump-ng` lists
networks correctly. WPS may exist: wash simply may not receive beacons. Always
check before concluding:

```bash
sudo airodump-ng wlp195s0mon   # if it sees APs but wash does not, wash is the problem
```

Fixes, from general to specific:

1. **Offline analysis (already the default `wps-scan` method).** Capture with
   airodump-ng and analyze the pcap with wash:

```bash
   sudo timeout 60 airodump-ng --band bg -w /tmp/wps --output-format pcap wlan0mon
   sudo wash -f /tmp/wps-01.cap -a
   ```

   It works with any chip whose monitor interface captures beacons, since wash
   reads a file rather than the driver.
2. **Disable hardware beacon/probe filtering.** Some drivers deliver only frames
   they process completely to raw sockets. Try reloading the module with monitor
   options:

```bash
   sudo modprobe -r <modulo> && sudo modprobe <modulo>    # clean reset
   ```

   For ath9k/ath10k, see `echo 1 | sudo tee /sys/kernel/debug/ieee80211/phy0/ath/...`
   in the driver's documentation.
3. **Network-manager interference.** Run `airmon-ng check kill` before creating
   the monitor; active NetworkManager may consume management frames.
4. **Fixed channel.** If sweeping fails, fix the target channel (`wash -c N`,
   `airodump-ng -c N`); some chips fail only when hopping channels.
5. **Wash too old for the chip.** Wash 1.6 (2011) uses libpcap over classic
   injection. WiFi 6/7 chips (mt7925, BE200…) may lack direct support. Alternatives:
   `bully` (reads pcap like wash) or offline analysis from step 1.

**Tested case (MediaTek MT7925 / `wlp195s0`, kernel 6.x, `mt7925e` driver):** live
wash sees no beacons in survey or scan mode, with or without NetworkManager or a
fixed channel: mt76 does not deliver beacons to wash's socket. Offline analysis
works: an airodump-ng capture analyzed with `wash -f` detected all 7 nearby WPS
APs. Thus `wps-scan` captures with airodump-ng and uses `wash -f` when available,
resorting to live wash only as a last option.

**Two more confirmed mt7925 failures and workarounds:**

- `aireplay-ng --deauth` aborts with “Couldn't determine current channel … channel
  -1”. The driver reports -1 through ioctl; add `--ignore-negative-one` (already in
  `run_captura_wifi.sh` and `wifi-deauth`). Without it, injection never starts and
  capture remains passive.
- `bully` fails entirely with “ioctl(SIOCSIWFREQ) failed with '-1' … Unable to set
  channel”, even after `iw dev <iface> set channel N`. No flag avoids that ioctl.
  On this chip, WPS PIN testing needs Reaver (which works, though a beacon may
  take minutes to appear), or offline wash for scanning.

For captured material, the historical test machine had no `hashcat`, and that
John jumbo bleeding build could not load hcxtools `.22000` hashes (“No password
hashes loaded”). `aircrack-ng -w lista.cap` worked at about 65,000 passwords/s with
a full handshake.

### How many PIN attempts are needed (Reaver)
A WPS PIN has 8 digits, but the protocol splits it into two halves with a checksum.
The effective search space is 10⁴ + 10³ = **11,000 tests**: 10,000 for the first
half plus 1,000 for the second after a correct first half.

| Scenario | Calculation | Time |
|----------|-------------|------|
| Best case | 1 PIN | seconds |
| Average (50%) | about 5,500 PINs | about 1.5 h with a 1 s delay |
| Worst case | 11,000 PINs | about 3 h with a 1 s delay |
| 15 s delay (common on rate-limited routers) | average about 5,500 | **about 23 h** |
| Lockout every N attempts (5–10 min lock delay) | — | days |

Thus `--limite-intentos` of 3, 5 or even 50 rarely recovers a full PIN: it checks
whether the AP responds to WPS, rather than cracking it. A full test needs thousands
of chained attempts, provided by the extended script:

```bash
sudo ./run_reaver_largo.sh --interfaz wlan0mon \
  --bssid AA:BB:CC:DD:EE:FF --canal 1 \
  --intentos-ronda 10 --retardo 15 --espera-bloqueo 900 --rondas-max 24
```

It chains rounds of `--intentos-ronda` PINs. On advertised lockout it waits
`--espera-bloqueo` seconds and retries; a round ending without a result starts the
next. Progress is `<BSSID>.wps` in the private output directory (0700), automatically
resumed so Ctrl-C or a power outage does not lose tested work. It stops on finding
the PIN, reaching `--rondas-max`, or Ctrl-C. PIN and PSK remain in logs: treat them
as secrets.

**Observed on Movistar/Broadcom routers:** some APs do not advertise lockout in
beacons but enforce it. Reaver associates, sends EAPOL-START and WPS identity, and
the router repeatedly deauthenticates (`[+] Received deauth request`) without
allowing the PIN transaction to progress. A passive scan says “no advertised
lockout” because the beacon says nothing else; actual lockout is discovered only
when trying a PIN. The extended script tolerates this by waiting and retrying, but
persistent deauthentication round after round means the PIN method is effectively
closed; consider PMKID/handshake instead.

### WPSplinter: fingerprinting Broadcom's WPS Monitor (wifi-wpsplinter)
Quentin Kaiser's 2026-10-16 advisory (*one parser, two bugs*) describes an EAP
fragment-reassembly overflow in the **Broadcom firmware WPS Monitor**, reachable
**without a key**. WPS PIN need not even be enabled: WPS beacon advertisements
suffice. It affects various ISP routers, including **Movistar/MiFibra Huawei Wi-Fi
6 routers** with Broadcom chips, and can lead to AP remote code execution. No CVE
had yet been assigned; patches depend on the vendor.

The kit integrates the author's official *fingerprinter*
(`third_party/broadcom-wps`, MIT). It sends benign fragmented EAP and classifies
the AP's reassembler. **It does not exploit anything or crash the router**: this
is a bounded exposure test.

```bash
# plan without elevated privileges
./auditor_generico.sh --modo wpsplinter --interfaz wlan0mon --ssid MiRed --dry-run
# actual fingerprint (root, monitor-mode interface, scapy library)
sudo ./auditor_generico.sh --modo wpsplinter --interfaz wlan0mon --ssid MiRed
```

Requirements: scapy installed **for root**
(`sudo python3 -m pip install --break-system-packages scapy`; root cannot see your
user's `--user` installation), and a monitor-mode interface. Evidence (full pcap
plus `result.json`) is in `~/capturas_wifi/wpsplinter/`. Verdicts:
`LIKELY_VULNERABLE` (Broadcom-type reassembler), `LIKELY_NOT_VULNERABLE`
(hostapd behavior), or `INCONCLUSIVE`. Passive `wifi-wps-scan` already warned by
OUI for vendors in the public list; this is the active check.

#### Bounded probe (`wpsplinter-probar`, alias `--modo probe`)
The fingerprinter stops after the first fragment, making it harmless. The next
step, generic to `LIKELY_VULNERABLE` APs in the family, is to **continue** EAP
fragments: the vulnerable reassembler copies beyond its buffer (the “arbitrary
write by controlling `total_received`” primitive in Kaiser's Hexacon 2026 slides).
Without firmware-specific calibration, expect **WPS Monitor DoS or an AP restart**,
not RCE. Arbitrary execution requires model-specific offsets (on ARM Linux, fixed
`system@PLT` → `send_data` → `system($a0)`; on eCos, an earlier leak and a
`send_data` hijack).

```bash
# plan without elevated privileges
./auditor_generico.sh --modo probe --interfaz wlan0mon --ssid MiRed --dry-run
# 2 strikes × 12 fragments, AP health checked after 25 s (DoS RISK)
sudo ./auditor_generico.sh --modo probe --interfaz wlan0mon --ssid MiRed
```

Each strike ends automatically and classifies the AP: `HEALTHY` (survives),
`WPS_SILENT` (beacons remain but WPS disappears: WPS Monitor crashed), or
`SIN_BALIZAS` (restart/failure; wait 1–2 min). Pcap+JSON evidence is next to the
fingerprinter's output. Accept the risk: testing your own network can be justified;
testing someone else's without permission cannot.

Real test (Oct-2026, MiFibra-casa): the first strike's 12 continuation fragments
were **accepted**, and the AP stayed `HEALTHY`. During the second strike WPS entry
timed out while the monitor recovered, and it advertised WPS again shortly
thereafter. The defensible conclusion: this generic sequence reaches the vulnerable
parser, but crashing it or executing code needs unpublished firmware-specific
calibration. The probe pcap provides evidence for offset refinement.

#### Firmware YARA triage (`firmware-yara`, alias `--modo firmware`)
Model/vendor-agnostic: download firmware from your provider's support site (Orange,
Movistar, Vodafone, Proximus…) and apply Kaiser's MIT rules in
`third_party/broadcom-wps/broadcom_wps_monitor.yar` to look for Broadcom WPS Monitor
in ELF32 ARM/MIPS. `VULN_BRCM_WPS_EAP_Fragment_Reassembly_ELF` identifies the
vulnerable reassembly path.

```bash
./auditor_generico.sh --modo firmware ./firmware_router.bin --extraer --dry-run
./auditor_generico.sh --modo firmware ./firmware.zip --url https://… --extraer
```

It unwraps zip/7z/tar/gz/squashfs (requires `yara` and `squashfs-tools` for
squashfs) and also scans raw images without containers. These are triage rules:
patched firmware may retain matching strings. The over-the-air check is
`wifi-wpsplinter`.

Own-network results (Oct-2026): **MiFibra-casa (Arcadyan, channel 1) →
`LIKELY_VULNERABLE`**, with `implementation: BROADCOM_WPS_MONITOR` and
`broadcom_proprietary_ie` evidence in `result.json`; the router remained `HEALTHY`.
**MiFibra-7330 (Sagemcom Fast5656)** rejected the fingerprinter's association
(802.11 status 19, “medium access capabilities”) on all three attempts →
`INCONCLUSIVE`. Some firmware rejects its minimal association. This does not mean
the AP is patched, only that it could not be queried. The report's `claim_boundary`
explicitly calls this an implementation-family fingerprint, not exploitation
verification.

### Man in the middle (mitm-arp)
```bash
# plan without elevated privileges or packets
./auditor_generico.sh --modo mitm --interfaz wlan0 --objetivo 192.168.1.10 --dry-run
# actual test on your own network (30 s of poisoning)
sudo ./auditor_generico.sh --modo mitm --interfaz wlan0 \
  --objetivo 192.168.1.10 --gateway 192.168.1.1 --tiempo 30
```

This mode uses `bettercap` bidirectional ARP poisoning (`arp.spoof.fullduplex`)
for a bounded 10–3600 s and always restores `ip_forward`. Without `--objetivo`
it poisons the entire LAN. `--sin-gateway` (`arp.spoof.only`) restricts poisoning
to targets without touching the internet gateway, which is otherwise autodetected
from the routing table if omitted.

What it proves: target traffic passes through this machine, allowing cleartext
protocol sniffing (HTTP, DNS, ARP) and proxy/sslstrip attacks in the same bettercap
session. Properly configured HTTPS exposes only metadata (SNI, domains); modern
browsers detect unknown certificates. It is an exposure test, not proof of compromise.

Legal scope: ARP poisoning sends forged ARP replies to LAN devices. On your own
network the scope is clear; intercepting others' traffic without permission also
engages Spanish Criminal Code art. 197 (communications secrecy) and the LSSI.
Bettercap 2.x uses `-iface`/`-silent`, not the 1.x `-I`/`--no-ui`.

### SSH, FTP and credentials
```bash
./auditor_generico.sh --tipo ssh-brute --host 192.168.1.50 --usuario ana \
  --wl examples/candidatos_web_ficticios.txt --limite-intentos 3 --dry-run
./auditor_generico.sh --tipo ftp-brute --host 192.168.1.50 --usuario ftp \
  --wl examples/candidatos_web_ficticios.txt --limite-intentos 3 --dry-run
./auditor_generico.sh --tipo cred-scan ~/proyecto --generar /tmp/candidatos.txt
```

`ssh-brute` uses `sshpass`, one password prompt per candidate
(`NumberOfPasswordPrompts=1`), accepts a host key on first use and stops if the
server starts rate limiting. Target authorization is required: attempts are
recorded in its `auth.log`. `ftp-brute` does the equivalent with standard-library
`ftplib`: one attempt per candidate, no password output or storage, and stopping
on 421 or connection loss to avoid hammering the server. `anonymous` is the menu's
default FTP user.

`cred-scan` finds private keys, tokens and `password=` parameters in text files up
to 2 MB, excluding `.git`, `node_modules`, etc. Values are masked; `--generar`
exports candidate passwords for `ssh-brute`, `web-login` or offline cracking.
Symlinks are skipped, including rejection of a symlink as the main target. Export
uses an exclusive temporary file with `0600` permissions. Traversal stops at the
finding limit without accumulating all paths in memory. Secrets of up to four
characters are fully hidden; terminal controls are escaped. SSH connection loss
or authentication limiting returns 3 (inconclusive), even after some attempts.

### Two file tests
`python3 examples/crear_extras.py` regenerates a few-hundred-byte ZipCrypto ZIP and
a restricted PDF of around 1.4 KB. Contents and generation keys are fictional.
Creating both requires `7z` and `qpdf`; `--salida DIR` creates examples outside the
repository.

```bash
./auditor_generico.sh --tipo zip-conocido examples/extras/zipcrypto_demo.zip \
  --entrada texto_conocido.txt --plano examples/extras/texto_conocido.txt --max-seg 120
./auditor_generico.sh --tipo pdf-permisos examples/extras/pdf_restringido_demo.pdf
```

The first uses [bkcrack](https://github.com/kimci86/bkcrack), showing how legacy ZIP
encryption can fail to known plaintext without guessing its password. The second
shows PDF owner restrictions depend on the reader and are not an opening password;
see [qpdf documentation](https://github.com/qpdf/qpdf/blob/main/manual/encryption.rst).

### Three web tests
To demonstrate without third-party accounts or sites, start the fictional lab in
one terminal: `python3 examples/web_lab.py`. It listens only on `127.0.0.1:8769`.
In another terminal:

```bash
./auditor_generico.sh --tipo web-login \
  --url http://127.0.0.1:8769/wp-login.php --usuario demo \
  --wl examples/candidatos_web_ficticios.txt --limite-intentos 3
./auditor_generico.sh --tipo web-sqli \
  --url http://127.0.0.1:8769/buscar-vulnerable --param q \
  --valor libro_ficticio --indicador RESULTADO_FICTICIO
./auditor_generico.sh --tipo web-sqli \
  --url http://127.0.0.1:8769/buscar-seguro --param q \
  --valor libro_ficticio --indicador RESULTADO_FICTICIO
./auditor_generico.sh --tipo web-basic \
  --url https://tu-sitio-autorizado/admin --usuario admin \
  --wl examples/candidatos_web_ficticios.txt --limite-intentos 3
```

For your own WordPress, replace URL, user and `--wl` with authorized values. Web
mode requires HTTPS except on localhost, follows no redirects and limits attempts
to 1–50 (1–200 for `web-basic`), pausing between them. Even a large list contributes
only its first valid candidates up to that limit. Menu paths accept `~/`; under
`sudo` this resolves to the invoking user's home. Web tests do not need `sudo`.

The supplied list contains only three fictional candidates, not leaked credentials,
and cannot guarantee recovery of a real password. An HTTP 200 after failures is
not proof of absent protections. See the
[WordPress brute-force guide](https://developer.wordpress.org/advanced-administration/security/brute-force/)
and [OWASP SQLi guide](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/05-SQL_Injection/).

### WASM check
```bash
./auditor_generico.sh --tipo wasm examples/extras/modulo_ficticio.wasm
```

`python3 examples/crear_wasm.py` regenerates the fictional 44-byte module. The
check does not execute it: it inventories imported functions and exported memory
to review host-granted permissions. Isolation and host interaction are explained
in the [WebAssembly security guide](https://webassembly.org/docs/security/).
The inventory caps files at 8 MiB and reads within each section. Truncated or
malformed inventory data is rejected; this is not complete WebAssembly-engine
module validation.

## Wordlists
No `.txt` list is tracked. Download the seventeen below with
`descargar_wordlists.sh`; they live in `wordlists/`, excluded by `.gitignore`.
Select your team's lists with `--wl`. `custom.txt` is automatically used at level 1
if present. Do not copy or share lists containing real credentials. Download
provenance and `sha256` are in `manifest.tsv`, sourced from
[SecLists](https://github.com/danielmiessler/SecLists):

| File | Lines | Source |
|------|------:|--------|
| stupid-ones-in-production.txt | 4 | `Passwords/` |
| unkown-azul.txt | 3,629 | `Passwords/` |
| days.txt | 6,240 | `Passwords/` |
| months.txt | 13,431 | `Passwords/` |
| Most-Popular-Letter-Passes.txt | 47,603 | `Passwords/` |
| scraped-JWT-secrets.txt | 103,979 | `Passwords/` |
| Merriam-Webster-SCRABBLE-4thEdition.txt | 45,949 | `Passwords/SCRABBLE-hackerhouse.tgz` |
| SCRABBLE-large.txt | 589,940 | `Passwords/SCRABBLE-hackerhouse.tgz` |
| SCRABBLE-munged-large.txt | 597,337 | `Passwords/SCRABBLE-hackerhouse.tgz` |
| darkc0de.txt | 1,471,056 | `Passwords/` |
| Pwdb_top-10000000.txt | 10,000,000 | `Passwords/Common-Credentials/` |
| rockyou.txt | 14,344,391 | `Passwords/Leaked-Databases/rockyou.txt.tar.gz` |
| Spanish_Pwdb_top-150.txt | 150 | `Passwords/Common-Credentials/Language-Specific/` |
| lang-spanish.txt | 441 | `Miscellaneous/` |
| moby-spanish.txt | 86,058 | `Miscellaneous/Words/Moby-Project/Moby-Language-II/` |
| RAE_spanish_105582_words.txt | 105,582 | `Miscellaneous/Words/` |
| Spanish_common-usernames-and-passwords.txt | 525,958 | `Passwords/Common-Credentials/Language-Specific/` |

The presentation needs none of these: they total hundreds of MB and some originate
in breaches. `rockyou` downloads as `tar.gz`, extracted to plain text by the script.
If `rockyou.txt` begins with `rockyou.txt` followed by NUL bytes, it is an
unextracted tarball.

## RainbowCrack (level 5)
```bash
rainbowcrack/build.sh
```

This produces `rainbowcrack/bin/{rtgen,rtsort,rtdump,rcrack}` and requires
`build-essential` and `libssl-dev`. Source: Zhu Shuanglei's RainbowCrack 1.2, with
two modern g++/OpenSSL compatibility patches (`#include <cstring>`, updated DES
API, `-lcrypto`). Example tables: lowercase MD5, lengths 1–5, covering roughly
200M passwords in about 1 GB with 10–20 min precomputation:

```bash
cd rainbowcrack/bin
./rtgen md5 loweralpha 1 5 0 4000 20000 tables
./rtsort tables/*.rt
```

This version supports only `md5`, `sha1` and `lm` hashes. The auditor adds
`n5_rainbow_tablas` only if `.rt` tables exist and the hash is raw MD5/SHA1.

### Certificates and encrypted keys (v1.14.0)
**8) Certificates and encrypted keys** under *File audit* opens the format submenu.
Its methods include **1) manual password** (interactive terminal only),
**2) dictionary/wordlist** (own path, or `listar` to choose from `wordlists/`; the
last option, or entering `todos`, concatenates **all** kit lists; the offline
engine equivalent is `--wl @todos`), **3) bounded brute force** (8 charsets: digits,
lowercase, uppercase, their alphanumeric combinations and symbols, lengths 1–24),
**4) GPU brute force**, and **5) CPU+GPU brute force** (v1.20.0/v1.21.0, PKCS#12
only; see below). The later DNI option is described separately.

| Type | What is checked | Tool |
|------|-----------------|------|
| PKCS#12 (`.p12`/`.pfx`) | container MAC, with `-legacy` if needed | `openssl pkcs12` |
| X.509 PEM/DER (`.cer`/`.crt`) | honest verdict: public certificate data, no password | `openssl x509` |
| PKCS#7/CMS (`.p7b`/`.p7c`/`.p7m`) | password recipient (pwri); certificate-only `.p7b` is reported as having no password | `openssl cms` |
| Encrypted PEM private key (PKCS#8 or traditional RSA/EC) | private-key decryption | `openssl pkey/rsa/ec` |
| OpenSSH private key | passphrase; warns if unencrypted | `ssh-keygen -y -P` |
| Java KeyStore (`.jks`) | keystore MAC | `keytool -list` |

Before verification, the file is **recognized by content**, using headers and
OpenSSL probes, not its extension. If `.cer` is actually `.p12` (common in Windows
exports), the auditor warns and treats it as PKCS#12. Tested candidates are never
printed; the recovered password is. The attempt cap is `AUDITOR_CERT_MAX`, default
100,000; **0 = unlimited**. It is read at startup: changing it mid-batch requires
relaunching, not changing an already running process. OpenSSH, JKS and CMS pwri
pass the password as a command argument, visible in `ps` to other local users;
these are the only variants without stdin password passing.

**Engine:** dictionary and brute force run through `cert_bucle.py` in a pool of
parallel **processes** (`AUDITOR_CERT_PAR`, default `nproc`), grouping candidates
into batches of 256 to amortize queue overhead. PKCS#12 verification is
**in-process** with three tiers:
(1) ctypes `libcrypto` `PKCS12_verify_mac`, the same shortcut used by
[crackpkcs12](https://github.com/crackpkcs12/crackpkcs12): verify only the MAC,
without decryption or parsing, also avoiding the legacy provider for RC2/RC4
Windows files; (2) `python-cryptography` for PBMAC1 files (RFC 8696), unsupported
by older libcrypto `PKCS12_verify_mac`; (3) openssl CLI as a last resort.
Measured on Ryzen AI Max+ 395: about 146,000 candidates/s steady state, versus
about 110,000 for locally built crackpkcs12 0.2.11 and about 400 for serial openssl.
The initial probe rejects missing MACs or bad formats before the batch. OpenSSH's
bottleneck is its own bcrypt (about 130 ms CPU per candidate), not the engine.

**GPU (v1.20.0, option 4, PKCS#12 only):** hashcat 7 has no PKCS#12 mode because
its MAC KDF is the RFC 7292 PRF rather than generic PBKDF2, and john lacks one too.
The kit therefore includes `gpu/pkcs12_bf.hip`, a HIP kernel verifying **only the
MAC**, with SHA-1/SHA-256. It enumerates in the CPU path's order, so reported
candidate indices are comparable. The hot path uses 32-bit words in registers;
the per-file constant hash state after `D||S'` is precomputed on the host. Measured
on Radeon 8060S (gfx1151): about 760,000 candidates/s, roughly 5× the CPU path.
Without ROCm/hipcc, the option warns and points to CPU brute force. PBMAC1 and
exotic digests also fall back to CPU (code 2, never a false negative). The binary
builds automatically on first use in `~/.cache/kit-auditoria-claves/pkcs12_bf`;
`AUDITOR_GPU_CRACK` selects another path. It also understands **indefinite-length
BER** from streaming exporters (NSS/Firefox, older openssl, for example FNMT `.p12`
files), reconstructing chunks before MAC calculation. Since v1.24.0, the global
candidate index is **192 bits**: there is no 64-bit overflow cap. Charset 8 at
length 24 (about 1.7·10⁴⁷ candidates) starts without overflow, though at 760k c/s
spaces above 2⁶⁴ take centuries: time, not bit width, is the practical limit.

**CPU+GPU (v1.21.0, option 5, PKCS#12 only):** partitions by candidate index,
GPU `[1..84 %]`, CPU `[84 %..100 %]`, based on separate throughputs. Order is the
same, making global indices comparable with no duplicate attempts. The first
finder kills the other engine. Each has its own process group, so the generator,
driver and workers all terminate without orphans. Before partitioning, a
**preflight** (`--comprobar`) rejects files the GPU cannot verify (PBMAC1, no MAC,
exotic digests). Then the CPU covers the **entire** space, not just its partition.
**APU warning:** on this Ryzen AI Max+ 395, LPDDR5x memory and power budget are
shared, so concurrency *hurts*. Measured for 100M candidates: GPU alone 138 s
(724k c/s), CPU alone 814 s (123k c/s), hybrid 236 s (423k c/s). At 100% CPU,
GPU clocks drop from about 2200 to 1200 MHz. A discrete GPU can benefit from option
5; on this machine, option 4 remains fastest for PKCS#12.

**DNI space (v1.25.0, option 6):** enumerates 10⁸ Spanish DNIs (`00000000`–`99999999`,
official letter from `TRWAGMYFPDXBNJZSQVHLCKE` indexed by `n % 23`) in four formats:
`00000000T`, `00000000t`, `00000000-T`, `00000000-t`, with CPU, GPU and hybrid
engines. The dictionary (`wordlists/dni_mayusculas.txt`, 10⁸ lines generated in
alphabetical order) and all three brute-force engines use the same order, making
timing and finding indices directly comparable. `run_dni_bench.sh` runs the full
comparison and writes a summary plus `bench_dni_<fecha>.log`.

**CLI and resume (v1.25.0):** the certificate section has a noninteractive
interface for long-running batches and automation:

```
./auditor_generico.sh --tipo cert-crack --modo dictionary \
    --ruta cert.pfx --wl wordlists/dni_mayusculas.txt
./auditor_generico.sh --tipo cert-crack --modo brute-cpu \
    --ruta cert.pfx --dni-formato mayus --ultima-palabra 07749867V
```

`--modo` supports `dictionary` with `--wl ruta|all`, and `brute-cpu`, `brute-gpu`,
`brute-both` with `--dni-formato mayus|min|guion-mayus|guion-min` or
`--juego 1-8 --longitud N`. When interrupted or capped without a match, it prints
the exact continuation command (`… --ultima-palabra '<último candidato probado>'`).
With `--wl all`, resume locates the word in the active list and skips earlier
lists. Progress includes elapsed time, for example
`14 507 776 candidates tested over 00:01:42…`.

**GPU dictionary (v1.27.0, PKCS#12 only):** the HIP kernel reads a dictionary
line-by-line (`--wl fichero|-`), with `--desde` skipping tested lines. Line number
is the global index, comparable to CPU. The menu asks CPU/GPU; CLI uses
`--modo dictionary --motor gpu`, also supporting `--wl all` and resume (the printed
command includes `--motor gpu`). GPU skips words longer than 24 characters and
warns when the list is exhausted; use CPU for long passwords.

### DNI utilities (v1.26.0)
Under *Others* → **9) DNI utilities**: **1) Check a DNI** validates the official
letter (8-digit number modulo 23, table `TRWAGMYFPDXBNJZSQVHLCKE`) in formats
`12345678Z`, `12345678-Z`, `12345678z`, `12345678-z`. It distinguishes an incorrect
letter (exit 1) from an unrecognized format (exit 2). **2) Generate random DNIs**
uses `secrets` for a number between 0 and 99,999,999, padded to eight digits, plus
its letter. Equivalent CLI:

```bash
./auditor_generico.sh --tipo dni-utils --modo comprobar --dni 12345678Z
./auditor_generico.sh --tipo dni-utils --modo aleatorio --cantidad 3
./auditor_generico.sh --modo dni --dni 12345678-Z   # alias: check
./auditor_generico.sh --modo dni                    # alias: generate one
```

### URL OSINT: phishing analysis (v1.28.0)
Under *Others* → **10) OSINT: URL / domain analysis (phishing)** or `--tipo osint`.
Given a link, typically a shortened phishing-SMS URL, it reconstructs the
infrastructure without a `whois` binary or account-based APIs (RDAP JSON via
`rdap.org`):

- **Redirect chain**, one hop at a time, showing hosting-revealing headers
  (`Server`, `X-ServerIndex`, `Via`) and session cookies.
- **TLS certificate** of the final page (issuer and expiry: a new Let's Encrypt
  certificate for a long-established bank is a clue).
- Full **DNS** (A/AAAA/CNAME/NS/TXT), **rDNS** and **RDAP for each contacted IP**:
  network, owner, `abuse` contact, including the actual connection IP behind a CDN
  by reading `remote_ip`, not just DNS.
- **Domain RDAP:** registrar, registration and expiry dates; warns under 90 days old.
- **Final-page title and brands** (banks, telecoms, AEAT…).
- Optional `--todo`: ping and traceroute.

Privacy (`--privado`): `directo` is default and exposes your IP to the target;
`doh` encrypts DNS with Cloudflare and Quad9 fallback so the ISP cannot read the
queries; `tor` routes HTTP/RDAP through Tor SOCKS5 at 127.0.0.1:9050. The target
sees a Tor exit, not your IP. Ping/traceroute are disabled because ICMP/UDP do not
pass through Tor.

```bash
./auditor_generico.sh --tipo osint --url 'https://bito.li/ELV2Z'
./auditor_generico.sh --tipo osint --url 'http://rubioledesma.com' --todo
./osint_url.sh https://ejemplo.com --privado doh --max-saltos 6
./osint_url.sh https://ejemplo.com --privado tor --dry-run   # plan without network access
```

Exit codes: 0 analysis completed (each failed step warns separately), 2 usage error,
3 unreachable URL. The final summary warns if the last IP belongs to Cloudflare:
the original hosting remains hidden by its proxy; DNS history (SecurityTrails,
etc.) is needed for more information.

### Campaign OSINT: phishing correlation from .eml (v1.51.0)
Full end-to-end process (evidence handling, cluster reading guide, abuse
escalation): [`docs/auditoria-phishing.md`](docs/auditoria-phishing.md).
Under *Others* → **OSINT campaign: phishing correlation from .eml** or
`--tipo osint-campana`. Where `osint_url.sh` analyses one link, `osint_campana.py`
ingests a whole folder of saved phishing emails (`.eml`) and answers *who is behind
the campaign* by correlating every message against the others:

- **Per-message IOCs**: relay IPs from the `Received` chain (internal networks
  excluded), `Return-Path`, DKIM `d=`/`s=`, `Feedback-ID` tag, `X-EnvId`,
  `Message-ID` pattern (`aliyun_dm_auto`, `postfix_numeric_triple`, Outlook…),
  defanged URLs (`hxxps`, `[.]`), destination hosts, shared query tokens and a
  body SHA-256.
- **Correlations**: values shared by more than one message — relay IP, destination
  host, query token, DKIM selector family, Feedback-ID tag, Message-ID pattern.
  Compromised sender domains change daily; the shared infrastructure does not.
  Signature-footer hosts (social networks, CDNs) are filtered as noise.
- **Optional enrichment** (`--enriquecer`, no account or key): rDNS, RDAP per IP
  (network, country, abuse contact via `rdap.org`), RDAP per domain (registrar,
  creation, expiry) and `crt.sh` certificate history (count and first/last
  issuance — a burst of certificates days before the attack reveals when the
  domain was taken over). `--privado doh` resolves domains through dns.google
  instead of the local resolver. Without `--enriquecer` the tool never touches
  the network.

```bash
./auditor_generico.sh --tipo osint-campana ~/Descargas            # offline report
./auditor_generico.sh --tipo campana-phishing ~/correos --enriquecer
python3 osint_campana.py aviso1.eml aviso2.eml --json > campana.json
python3 osint_campana.py ~/Descargas --dry-run                    # list .eml only
```

Exit codes: 0 analysis completed (failed enrichments are annotated per IOC),
2 usage error, 3 no readable `.eml`. Output is a human report or stable-key JSON
(`schema_version: 1`). The same module ships in the Windows and macOS ports as the
`osint-campana` mode (pure stdlib, works on the embedded interpreters).

### Dirty Frag detection (v1.52.0)
`--tipo dirtyfrag` (aliases `dirty-frag`, `page-cache-write`): read-only local
detection of the Dirty Frag page-cache-write LPE class — CVE-2026-43284
(xfrm-ESP, needs unprivileged user namespaces) chained with CVE-2026-43500
(RxRPC). Patch status and exposure are judged separately per path
(`esp4`/`esp6`/`rxrpc`), with per-signal evidence and confidence: local
package changelogs of the *running* kernel, mainline base ≥ 7.1 (both fixes
merged May 2026), pre-introduction kernels, module inventory (loaded/builtin/
on-disk/absent), effective load policy (`install … /bin/false`,
`modules_disabled`) and the unprivileged-userns policy. Verdicts:
`VULNERABLE` / `PROBABLEMENTE_PARCHEADO` / `MITIGADO` / `PARCIALMENTE_CUBIERTO`
/ `INCONCLUYENTE`; `--json` emits a stable-key document (`schema_version: 1`).

```bash
./auditor_generico.sh --tipo dirtyfrag                 # read-only verdict
./auditor_generico.sh --tipo dirty-frag --json
sudo ./auditor_generico.sh --tipo dirtyfrag --mitigar  # upstream block (root)
sudo ./auditor_generico.sh --tipo dirtyfrag --sin-mitigar
```

`--mitigar` writes a kit-managed `/etc/modprobe.d/dirtyfrag.conf` (atomic,
marker-guarded; foreign files are never touched), `rmmod`s loaded modules
without forcing, aborts if IPsec is in use, and drops caches last. The
upstream PoC is deliberately not run by the mode: it pollutes the page cache
even when it fails (`echo 3 > /proc/sys/vm/drop_caches` or reboot after it).
Exit codes: 0 usable verdict or completed action, 2 usage error, 3 inconclusive
diagnosis or incomplete action.

### Countermeasures (v1.53.0)
`--tipo contramedidas` (aliases `counterattacks`, `counterattack`, `bomba-zip`,
`zip-bomb`, `honeypot`, `contragolpes`): active defense — give the attackers
something to bite, and count how many bite.

- `--zipbomb --destino DIR [--tamano-mb N]`: generates `bomb.gzip` (a real gzip
  bomb), an Apache snippet that serves it to classic scanner paths (`.env`,
  `wp-login.php`, `xmlrpc.php`, `wp-config.php`, `shell.php`, `adminer.php`,
  `wp-includes/`) behind a fake `Content-Encoding: gzip` + 10 GiB
  `Content-Length`, logging every bite to `honeypot-hits.log` (`env=honeypot`
  filter), plus a self-contained `publicador_honeypot.py` that forwards hits
  incrementally to 40all-analytics.
- `--servir [--interfaz I] [--puerto N] [--log F] [--duracion-seg N]`: stdlib
  HTTP honeypot (loopback by default); records ip/path/UA/host as JSONL and
  answers GET/HEAD with a boring Apache 404, POST with 200, CONNECT with
  403 and other methods with 405.
- `--draugrtector --clonar [--destino DIR] [--forzar]` and
  `--draugrtector --comando setup|check|up|status|panel|alerts|down [--dir DIR]`:
  on-demand download and passthrough to the upstream `draugr.sh`. Never
  vendored: upstream ships no license.
- `--golpes [--hits F] [--alertas F] [--dias N] [--publicar --url-eventos URL]`:
  counts who fell (one event per bite, plus DraugrTector alerts) and publishes
  v1 envelopes (`Honeypot.ZipbombHit.v1`, `Honeypot.DraugrAlert.v1`) to
  40all-analytics `POST /api/analytics/events`. EventIds are content
  addresses (sha256 of the line): re-sending the same line is a DUPLICATE
  (200) and every distinct line is a new immutable event. Query totals with
  `GET /api/analytics/honeypot/summary`.

Exit codes: 0 action completed, 2 usage error, 3 action not executable or
partially published. The HTTP honeypot binds loopback by default
(`--interfaz 0.0.0.0` to expose it). Deployment details and references:
`docs/contramedidas.md`.

### PHP/OWASP Swiss Army knife (v1.9.0)
- **`--modo java-audit` / `--modo jvm`:** nondestructive local Java4Shell audit
  ([CVE-2026-114938](https://www.cert.europa.eu/publications/security-advisories/2026-021/)).
  Checks discovered JVM versions, x86-64 CPU/AVX-512 flags, effective
  `UseBASE64Intrinsics`, active Java processes and mitigations visible in their
  arguments/environment. `--ruta DIR` inspects manifests/configuration and flags
  Base64 calls as surfaces needing data-flow review:

```bash
  ./auditor_generico.sh --modo java-audit
  ./auditor_generico.sh --modo java-audit --ruta /ruta/al/proyecto
  ```

  Version/CPU/intrinsic results show exposure conditions, not proof that an
  application accepts remotely controlled Base64. No exploit is sent: a real
  payload may cause memory corruption, crash or code execution. After upgrading,
  restart active JVMs and inventory again. Distribution packages may carry backports
  without changing `java -version`; recognized Debian packages are compared, but
  other vendors must be checked against their advisory.
- **`--modo cve` (PHP → 3):** runs vendored MIT Masriyan/php2shell research against
  the target, verifying the CVE-2026-109618/109619 `session.upload_progress`
  primitive with an inert probe. `--activo` adds filter bypass and a race;
  `--sink-scan` looks for include/LFI to complete the RCE chain. Weaponized RCE
  remains nonpublic; the 9bie, ikow and syrex1013 repositories documented in
  CHANGELOG contain research/detection rules.
- **`--modo estatico` (PHP → 4):** static audit of YOUR PHP code, 16 rules,
  severities and `file:line`, inspired by Vulny-Code-Static-Analysis/vuln-scan/Cobra,
  without dependencies.
- **`--modo owasp` (Web → 5):** about 20 OWASP reconnaissance requests (headers,
  cookies, `.git`/`.env`, reflected XSS, error SQLi, open redirect, CRLF, TRACE,
  sensitive data, optional XXE). Ideas from frohrer.com's top 10; every finding
  is a clue requiring confirmation.
- **`--modo node2shell` (Web → 6):** Node2Shell
  ([CVE-2026-111497](https://github.com/advisories/GHSA-9v8h-qqgm-4m35)), Node.js
  Brotli decoder out-of-bounds write before 22.23.4/24.22.1/26.12.1, reachable
  through `Content-Encoding: br` request bodies. Two phases: **0) Check** whether
  the endpoint decodes br; **1) Attack** uses 5 deterministic mutations of a real
  Brotli stream, delivered in 1-byte chunks to force streaming decoding, the
  vulnerable path. A restart monitor distinguishes process crashes from application
  errors. Needs `pip install brotli`. No RCE is claimed without a public PoC;
  a confirmed crash establishes a memory-corruption primitive.
- **`--modo litellm` (Web → 7):** LiteLLM 1.107.0's 2026-10-21 supply-chain
  compromise (cook.pth / PRIVCOLLECT / sitecustomize.py in the environment's lib;
  exfiltration to `hxxp://www.litellm.dev/healthcheck`). Checks a remote proxy
  (`--url`), unpacked Python environment (`--ruta`) or this machine (`--sistema`),
  never executing suspicious Python. If your environment ever had 1.107.0,
  rebuild and rotate credentials; uninstalling the package does not clean startup files.
- **`--modo sshole` (Others → 6):** *sshole
  [CVE-2026-123158](https://nvd.nist.gov/vuln/detail/CVE-2026-123158), the Nov-2026
  musl/Alpine sshd password bypass. A 257–1024-byte password can enter an account
  WITHOUT a password when sshd checks without PAM (Alpine default). Check this
  machine (`--sistema`), a remote host (`--host`, banner+auth methods), or exploit
  (`--host H --explotar --usuario root`, two 512/700-byte attempts, or one with
  `--longitud` for 256/257/1024/1025 boundary controls). Fix: OpenSSH 10.6p2 or the
  Alpine branch backport, plus **sshd restart**; without a patch, set
  `PasswordAuthentication no`. glibc/PAM/Dropbear are unaffected. Codex review
  refined the model in v1.12.1: besides a shadow field exactly `*`, **a SHA-`$5$`/
  `$6$` account** must supply algorithm and salt. `keyboard-interactive` uses PAM
  and is **not** a vector; only exact `password` is. `PermitRootLogin
  prohibit-password` protects root. Accepted long-password login without an Alpine
  banner is `LOGIN_ACEPTADO_NO_ATRIBUIDO` until musl and shadow are corroborated
  on the server.

### Real tests and convenience (v1.8.0)
- **PHP:** `--modo php` does not retreat to a checklist when the version is hidden.
  It performs active probes: exposed downloads (`index.php~/.bak/.old`,
  `composer.json`, `.env`), phpinfo, `php://filter` LFI, **cross-request leakage**
  (CVE-2026-109619: marked request + 20 on one connection; a reappearing marker
  indicates stale state), and **OOM** (CVE-2026-109618: 16 MB POST then immediate
  GET; 5xx is suspicious, 413 means PHP may not be reached). The checklist follows
  as reference. `--sin-oom` skips the large POST.
- **Handshake-capturing evil twin:** 12 s of airodump BEFORE deauthentication to
  identify real associations, targeted client deauthentication and a clear warning
  if nobody is connected to the real AP.
- **MAC** (`--modo mac`, Network adapter → 5): randomize (`--mac random`), set
  (`--mac AA:BB:...`) or restore factory MAC (`--restaurar`). Tested: random →
  internet retained → restore.
- **Live scan** (`--modo vivo`, Scanning → 3): `watch --color -d` and
  `nmcli device wifi list --rescan yes` every 5 s, no monitor mode. Warns and falls
  back to classic scanning if tools or a terminal are missing.
- **Interface with `activar`:** enter `activar` at a monitor-interface prompt to
  enable it now. All choices are numbered: `1` = plan, `2` = real test, `1..N` =
  listed interface; the original words remain accepted.
- **KRACK clarification:** targets the connecting CLIENT's supplicant. Checking
  your machine shows only whether you are patched. For an active test, emit an AP
  with `wifi-evil-twin` and connect the target device (an older phone/tablet);
  the relevant patch is the attacked client's.

### Interface reset (v1.7.0)
**WiFi · Network adapter → 4) Reset interface**, or
`--modo reset [--interfaz X] [--con-driver]`, takes the link down/up, starts
NetworkManager if stopped and reconnects saved profiles. PCI driver rebinding
(`--con-driver`) power-cycles the entire adapter, useful when mt7925 hangs after
monitor/evil-twin experiments. It does not act on monitor-mode interfaces.

### Connect to WiFi and save a reconnection script (v1.37.0)
**WiFi · Network adapter → 6) Connect to a WiFi network**:
`--tipo wifi-conectar --ssid "MiRed" [--pass *** [--interfaz X]
[--script ruta] [--espera 25]`.

- Asks for the password **without echo** (`read -s` in console, password box in
  graphical menus). Omitting CLI `--pass` with a terminal also prompts securely.
- **Writes the `.sh` script first**, default `~/wifi-<ssid>.sh`, mode `700`, with
  the plaintext password, **then** runs `nmcli device wifi connect`. If the
  connection kills SSH on the same interface because the IP changes, the script
  is already on disk: reconnect through another route or execute it when back.
  NetworkManager also saves the profile and reconnects automatically.
- The generated script retries and checks for `--espera` seconds that the
  interface's active profile belongs to that network. Exit 0 means connected,
  1 means not connected.
- Honest verification: nmcli accepting a request with the wrong active SSID
  still returns 1 and reports the mismatch.

### Event log: post-mortem after outages (v1.40.0)
Small boards such as Orange Pi Zero may hard-reset when entering monitor mode or
changing MAC. SSH is lost, and sometimes the board remains down until manually
rebooted. An on-disk **event log** records what happened:

- Each relevant WiFi operation is immediately `fsync`ed into `eventos.log` beside
  scan logs, for example `~/auditoria_logs/eventos.log`: MAC changes (old → new),
  monitor enable/disable, each reconnection attempt (`wpa_cli
  reassociate/reauthenticate`, output, DHCP client and return code), scan start or
  interruption with elapsed seconds/final AP count, and connection nmcli return
  code/active profile. Deferred cycles also record launch type, interface, systemd
  use and log path.
- Read **after reboot** with `--tipo eventos`, alias `bitacora`, `--lineas N`
  (default 40), or WiFi → Network adapter → 7. Immediate disk `fsync` preserves
  it across power loss: it may be the only evidence after a board never returns
  over SSH.

### Reconnection without NetworkManager and XR819 limits (v1.39.2–v1.41.1)
Without `nmcli`, as on lightweight Armbian images, the kit tries logged layers:

1. `wpa_cli` `reassociate` → `reauthenticate` → `reconnect`, **not trusting a
   successful response alone**: after each accepted command it waits up to 8 s for
   `wpa_cli status` to show `wpa_state=COMPLETED`. `reauthenticate` can reply `OK`
   without completing WPA2-PSK association.
2. Request an IP through the available client: `dhcpcd -n` → `dhclient -1` →
   `networkctl renew/reconfigure`.
3. If still without IPv4, use `ifdown`/`ifup` on ifupdown images, or restart the
   supplicant systemd unit discovered with `list-units`
   (`netplan-wpa-<iface>`, `wpa_supplicant@<iface>`).

With `nmcli`, behavior is unchanged: NetworkManager reconnects saved profiles.
The above is only the alternative branch, not a change for NM desktops.

**Measured test-bench limit (Orange Pi Zero, XR819 / `xradio_wlan`):** no applied
runtime MAC change survived, whether supplicant was running, disconnected, its
unit stopped or the interface down. The radio remains dead until a physical
restart; the original MAC returns on boot. The kit detects the driver and
**warns before trying**, still performs the requested change and logs it. This is
a radio-firmware limitation, not a kit limitation.

### Capture browser and PHP section (v1.6.0)
- Enter **`navegar`** at any WiFi/file-audit path prompt to list the most recent
  crackable captures in a chosen directory (default `~/capturas_wifi`), each
  annotated with its endpoint `[ESSID · BSSID · ch]`, and select by number.
  After the valid-hash filter, answering **`eliminar`** at the selection prompt
  deletes the invalid captures, re-lists the survivors, and only then asks for
  the target number.
- **Web audit → PHP** (`--modo php --url …`) makes about 13 bounded GETs: version
  fingerprint, core **CVE-2026-109618/109619** verdict (unauthenticated RCE and
  memory leak, CVSS 9.2, PHP 5.4–8.5.11; fixes 8.5.12/8.4.27/8.3.36/8.2.35;
  ≤8.1 EOL without a fix), exposed phpinfo and
  `php://filter/convert.base64-encode` LFI. `--modo php-checklist` prints the
  classic 14-vector checklist (bugbase top 10, hacktricks, exploit-function gist,
  netsolutions). Tested on a real PHP 8.4 server: version, phpinfo and LFI were
  detected correctly.

## Quick self-check
No wordlist downloads required:

```bash
for script in auditor_generico.sh wordlists/descargar_wordlists.sh rainbowcrack/build.sh \
  run_captura_wifi.sh run_captura_wifi_wps.sh run_reaver_largo.sh run_mascara_larga.sh; do
  bash -n "$script" || break
done
python3 -m unittest -v test_kit test_wifi_capture test_wps_capture test_wifi_monitor \
  test_escaneo_wpsplinter test_oui_lookup test_extras test_regresiones
# test_extras_web opens a local socket; run it where local sockets are allowed:
python3 -m unittest -v test_extras_web
python3 demo_controles.py

printf 'prueba\n' > /tmp/prueba.txt
printf 'solo_demo_ficticio_03!\n' > /tmp/demo-lista.txt
7z a -p'solo_demo_ficticio_03!' -tzip /tmp/prueba.zip /tmp/prueba.txt
./auditor_generico.sh --yes --nivel 1 --wl /tmp/demo-lista.txt /tmp/prueba.zip
# expected: hidden candidate and verification=ok in resultado.txt
```

## Languages (Spanish and English)
All first-party text in the kit (menus, dialogs, warnings, plans and results
of `auditor_generico.sh`, the `extras_*.py` modules and the helper scripts) is
translated into English. Spanish is the default language and the hard
fallback: without Python or without the catalog, the tool keeps speaking
Spanish.

- **Choosing a language**: `--idioma en` (or `es`) on the command line,
  `AUDITOR_IDIOMA=en` as an environment variable, or the saved preference at
  `~/.config/kit-auditoria-claves/idioma`. Precedence: `--idioma` >
  `AUDITOR_IDIOMA` > preference > Spanish. The first time you enter the
  interactive menu (with a screen or a keyboard) the tool asks
  `Idioma / Language` and stores your choice; with piped stdin or in CLI it
  never asks. `--idioma preguntar` forces the question.
- **Catalogs**: `i18n/es.json` and `i18n/en.json`, one flat
  `key → text` JSON per language. Keys are semantic
  (`menu.wifi.title`, `cli.dni.check_plan`) and holes travel as
  `{brace_fields}` that the tool fills in.
- **Contributing translations**: locate the key in `i18n/es.json` (the
  canonical text lives there), keep the `{like_this}` fields, add the twin
  entry with the translation in `i18n/en.json`, and verify with
  `python3 i18n.py --comprobar` (key and field parity) and
  `python3 -m unittest test_i18n`. Every new string must land in both files
  in the same commit.
- **What is NOT translated**: machine markers (`ARTEFACTO=`, `MONITOR=`, the
  `Plan: ` prefix), file headers, third-party tool output and secrets.

## Credits
- Wordlists: Daniel Miessler's [SecLists](https://github.com/danielmiessler/SecLists).
  Check each list's license and provenance before redistribution. The downloader
  does not add their contents to the repository.
- Cracking: hashcat and John the Ripper jumbo, each under its own license.
- RainbowCrack 1.2, Zhu Shuanglei — `rainbowcrack/disclaimer.txt`. It contains a
  warranty disclaimer but does not itself clarify redistribution rights. Check
  them before publishing a copy of the code.

## Demonstration limits
A strong, unique password stored with a suitable function has very different
resistance from a fast unsalted hash. Offline attempts against an acquired hash
and online login attempts have different limits. See
[OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
and [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html).
