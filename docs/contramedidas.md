# Contramedidas (counterattacks)

Apartado de defensa activa del kit: en lugar de solo auditar lo propio, se
ofrece a los atacantes munición mordible y se **cuenta quién cae**. Todo el
conteo desemboca en 40all-analytics como eventos con el sobre v1 del outbox,
así que los "caídos" se consultan igual que el resto de la analítica.

Aviso de uso: los artefactos se escriben siguiendo enlaces simbólicos, así
que usa **directorios privados y sin privilegios** (no `/tmp` compartido, no
root) para `--destino`, `--log` y el fichero de estado del publicador.

## Piezas

### 1. Zipbomb (bomba de descompresión para escáneres)

`--tipo contramedidas --zipbomb --destino DIR` genera tres artefactos:

- `bomb.gzip`: un fichero gzip real (por defecto 4 GiB descomprimidos,
  `--tamano-mb` lo ajusta). El truco no está en el fichero sino en las
  cabeceras: se sirve con `Content-Encoding: gzip` y un `Content-Length` de
  10 GiB, de modo que el escáner que descomprime en memoria se hincha él solo.
- `honeypot-rules.conf`: snippet para los VirtualHosts de Apache. Reescribe
  las rutas que solo pide un escáner (`.env`, `wp-login.php`, `xmlrpc.php`,
  `wp-config.php`, `shell.php`, `adminer.php`, `wp-includes/`) a `/bomb.gzip`
  con `[L,env=honeypot]`, y añade un `CustomLog` filtrado por esa variable:
  cada mordisco deja una línea `sitio IP fecha "petición" status` en
  `honeypot-hits.log` (el mordisco aparece también en el access log normal:
  ver nota en §4).
- `publicador_honeypot.py`: script autocontenido (solo stdlib) que lee el
  registro incrementalmente (offset + inodo en fichero de estado: detecta
  rotación y truncado, y no da por leída una línea incompleta) y envía **un
  evento por mordisco** a 40all-analytics. El `eventId` es el `sha256` de la
  línea: inmutable e idempotente por contenido (reenviar la misma línea es
  DUPLICATE 200; líneas idénticas registradas por separado se deduplican en
  el servidor). Semántica de fallos: los rechazos definitivos (400/409) se
  registran y no bloquean; cualquier fallo de red/5xx deja el offset sin
  avanzar (rc 3) y el siguiente ciclo reintenta la ventana (las líneas ya
  aceptadas vuelven como DUPLICATE). Limitación documentada: en una rotación
  con fichero nuevo se arranca de cero y se pierden las líneas pendientes del
  anterior que no cupieron en el ciclo anterior.

Despliegue típico en el servidor (systemd timer cada 5 min):

```
publicador_honeypot.py --hits /var/log/apache2/honeypot-hits.log \
    --state /var/lib/honeypot-publisher/offset \
    --url http://127.0.0.1:8004/api/analytics/events
```

### 2. Honeypot HTTP

`--tipo contramedidas --servir [--interfaz 127.0.0.1] [--puerto 8088] [--log F]
[--duracion-seg N]`: servidor HTTP de solo stdlib que escucha en loopback por
defecto (`--interfaz 0.0.0.0` para exponerlo). Anota cada sonda (ip, método,
ruta, User-Agent, Host) en JSONL y responde GET/HEAD 404, POST 200, PUT/DELETE/
OPTIONS 405, CONNECT 403. Drena cuerpos con `Content-Length` válido hasta 1 MiB
y cierra la conexión en cuerpos mayores, chunked o con longitud inválida (nada
de lecturas sin límite en memoria). Pensado para caracterizar escáneres en una
red propia; para exposición directa pública añade límites de hilos/tiempo en
un reverse proxy delante.

### 3. DraugrTector (detección de agentes ARTEX)

[`DraugrTector`](https://github.com/afernandesvigo/draugrtector) es el
honeypot del paper *Provoking the Harness: Active Server-Side Identification
of ARTEX and Exposure of Its Host's IP Address* (Zenodo DOI
[10.5281/zenodo.25082591](https://doi.org/10.5281/zenodo.25082591)). Sirve un
nodo Ethereum falso con servicios señuelo (Redis, Elasticsearch, API Docker,
telnet) y un host trampa TLS; leyendo sus propios logs detecta de forma
determinista (sin modelos de lenguaje) si quien ataca usa el framework agéntico
ARTEX, y en la señal S3 **recupera la IP real del host** que ejecuta ARTEX
aunque ataque tras un proxy.

El kit NO lo vendoriza (upstream sin LICENSE): `--draugrtector --clonar` lo
descarga on-demand y `--draugrtector --comando up|check|status|panel|alerts|down`
es un passthrough a su `draugr.sh`. Requisitos upstream: Docker (o
podman-compose), dos registros DNS A (nodo y trampa), certificado para el
nodo y los puertos 443/8545/2375/6379/9200/30303. El panel escucha solo en
127.0.0.1 (túnel SSH). En un servidor que ya sirve producción por 443, se
ruta por SNI con HAProxy: `eth.<dominio>`/`signer.<dominio>` van al honeypot y
el resto a Apache (que escucha en loopback :4443).

El watcher de DraugrTector vierte alertas JSON en `logs/alerts.jsonl` con el
formato upstream `{"ts": ISO-8601Z, "verdict", "signal", "source_ip", ...}`
(S3 añade `real_ip`: la IP real del host ARTEX). El modo `--golpes` las
convierte en sobres `Honeypot.DraugrAlert.v1` usando el `ts` de la propia
alerta como `occurredAt` y aplicando la ventana `--dias`; las líneas sin
`signal` o sin `ts` reconocible se descartan y se contabilizan en
`descartes`.

### 4. Conteo de caídos (`--golpes`)

Resume mordiscos de la zipbomb (ventana `--dias`, por defecto 30) y alertas de
DraugrTector, y con `--publicar` los envía a la ingesta REST de
40all-analytics. Los `eventId` son direcciones de contenido (ver arriba).
**Una sola vía de publicación por despliegue**: en el servidor manda el timer
del publicador; `--golpes --publicar` es para backfills manuales y puede
duplicar el conteo si convive con el timer.

Nota: los mordiscos también aparecen en el access log normal del vhost (el
`CustomLog` con `env=honeypot` es aditivo); exclúyelos con `env=!honeypot` en
el CustomLog principal si molestan.

- `POST /api/analytics/events` acepta el sobre v1 exacto del outbox (mismo
  parser anti-corrupción y la misma idempotencia por `eventId` que el
  listener de Kafka; origen registrado como `rest-ingest`). Exige
  `Content-Type: application/json` (415 en caso contrario) y `schemaVersion`
  1. 201 almacenado, 200 duplicado, 400 sobre inválido (incluido payload con
  `null`), 409 `eventId` reutilizado con otro contenido.
- `GET /api/analytics/honeypot/summary?from=&to=` devuelve por día UTC y
  `eventType` el número de eventos y de IPs únicas (prefijo `Honeypot.`; ni
  `null` ni `""` cuentan como IP).

## Contrato de eventos

| Campo | Zipbomb | Draugr |
| --- | --- | --- |
| `eventId` | `sha256("zipbomb\|" + línea de log)` | `sha256("draugr\|" + sha256(línea JSON))` |
| `eventType` | `Honeypot.ZipbombHit.v1` | `Honeypot.DraugrAlert.v1` |
| `occurredAt` | el timestamp de la línea (offset Apache interpretado) | `ts` de la alerta upstream (conserva milisegundos) |
| `producer` | `generic-auditor-contramedidas` (único para ambas vías: mismos bytes del sobre) | idem |
| `aggregateType`/`aggregateId` | `honeypot`/`zipbomb` | `honeypot`/`draugrtector` |
| `payload` | `ip`, `site`, `day`, `path` | `ip`, `real_ip`, `signal`, `verdict`, `raw` (hasta 2000 chars) |

## Referencias (de qué bebe esto)

- **DraugrTector** — A. Fernandes Vigo et al., 2026.
  <https://github.com/afernandesvigo/draugrtector>. Paper y datos: Zenodo DOI
  10.5281/zenodo.25082591. Señales S1/S1r/S2/S3/S4/S4c/S5 definidas por el
  upstream; el kit solo lo despliega y publica sus alertas.
- **Zipbomb / honeypot de rutas de escáner** — las reglas "40-ALL HONEYPOT
  RULES" propias del servidor 40all (Apache `mod_rewrite` +
  `Content-Encoding` falso), técnica emparentada con las *decompression
  bombs* (42.zip). El registro de caídos y la ingesta en analytics son
  añadidos de este kit.
- **Sobre v1** — contrato del outbox de `40all-back`
  (`eventId/eventType/schemaVersion/occurredAt/producer/aggregateType/
  aggregateId/aggregateVersion/payload`), parser en
  `40all-analytics/adapters/in/kafka/EnvelopeParser.java`.
