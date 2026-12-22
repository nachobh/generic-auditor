# Auditoría de campañas de phishing con el kit / Phishing campaign auditing

English summary: end-to-end process to identify *who is behind* a phishing
campaign using only evidence you already own (saved `.eml` files) plus
keyless passive sources (RDAP, crt.sh, rDNS). Tooling: `osint_campana.py`
(Linux `--tipo osint-campana`; Windows/macOS ports `osint-campana` mode) and
`osint_url.sh` for single links. Body in Spanish.

## 0. Principios

- **La evidencia manda.** Todo parte de los `.eml` guardados (Outlook/Thunderbird
  → «Guardar como .eml»). No se reenvía nada al atacante ni se pincha ningún
  enlace durante la auditoría.
- **Fuentes pasivas sin cuenta.** RDAP (`rdap.org`), transparencia de
  certificados (`crt.sh`), rDNS y DNS. Nada de VirusTotal/SecurityTrails con
  API-key: son complementos opcionales, nunca necesarios.
- **Offline por defecto.** `osint_campana.py` sin `--enriquecer` no toca la red;
  el enriquecimiento es explícito y sabe a qué terceros te expone (rdap.org y
  crt.sh ven tu IP; el objetivo NO te ve, porque no se le consulta a él).
- **Huella > contenido.** Los dominios remitentes cambian cada día (son webs
  comprometidas); lo que no cambia es la infraestructura compartida.

## 1. Recolección

Guarda TODOS los correos de la campaña en una carpeta (`.eml`), incluidos
rebotes y notificaciones de entrega: los rebotes delimitan la oleada temporal
y a veces revelan el servidor emisor real. Nómbralos con fecha si puedes.
Los avisos de abuso que envíes guárdalos también (`.txt`/`.eml`): la cronología
de avisos y respuestas es evidencia de persistencia del operador.

## 2. Extracción y correlación (offline)

```bash
./auditor_generico.sh --tipo osint-campana ~/Descargas          # informe legible
python3 osint_campana.py ~/Descargas --json > campana.json      # para procesar
```

Por mensaje extrae: IPs de rebote de la cadena `Received` (descarta redes
internas), `Return-Path`, DKIM `d=`/`s=`, etiqueta `Feedback-ID`, `X-EnvId`,
patrón de `Message-ID`, URLs des-armadas (`hxxps`, `[.]`), hosts de destino,
tokens de consulta y SHA-256 del cuerpo. Luego agrupa los valores compartidos
por más de un mensaje. Cómo leer cada tipo de clúster:

| Clúster | Qué significa |
| --- | --- |
| `ip_relay` | El servidor que realmente envió. Varios correos → misma máquina o mismo pool. Es el IOC más fuerte. |
| `patron_message_id` | El generador de Message-ID es software, no humano: `aliyun_dm_auto` = Alibaba Cloud Direct Mail; `postfix_numeric_triple` (`<unixms.pid.random@…>`) = el mismo Postfix/script en hosts distintos. |
| `familia_selector_dkim` | `aliyun` = firmado con DKIM de Alibaba DM: aunque el dominio remitente sea una web comprometida, el envío pasó por Alibaba. |
| `etiqueta_feedback` | `alibabak_SmtpBatch` = misma cuenta/producto de envío masivo. |
| `token_consulta` | Un `?XXXX=YYYY` idéntico en correos de "campañas" distintas es la misma plantilla/builder. |
| `host_destino` | Landing compartida entre correos. Si además aparece como remitente en otro correo, el atacante reutiliza sus propias víctimas. |

Los hosts de pie de firma (redes sociales, CDN) vienen filtrados como ruido
(`RUIDO_HOSTS`); si tu campaña usa otros, añádelos ahí.

## 3. Enriquecimiento pasivo

```bash
python3 osint_campana.py ~/Descargas --enriquecer --json > campana.json
python3 osint_campana.py ~/Descargas --enriquecer --privado doh   # DNS vía dns.google
```

Por IP: rDNS + RDAP (nombre de red, país, contacto `abuse`). Por dominio:
RDAP (registrar, alta, caducidad) + `crt.sh` (nº de certificados y
primera/última emisión) + registros A. Lecturas útiles:

- **Red + abuso** → a quién va el aviso de abuso (el `abuse-mailto` del RDAP;
  si falta, al registrar del dominio emisor).
- **Dominio veterano comprometido**: alta hace años + certificados viejos +
  contenido de phishing = web hackeada, no dominio registrado para el fraude.
- **Ráfaga en crt.sh**: certificados emitidos en bloque días antes de la oleada
  delatan cuándo se apropió del dominio o cuándo montó la landing.
- **El patrón de Message-ID cruza brazos**: en la campaña SEUR de dic-2026 el
  mismo `postfix_numeric_triple` unía 187.7.205.27 (brazo "SEUR") y 45.43.75.70
  (brazo "paquete"), mientras `aliyun_dm_auto` + `alibabak_SmtpBatch` unían el
  brazo Alibaba — tres frentes, un operador.

Cadencia: el script duerme 1,5 s entre consultas y reintenta 429/5xx con
backoff; crt.sh es notoriamente lento — los fallos se anotan por IOC y el
informe sigue siendo válido.

## 4. Un enlace suelto

Si solo tienes el URL (SMS, chat), usa el hermano:
`./auditor_generico.sh --tipo osint --url 'https://…'` (cadena de
redirecciones, TLS, DNS/rDNS/RDAP, marcas de la página; `--privado tor` si no
quieres que el destino vea tu IP).

## 5. Cierre del círculo (aviso de abuso)

1. Del enriquecimiento toma el `abuse` de la RED del `ip_relay` (no del
   dominio remitente: ese suele ser una víctima).
2. Copia el `.eml` completo (es la prueba), la IP, el patrón común y la
   cronología de oleadas.
3. Si el hosting no responde, escala al registrar del dominio de landing y,
   con persistencia documentada (la lista de avisos), a INCIBE/CERT.
4. Registra la respuesta en la misma carpeta de evidencia y re-ejecuta la
   correlación tras cada oleada nueva: el operador muta dominios, rara vez IPs.

## 6. Esquema JSON

`schema_version: 1`; claves estables: `mensajes[]` (con `ips_relay`,
`message_id_patron`, `tokens_consulta`, `sha256_cuerpo`…), `correlaciones`
(tipo → valor → ficheros) y `enriquecimiento` (`ips[]`, `dominios[]`).
En los ports win/mac el documento viaja dentro de `data` del envoltorio del
CLI. Códigos de salida: 0 completado, 2 uso, 3 sin evidencia.

## 7. Límites honestos

- Sin `--enriquecer` no hay contexto externo; con él, rdap.org/crt.sh ven tu IP.
- Detrás de Cloudflare el `ip_relay` puede ser el proxy del remitente legítimo
  (rebotes) y no el atacante: cruza siempre con el patrón de Message-ID.
- rDNS/RDAP dicen *dónde* está, no *quién*: el nombre de red (p. ej.
  `YottaSrc-NET-185`) es la pista para buscar el cliente en el aviso de abuso.
- La correlación agrupa evidencias; la atribución final (quién paga la
  infraestructura) sigue siendo trabajo humano sobre los avisos y respuestas.
