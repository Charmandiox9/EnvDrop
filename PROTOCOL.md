# EnvDrop — Especificación de Protocolo MVP v1

Especificación normativa del protocolo **EnvDrop v1** alineada 1:1 con las definiciones de `envdrop-core`.

## 1. Visión general y transporte

- **Versión de protocolo:** `1` (`PROTOCOL_VERSION = 1`).
- **Transporte:** WebSocket sobre TLS (`WSS`), con **TLS 1.3** recomendado.
- **Modelo de relay:** el servidor `envdrop-relay` mantiene únicamente salas efímeras en memoria y retransmite sobres JSON. No persiste estado en disco ni participa en la criptografía de extremo a extremo.

TLS/WSS protege el enlace cliente-relay frente a observadores pasivos en la red, pero **no sustituye** el cifrado autenticado de extremo a extremo (E2EE) entre emisor y receptor.

## 2. Enmarcado de mensajes (*Wire Framing*)

Todos los mensajes intercambiados sobre WebSocket utilizan JSON UTF-8 con la estructura `WireEnvelope`:

```json
{
  "version": 1,
  "session_id": "0123456789abcdef0123456789abcdef",
  "payload": {
    "type": "peer_joined"
  }
}
```

### Campos de `WireEnvelope`

| Campo | Tipo | Descripción |
|---|---|---|
| `version` | `u16` | Versión del protocolo. Debe ser `1` (`PROTOCOL_VERSION`). |
| `session_id` | `Option<String>` | Identificador de sesión en hexadecimal (16 bytes / 32 caracteres hex). Es `null` al solicitar `create_session` y obligatorio en el resto del flujo de sesión. |
| `payload` | `WirePayload` | Carga útil etiquetada con `"type"` en formato `snake_case`. |

### Variantes de `WirePayload`

`WirePayload` utiliza serialización internamente etiquetada (`#[serde(tag = "type", rename_all = "snake_case")]`) con exactamente ocho variantes:

| Variante (`type`) | Dirección | Campos | Propósito |
|---|---|---|---|
| `create_session` | Emisor -> Relay | *(sin campos adicionales)* | Solicita abrir una nueva sala temporal. |
| `session_created` | Relay -> Emisor | `session_id: String`, `ttl_secs: u64` | Confirma la creación de la sala y su TTL efectivo. |
| `join_session` | Receptor -> Relay | `session_id: String` | Solicita unirse como segundo participante de una sala existente. |
| `peer_joined` | Relay -> Ambos | *(sin campos adicionales)* | Notifica que emisor y receptor están conectados en la sala. |
| `pake_message` | Par <-> Relay <-> Par | `data_b64: String` | Transporta un mensaje opaco del intercambio SPAKE2 codificado en Base64. |
| `encrypted_frame` | Par <-> Relay <-> Par | `seq: u64`, `nonce_b64: String`, `ciphertext_b64: String` | Transporta un frame cifrado y autenticado dentro del canal E2EE. |
| `session_closed` | Par / Relay | `reason: String` | Indica cierre ordenado, cancelación o expiración de la sesión. |
| `error` | Relay / Par | `code: String` | Reporta un código de error estructurado (sin secretos ni rutas locales). |

#### Ejemplos de sobres

```json
{"version":1,"session_id":null,"payload":{"type":"create_session"}}
```

```json
{"version":1,"session_id":"a1b2c3d4e5f60718293a4b5c6d7e8f90","payload":{"type":"session_created","session_id":"a1b2c3d4e5f60718293a4b5c6d7e8f90","ttl_secs":300}}
```

```json
{"version":1,"session_id":"a1b2c3d4e5f60718293a4b5c6d7e8f90","payload":{"type":"encrypted_frame","seq":1,"nonce_b64":"<24 bytes base64>","ciphertext_b64":"<ciphertext+tag base64>"}}
```

## 3. Emparejamiento autenticado y canal E2EE

El establecimiento del canal seguro no depende de la honestidad del relay ni utiliza el código de invitación directamente como clave de cifrado.

1. **Invitación efímera de un solo uso y SPAKE2:**
   - El emisor genera un código de invitación efímero de un solo uso con **80 bits de entropía CSPRNG** sobre un alfabeto inequívoco de 32 caracteres (`23456789ABCDEFGHJKLMNPQRSTUVWXYZ`, omitiendo `0`, `1`, `I` y `O`), formateado como `XXXX-XXXX-XXXX-XXXX`.
   - La invitación puede compartirse por un canal independiente como `<session_id>.<passphrase>` o mediante URI QR offline `envdrop://v1?sid=<session_id>&code=<passphrase>`.
   - Ambos extremos ejecutan **SPAKE2 sobre el grupo Ed25519** (RFC 9382 / crate `spake2`) intercambiando mensajes `pake_message` con identidades explícitamente vinculadas al `session_id`:
     - Emisor (`A`): `envdrop-v1-sender:<session_id>`
     - Receptor (`B`): `envdrop-v1-receiver:<session_id>`
   - Cualquier error de autenticación o superación de `MAX_PAKE_ATTEMPTS = 5` invalida e interrumpe la sesión de inmediato.

2. **Derivación de claves con separación de dominio (HKDF-SHA256):**
   - A partir del secreto compartido producido por SPAKE2 (usando `session_id` en UTF-8 como *salt*), ambos clientes derivan tres subclaves independientes mediante **HKDF-SHA256** con etiquetas de dominio explícitas:
     - `envdrop-v1-tx-sender`: clave AEAD de 32 bytes para frames enviados por el emisor al receptor.
     - `envdrop-v1-tx-receiver`: clave AEAD de 32 bytes para frames enviados por el receptor al emisor.
     - `envdrop-v1-sas`: 16 bytes de material criptográfico para derivar el código de verificación mutua.

3. **Confirmación explícita de clave y confirmación mutua por SAS (*Short Authentication String*):**
   - Inmediatamente tras finalizar SPAKE2, ambos extremos cifran y envían el payload fijo `envdrop-v1-key-confirm` en el primer `encrypted_frame` (`seq = 1`) y verifican en tiempo constante el frame `seq = 1` del par antes de mostrar el SAS en pantalla.
   - Una vez confirmada la clave, ambos dispositivos derivan de `envdrop-v1-sas` un código corto legible (**SAS de 6 dígitos agrupados + 3 palabras**, p. ej. `123-456 · acorn-beacon-cedar`, a partir de una lista inequívoca de 256 palabras) y lo muestran al usuario.
   - Tras verificar visualmente que ambos códigos coinciden, cada extremo cifra y envía el payload `envdrop-v1-sas-ok` (habitualmente `seq = 2`) antes de avanzar al estado `manifest_review`. Sin confirmación mutua no se envía el manifiesto ni ningún valor secreto, mitigando ataques *Man-in-the-Middle*.

4. **Cifrado autenticado y protección antirreplay:**
   - Cada `encrypted_frame` se cifra con **XChaCha20-Poly1305** utilizando un **nonce único CSPRNG de 24 bytes** por mensaje.
   - Los datos asociados autenticados (**AAD**) vinculan criptográficamente el contexto completo del frame con la siguiente disposición binaria exacta:
     `version (u16 BE) || sid_len (u16 BE) || sid_bytes || seq (u64 BE) || direction (u8)`
     donde `direction` toma el valor `0x01` para el sentido emisor -> receptor y `0x02` para el sentido receptor -> emisor.
   - El contador de secuencia `seq` inicia en `1` y debe ser **estrictamente creciente** (`seq >= 1`, `seq_nuevo > seq_anterior`) por cada dirección. Frames duplicados, reordenados o con `seq == 0` se rechazan y cierran la sesión.
   - Al concluir o abortar la sesión, claves temporales y buffers sensibles se limpian en memoria (`zeroize`).

5. **Protocolo interno de transferencia cifrada (Fase 5 — `envdrop-core::transfer`):**
   - Una vez confirmada la verificación mutua por SAS (`envdrop-v1-sas-ok`), todos los mensajes de aplicación (`InnerTransferMessage`) viajan serializados en JSON UTF-8 con etiqueta `"type"` en `snake_case` **exclusivamente** dentro de frames `encrypted_frame`, acotados por `MAX_PAYLOAD_BYTES`:
     - `manifest` (`{"type":"manifest","keys":[...]}`): enviado por el emisor inmediatamente tras confirmar el SAS. Contiene únicamente nombres de variables validados (`validate_key_name`), no vacío, sin duplicados y con `<= MAX_VARIABLES`.
     - `receiver_approved` (`{"type":"receiver_approved"}`): enviado por el receptor tras seleccionar su ruta destino local, revisar `GitProtectionReport` y `MergePreview`, y bloquear su configuración de merge (**paso 1 de la doble autorización**).
     - `transfer_bundle` (`{"type":"transfer_bundle","entries":[{"key":"...","value":"..."}]}`): enviado por el emisor **únicamente** después de recibir `receiver_approved` y de que el usuario emisor ejecute la autorización explícita (`ApproveSenderTransfer`, **paso 2 de la doble autorización**). El receptor verifica mediante `validate_bundle_matches_manifest` que el conjunto de claves coincida exactamente con el manifiesto aprobado (rechazando claves faltantes, duplicadas o inyectadas, así como valores `> MAX_VALUE_LEN`).
     - `transfer_ack` (`{"type":"transfer_ack","applied_count":N}`): enviado por el receptor una vez que la escritura atómica en disco concluye con éxito (`applied_count <= MAX_VARIABLES`), tras lo cual ambos extremos cierran ordenadamente con `session_closed` (`reason: "transfer_complete"`) y limpian todos los buffers en memoria (`zeroize`).
   - **Invariantes defensivas en escritura local (`git_protect`, `merge`, `safe_write`):**
     - *Git Protection (`envdrop-core::git_protect`):* precedencia de archivo rastreado antes que ignorado (`git ls-files --error-unmatch` antes de `git check-ignore -q`), distinguiendo `TrackedByGit`, `IgnoredByGit`, `UntrackedAndNotIgnored`, `NotInGitRepo` y `CheckUnavailable` sin filtrar rutas locales.
     - *Smart ENV Merge (`envdrop-core::merge`):* soporte para `Create`, `Combine` y `Replace` resolviendo conflictos (`KeepLocal` / `UseIncoming`) por nombre de clave desde `MergePreview` sin exponer valores secretos durante la revisión.
     - *Escritura atómica y permisos (`envdrop-core::safe_write::write_env_atomic`):* rechazo de *path traversal* (`ParentDir`), rechazo de *symlinks* y archivos no regulares tanto en el directorio padre como en el destino (pre-apertura y revalidación anti-TOCTOU previa al enlace/renombrado), límite `MAX_ENV_FILE_BYTES`, archivo temporal hermano con nombre CSPRNG de 16 bytes (`.envdrop-tmp-<hex>.tmp`), endurecimiento previo a escribir contenido (`0o600` en Unix; ACL sin herencia exclusiva al SID del usuario actual vía `icacls.exe` en Windows), `sync_all`, persistencia atómica (`hard_link` + limpieza en modo `Create` o `rename` al sobrescribir) y `zeroize` incondicional en todos los buffers de decodificación, serialización y estado.

## 4. Máquina de estados de sesión

Cada sesión sigue una máquina de estados estricta y unidireccional hacia la finalización o cierre:

```text
idle
  -> awaiting_peer
  -> handshaking
  -> awaiting_verification
  -> manifest_review
  -> awaiting_transfer_auth
  -> transferring
  -> completed
  -> closed
```

| Estado | Descripción |
|---|---|
| `idle` | Estado inicial previo a crear o unirse a una sesión. |
| `awaiting_peer` | Sala creada o en espera de que el segundo participante se una (`peer_joined`). |
| `handshaking` | Intercambio PAKE en curso mediante mensajes `pake_message`. |
| `awaiting_verification` | Claves derivadas; ambos usuarios deben confirmar la coincidencia del SAS. |
| `manifest_review` | El emisor envió únicamente los nombres de variables por E2EE; el receptor elige destino local y estrategia de merge. |
| `awaiting_transfer_auth` | Espera de doble autorización explícita (receptor y emisor) antes de transmitir valores. |
| `transferring` | Transferencia cifrada de los valores seleccionados y escritura atómica local. |
| `completed` | Recepción confirmada y buffers sensibles limpiados; transición inmediata al cierre. |
| `closed` | Sesión terminada de forma definitiva; no admite más mensajes ni reutilización. |

Cualquier error de protocolo, expiración de TTL (`SESSION_TTL_SECS`), rechazo del SAS, fallo de AEAD o cancelación del usuario desde cualquier estado activo transiciona directamente a `closed`.

## 5. Límites del protocolo MVP (`envdrop-core::limits`)

| Constante | Valor | Significado |
|---|---|---|
| `PROTOCOL_VERSION` | `1` | Versión única aceptada por el protocolo MVP. |
| `SESSION_TTL_SECS` | `300` | Tiempo de vida máximo de una sala en el relay (5 minutos). |
| `MAX_PAYLOAD_BYTES` | `262144` | Tamaño máximo de mensaje en transporte (256 KiB). |
| `MAX_PAKE_ATTEMPTS` | `5` | Número máximo de intentos PAKE permitidos antes de invalidar la sesión. |
| `MAX_VARIABLES` | `512` | Cantidad máxima de variables permitidas en una transferencia. |
| `MAX_KEY_LEN` | `256` | Longitud máxima en bytes del nombre de una variable. |
| `MAX_VALUE_LEN` | `65536` | Longitud máxima en bytes del valor de una variable (64 KiB). |
| `SESSION_ID_BYTES` | `16` | Entropía de `session_id` (16 bytes = 128 bits, 32 caracteres hex). |
| `MAX_ENV_FILE_BYTES` | `262144` | Tamaño máximo permitido al leer un archivo `.env` local (256 KiB). |

## 6. Reglas de validación de nombres de clave

Todo nombre de variable procesado por el parser `.env`, el manifiesto o la transferencia debe cumplir estrictamente:

1. No estar vacío (`1 <= key.len() <= 256` bytes, según `MAX_KEY_LEN`).
2. El primer carácter debe ser una letra ASCII (`A-Z`, `a-z`) o guion bajo (`_`).
3. Todos los caracteres restantes deben ser alfanuméricos ASCII (`A-Z`, `a-z`, `0-9`) o guion bajo (`_`).

Los archivos `.env` se analizan únicamente como datos estáticos: está prohibido ejecutarlos o evaluarlos como scripts de shell.

## 7. Fronteras de amenaza y garantías del flujo

- **Relay ciego al contenido:** el relay nunca recibe claves de descifrado, códigos de invitación, secretos en claro ni rutas locales de archivos. Solo observa metadatos operativos de red (IP, tiempos de conexión, tamaños y `session_id`).
- **Manifiesto posterior al SAS:** la lista de nombres de variables (sin valores) viaja exclusivamente dentro del canal `encrypted_frame` una vez confirmada la verificación mutua por SAS.
- **Doble autorización para valores:** los valores secretos únicamente abandonan el dispositivo emisor dentro de `encrypted_frame` después de que el receptor confirma destino/merge y ambos participantes autorizan explícitamente la transferencia.
- **Higiene de logs y memoria:** ni los errores de protocolo (`error.code`), ni los registros del cliente, ni los del relay deben incluir valores secretos, claves derivadas ni rutas del sistema de archivos del usuario.
