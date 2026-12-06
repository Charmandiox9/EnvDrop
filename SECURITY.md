# Seguridad y Modelo de Amenazas — EnvDrop MVP (`v0.1.0`)

## Advertencia pre-auditoría

> **IMPORTANTE:** **EnvDrop MVP (`v0.1.0`) NO cuenta todavía con una auditoría criptográfica externa independiente.**
>
> Antes de compartir secretos reales de producción o entornos sensibles, valida primero el flujo completo utilizando únicamente los archivos ficticios de [`fixtures/sample.env`](fixtures/sample.env) y [`fixtures/sample-conflict.env`](fixtures/sample-conflict.env), y completa la verificación en entorno real descrita más abajo. La propia interfaz de `envdrop-app` muestra este aviso de estado pre-auditoría.

---

## Modelo de amenazas y garantías verificadas

La arquitectura de EnvDrop (`PROTOCOL_VERSION = 1`, especificada en [`PROTOCOL.md`](PROTOCOL.md)) está diseñada para proteger secretos `.env` frente a un servidor relay no confiable, observadores de red pasivos/activos y manipulaciones locales del sistema de archivos:

1. **Emparejamiento autenticado por contraseña (SPAKE2 Ed25519):**
   - Invitación efímera de un solo uso con **80 bits de entropía CSPRNG** (`envdrop_core::invite::InviteCode`, alfabeto inequívoco de 32 caracteres `XXXX-XXXX-XXXX-XXXX`, formato compartible `<session_id>.<passphrase>` o URI QR offline `envdrop://v1?sid=<session_id>&code=<passphrase>`).
   - Handshake **SPAKE2 sobre Ed25519** (`envdrop_core::crypto::PakeHandshake`) con identidades vinculadas explícitamente a `session_id` (`envdrop-v1-sender:<session_id>` y `envdrop-v1-receiver:<session_id>`).
   - Bloqueo estricto tras **`MAX_PAKE_ATTEMPTS = 5`** intentos fallidos (`PakeAttemptGuard` en cliente y límite de mensajes PAKE por sesión en `envdrop-relay`, cerrando la sala con `pake_limit_exceeded`).

2. **Derivación de claves con separación de dominio (HKDF-SHA256):**
   - A partir del secreto compartido SPAKE2 (usando `session_id` UTF-8 como *salt*), se derivan subclaves independientes mediante **HKDF-SHA256**:
     - `envdrop-v1-tx-sender` (clave AEAD de 32 bytes emisor -> receptor)
     - `envdrop-v1-tx-receiver` (clave AEAD de 32 bytes receptor -> emisor)
     - `envdrop-v1-sas` (16 bytes para el código de verificación visual)

3. **Confirmación explícita de clave y SAS visual mutuo:**
   - Antes de mostrar el SAS, ambos pares intercambian y verifican en tiempo constante `envdrop-v1-key-confirm` en el frame `seq = 1`.
   - El usuario confirma visualmente el código **`SasCode` (6 dígitos agrupados + 3 palabras)** y ambos extremos envían `envdrop-v1-sas-ok` antes de habilitar el intercambio de nombres de variables (*manifiesto*), mitigando ataques *Man-in-the-Middle*.

4. **Cifrado autenticado y protección antirreplay (XChaCha20-Poly1305):**
   - Canal `envdrop_core::crypto::SecureChannel` con **XChaCha20-Poly1305**, nonces CSPRNG únicos de **24 bytes** por mensaje y **AAD contextual binario**:
     `version (u16 BE) || sid_len (u16 BE) || sid_bytes || seq (u64 BE) || direction (u8)`.
   - Secuencia monotónica estricta (`seq >= 1`, `seq_nuevo > seq_anterior`) por dirección (`0x01` emisor -> receptor, `0x02` receptor -> emisor), rechazando duplicados, reordenamientos, `seq == 0` y reflexión entre direcciones.

5. **Relay ciego efímero sin persistencia (`envdrop-relay` + NGINX):**
   - `envdrop-relay` mantiene salas exclusivamente en RAM (`RoomManager`) con `session_id` de 16 bytes (128 bits CSPRNG), máximo 2 participantes, límite de mensaje `MAX_PAYLOAD_BYTES = 262144` (256 KiB), TTL `SESSION_TTL_SECS = 300` (5 min) y rate limiting por IP/sesión.
   - El stack Docker/NGINX en [`deploy/relay/`](deploy/relay/README.md) ejecuta los contenedores con `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, TLS (`WSS` obligatorio en clientes salvo `ws://localhost` / loopback local) y **`access_log off`** global y por ruta en NGINX para no registrar IPs ni trazas HTTP de clientes.

6. **Doble autorización y validación manifiesto-vs-bundle:**
   - Tras verificar el SAS se envía primero únicamente `Manifest` (solo nombres de clave).
   - Los valores (`TransferBundle`) únicamente se transmiten tras la autorización explícita del receptor (`ReceiverApproved` / `ApproveReceiverTransfer`) seguida de la autorización final del emisor (`ApproveSenderTransfer`).
   - El receptor valida mediante `validate_bundle_matches_manifest` que las claves recibidas coincidan exactamente con el manifiesto aprobado (sin claves faltantes, duplicadas ni inyectadas).

7. **Git Protection, anti-traversal/symlink/TOCTOU y escritura atómica segura:**
   - **Git Protection** (`envdrop_core::git_protect::inspect_git_protection`): evalúa `TrackedByGit` (`git ls-files --error-unmatch`) con precedencia sobre `IgnoredByGit` (`git check-ignore -q`), alertando al usuario si el destino está rastreado o fuera de `.gitignore` sin filtrar rutas locales.
   - **Política de rutas y escritura atómica** (`envdrop_core::policy::AuthorizedPath` y `envdrop_core::safe_write::write_env_atomic`): selección exclusiva mediante diálogo nativo (`rfd`), rechazo de *path traversal* (`ParentDir`), rechazo de *symlinks* y archivos no regulares en directorio padre y destino (pre-apertura y revalidación anti-TOCTOU previa al enlace/renombrado), límite `MAX_ENV_FILE_BYTES = 262144`, archivo temporal hermano CSPRNG (`.envdrop-tmp-<hex>.tmp`), `sync_all`, persistencia atómica y permisos restrictivos aplicados antes de escribir datos sensibles:
     - **Unix (Linux/macOS):** modo `0600` (`rw-------`).
     - **Windows:** ACL sin herencia exclusiva al SID del usuario actual mediante `icacls.exe`.
   - Limpieza en memoria mediante `zeroize` al completar o cancelar la sesión.

---

## Endurecimiento y auditoría de fugas (Fase 6)

- **Reglas de compilación y superficie mínima ([`Cargo.toml`](Cargo.toml)):**
  - `unsafe_code = "forbid"` en todo el workspace.
  - `print_stdout = "deny"`, `print_stderr = "deny"` y `dbg_macro = "warn"`.
  - `eframe 0.38.0` con backend `glow` sin las features `clipboard`, `persistence` ni `links`, además de `persist_window: false`, `clipboard_shortcuts: false` y `persist_egui_memory() -> false` en [`crates/envdrop-app/src/app.rs`](crates/envdrop-app/src/app.rs).
  - Perfil `[profile.release]` endurecido: `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"` y `panic = "abort"`.
- **Hook de pánico sanitizado ([`crates/envdrop-core/src/logging.rs`](crates/envdrop-core/src/logging.rs)):**
  - `install_safe_panic_hook()` se instala al inicio de `envdrop-app` y `envdrop-relay`. Emite únicamente `panic_redacted = true` con `sanitized_panic_message`, sin inspeccionar el *payload* del pánico ni exponer rutas locales de archivos.
- **Suites de pruebas automatizadas de seguridad:**
  - [`crates/envdrop-core/tests/security_suite.rs`](crates/envdrop-core/tests/security_suite.rs) (5 pruebas):
    - `pake_brute_force_lockout_after_max_attempts`
    - `replay_out_of_order_aad_and_ciphertext_tampering_rejected`
    - `path_traversal_symlink_toctou_and_oversized_write_rejected`
    - `restrictive_permissions_verified_on_create_and_atomic_overwrite`
    - `leak_audit_redacts_secrets_and_local_paths_across_core_types`
  - [`crates/envdrop-relay/tests/security_relay_suite.rs`](crates/envdrop-relay/tests/security_relay_suite.rs) (4 pruebas):
    - `relay_pake_flood_triggers_lockout_and_destroys_room`
    - `relay_mitm_pake_substitution_detected_by_mismatched_sas`
    - `relay_in_flight_ciphertext_nonce_and_aad_tampering_aborts_decryption`
    - `relay_zero_leak_audit_of_wire_traffic_and_room_state`
  - Auditoría de estado y eventos de la aplicación en [`crates/envdrop-app/src/app.rs`](crates/envdrop-app/src/app.rs): `session_event_and_app_state_leak_audit`.

---

## Amenazas fuera de alcance en MVP

Las siguientes amenazas no quedan cubiertas por el modelo criptográfico de EnvDrop MVP:

- **Dispositivo comprometido:** malware, *keyloggers*, captura de memoria privilegiada o acceso de administrador/root en el equipo emisor o receptor.
- **Exposición física (*shoulder surfing*):** visualización directa de la pantalla cuando el usuario revela valores manualmente o muestra el código/QR de invitación.
- **Metadatos de red:** direcciones IP de origen/destino, tiempos de conexión, volumen aproximado de tráfico y `session_id` visibles en la red o durante el enrutamiento en el relay (EnvDrop MVP no incluye anonimato de capa red como Tor ni P2P/TURN).
- **Historial Git previo:** archivos `.env` que ya hayan sido confirmados (*committed*) anteriormente en un repositorio Git antes de usar EnvDrop.

---

## Checklist de verificación en entorno real (Docker + NGINX + TLS entre dos redes distintas)

Antes de etiquetar una versión pública o utilizar EnvDrop fuera de pruebas locales, ejecuta esta validación manual con [`fixtures/sample.env`](fixtures/sample.env) (siguiendo el detalle operativo de [`deploy/relay/README.md`](deploy/relay/README.md)):

- [ ] **Red y DNS/TLS:** puertos `80/tcp` y `443/tcp` abiertos hacia el servidor relay, dominio apuntando correctamente y certificados válidos (`fullchain.pem` y `privkey.pem`) en `deploy/relay/certs/`.
- [ ] **Despliegue de contenedores:** stack iniciado con `docker compose up -d --build` en `deploy/relay/` y respuesta positiva de `curl -fsS https://<tu-dominio>/health`.
- [ ] **Transferencia E2EE entre dos redes distintas:** prueba real entre dos dispositivos en redes separadas (ej. Wi-Fi/fibra y datos móviles) usando `wss://<tu-dominio>/ws` y [`fixtures/sample.env`](fixtures/sample.env) (y opcionalmente [`fixtures/sample-conflict.env`](fixtures/sample-conflict.env) para validar Smart ENV Merge).
- [ ] **Controles de seguridad en vivo:** confirmación visual de SAS idéntico en ambos equipos, alerta correcta de Git Protection, doble autorización completa y permisos restrictivos (`0600` en Unix / ACL de usuario en Windows) en el archivo destino.
- [ ] **Auditoría de logs en servidor:** inspección de `docker compose logs --tail=100` verificando que NGINX (`access_log off`) y `envdrop-relay` no registran secretos, nombres de variables, rutas locales ni direcciones IP de clientes.

---

## Reporte de vulnerabilidades

Si detectas una vulnerabilidad de seguridad en EnvDrop:

1. **No abras *issues* ni *pull requests* públicos** con secretos, *exploits* funcionales ni detalles reproducibles de impacto crítico antes de coordinar con los mantenedores.
2. Utiliza un canal privado de divulgación coordinada (por ejemplo, **GitHub Security Advisories** en el repositorio) o contacta directamente con los mantenedores antes de publicar detalles técnicos.
3. Incluye versión afectada (`v0.1.0` o commit), plataforma/SO, descripción clara del vector, pasos de reproducción usando **exclusivamente valores ficticios** y el impacto estimado.
