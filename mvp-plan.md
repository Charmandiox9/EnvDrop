# Plan de trabajo MVP

Plan por fases basado en la arquitectura y requisitos definidos en `secret-sharing.md` y formalizados en `PROTOCOL.md`. El alcance del MVP cubre transferencia E2EE a través de un relay WSS sin persistencia con una arquitectura **100% Rust**, dejando P2P/TURN para una fase posterior.

## Fase 0: Definiciones técnicas y estructura base [Completada]

**Objetivo:** cerrar las decisiones pendientes antes de escribir código de producto.

- **Decisiones de diseño (cerradas):**
  - **Protocolo de emparejamiento y E2EE:** **SPAKE2 sobre Ed25519** (RFC 9382) para invitación corta de un solo uso, derivación de subclaves con **HKDF-SHA256** (`envdrop-v1-tx-sender`, `envdrop-v1-tx-receiver`, `envdrop-v1-sas`), confirmación visual mediante **SAS de 6 dígitos/palabras** y cifrado autenticado **XChaCha20-Poly1305** con nonces de 24 bytes, AAD contextual y secuencia monotónica (`seq >= 1`).
  - **Formato de mensajes sobre WebSocket:** `WireEnvelope` JSON (`version`, `session_id`, `payload` etiquetado por `"type"` en `snake_case`), especificado en [`PROTOCOL.md`](PROTOCOL.md).
  - **Límites del MVP (`envdrop-core::limits`):** `PROTOCOL_VERSION = 1`, `SESSION_TTL_SECS = 300`, `MAX_PAYLOAD_BYTES = 262144`, `MAX_PAKE_ATTEMPTS = 5`, `MAX_VARIABLES = 512`, `MAX_KEY_LEN = 256`, `MAX_VALUE_LEN = 65536`, `SESSION_ID_BYTES = 16` y `MAX_ENV_FILE_BYTES = 262144`.
  - **Selección de stack GUI (`egui` / `eframe 0.38.0` vs `gpui` vs Tauri):**
    - Se eligió **`egui` (`eframe 0.38.0` con backend `glow` y diálogos nativos `rfd`)** frente a **Tauri + React** porque un binario nativo 100% Rust elimina por completo el WebView, JavaScript, npm, vectores XSS y la superficie de ataque del puente IPC, además de permitir deshabilitar en tiempo de compilación las features `clipboard`, `persistence` y `links`.
    - Se eligió frente a **`gpui` (`0.2.2`)** porque `gpui` es más reciente y arrastra una pila gráfica independiente pesada, mientras que `eframe 0.38.0` ofrece un despliegue multiplataforma ligero, maduro y predecible para una herramienta utilitaria de seguridad.
- **Estructura del workspace Cargo:**
  - `crates/envdrop-core` (Rust): constantes de protocolo, tipos `WireEnvelope`/`WirePayload`, máquina de estados, parser `.env`, merge, validaciones de ruta/Git, criptografía y cliente de protocolo.
  - `crates/envdrop-app` (Rust, `eframe 0.38.0` + `glow` + `rfd`): interfaz de escritorio nativa 100% Rust con superficie mínima.
  - `crates/envdrop-relay` (Rust): servidor WebSocket efímero sin persistencia.
- **Criterio de terminado (DoD):**
  - [x] Documento [`PROTOCOL.md`](PROTOCOL.md) alineado 1:1 con `envdrop-core`.
  - [x] Workspace Cargo inicializado con `rustfmt` / `clippy` estrictos y verificación en CI/comandos locales.
  - [x] Juego de archivos `.env` ficticios para pruebas en [`fixtures/sample.env`](fixtures/sample.env) y [`fixtures/sample-conflict.env`](fixtures/sample-conflict.env).

## Fase 1: Base 100% Rust (`egui` / `eframe`) y superficie mínima [Completada]

**Objetivo:** levantar la aplicación de escritorio en Rust puro con superficie de ataque mínima y sin dependencias web.

- **Tareas:**
  1. [x] Inicializar el workspace Cargo conectado a `crates/envdrop-core`, `crates/envdrop-app` (`eframe 0.38.0` con `glow`) y `crates/envdrop-relay`.
  2. [x] Deshabilitar en tiempo de compilación las capacidades innecesarias de GUI (`clipboard`, `persistence`, `links`) y evitar cualquier acceso de red o contenido remoto en la UI.
  3. [x] Restringir la selección de rutas de archivos locales exclusivamente a diálogos nativos iniciados por el usuario mediante `rfd` (sin acceso arbitrario en segundo plano).
  4. [x] Aplicar política de higiene estricta: `#![forbid(unsafe_code)]`, prohibición de `println!`/`eprintln!`/`dbg!` y redacción obligatoria para que ningún secreto ni ruta local aparezca en logs, errores o implementaciones `Debug`.
- **Criterio de terminado (DoD):**
  - [x] Workspace compilando limpio (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`).
  - [x] Ventana funcional de `envdrop-app` sin WebView, JS ni IPC, y pruebas base pasando en `envdrop-core`.

## Fase 2: Lectura local, parser de `.env` y selección de variables [Completada]

**Objetivo:** permitir que el emisor cargue y seleccione qué compartir sin exponer valores por accidente.

- **Tareas:**
  1. [x] Implementar lectura local acotada en `crates/envdrop-core` (`policy::AuthorizedPath::read_to_string_bounded`, con revalidación de *symlinks*, tipo regular y límite `MAX_ENV_FILE_BYTES`) y parser estático de archivos `.env` en `env_parser` (`parse_env_str` / `parse_env_file`, sin evaluación ni ejecución de código, con soporte para `export`, comillas simples/dobles, multilínea básica, comentarios y advertencias de claves duplicadas bajo los límites de `PROTOCOL.md`).
  2. [x] Construir la interfaz del **Emisor** en `crates/envdrop-app` (`app.rs` y `state.rs`):
     - Selector nativo (`rfd`) de archivo `.env` autorizado o entrada manual de variables en memoria.
     - Valores ocultos por defecto (`••••••`) con botón explícito para previsualizar uno a uno sin copiar al portapapeles.
     - Checkboxes por variable (y selección masiva) para excluir secretos sensibles (ej. enviar `DUMMY_DATABASE_URL` y `DEMO_JWT_SECRET`, excluir `DEMO_EXCLUDED_KEY`).
  3. [x] Integrar **Secret Scanner** local heurístico en `scanner` (`scan_entries`, `ScanFinding`, `RiskLevel`) y ensamblado validado en `package` (`TransferPackage`): advertir sobre claves privadas PEM o patrones de alto riesgo sin filtrar subcadenas secretas y preparar el paquete en memoria.
- **Criterio de terminado (DoD):**
  - [x] El emisor puede cargar un `.env` de forma acotada mediante `policy` + `env_parser`, revisar hallazgos de `scanner`, filtrar variables con valores ocultos en `envdrop-app` y generar un `TransferPackage` en memoria listo para enviar.

## Fase 3: Relay WSS efímero y sesiones temporales [Completada]

**Objetivo:** crear el servidor de señalización/retransmisión sin estado persistente.

- **Tareas:**
  1. [x] Implementar servidor WebSocket en `crates/envdrop-relay` (Axum con endpoints `/ws` y `/health`) con salas temporales en `RoomManager` en memoria identificadas por un `session_id` CSPRNG de alta entropía (`SESSION_ID_BYTES = 16`) validado con `envdrop_core::protocol::validate_session_id`.
  2. [x] Reglas de sala:
     - [x] Máximo 2 participantes por sala (emisor y receptor).
     - [x] TTL automático en memoria (`SESSION_TTL_SECS = 300`) mediante tarea de limpieza (*TTL reaper*) que destruye la sala al expirar o desconectarse.
     - [x] Sin persistencia en disco, sin backups y sin logging de payloads ni secretos.
  3. [x] Protecciones de red y abuso:
     - [x] Rate limiting por IP (`IpRateLimiter`), por sesión (`SessionRateLimiter`) y límite de mensajes PAKE por sesión (`MAX_PAKE_ATTEMPTS = 5`).
     - [x] Límite estricto de tamaño de mensaje (`MAX_PAYLOAD_BYTES = 262144`) y duración máxima de conexión.
  4. [x] Empaquetar `crates/envdrop-relay` en `deploy/relay/` con `Dockerfile`, `nginx.conf` (TLS/WSS sin `access_log`), `docker-compose.yml` y guía de autoalojamiento (`deploy/relay/README.md`).
- **Criterio de terminado (DoD):**
  - [x] Dos clientes locales pueden conectarse por WebSocket/WSS a una sala temporal en `envdrop-relay`, intercambiar frames opacos acotados y la sala se destruye al finalizar o expirar el TTL.

## Fase 4: Emparejamiento autenticado (PAKE) y canal E2EE [Completada]

**Objetivo:** garantizar confidencialidad, integridad y autenticidad de extremo a extremo sin confiar en el relay.

- **Tareas:**
  1. [x] Implementar generación de invitación efímera de un solo uso en `crates/envdrop-core/src/invite.rs` (`invite::InviteCode`: 80 bits CSPRNG en alfabeto inequívoco de 32 caracteres `XXXX-XXXX-XXXX-XXXX`, formato compartible `<session_id>.<passphrase>` y URI QR `envdrop://v1?sid=<session_id>&code=<passphrase>`) y renderizado QR offline en `crates/envdrop-app/src/qr.rs`.
  2. [x] Implementar el handshake **SPAKE2** (`crypto::{PakeHandshake, PakeAttemptGuard}` sobre Ed25519 con identidades vinculadas a `session_id`) entre emisor y receptor sobre el relay WebSocket/WSS:
     - [x] Bloquear e invalidar la sesión tras `MAX_PAKE_ATTEMPTS = 5` intentos fallidos mediante `PakeAttemptGuard` para frenar fuerza bruta.
     - [x] Derivar claves direccionales y material SAS mediante HKDF-SHA256 (`envdrop-v1-tx-sender`, `envdrop-v1-tx-receiver`, `envdrop-v1-sas`), ejecutar confirmación explícita de clave (`envdrop-v1-key-confirm` en `seq = 1`) y exponer `crypto::SasCode` (**6 dígitos + 3 palabras**) para verificación visual mutua (`envdrop-v1-sas-ok`) en `crates/envdrop-app/src/session_worker.rs`.
  3. [x] Implementar la capa de transporte cifrado en `crypto::SecureChannel` (**XChaCha20-Poly1305**):
     - [x] Nonces únicos de 24 bytes por mensaje, AAD binario `version (u16 BE) || sid_len (u16 BE) || sid_bytes || seq (u64 BE) || direction (u8)` y contador de secuencia monotónico (`seq >= 1`) para protección antirreplay.
  4. [x] Manejar errores de autenticación, política de transporte seguro en `envdrop-app` (`wss://` obligatorio salvo `ws://localhost` / loopback local en `session_worker.rs`) y cierre limpio de sesión con limpieza de claves temporales en memoria (`zeroize`).
- **Criterio de terminado (DoD):**
  - [x] Ambos dispositivos establecen un canal E2EE verificado por SAS con `InviteCode`, `PakeHandshake`, `SecureChannel` y `envdrop-app` (`session_worker.rs`, `qr.rs`); el relay solo ve ciphertext y las pruebas de integración en `crates/envdrop-relay/tests/e2e_crypto_integration.rs` validan que cualquier manipulación, replay o código incorrecto aborta la sesión.

## Fase 5: Recepción, Smart ENV Merge, Git Protection y escritura segura [Completada]

**Objetivo:** completar el flujo del receptor de forma segura en el sistema de archivos local.

- **Tareas:**
  1. [x] **Fase de manifiesto (`envdrop_core::transfer`, `envdrop_app::{session_worker, state, app}`):** una vez establecido el canal E2EE y verificado el SAS, el emisor envía solo los *nombres* de las variables (`InnerTransferMessage::Manifest`); el receptor los visualiza y selecciona localmente la ruta destino mediante diálogo nativo `rfd` (`AuthorizedPath::authorize_destination_file`).
  2. [x] **Git Protection (`envdrop_core::git_protect`):** antes de escribir, `inspect_git_protection` verifica localmente si la ruta destino está dentro de un repositorio Git y si está rastreada (`TrackedByGit`) o no cubierta por `.gitignore` (`UntrackedAndNotIgnored`), mostrando una advertencia clara sin exponer rutas locales.
  3. [x] **Smart ENV Merge (`envdrop_core::merge`, `envdrop_app::{state, app}`):**
     - [x] Modos (`MergeMode`): **Crear** (`Create`), **Combinar** (`Combine`: conservar variables locales no incluidas y resolver conflictos con `ConflictResolution::{UseIncoming, KeepLocal}`) o **Reemplazar** (`Replace`), con vista previa `MergePreview` (`build_merge_preview`) y serialización estática `serialize_env_entries`.
     - [x] Mostrar conflictos por nombre de clave sin revelar valores innecesariamente.
  4. [x] **Doble autorización (`envdrop_core::transfer`, `envdrop_app::session_worker`):** confirmación explícita del receptor (`ReceiverApproved` vía `ApproveReceiverTransfer`) seguida de confirmación final del emisor (`ApproveSenderTransfer`) para transferir los valores cifrados (`TransferBundle`), validando `validate_bundle_matches_manifest` contra claves faltantes o inyectadas, y confirmando con `TransferAck`.
  5. [x] **Escritura segura en `crates/envdrop-core` (`envdrop_core::safe_write::write_env_atomic`):**
     - [x] Validar contra *path traversal* (`ParentDir`) y rechazar *symlinks* y archivos no regulares en padre y destino (pre-escritura y revalidación anti-TOCTOU).
     - [x] Escritura atómica mediante archivo temporal hermano con nombre CSPRNG, `sync_all`, y `hard_link` + borrado de temporal (o `rename` cuando se permite sobrescritura).
     - [x] Aplicar permisos restrictivos previos a la escritura (`0600` en Unix / ACL exclusiva al SID del usuario actual vía `icacls.exe` en Windows).
     - [x] Limpiar buffers sensibles en memoria (`zeroize` en `TransferItem`, `decode_transfer_message`, `SecretString` y `AppState`) y cerrar la sesión (`transfer_complete`).
- **Criterio de terminado (DoD):**
  - [x] Flujo completo punta a punta funcionando en pruebas unitarias y de integración E2EE local (`envdrop_core::{transfer, git_protect, merge, safe_write}`, `envdrop_app::{session_worker, state, app}` y [`crates/envdrop-relay/tests/e2e_transfer_integration.rs`](crates/envdrop-relay/tests/e2e_transfer_integration.rs)) con los archivos ficticios de [`fixtures/`](fixtures/sample.env). La validación entre máquinas en redes distintas, el hardening formal y el empaquetado MVP se completan en la Fase 6.

## Fase 6: Pruebas de seguridad, hardening y empaquetado MVP

**Objetivo:** validar el modelo de amenazas antes de usar secretos reales.

- **Tareas:**
  1. [x] **Suite de pruebas de seguridad automatizadas:** implementada en [`crates/envdrop-core/tests/security_suite.rs`](crates/envdrop-core/tests/security_suite.rs) (5 tests) y [`crates/envdrop-relay/tests/security_relay_suite.rs`](crates/envdrop-relay/tests/security_relay_suite.rs) (4 tests):
     - [x] Fuerza bruta en PAKE (bloqueo en `PakeAttemptGuard` tras `MAX_PAKE_ATTEMPTS = 5` intentos y cierre de sala por inundación PAKE en el relay).
     - [x] Replay attack, detección MITM por SAS no coincidente y alteración de ciphertext/nonce/AAD (`session_id`, `seq`, dirección).
     - [x] Prevención de *path traversal* (`ParentDir`), *symlink attacks* y carrera TOCTOU en padre y destino al escribir.
     - [x] Verificación de permisos `0600` (Unix) / ACL exclusiva al usuario actual vía `icacls.exe` (Windows) en archivos creados y sobrescrituras atómicas.
  2. [x] **Auditoría de fugas:** `install_safe_panic_hook` en [`crates/envdrop-core/src/logging.rs`](crates/envdrop-core/src/logging.rs) activado en `envdrop-app` y `envdrop-relay` (`panic_redacted = true` sin payload ni rutas locales), verificado junto a las pruebas `leak_audit_redacts_secrets_and_local_paths_across_core_types`, `session_event_and_app_state_leak_audit` ([`crates/envdrop-app/src/app.rs`](crates/envdrop-app/src/app.rs)) y `relay_zero_leak_audit_of_wire_traffic_and_room_state`.
  3. [ ] **Prueba en entorno real:** desplegar `crates/envdrop-relay` con Docker + NGINX + TLS y probar entre redes distintas. *(Guías, checklist y manifiestos `deploy/relay/` listos en [`deploy/relay/README.md`](deploy/relay/README.md) y [`SECURITY.md`](SECURITY.md); pendiente únicamente su ejecución manual en un servidor externo con DNS/TLS entre redes separadas).*
  4. [x] **Empaquetado:** `[profile.release]` endurecido en [`Cargo.toml`](Cargo.toml) (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "abort"`), flujo multiplataforma en [`.github/workflows/release.yml`](.github/workflows/release.yml), [`scripts/package-release.ps1`](scripts/package-release.ps1) verificado localmente generando `envdrop-0.1.0-windows-x86_64.zip`, [`scripts/package-release.sh`](scripts/package-release.sh) para macOS/Linux y guía de *self-hosting* en [`deploy/relay/README.md`](deploy/relay/README.md).
- **Criterio de terminado (DoD):**
  - [x] Suites de seguridad automatizadas y auditoría de fugas pasando en todo el workspace, advertencia explícita pre-auditoría publicada en [`SECURITY.md`](SECURITY.md) y visible en la UI de `envdrop-app`, y empaquetado multiplataforma implementado.
  - [ ] Validación manual en vivo del flujo E2EE en redes separadas sobre `deploy/relay/` con DNS/TLS real y etiqueta de release MVP pública (`v0.1.0`).

## Post-MVP (Siguientes iteraciones)

- **Fase 7 (P2P):** WebRTC Data Channels con STUN/TURN (documentando el *trade-off* de exposición de IP entre pares).
- **CLI nativo:** `envdrop send` / `envdrop receive` reutilizando `crates/envdrop-core` (sin exponer secretos en argumentos de línea de comandos ni historial).
- **Audit Log local opcional:** historial sin valores secretos.
