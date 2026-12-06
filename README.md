# EnvDrop

Aplicación multiplataforma **local-first** y **100% Rust** para compartir variables de entorno (`.env`) y secretos entre desarrolladores con cifrado de extremo a extremo (E2EE) sobre un relay WebSocket efímero sin persistencia.

> **Estado actual:** Fases 0, 1, 2, 3, 4 y 5 completadas (base 100% Rust, parser `.env` estático, Secret Scanner local heurístico, filtrado con valores ocultos por defecto, `TransferPackage` en memoria, relay WebSocket ciego y efímero `envdrop-relay`, stack Docker/NGINX WSS en [`deploy/relay/`](deploy/relay/README.md), emparejamiento SPAKE2 con invitación efímera y QR offline, derivación HKDF-SHA256, verificación mutua por SAS, canal XChaCha20-Poly1305 verificado, revisión de manifiesto cifrado, Git Protection, Smart ENV Merge, doble autorización y escritura atómica con permisos restrictivos `0600`/ACL). Las pruebas actuales deben ejecutarse exclusivamente con los archivos ficticios de [`fixtures/`](fixtures/sample.env). No utilizar con credenciales reales hasta completar la Fase 6 (suite de pruebas de seguridad entre redes distintas, hardening y empaquetado MVP) y una auditoría independiente descritas en [`mvp-plan.md`](mvp-plan.md).

## Estructura del workspace

El repositorio está organizado como un workspace Cargo 100% Rust:

```text
.
├── Cargo.toml
├── PROTOCOL.md                 # Especificación normativa del protocolo MVP v1
├── mvp-plan.md                 # Plan por fases y decisiones de arquitectura
├── deploy/
│   └── relay/                  # Stack de autoalojamiento Docker + NGINX TLS/WSS (Dockerfile, nginx.conf, docker-compose.yml, README.md)
├── fixtures/                   # Archivos .env ficticios para pruebas (Fase 2/5)
│   ├── sample.env
│   └── sample-conflict.env
└── crates/
    ├── envdrop-core/           # Límites, protocolo, invite, crypto (SPAKE2/HKDF/SAS/XChaCha20-Poly1305), transfer, policy, env_parser, scanner, package, git_protect, merge y safe_write
    ├── envdrop-app/            # GUI nativa (egui / eframe 0.38.0 + glow + rfd), QR offline (qr.rs), session_worker, verificación SAS y flujo receptor (Git Protection, Smart ENV Merge y doble autorización)
    └── envdrop-relay/          # Relay WSS efímero en memoria (/ws, /health) sin persistencia en disco
```

### Por qué 100% Rust (`egui` / `eframe 0.38.0`)

- **Cero WebView y cero JS:** elimina navegadores embebidos, dependencias `npm`, vectores XSS y puentes IPC entre frontend y backend.
- **Superficie mínima en compilación:** `eframe 0.38.0` con backend `glow` permite deshabilitar explícitamente `clipboard`, `persistence` y `links` desde `Cargo.toml`.
- **Acceso explícito a archivos:** la selección de archivos locales ocurre únicamente mediante diálogos nativos iniciados por el usuario (`rfd`).

## Principios de seguridad

1. **Cifrado de extremo a extremo autenticado:** emparejamiento SPAKE2 (Ed25519) desde invitación corta de un solo uso, derivación HKDF-SHA256, verificación visual mutua mediante SAS de 6 dígitos/palabras y cifrado XChaCha20-Poly1305 con AAD contextual y contador `seq >= 1` antirreplay (ver [`PROTOCOL.md`](PROTOCOL.md)).
2. **Relay ciego y efímero:** `envdrop-relay` nunca recibe claves de descifrado, secretos en claro ni rutas locales de archivos, y destruye las salas al expirar su TTL (`300s`) o desconectarse.
3. **Valores ocultos y doble autorización:** los valores permanecen enmascarados por defecto en la UI; tras verificar el SAS solo se intercambian nombres de variables (*manifiesto*) y los valores únicamente se transfieren después de que receptor y emisor autorizan la operación.
4. **Cero fugas en logs y memoria:** prohibición de código `unsafe`, prohibición de `println!`/`eprintln!`/`dbg!`, redacción en `Debug`/errores y limpieza de buffers sensibles en memoria (`zeroize`).
5. **Escritura local defensiva:** protección contra *path traversal* y *symlinks*, verificación de estado en Git (`.gitignore`), escritura atómica y permisos restrictivos (`0600` en Unix / ACL de usuario en Windows).

## Comandos de desarrollo

```bash
# Verificar formato
cargo fmt --all -- --check

# Linter estricto sobre todo el workspace
cargo clippy --workspace --all-targets -- -D warnings

# Ejecutar suite de pruebas
cargo test --workspace

# Iniciar la aplicación de escritorio
cargo run -p envdrop-app

# Iniciar el servidor relay WebSocket efímero
cargo run -p envdrop-relay
```
