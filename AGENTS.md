# Reglas del proyecto EnvDrop

## 1. Commits obligatorios al cerrar funcionalidades o fases

- Al terminar cualquier funcionalidad o fase del plan (`mvp-plan.md`), **siempre** se deben crear commits atómicos y descriptivos con los cambios realizados antes de dar por cerrada la entrega.
- Antes de crear los commits, deben pasar sin errores las verificaciones del workspace:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
- **No** ejecutar `git push` salvo instrucción explícita del usuario.

## 2. Reglas base de arquitectura y seguridad

- **Arquitectura 100% Rust:** el proyecto se mantiene en el workspace Cargo (`crates/envdrop-core`, `crates/envdrop-app` con `egui` / `eframe` sin `clipboard`, `persistence` ni `links`, y `crates/envdrop-relay`).
- **Higiene de código:** mantener `unsafe_code = "forbid"` y prohibición de `println!`, `eprintln!` y `dbg!` (`print_stdout = "deny"`, `print_stderr = "deny"`).
- **Cero secretos reales en el repositorio:** usar únicamente valores ficticios en `fixtures/` y nunca exponer secretos ni rutas locales completas en logs, errores o implementaciones `Debug`.
