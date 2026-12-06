//! Diálogos nativos de selección de archivos con autorización explícita de rutas.

use envdrop_core::error::CoreError;
use envdrop_core::policy::AuthorizedPath;

/// Abre un diálogo nativo para autorizar la lectura de un archivo `.env` existente.
pub fn pick_source_env_file() -> Option<Result<AuthorizedPath, CoreError>> {
    rfd::FileDialog::new()
        .set_title("Seleccionar archivo de entorno")
        .pick_file()
        .map(AuthorizedPath::authorize_existing_file)
}

/// Abre un diálogo nativo para autorizar la ruta local de destino al recibir variables.
pub fn pick_destination_env_file() -> Option<Result<AuthorizedPath, CoreError>> {
    rfd::FileDialog::new()
        .set_title("Elegir archivo destino")
        .set_file_name(".env.local")
        .save_file()
        .map(AuthorizedPath::authorize_destination_file)
}
