//! Estado en memoria de la interfaz de escritorio con limpieza explícita de datos sensibles.

use std::fmt;

use envdrop_core::error::CoreError;
use envdrop_core::policy::AuthorizedPath;
use envdrop_core::protocol::SessionState;
use envdrop_core::secret::zeroize_string;

/// Modo operativo principal de la ventana de EnvDrop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppMode {
    /// Flujo de emisión de variables de entorno.
    #[default]
    Send,
    /// Flujo de recepción de variables de entorno.
    Receive,
}

/// Estado efímero de la interfaz de EnvDrop en memoria.
pub struct AppState {
    /// Modo activo en la barra superior (`Enviar` o `Recibir`).
    pub mode: AppMode,
    /// Estado actual de la máquina de estados del protocolo.
    pub session_state: SessionState,
    /// Archivo de origen autorizado explícitamente por el usuario en modo `Send`.
    pub selected_source: Option<AuthorizedPath>,
    /// Archivo de destino autorizado explícitamente por el usuario en modo `Receive`.
    pub selected_destination: Option<AuthorizedPath>,
    /// Borrador enmascarado del código de invitación ingresado por el receptor.
    pub invite_code_draft: String,
    /// Mensaje de estado seguro para la barra inferior.
    pub status_message: String,
    /// Último error sanitizado de validación o autorización de ruta.
    pub last_error: Option<String>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            mode: AppMode::Send,
            session_state: SessionState::Idle,
            selected_source: None,
            selected_destination: None,
            invite_code_draft: String::new(),
            status_message: String::from(
                "Listo. Selecciona un archivo .env local para autorizar su lectura.",
            ),
            last_error: None,
        }
    }
}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let source_name = self
            .selected_source
            .as_ref()
            .map(AuthorizedPath::display_name);
        let destination_name = self
            .selected_destination
            .as_ref()
            .map(AuthorizedPath::display_name);

        f.debug_struct("AppState")
            .field("mode", &self.mode)
            .field("session_state", &self.session_state)
            .field("selected_source", &source_name)
            .field("selected_destination", &destination_name)
            .field("invite_code_draft", &"[REDACTED]")
            .field("status_message", &self.status_message)
            .field("last_error", &self.last_error)
            .finish()
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        zeroize_string(&mut self.invite_code_draft);
    }
}

impl AppState {
    /// Limpia en memoria los borradores sensibles, rutas autorizadas y errores recientes.
    pub fn clear_sensitive_state(&mut self) {
        zeroize_string(&mut self.invite_code_draft);
        self.selected_source = None;
        self.selected_destination = None;
        self.last_error = None;
        self.session_state = SessionState::Idle;
        self.status_message = String::from("Estado sensible limpiado de memoria.");
    }

    /// Cambia el modo activo y limpia el borrador de invitación si hubo transición.
    pub fn set_mode(&mut self, mode: AppMode) {
        if self.mode == mode {
            return;
        }

        zeroize_string(&mut self.invite_code_draft);
        self.mode = mode;
        self.last_error = None;
        self.status_message = match mode {
            AppMode::Send => String::from("Modo Enviar activo. Ningún archivo ha sido leído aún."),
            AppMode::Receive => {
                String::from("Modo Recibir activo. Ingresa una invitación y elige destino.")
            }
        };
    }

    /// Registra el resultado de autorizar el archivo origen seleccionado.
    pub fn apply_source_selection(&mut self, result: Result<AuthorizedPath, CoreError>) {
        match result {
            Ok(path) => {
                let name = path.display_name();
                self.selected_source = Some(path);
                self.last_error = None;
                self.status_message = format!("Archivo autorizado: {name}");
            }
            Err(err) => {
                self.last_error = Some(err.to_string());
                self.status_message = String::from("No se pudo autorizar el archivo origen.");
            }
        }
    }

    /// Registra el resultado de autorizar el archivo destino seleccionado.
    pub fn apply_destination_selection(&mut self, result: Result<AuthorizedPath, CoreError>) {
        match result {
            Ok(path) => {
                let name = path.display_name();
                self.selected_destination = Some(path);
                self.last_error = None;
                self.status_message = format!("Destino autorizado: {name}");
            }
            Err(err) => {
                self.last_error = Some(err.to_string());
                self.status_message = String::from("No se pudo autorizar la ruta destino.");
            }
        }
    }
}
