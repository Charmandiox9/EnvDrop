//! Estado en memoria de la interfaz de escritorio con limpieza explícita de datos sensibles.

use std::fmt;

use envdrop_core::env_parser::{ParseWarning, parse_env_file};
use envdrop_core::error::CoreError;
use envdrop_core::limits::{MAX_VALUE_LEN, MAX_VARIABLES};
use envdrop_core::package::TransferPackage;
use envdrop_core::policy::AuthorizedPath;
use envdrop_core::protocol::{SessionState, validate_key_name};
use envdrop_core::scanner::{ScanFinding, scan_entries};
use envdrop_core::secret::{SecretEntry, SecretString, zeroize_string};

/// Modo operativo principal de la ventana de EnvDrop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppMode {
    /// Flujo de emisión de variables de entorno.
    #[default]
    Send,
    /// Flujo de recepción de variables de entorno.
    Receive,
}

/// Entrada de variable de entorno editable en la interfaz del emisor.
#[derive(Clone)]
pub struct EditableEntry {
    /// Identificador estable en sesión para aislar widgets de `egui`.
    pub id: u64,
    /// Variable de entorno con valor redactado y bandera de selección.
    pub entry: SecretEntry,
    /// Indica si el valor se muestra temporalmente en pantalla.
    pub revealed: bool,
}

impl fmt::Debug for EditableEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditableEntry")
            .field("id", &self.id)
            .field("entry", &self.entry)
            .field("revealed", &self.revealed)
            .finish()
    }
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
    /// Variables cargadas o agregadas manualmente en memoria (ocultas por defecto).
    pub entries: Vec<EditableEntry>,
    /// Siguiente identificador único asignado a nuevas entradas en sesión.
    pub next_entry_id: u64,
    /// Advertencias no fatales detectadas al analizar un archivo `.env`.
    pub parse_warnings: Vec<ParseWarning>,
    /// Hallazgos del escáner heurístico local sobre las variables cargadas.
    pub scan_findings: Vec<ScanFinding>,
    /// Borrador del nombre de clave para entrada manual.
    pub manual_key_draft: String,
    /// Borrador enmascarado del valor secreto para entrada manual.
    pub manual_value_draft: String,
    /// Paquete en memoria preparado para iniciar sesión E2EE en fases posteriores.
    pub prepared_package: Option<TransferPackage>,
    /// Mensaje de estado seguro para la barra inferior.
    pub status_message: String,
    /// Último error sanitizado de validación, análisis o autorización de ruta.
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
            entries: Vec::new(),
            next_entry_id: 1,
            parse_warnings: Vec::new(),
            scan_findings: Vec::new(),
            manual_key_draft: String::new(),
            manual_value_draft: String::new(),
            prepared_package: None,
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
            .field("entries_count", &self.entries.len())
            .field("parse_warnings_count", &self.parse_warnings.len())
            .field("scan_findings_count", &self.scan_findings.len())
            .field("manual_key_draft", &self.manual_key_draft)
            .field("manual_value_draft", &"[REDACTED]")
            .field("prepared_package_ready", &self.prepared_package.is_some())
            .field("status_message", &self.status_message)
            .field("last_error", &self.last_error)
            .finish()
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        zeroize_string(&mut self.invite_code_draft);
        zeroize_string(&mut self.manual_value_draft);
        self.clear_entries_buffers();
        self.invalidate_prepared_package();
    }
}

impl AppState {
    /// Limpia en memoria los borradores sensibles, entradas cargadas, paquetes y rutas autorizadas.
    pub fn clear_sensitive_state(&mut self) {
        zeroize_string(&mut self.invite_code_draft);
        zeroize_string(&mut self.manual_value_draft);
        self.manual_key_draft.clear();
        self.clear_entries_buffers();
        self.parse_warnings.clear();
        self.scan_findings.clear();
        self.invalidate_prepared_package();
        self.selected_source = None;
        self.selected_destination = None;
        self.last_error = None;
        self.session_state = SessionState::Idle;
        self.status_message = String::from("Estado sensible limpiado de memoria.");
    }

    /// Cambia el modo activo y limpia los borradores enmascarados si hubo transición.
    pub fn set_mode(&mut self, mode: AppMode) {
        if self.mode == mode {
            return;
        }

        zeroize_string(&mut self.invite_code_draft);
        zeroize_string(&mut self.manual_value_draft);
        self.mode = mode;
        self.last_error = None;
        self.status_message = match mode {
            AppMode::Send => String::from("Modo Enviar activo. Ningún archivo ha sido leído aún."),
            AppMode::Receive => {
                String::from("Modo Recibir activo. Ingresa una invitación y elige destino.")
            }
        };
    }

    /// Autoriza, lee y analiza el archivo `.env` origen seleccionado, manteniendo valores ocultos.
    pub fn apply_source_selection(&mut self, result: Result<AuthorizedPath, CoreError>) {
        let path = match result {
            Ok(path) => path,
            Err(err) => {
                self.last_error = Some(err.to_string());
                self.status_message = String::from("No se pudo autorizar el archivo origen.");
                return;
            }
        };

        let parsed = match parse_env_file(&path) {
            Ok(parsed) => parsed,
            Err(err) => {
                self.last_error = Some(err.to_string());
                self.status_message = String::from("No se pudo analizar el archivo .env.");
                return;
            }
        };

        self.clear_entries_buffers();
        self.entries = parsed
            .entries
            .into_iter()
            .map(|entry| EditableEntry {
                id: self.allocate_entry_id(),
                entry,
                revealed: false,
            })
            .collect();

        let count = self.entries.len();
        let name = path.display_name();
        self.selected_source = Some(path);
        self.parse_warnings = parsed.warnings;
        self.refresh_scan_findings();
        self.invalidate_prepared_package();
        self.last_error = None;
        self.status_message = format!("Cargadas {count} variables desde {name}");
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

    /// Valida y agrega una variable manual en memoria, limpiando el borrador sensible.
    pub fn add_manual_entry(&mut self) {
        let key = self.manual_key_draft.trim().to_owned();
        if let Err(err) = validate_key_name(&key) {
            self.last_error = Some(err.to_string());
            self.status_message = String::from("Nombre de variable inválido.");
            return;
        }

        if self.manual_value_draft.len() > MAX_VALUE_LEN {
            self.last_error = Some(format!(
                "El valor excede el máximo permitido de {MAX_VALUE_LEN} bytes."
            ));
            self.status_message = String::from("Valor demasiado grande.");
            return;
        }

        if self.entries.len() >= MAX_VARIABLES {
            self.last_error = Some(format!(
                "Se alcanzó el límite máximo de {MAX_VARIABLES} variables."
            ));
            self.status_message = String::from("Límite de variables alcanzado.");
            return;
        }

        if self.entries.iter().any(|item| item.entry.key == key) {
            self.last_error = Some(format!("La variable {key} ya existe en la lista."));
            self.status_message = String::from("Clave duplicada rechazada.");
            return;
        }

        let value = SecretString::new(self.manual_value_draft.as_str());
        zeroize_string(&mut self.manual_value_draft);
        self.manual_key_draft.clear();

        let id = self.allocate_entry_id();
        self.status_message = format!("Variable {key} agregada (valor oculto).");
        self.entries.push(EditableEntry {
            id,
            entry: SecretEntry {
                key,
                value,
                selected: true,
            },
            revealed: false,
        });

        self.refresh_scan_findings();
        self.invalidate_prepared_package();
        self.last_error = None;
    }

    /// Actualiza la selección de una variable e invalida cualquier paquete preparado previo.
    pub fn set_entry_selected(&mut self, id: u64, selected: bool) {
        if let Some(item) = self.entries.iter_mut().find(|item| item.id == id)
            && item.entry.selected != selected
        {
            item.entry.selected = selected;
            self.invalidate_prepared_package();
        }
    }

    /// Selecciona o deselecciona todas las variables cargadas e invalida paquetes previos.
    pub fn toggle_select_all(&mut self, selected: bool) {
        let mut changed = false;
        for item in &mut self.entries {
            if item.entry.selected != selected {
                item.entry.selected = selected;
                changed = true;
            }
        }
        if changed {
            self.invalidate_prepared_package();
        }
    }

    /// Alterna la visibilidad de una sola variable por su identificador de sesión.
    pub fn toggle_reveal(&mut self, id: u64) {
        if let Some(item) = self.entries.iter_mut().find(|item| item.id == id) {
            item.revealed = !item.revealed;
        }
    }

    /// Oculta inmediatamente todos los valores revelados en pantalla.
    pub fn hide_all_values(&mut self) {
        for item in &mut self.entries {
            item.revealed = false;
        }
    }

    /// Elimina una variable por su identificador, limpia su buffer y recalcula el escáner.
    pub fn remove_entry(&mut self, id: u64) {
        if let Some(pos) = self.entries.iter().position(|item| item.id == id) {
            let mut removed = self.entries.remove(pos);
            let key = removed.entry.key.clone();
            removed.entry.value.clear();
            self.refresh_scan_findings();
            self.invalidate_prepared_package();
            self.last_error = None;
            self.status_message = format!("Variable {key} eliminada de la lista.");
        }
    }

    /// Construye el `TransferPackage` en memoria únicamente con las variables seleccionadas.
    pub fn prepare_transfer_package(&mut self) {
        self.invalidate_prepared_package();
        let mut raw_entries: Vec<SecretEntry> =
            self.entries.iter().map(|item| item.entry.clone()).collect();
        let result = TransferPackage::from_entries(&raw_entries);
        for entry in &mut raw_entries {
            entry.value.clear();
        }

        match result {
            Ok(pkg) => {
                let count = pkg.len();
                let bytes = pkg.estimated_payload_bytes();
                self.prepared_package = Some(pkg);
                self.last_error = None;
                self.status_message =
                    format!("Paquete en memoria listo: {count} variables ({bytes} B estimados).");
            }
            Err(err) => {
                self.last_error = Some(err.to_string());
                self.status_message = String::from("No se pudo preparar el paquete en memoria.");
            }
        }
    }

    /// Cantidad de variables actualmente marcadas para incluir en el envío.
    pub fn selected_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|item| item.entry.selected)
            .count()
    }

    /// Devuelve únicamente los hallazgos del escáner cuya variable está seleccionada.
    pub fn selected_findings(&self) -> Vec<&ScanFinding> {
        self.scan_findings
            .iter()
            .filter(|finding| {
                self.entries
                    .iter()
                    .any(|item| item.entry.selected && item.entry.key == finding.key)
            })
            .collect()
    }

    fn allocate_entry_id(&mut self) -> u64 {
        let id = self.next_entry_id;
        self.next_entry_id = self.next_entry_id.saturating_add(1);
        id
    }

    fn clear_entries_buffers(&mut self) {
        for item in &mut self.entries {
            item.entry.value.clear();
        }
        self.entries.clear();
    }

    fn invalidate_prepared_package(&mut self) {
        if let Some(pkg) = self.prepared_package.as_mut() {
            pkg.clear();
        }
        self.prepared_package = None;
    }

    fn refresh_scan_findings(&mut self) {
        let mut raw_entries: Vec<SecretEntry> =
            self.entries.iter().map(|item| item.entry.clone()).collect();
        self.scan_findings = scan_entries(&raw_entries);
        for entry in &mut raw_entries {
            entry.value.clear();
        }
    }
}
