//! Estado en memoria de la interfaz de escritorio con limpieza explícita de datos sensibles.

use std::collections::BTreeMap;
use std::fmt;

use eframe::egui;
use envdrop_core::crypto::{PakeAttemptGuard, SasCode};
use envdrop_core::env_parser::{ParseWarning, parse_env_file};
use envdrop_core::error::CoreError;
use envdrop_core::git_protect::{GitProtectionReport, inspect_git_protection};
use envdrop_core::invite::InviteCode;
use envdrop_core::limits::{MAX_PAKE_ATTEMPTS, MAX_VALUE_LEN, MAX_VARIABLES};
use envdrop_core::merge::{
    ConflictResolution, MergeMode, MergePreview, apply_merge, build_merge_preview,
    existing_keys_from_entries, serialize_env_entries,
};
use envdrop_core::package::TransferPackage;
use envdrop_core::policy::AuthorizedPath;
use envdrop_core::protocol::{SessionState, validate_key_name};
use envdrop_core::safe_write::write_env_atomic;
use envdrop_core::scanner::{ScanFinding, scan_entries};
use envdrop_core::secret::{SecretEntry, SecretString, zeroize_string};
use envdrop_core::transfer::{TransferItem, validate_bundle_matches_manifest};

use crate::qr::QrMatrix;
use crate::session_worker::{
    DEFAULT_LOCAL_RELAY_URL, SessionCommand, SessionController, SessionEvent, validate_relay_url,
};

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
    /// URL del servidor relay (`wss://` o `ws://localhost`).
    pub relay_url: String,
    /// Controlador de la sesión E2EE activa en segundo plano.
    pub active_session: Option<SessionController>,
    /// Invitación efímera generada por el emisor durante el emparejamiento.
    pub active_invite: Option<InviteCode>,
    /// Indica si el texto del código de invitación se muestra temporalmente (oculto por defecto).
    pub show_invite_code: bool,
    /// Indica si el código QR local se muestra en pantalla (oculto por defecto).
    pub show_qr: bool,
    /// Matriz QR generada localmente en memoria para la invitación activa.
    pub qr_matrix: Option<QrMatrix>,
    /// Código SAS derivado tras finalizar el intercambio PAKE y confirmación de clave.
    pub active_sas: Option<SasCode>,
    /// Indica si este extremo ya confirmó localmente el código SAS.
    pub local_sas_confirmed: bool,
    /// Indica si ambos pares confirmaron el SAS y el canal E2EE quedó autenticado.
    pub sas_verified: bool,
    /// Tiempo de vida reportado por el relay para la sala activa en segundos.
    pub session_ttl_secs: Option<u64>,
    /// Lista de claves recibidas en el manifiesto E2EE del emisor (sin valores).
    pub incoming_manifest_keys: Vec<String>,
    /// Variables leídas localmente desde el archivo destino existente para hacer merge.
    pub existing_destination_entries: Vec<SecretEntry>,
    /// Indica si la ruta destino autorizada ya existe como archivo regular en disco.
    pub destination_exists: bool,
    /// Informe local de protección Git para el archivo destino seleccionado.
    pub git_protection: Option<GitProtectionReport>,
    /// Estrategia de escritura o combinación seleccionada en el receptor.
    pub merge_mode: MergeMode,
    /// Decisiones por clave conflictiva cuando el modo activo es `MergeMode::Combine`.
    pub conflict_resolutions: BTreeMap<String, ConflictResolution>,
    /// Resumen calculado del impacto del merge a partir del manifiesto y destino actual.
    pub merge_preview: Option<MergePreview>,
    /// Indica si el receptor ya autorizó el destino/merge y envió `ReceiverApproved`.
    pub receiver_transfer_approved: bool,
    /// Indica si el emisor recibió `ReceiverApproved` y espera su autorización final.
    pub sender_transfer_ready: bool,
    /// Indica si el emisor ya autorizó el envío cifrado de los valores secretos.
    pub sender_transfer_approved: bool,
    /// Cantidad de variables aplicadas al finalizar exitosamente la transferencia.
    pub completed_applied_count: Option<usize>,
    /// Contador persistente en proceso de intentos PAKE fallidos.
    pub pake_guard: PakeAttemptGuard,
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
            relay_url: String::from(DEFAULT_LOCAL_RELAY_URL),
            active_session: None,
            active_invite: None,
            show_invite_code: false,
            show_qr: false,
            qr_matrix: None,
            active_sas: None,
            local_sas_confirmed: false,
            sas_verified: false,
            session_ttl_secs: None,
            incoming_manifest_keys: Vec::new(),
            existing_destination_entries: Vec::new(),
            destination_exists: false,
            git_protection: None,
            merge_mode: MergeMode::Create,
            conflict_resolutions: BTreeMap::new(),
            merge_preview: None,
            receiver_transfer_approved: false,
            sender_transfer_ready: false,
            sender_transfer_approved: false,
            completed_applied_count: None,
            pake_guard: PakeAttemptGuard::new(MAX_PAKE_ATTEMPTS),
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
            .field("relay_url", &self.relay_url)
            .field("has_active_session", &self.active_session.is_some())
            .field("has_active_invite", &self.active_invite.is_some())
            .field("show_invite_code", &self.show_invite_code)
            .field("show_qr", &self.show_qr)
            .field("has_qr_matrix", &self.qr_matrix.is_some())
            .field("active_sas", &self.active_sas)
            .field("local_sas_confirmed", &self.local_sas_confirmed)
            .field("sas_verified", &self.sas_verified)
            .field("session_ttl_secs", &self.session_ttl_secs)
            .field("incoming_manifest_keys", &self.incoming_manifest_keys)
            .field(
                "existing_destination_entries_count",
                &self.existing_destination_entries.len(),
            )
            .field("destination_exists", &self.destination_exists)
            .field("has_git_protection", &self.git_protection.is_some())
            .field("merge_mode", &self.merge_mode)
            .field(
                "conflict_resolutions_count",
                &self.conflict_resolutions.len(),
            )
            .field("has_merge_preview", &self.merge_preview.is_some())
            .field(
                "receiver_transfer_approved",
                &self.receiver_transfer_approved,
            )
            .field("sender_transfer_ready", &self.sender_transfer_ready)
            .field("sender_transfer_approved", &self.sender_transfer_approved)
            .field("completed_applied_count", &self.completed_applied_count)
            .field("pake_failed_attempts", &self.pake_guard.failed_attempts())
            .field("status_message", &self.status_message)
            .field("last_error", &self.last_error)
            .finish()
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.reset_pairing_state(true);
        zeroize_string(&mut self.invite_code_draft);
        zeroize_string(&mut self.manual_value_draft);
        self.clear_entries_buffers();
        self.clear_existing_destination_buffers();
        self.invalidate_prepared_package();
    }
}

impl AppState {
    /// Limpia en memoria los borradores sensibles, entradas cargadas, paquetes y rutas autorizadas.
    pub fn clear_sensitive_state(&mut self) {
        self.reset_pairing_state(true);
        zeroize_string(&mut self.invite_code_draft);
        zeroize_string(&mut self.manual_value_draft);
        self.manual_key_draft.clear();
        self.clear_entries_buffers();
        self.clear_existing_destination_buffers();
        self.parse_warnings.clear();
        self.scan_findings.clear();
        self.invalidate_prepared_package();
        self.selected_source = None;
        self.selected_destination = None;
        self.destination_exists = false;
        self.git_protection = None;
        self.merge_mode = MergeMode::Create;
        self.completed_applied_count = None;
        self.last_error = None;
        self.session_state = SessionState::Idle;
        self.status_message = String::from("Estado sensible limpiado de memoria.");
    }

    /// Cambia el modo activo y limpia los borradores enmascarados si hubo transición.
    pub fn set_mode(&mut self, mode: AppMode) {
        if self.mode == mode {
            return;
        }

        self.reset_pairing_state(true);
        zeroize_string(&mut self.invite_code_draft);
        zeroize_string(&mut self.manual_value_draft);
        self.completed_applied_count = None;
        self.mode = mode;
        self.session_state = SessionState::Idle;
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
        if self.active_session.is_some() {
            return;
        }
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

    /// Registra el resultado de autorizar el archivo destino seleccionado e inspecciona Git y merge.
    pub fn apply_destination_selection(&mut self, result: Result<AuthorizedPath, CoreError>) {
        if self.receiver_transfer_approved {
            return;
        }
        let path = match result {
            Ok(path) => path,
            Err(err) => {
                self.last_error = Some(err.to_string());
                self.status_message = String::from("No se pudo autorizar la ruta destino.");
                return;
            }
        };

        match std::fs::symlink_metadata(path.as_path()) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    self.last_error = Some(CoreError::SymlinkRejected.to_string());
                    self.status_message =
                        String::from("Se rechazó un enlace simbólico en el destino.");
                    return;
                }
                if !meta.is_file() {
                    self.last_error = Some(CoreError::NonRegularFileRejected.to_string());
                    self.status_message =
                        String::from("La ruta destino debe apuntar a un archivo regular.");
                    return;
                }

                match parse_env_file(&path) {
                    Ok(parsed) => {
                        self.clear_existing_destination_buffers();
                        self.existing_destination_entries = parsed.entries;
                        self.destination_exists = true;
                        self.merge_mode = MergeMode::Combine;
                    }
                    Err(err) => {
                        self.last_error = Some(err.to_string());
                        self.status_message =
                            String::from("No se pudo leer el archivo .env destino existente.");
                        return;
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.clear_existing_destination_buffers();
                self.destination_exists = false;
                self.merge_mode = MergeMode::Create;
            }
            Err(err) => {
                self.last_error = Some(CoreError::Io(err).to_string());
                self.status_message = String::from("No se pudo inspeccionar la ruta destino.");
                return;
            }
        }

        self.git_protection = Some(inspect_git_protection(&path));
        let name = path.display_name();
        self.selected_destination = Some(path);
        self.recompute_merge_preview();
        self.last_error = None;
        self.status_message = format!("Destino autorizado: {name}");
    }

    /// Recalcula la vista previa del merge preservando resoluciones vigentes y purgando claves obsoletas.
    pub fn recompute_merge_preview(&mut self) {
        if self.incoming_manifest_keys.is_empty() {
            self.merge_preview = None;
            self.conflict_resolutions.clear();
            return;
        }

        let existing_keys = existing_keys_from_entries(&self.existing_destination_entries);
        let preview = build_merge_preview(
            &existing_keys,
            &self.incoming_manifest_keys,
            self.destination_exists,
        );

        let mut next_resolutions = BTreeMap::new();
        for key in &preview.conflict_keys {
            let resolution = self
                .conflict_resolutions
                .get(key)
                .copied()
                .unwrap_or(ConflictResolution::UseIncoming);
            next_resolutions.insert(key.clone(), resolution);
        }

        self.conflict_resolutions = next_resolutions;
        self.merge_preview = Some(preview);
    }

    /// Cambia la estrategia de merge del receptor y recalcula el resumen de vista previa.
    pub fn set_merge_mode(&mut self, mode: MergeMode) {
        if self.receiver_transfer_approved {
            return;
        }
        self.merge_mode = mode;
        self.recompute_merge_preview();
    }

    /// Configura la resolución elegida para una clave en conflicto durante el merge.
    pub fn set_conflict_resolution(&mut self, key: &str, resolution: ConflictResolution) {
        if self.receiver_transfer_approved {
            return;
        }
        if let Some(preview) = &self.merge_preview
            && preview.conflict_keys.iter().any(|item| item == key)
        {
            self.conflict_resolutions.insert(key.to_owned(), resolution);
        }
    }

    /// Indica si el receptor cumple todas las condiciones para autorizar la recepción de valores.
    pub fn can_approve_receiver_transfer(&self) -> bool {
        self.sas_verified
            && !self.incoming_manifest_keys.is_empty()
            && self.selected_destination.is_some()
            && !self.receiver_transfer_approved
            && !(self.destination_exists && self.merge_mode == MergeMode::Create)
    }

    /// Envía la autorización del receptor (`ReceiverApproved`) tras validar destino y merge.
    pub fn approve_receiver_transfer(&mut self) {
        if !self.can_approve_receiver_transfer() {
            return;
        }

        if let Some(controller) = &self.active_session {
            self.receiver_transfer_approved = true;
            controller.send_command(SessionCommand::ApproveReceiverTransfer);
            self.last_error = None;
            self.status_message =
                String::from("Recepción autorizada; esperando confirmación final del emisor...");
        }
    }

    /// Envía la autorización explícita del emisor para cifrar y transmitir los valores secretos.
    pub fn approve_sender_transfer(&mut self) {
        if let Some(controller) = &self.active_session
            && self.sas_verified
            && self.sender_transfer_ready
            && !self.sender_transfer_approved
        {
            self.sender_transfer_approved = true;
            controller.send_command(SessionCommand::ApproveSenderTransfer);
            self.last_error = None;
            self.status_message =
                String::from("Envío autorizado; transfiriendo variables cifradas...");
        }
    }

    /// Valida el paquete recibido contra el manifiesto, aplica Smart ENV Merge, escribe atómicamente y limpia buffers.
    pub fn handle_received_bundle(&mut self, mut incoming_entries: Vec<SecretEntry>) {
        let write_result: Result<usize, CoreError> = (|| {
            let dest = self
                .selected_destination
                .as_ref()
                .ok_or(CoreError::NonRegularFileRejected)?;

            let mut items: Vec<TransferItem> = incoming_entries
                .iter()
                .map(TransferItem::from_secret_entry)
                .collect();
            let validation = validate_bundle_matches_manifest(&self.incoming_manifest_keys, &items);
            for item in &mut items {
                item.value.clear();
            }
            drop(items);
            validation?;

            let mut merged = apply_merge(
                self.merge_mode,
                self.destination_exists,
                &self.existing_destination_entries,
                &incoming_entries,
                &self.conflict_resolutions,
            )?;

            let applied_count = merged.len();
            let serialized_res = serialize_env_entries(&merged);
            for entry in &mut merged {
                entry.value.clear();
            }
            drop(merged);
            let mut serialized = serialized_res?;

            let write_res =
                write_env_atomic(dest, &serialized, self.merge_mode != MergeMode::Create);
            serialized.clear();
            write_res?;

            Ok(applied_count)
        })();

        for entry in &mut incoming_entries {
            entry.value.clear();
        }
        incoming_entries.clear();
        self.clear_existing_destination_buffers();

        match write_result {
            Ok(applied_count) => {
                self.last_error = None;
                self.status_message = format!(
                    "Archivo .env escrito de forma segura ({applied_count} variables aplicadas)."
                );
                if let Some(controller) = &self.active_session {
                    controller
                        .send_command(SessionCommand::CompleteReceiverWrite { applied_count });
                }
            }
            Err(err) => {
                self.last_error = Some(err.to_string());
                self.status_message =
                    String::from("Error al escribir el archivo .env en el destino.");
                if let Some(controller) = &self.active_session {
                    controller.send_command(SessionCommand::FailReceiverWrite);
                }
            }
        }
    }

    /// Valida y agrega una variable manual en memoria, limpiando el borrador sensible.
    pub fn add_manual_entry(&mut self) {
        if self.active_session.is_some() {
            return;
        }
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
        if self.active_session.is_some() {
            return;
        }
        if let Some(item) = self.entries.iter_mut().find(|item| item.id == id)
            && item.entry.selected != selected
        {
            item.entry.selected = selected;
            self.invalidate_prepared_package();
        }
    }

    /// Selecciona o deselecciona todas las variables cargadas e invalida paquetes previos.
    pub fn toggle_select_all(&mut self, selected: bool) {
        if self.active_session.is_some() {
            return;
        }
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
        if self.active_session.is_some() {
            return;
        }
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
        if self.active_session.is_some() {
            return;
        }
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

    /// Inicia el emparejamiento E2EE como emisor validando el paquete y la URL del relay.
    pub fn start_sender_pairing(&mut self, ctx: Option<egui::Context>) {
        if self.active_session.is_some() {
            return;
        }

        let Some(package) = self.prepared_package.clone() else {
            self.last_error = Some(String::from(
                "Prepara primero el paquete en memoria antes de iniciar la sesión.",
            ));
            self.status_message = String::from("Falta preparar el paquete en memoria.");
            return;
        };

        let validated_url = match validate_relay_url(&self.relay_url) {
            Ok(url) => url,
            Err(msg) => {
                self.last_error = Some(String::from(msg));
                self.status_message = String::from("URL de relay inválida.");
                return;
            }
        };

        self.relay_url = validated_url.clone();
        self.completed_applied_count = None;
        self.reset_pairing_state(false);
        self.active_session = Some(SessionController::start_sender(validated_url, package, ctx));
        self.last_error = None;
        self.status_message = String::from("Conectando al relay para crear sesión E2EE...");
    }

    /// Inicia el emparejamiento E2EE como receptor validando bloqueo PAKE, relay e invitación.
    pub fn start_receiver_pairing(&mut self, ctx: Option<egui::Context>) {
        if self.active_session.is_some() {
            return;
        }

        if self.pake_guard.is_locked() {
            zeroize_string(&mut self.invite_code_draft);
            self.last_error = Some(String::from(
                "Demasiados intentos PAKE fallidos. Sesión bloqueada por seguridad.",
            ));
            self.status_message = String::from("Bloqueado por límite de intentos PAKE.");
            return;
        }

        let validated_url = match validate_relay_url(&self.relay_url) {
            Ok(url) => url,
            Err(msg) => {
                self.last_error = Some(String::from(msg));
                self.status_message = String::from("URL de relay inválida.");
                return;
            }
        };

        let parse_result = InviteCode::parse(&self.invite_code_draft);
        zeroize_string(&mut self.invite_code_draft);
        let invite = match parse_result {
            Ok(invite) => invite,
            Err(err) => {
                self.last_error = Some(err.to_string());
                self.status_message = String::from("Código de invitación inválido.");
                return;
            }
        };

        self.relay_url = validated_url.clone();
        self.completed_applied_count = None;
        self.reset_pairing_state(false);
        self.active_session = Some(SessionController::start_receiver(
            validated_url,
            invite,
            ctx,
        ));
        self.last_error = None;
        self.status_message = String::from("Conectando al relay y verificando invitación...");
    }

    /// Registra la confirmación local del código SAS y la envía por el canal cifrado.
    pub fn confirm_sas(&mut self) {
        if let Some(controller) = &self.active_session
            && self.active_sas.is_some()
            && !self.local_sas_confirmed
        {
            self.local_sas_confirmed = true;
            controller.send_command(SessionCommand::ConfirmSas);
            self.last_error = None;
            self.status_message =
                String::from("Confirmación SAS enviada; esperando confirmación del par...");
        }
    }

    /// Rechaza la verificación SAS y aborta inmediatamente la sesión activa.
    pub fn reject_sas(&mut self) {
        if let Some(controller) = self.active_session.take() {
            controller.send_command(SessionCommand::RejectSas);
        }
        self.completed_applied_count = None;
        self.reset_pairing_state(false);
        self.session_state = SessionState::Closed;
        self.last_error = Some(String::from(
            "Verificación SAS rechazada: los códigos no coincidían. Sesión abortada.",
        ));
        self.status_message = String::from("Sesión abortada por discrepancia en SAS.");
    }

    /// Cancela la sesión E2EE activa y limpia los datos efímeros de emparejamiento.
    pub fn cancel_pairing(&mut self) {
        self.completed_applied_count = None;
        self.reset_pairing_state(true);
        self.session_state = SessionState::Closed;
        self.last_error = None;
        self.status_message = String::from("Sesión E2EE cancelada.");
    }

    /// Drena eventos del trabajador WebSocket sin bloquear el hilo de interfaz.
    pub fn poll_session_events(&mut self) {
        while let Some(event) = self
            .active_session
            .as_ref()
            .and_then(SessionController::try_recv_event)
        {
            match event {
                SessionEvent::StateChanged(new_state) => {
                    self.session_state = new_state;
                    if new_state == SessionState::Closed {
                        self.active_session = None;
                    }
                }
                SessionEvent::InviteReady { invite, ttl_secs } => {
                    {
                        let qr_uri = invite.to_qr_uri();
                        self.qr_matrix = QrMatrix::encode(qr_uri.expose_secret());
                    }
                    self.active_invite = Some(invite);
                    self.session_ttl_secs = Some(ttl_secs);
                    self.show_invite_code = false;
                    self.show_qr = false;
                    self.last_error = None;
                    self.status_message = String::from(
                        "Invitación E2EE generada. Compártela por un canal distinto y espera al receptor.",
                    );
                }
                SessionEvent::SasReady { sas } => {
                    if let Some(mut invite) = self.active_invite.take() {
                        invite.clear();
                    }
                    if let Some(mut qr) = self.qr_matrix.take() {
                        qr.clear();
                    }
                    self.show_invite_code = false;
                    self.show_qr = false;
                    self.active_sas = Some(sas);
                    self.local_sas_confirmed = false;
                    self.sas_verified = false;
                    self.last_error = None;
                    self.status_message = String::from(
                        "Verifica fuera de banda que ambos códigos SAS coincidan exactamente.",
                    );
                }
                SessionEvent::ChannelVerified => {
                    self.pake_guard.reset();
                    self.sas_verified = true;
                    self.last_error = None;
                    self.status_message = String::from(
                        "Canal E2EE autenticado (XChaCha20-Poly1305); intercambiando manifiesto...",
                    );
                }
                SessionEvent::ManifestReceived { keys } => {
                    self.incoming_manifest_keys = keys;
                    self.recompute_merge_preview();
                    self.last_error = None;
                    let count = self.incoming_manifest_keys.len();
                    self.status_message = format!(
                        "Manifiesto recibido ({count} variables). Elige destino y estrategia de merge."
                    );
                }
                SessionEvent::ReceiverReadyForTransfer => {
                    self.sender_transfer_ready = true;
                    self.last_error = None;
                    self.status_message = String::from(
                        "El receptor aprobó la recepción. Se requiere tu autorización final para enviar los valores.",
                    );
                }
                SessionEvent::BundleReceived { entries } => {
                    self.handle_received_bundle(entries);
                }
                SessionEvent::TransferCompleted { applied_count } => {
                    self.completed_applied_count = Some(applied_count);
                    self.active_sas = None;
                    self.clear_entries_buffers();
                    self.invalidate_prepared_package();
                    self.clear_existing_destination_buffers();
                    self.incoming_manifest_keys.clear();
                    self.conflict_resolutions.clear();
                    self.merge_preview = None;
                    zeroize_string(&mut self.manual_value_draft);
                    zeroize_string(&mut self.invite_code_draft);
                    self.last_error = None;
                    self.status_message = format!(
                        "Transferencia completada ({applied_count} variables aplicadas). Buffers sensibles limpiados."
                    );
                }
                SessionEvent::AuthFailed { message } => {
                    let _ = self.pake_guard.record_failure();
                    self.reset_pairing_state(false);
                    self.session_state = SessionState::Closed;
                    self.last_error = Some(message);
                    if self.pake_guard.is_locked() {
                        self.status_message =
                            String::from("Sesión bloqueada tras agotar los intentos PAKE.");
                    } else {
                        self.status_message = format!(
                            "Autenticación PAKE fallida. Intentos restantes: {}.",
                            self.pake_guard.remaining_attempts()
                        );
                    }
                }
                SessionEvent::SessionClosed { reason } => {
                    self.reset_pairing_state(false);
                    self.session_state = SessionState::Closed;
                    if !(reason == "transfer_complete" && self.completed_applied_count.is_some()) {
                        self.status_message = format!("Sesión cerrada ({reason}).");
                    }
                }
                SessionEvent::Error { message } => {
                    self.reset_pairing_state(false);
                    self.session_state = SessionState::Closed;
                    self.last_error = Some(message);
                    self.status_message = String::from("Error en la sesión E2EE.");
                }
            }
        }
    }

    fn reset_pairing_state(&mut self, cancel_active: bool) {
        if cancel_active && let Some(controller) = self.active_session.take() {
            controller.cancel();
        } else {
            self.active_session = None;
        }
        if let Some(mut invite) = self.active_invite.take() {
            invite.clear();
        }
        if let Some(mut qr) = self.qr_matrix.take() {
            qr.clear();
        }
        self.active_sas = None;
        self.show_invite_code = false;
        self.show_qr = false;
        self.local_sas_confirmed = false;
        self.sas_verified = false;
        self.session_ttl_secs = None;
        self.incoming_manifest_keys.clear();
        self.conflict_resolutions.clear();
        self.merge_preview = None;
        self.receiver_transfer_approved = false;
        self.sender_transfer_ready = false;
        self.sender_transfer_approved = false;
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

    fn clear_existing_destination_buffers(&mut self) {
        for entry in &mut self.existing_destination_entries {
            entry.value.clear();
        }
        self.existing_destination_entries.clear();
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
