//! Aplicación principal de escritorio EnvDrop basada en `eframe` / `egui`.

use eframe::egui::{self, Align, Color32, Layout, RichText};
use envdrop_core::env_parser::ParseWarningKind;
use envdrop_core::limits::{
    MAX_ENV_FILE_BYTES, MAX_PAKE_ATTEMPTS, MAX_PAYLOAD_BYTES, MAX_VARIABLES, PROTOCOL_VERSION,
    SESSION_TTL_SECS,
};
use envdrop_core::scanner::RiskLevel;

use crate::file_dialog::{pick_destination_env_file, pick_source_env_file};
use crate::state::{AppMode, AppState};
use crate::theme::{
    self, ACCENT, BADGE_FG, ERROR_FG, SUCCESS_FG, TEXT_MUTED, TEXT_PRIMARY, WARN_FG,
};

const MAX_REVEALED_PREVIEW_CHARS: usize = 120;

enum EntryAction {
    SetSelected(u64, bool),
    ToggleReveal(u64),
    Remove(u64),
}

/// Construye las opciones nativas de ventana con endurecimiento de seguridad.
pub fn build_native_options() -> eframe::NativeOptions {
    eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([880.0, 580.0])
            .with_min_inner_size([720.0, 480.0]),
        centered: true,
        persist_window: false,
        clipboard_shortcuts: false,
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    }
}

/// Shell principal de escritorio para EnvDrop.
pub struct EnvDropApp {
    state: AppState,
}

impl EnvDropApp {
    /// Inicializa la aplicación aplicando el tema oscuro y el estado limpio en memoria.
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply_theme(&cc.egui_ctx);
        Self {
            state: AppState::default(),
        }
    }

    fn render_top_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("top_bar")
            .frame(theme::bar_frame())
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("EnvDrop").strong().size(18.0).color(ACCENT));
                    ui.separator();

                    let send_selected = self.state.mode == AppMode::Send;
                    if ui.selectable_label(send_selected, "Enviar").clicked() {
                        self.state.set_mode(AppMode::Send);
                    }

                    let receive_selected = self.state.mode == AppMode::Receive;
                    if ui.selectable_label(receive_selected, "Recibir").clicked() {
                        self.state.set_mode(AppMode::Receive);
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        for badge in [
                            "Solo rutas autorizadas",
                            "Sin persistencia",
                            "Sin portapapeles",
                        ] {
                            theme::badge_frame().show(ui, |ui| {
                                ui.label(RichText::new(badge).small().color(BADGE_FG));
                            });
                        }
                    });
                });
            });
    }

    fn render_status_bar(&self, ui: &mut egui::Ui) {
        egui::Panel::bottom("status_bar")
            .frame(theme::bar_frame())
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("v{PROTOCOL_VERSION}"))
                            .monospace()
                            .small()
                            .color(ACCENT),
                    );
                    ui.separator();
                    ui.label(
                        RichText::new(self.state.session_state.label())
                            .small()
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.separator();

                    if let Some(error) = &self.state.last_error {
                        ui.label(
                            RichText::new(format!("Error: {error}"))
                                .small()
                                .color(ERROR_FG),
                        );
                    } else {
                        ui.label(
                            RichText::new(&self.state.status_message)
                                .small()
                                .color(TEXT_MUTED),
                        );
                    }
                });
            });
    }

    fn render_central_panel(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default()
            .frame(theme::central_frame())
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.state.mode {
                        AppMode::Send => self.render_send_view(ui),
                        AppMode::Receive => self.render_receive_view(ui),
                    });
            });
    }

    fn render_send_view(&mut self, ui: &mut egui::Ui) {
        self.render_send_source_and_manual_card(ui);

        if !self.state.scan_findings.is_empty() {
            ui.add_space(14.0);
            self.render_scanner_card(ui);
        }

        ui.add_space(14.0);
        self.render_entries_card(ui);

        ui.add_space(14.0);
        self.render_prepared_package_card(ui);

        ui.add_space(14.0);
        render_protocol_limits_card(ui);
    }

    fn render_send_source_and_manual_card(&mut self, ui: &mut egui::Ui) {
        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.heading("Cargar .env o agregar variable manual");
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Solo se lee el archivo elegido mediante el diálogo nativo del sistema. \
                     Los valores cargados o ingresados permanecen ocultos por defecto en memoria.",
                )
                .color(TEXT_MUTED),
            );
            ui.add_space(12.0);

            ui.horizontal(|ui| {
                if ui.button("Seleccionar archivo .env...").clicked()
                    && let Some(selection) = pick_source_env_file()
                {
                    self.state.apply_source_selection(selection);
                }

                let has_data = self.state.selected_source.is_some()
                    || !self.state.entries.is_empty()
                    || !self.state.manual_key_draft.is_empty()
                    || !self.state.manual_value_draft.is_empty()
                    || self.state.prepared_package.is_some();
                if ui
                    .add_enabled(has_data, egui::Button::new("Limpiar todo"))
                    .clicked()
                {
                    self.state.clear_sensitive_state();
                }
            });

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Archivo autorizado:").color(TEXT_MUTED));
                if let Some(source) = &self.state.selected_source {
                    ui.label(
                        RichText::new(source.display_name())
                            .monospace()
                            .strong()
                            .color(SUCCESS_FG),
                    );
                } else {
                    ui.label(RichText::new("Ninguno").color(TEXT_MUTED));
                }
            });

            if !self.state.parse_warnings.is_empty() {
                ui.add_space(8.0);
                for warning in &self.state.parse_warnings {
                    let text = match &warning.kind {
                        ParseWarningKind::DuplicateKeyOverwritten { key } => {
                            format!(
                                "Línea {}: clave duplicada sobrescrita ({key})",
                                warning.line
                            )
                        }
                    };
                    ui.label(RichText::new(text).small().color(WARN_FG));
                }
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);
            ui.label(RichText::new("Agregar variable manual").strong());
            ui.add_space(6.0);

            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.state.manual_key_draft)
                        .desired_width(210.0)
                        .hint_text("NOMBRE_VARIABLE"),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.state.manual_value_draft)
                        .password(true)
                        .desired_width(280.0)
                        .hint_text("Valor secreto (oculto)"),
                );
                if ui.button("Agregar").clicked() {
                    self.state.add_manual_entry();
                }
            });
        });
    }

    fn render_scanner_card(&self, ui: &mut egui::Ui) {
        let selected_findings = self.state.selected_findings();
        let excluded_count = self
            .state
            .scan_findings
            .len()
            .saturating_sub(selected_findings.len());

        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Secret Scanner local").strong());
            ui.add_space(6.0);

            if selected_findings.is_empty() {
                ui.label(
                    RichText::new("No hay alertas activas en las variables seleccionadas.")
                        .small()
                        .color(TEXT_MUTED),
                );
            } else {
                for finding in selected_findings {
                    let (badge, color) = risk_badge(finding.risk);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!("[{badge}]"))
                                .small()
                                .strong()
                                .color(color),
                        );
                        ui.label(
                            RichText::new(&finding.key)
                                .monospace()
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.label(RichText::new(finding.message).small().color(TEXT_MUTED));
                    });
                }
            }

            if excluded_count > 0 {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!(
                        "Hay {excluded_count} alerta(s) en variables actualmente excluidas."
                    ))
                    .small()
                    .color(TEXT_MUTED),
                );
            }

            ui.add_space(6.0);
            ui.label(
                RichText::new("Detección heurística local; no es infalible.")
                    .small()
                    .color(TEXT_MUTED),
            );
        });
    }

    fn render_entries_card(&mut self, ui: &mut egui::Ui) {
        let mut actions = Vec::new();
        let selected_count = self.state.selected_count();
        let total_count = self.state.entries.len();

        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Variables cargadas (valores ocultos por defecto)").strong());
            ui.add_space(6.0);

            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("Seleccionadas: {selected_count} / {total_count}"))
                        .color(TEXT_PRIMARY),
                );

                let has_entries = total_count > 0;
                if ui
                    .add_enabled(has_entries, egui::Button::new("Todas"))
                    .clicked()
                {
                    self.state.toggle_select_all(true);
                }
                if ui
                    .add_enabled(has_entries, egui::Button::new("Ninguna"))
                    .clicked()
                {
                    self.state.toggle_select_all(false);
                }

                let any_revealed = self.state.entries.iter().any(|item| item.revealed);
                if ui
                    .add_enabled(any_revealed, egui::Button::new("Ocultar valores"))
                    .clicked()
                {
                    self.state.hide_all_values();
                }
            });

            ui.add_space(8.0);
            if self.state.entries.is_empty() {
                ui.label(
                    RichText::new("No hay variables cargadas en memoria todavía.")
                        .color(TEXT_MUTED),
                );
            } else {
                for item in &self.state.entries {
                    let highest_risk = self
                        .state
                        .scan_findings
                        .iter()
                        .filter(|finding| finding.key == item.entry.key)
                        .map(|finding| finding.risk)
                        .max();

                    ui.push_id(item.id, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            let mut selected = item.entry.selected;
                            if ui.checkbox(&mut selected, "").changed() {
                                actions.push(EntryAction::SetSelected(item.id, selected));
                            }

                            ui.label(
                                RichText::new(&item.entry.key)
                                    .monospace()
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );

                            if let Some(risk) = highest_risk {
                                let (badge, color) = risk_badge(risk);
                                ui.label(
                                    RichText::new(format!("[{badge}]"))
                                        .small()
                                        .strong()
                                        .color(color),
                                );
                            }

                            if item.revealed {
                                let preview =
                                    format_revealed_preview(item.entry.value.expose_secret());
                                ui.label(RichText::new(preview).monospace().color(TEXT_PRIMARY));
                            } else {
                                ui.label(RichText::new("••••••••").monospace().color(TEXT_MUTED));
                            }

                            let toggle_text = if item.revealed { "Ocultar" } else { "Ver" };
                            if ui.button(toggle_text).clicked() {
                                actions.push(EntryAction::ToggleReveal(item.id));
                            }
                            if ui.button("Quitar").clicked() {
                                actions.push(EntryAction::Remove(item.id));
                            }
                        });
                    });
                }
            }
        });

        for action in actions {
            match action {
                EntryAction::SetSelected(id, selected) => {
                    self.state.set_entry_selected(id, selected);
                }
                EntryAction::ToggleReveal(id) => self.state.toggle_reveal(id),
                EntryAction::Remove(id) => self.state.remove_entry(id),
            }
        }
    }

    fn render_prepared_package_card(&mut self, ui: &mut egui::Ui) {
        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Paquete en memoria listo para enviar").strong());
            ui.add_space(6.0);

            let can_prepare = self.state.selected_count() > 0;
            if ui
                .add_enabled(
                    can_prepare,
                    egui::Button::new("Preparar paquete en memoria"),
                )
                .clicked()
            {
                self.state.prepare_transfer_package();
            }

            if let Some(pkg) = &self.state.prepared_package {
                ui.add_space(10.0);
                ui.label(
                    RichText::new("Paquete en memoria listo para sesión E2EE (Fases 3–4)")
                        .strong()
                        .color(SUCCESS_FG),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!(
                        "Variables incluidas: {} | Tamaño estimado: {} / {} B | Alertas activas: {}",
                        pkg.len(),
                        pkg.estimated_payload_bytes(),
                        MAX_PAYLOAD_BYTES,
                        pkg.findings().len()
                    ))
                    .small()
                    .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new(format!("Manifiesto de claves: {}", pkg.manifest_keys().join(", ")))
                        .monospace()
                        .small()
                        .color(TEXT_MUTED),
                );
            }
        });
    }

    fn render_receive_view(&mut self, ui: &mut egui::Ui) {
        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.heading("Recibir variables en un archivo local");
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Ingresa el código de invitación de un solo uso y elige explícitamente la \
                     ruta local donde se autorizará la escritura en fases posteriores.",
                )
                .color(TEXT_MUTED),
            );
            ui.add_space(12.0);

            ui.label(RichText::new("Código de invitación").strong());
            ui.add_space(4.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.state.invite_code_draft)
                    .password(true)
                    .desired_width(360.0)
                    .hint_text("Código enmascarado en memoria"),
            );

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui.button("Elegir destino local...").clicked()
                    && let Some(selection) = pick_destination_env_file()
                {
                    self.state.apply_destination_selection(selection);
                }

                let has_data = self.state.selected_destination.is_some()
                    || !self.state.invite_code_draft.is_empty();
                if ui
                    .add_enabled(has_data, egui::Button::new("Limpiar"))
                    .clicked()
                {
                    self.state.clear_sensitive_state();
                }
            });

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Destino autorizado:").color(TEXT_MUTED));
                if let Some(dest) = &self.state.selected_destination {
                    ui.label(
                        RichText::new(dest.display_name())
                            .monospace()
                            .strong()
                            .color(SUCCESS_FG),
                    );
                } else {
                    ui.label(RichText::new("Ninguno").color(TEXT_MUTED));
                }
            });
        });
    }
}

impl eframe::App for EnvDropApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render_top_bar(ui);
        self.render_status_bar(ui);
        self.render_central_panel(ui);
    }

    fn persist_egui_memory(&self) -> bool {
        false
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.state.clear_sensitive_state();
    }
}

fn risk_badge(risk: RiskLevel) -> (&'static str, Color32) {
    match risk {
        RiskLevel::Critical => ("CRÍTICO", ERROR_FG),
        RiskLevel::High => ("ALTO", WARN_FG),
        RiskLevel::Medium => ("MEDIO", ACCENT),
    }
}

fn format_revealed_preview(raw: &str) -> String {
    let (first_line, is_multiline) = match raw.split_once('\n') {
        Some((head, _)) => (head.trim_end_matches('\r'), true),
        None => (raw, false),
    };
    let truncated = first_line.chars().count() > MAX_REVEALED_PREVIEW_CHARS;
    let bounded: String = first_line
        .chars()
        .take(MAX_REVEALED_PREVIEW_CHARS)
        .collect();
    match (truncated, is_multiline) {
        (true, true) => format!("{bounded}… (+multilínea)"),
        (true, false) => format!("{bounded}… (truncado)"),
        (false, true) => format!("{bounded} (+multilínea)"),
        (false, false) => bounded,
    }
}

fn render_protocol_limits_card(ui: &mut egui::Ui) {
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new("Límites del protocolo MVP").strong());
        ui.add_space(8.0);

        egui::Grid::new("protocol_limits_grid")
            .num_columns(2)
            .spacing([24.0, 6.0])
            .show(ui, |ui| {
                limit_row(ui, "TTL de sesión", format!("{SESSION_TTL_SECS} s"));
                limit_row(
                    ui,
                    "Máx. payload",
                    format_byte_limit(u64::try_from(MAX_PAYLOAD_BYTES).unwrap_or(u64::MAX)),
                );
                limit_row(
                    ui,
                    "Máx. archivo .env",
                    format_byte_limit(MAX_ENV_FILE_BYTES),
                );
                limit_row(ui, "Máx. intentos PAKE", MAX_PAKE_ATTEMPTS.to_string());
                limit_row(ui, "Máx. variables", MAX_VARIABLES.to_string());
            });
    });
}

fn limit_row(ui: &mut egui::Ui, label: &str, value: String) {
    ui.label(RichText::new(label).color(TEXT_MUTED));
    ui.label(RichText::new(value).monospace().color(TEXT_PRIMARY));
    ui.end_row();
}

fn format_byte_limit(bytes: u64) -> String {
    if bytes >= 1024 {
        format!("{} KiB", bytes / 1024)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use envdrop_core::policy::AuthorizedPath;
    use envdrop_core::protocol::SessionState;

    use super::*;

    fn create_temp_test_dir(suffix: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("envdrop-app-test-{}-{suffix}", std::process::id()));
        fs::create_dir_all(&dir).expect("should create temp test directory");
        dir
    }

    fn sample_fixture_path() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates directory")
            .parent()
            .expect("workspace root")
            .join("fixtures")
            .join("sample.env")
    }

    #[test]
    fn native_options_enforce_security_hardening() {
        let options = build_native_options();
        assert!(!options.persist_window);
        assert!(!options.clipboard_shortcuts);
        assert!(options.centered);
        assert_eq!(options.renderer, eframe::Renderer::Glow);
    }

    #[test]
    fn clear_sensitive_state_wipes_draft_and_paths() {
        let temp_dir = create_temp_test_dir("clear");
        let source_path = temp_dir.join("test.env");
        fs::write(&source_path, "KEY=VALUE\n").expect("should write temp .env file");
        let dest_path = temp_dir.join(".env.local");

        let mut state = AppState::default();
        state.selected_source = Some(
            AuthorizedPath::authorize_existing_file(source_path)
                .expect("should authorize existing temp file"),
        );
        state.selected_destination = Some(
            AuthorizedPath::authorize_destination_file(dest_path)
                .expect("should authorize destination temp file"),
        );
        state.invite_code_draft = String::from("ABCD-1234-EFGH");
        state.session_state = SessionState::AwaitingVerification;
        state.last_error = Some(String::from("error sanitizado"));

        state.clear_sensitive_state();

        assert!(state.invite_code_draft.is_empty());
        assert!(state.selected_source.is_none());
        assert!(state.selected_destination.is_none());
        assert!(state.last_error.is_none());
        assert_eq!(state.session_state, SessionState::Idle);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn mode_switch_wipes_invite_draft() {
        let mut state = AppState::default();
        state.set_mode(AppMode::Receive);
        state.invite_code_draft = String::from("9876-WXYZ");

        state.set_mode(AppMode::Send);

        assert_eq!(state.mode, AppMode::Send);
        assert!(state.invite_code_draft.is_empty());
    }

    #[test]
    fn debug_impl_redacts_invite_code_draft() {
        let mut state = AppState::default();
        state.invite_code_draft = String::from("SUPER-SECRET-INVITE");
        let debug_output = format!("{state:?}");

        assert!(!debug_output.contains("SUPER-SECRET-INVITE"));
        assert!(debug_output.contains("[REDACTED]"));
    }

    #[test]
    fn load_fixture_masks_all_values_and_runs_scanner() {
        let authorized = AuthorizedPath::authorize_existing_file(sample_fixture_path())
            .expect("should authorize sample fixture");
        let mut state = AppState::default();
        state.apply_source_selection(Ok(authorized));

        assert!(state.last_error.is_none());
        assert_eq!(state.entries.len(), 6);
        assert!(state.entries.iter().all(|item| !item.revealed));
        assert!(state.entries.iter().all(|item| item.entry.selected));
        assert!(
            state
                .scan_findings
                .iter()
                .any(|finding| finding.key == "DUMMY_DATABASE_URL")
        );
    }

    #[test]
    fn filter_and_prepare_package_excludes_unchecked_key() {
        let authorized = AuthorizedPath::authorize_existing_file(sample_fixture_path())
            .expect("should authorize sample fixture");
        let mut state = AppState::default();
        state.apply_source_selection(Ok(authorized));

        let excluded_id = state
            .entries
            .iter()
            .find(|item| item.entry.key == "DEMO_EXCLUDED_KEY")
            .expect("fixture should contain DEMO_EXCLUDED_KEY")
            .id;
        state.set_entry_selected(excluded_id, false);
        state.prepare_transfer_package();

        assert!(state.last_error.is_none());
        let pkg = state
            .prepared_package
            .as_ref()
            .expect("transfer package should be prepared");
        let keys = pkg.manifest_keys();
        assert_eq!(pkg.len(), 5);
        assert!(keys.iter().any(|key| key == "DUMMY_DATABASE_URL"));
        assert!(keys.iter().any(|key| key == "DEMO_JWT_SECRET"));
        assert!(!keys.iter().any(|key| key == "DEMO_EXCLUDED_KEY"));
    }

    #[test]
    fn manual_entry_adds_masked_entry_and_zeroizes_draft() {
        let mut state = AppState::default();
        state.manual_key_draft = String::from("  CUSTOM_API_TOKEN  ");
        state.manual_value_draft = String::from("manual-secret-value-123");
        state.add_manual_entry();

        assert!(state.last_error.is_none());
        assert!(state.manual_key_draft.is_empty());
        assert!(state.manual_value_draft.is_empty());
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.entries[0].entry.key, "CUSTOM_API_TOKEN");
        assert!(!state.entries[0].revealed);
        assert!(state.entries[0].entry.selected);
        assert_eq!(
            state.entries[0].entry.value.expose_secret(),
            "manual-secret-value-123"
        );

        state.manual_key_draft = String::from("CUSTOM_API_TOKEN");
        state.manual_value_draft = String::from("duplicate-secret");
        state.add_manual_entry();
        assert!(state.last_error.is_some());
        assert_eq!(state.entries.len(), 1);

        state.manual_key_draft = String::from("1INVALID-KEY");
        state.manual_value_draft = String::from("invalid-secret");
        state.add_manual_entry();
        assert!(state.last_error.is_some());
        assert_eq!(state.entries.len(), 1);
    }

    #[test]
    fn reveal_toggle_is_per_entry_and_hide_all_resets() {
        let mut state = AppState::default();
        state.manual_key_draft = String::from("FIRST_KEY");
        state.manual_value_draft = String::from("first-secret");
        state.add_manual_entry();
        state.manual_key_draft = String::from("SECOND_KEY");
        state.manual_value_draft = String::from("second-secret");
        state.add_manual_entry();

        let first_id = state.entries[0].id;
        state.toggle_reveal(first_id);
        assert!(state.entries[0].revealed);
        assert!(!state.entries[1].revealed);

        state.hide_all_values();
        assert!(state.entries.iter().all(|item| !item.revealed));
    }

    #[test]
    fn debug_and_clear_protect_manual_draft_and_loaded_entries() {
        let authorized = AuthorizedPath::authorize_existing_file(sample_fixture_path())
            .expect("should authorize sample fixture");
        let mut state = AppState::default();
        state.apply_source_selection(Ok(authorized));
        state.manual_value_draft = String::from("ULTRA-SECRET-MANUAL-DRAFT");
        state.prepare_transfer_package();

        let debug_output = format!("{state:?}");
        assert!(!debug_output.contains("ULTRA-SECRET-MANUAL-DRAFT"));
        assert!(!debug_output.contains("demo_pass"));
        assert!(!debug_output.contains("placeholder-jwt-signing-secret-for-tests"));
        assert!(!debug_output.contains("placeholder-excluded-value-not-real"));
        assert!(debug_output.contains("[REDACTED]"));

        state.clear_sensitive_state();
        assert!(state.entries.is_empty());
        assert!(state.prepared_package.is_none());
        assert!(state.parse_warnings.is_empty());
        assert!(state.scan_findings.is_empty());
        assert!(state.manual_key_draft.is_empty());
        assert!(state.manual_value_draft.is_empty());
        assert!(state.selected_source.is_none());
    }
}
