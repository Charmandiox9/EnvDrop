//! Aplicación principal de escritorio EnvDrop basada en `eframe` / `egui`.

use eframe::egui::{self, Align, Layout, RichText};
use envdrop_core::limits::{
    MAX_ENV_FILE_BYTES, MAX_PAKE_ATTEMPTS, MAX_PAYLOAD_BYTES, MAX_VARIABLES, PROTOCOL_VERSION,
    SESSION_TTL_SECS,
};

use crate::file_dialog::{pick_destination_env_file, pick_source_env_file};
use crate::state::{AppMode, AppState};
use crate::theme::{self, ACCENT, BADGE_FG, ERROR_FG, SUCCESS_FG, TEXT_MUTED, TEXT_PRIMARY};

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

/// Shell principal de escritorio para EnvDrop (Fase 1).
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
        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.heading("Preparar archivo local para envío");
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Fase 1 aplica aislamiento estricto de rutas: la aplicación no lee ni \
                     recorre directorios por su cuenta. Solo se autoriza el archivo elegido \
                     mediante el diálogo nativo del sistema.",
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

                let has_source = self.state.selected_source.is_some();
                if ui
                    .add_enabled(has_source, egui::Button::new("Limpiar selección"))
                    .clicked()
                {
                    self.state.clear_sensitive_state();
                }
            });

            ui.add_space(12.0);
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
        });

        ui.add_space(14.0);
        render_protocol_limits_card(ui);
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
    use std::path::PathBuf;

    use envdrop_core::policy::AuthorizedPath;
    use envdrop_core::protocol::SessionState;

    use super::*;

    fn create_temp_test_dir(suffix: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("envdrop-app-test-{}-{suffix}", std::process::id()));
        fs::create_dir_all(&dir).expect("should create temp test directory");
        dir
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
}
