//! Aplicación principal de escritorio EnvDrop basada en `eframe` / `egui`.

use eframe::egui::{self, Align, Color32, Layout, RichText};
use envdrop_core::env_parser::ParseWarningKind;
use envdrop_core::git_protect::{GitProtectionReport, GitProtectionStatus};
use envdrop_core::limits::{
    MAX_ENV_FILE_BYTES, MAX_PAKE_ATTEMPTS, MAX_PAYLOAD_BYTES, MAX_VARIABLES, PROTOCOL_VERSION,
    SESSION_TTL_SECS,
};
use envdrop_core::merge::{ConflictResolution, MergeMode};
use envdrop_core::protocol::SessionState;
use envdrop_core::scanner::RiskLevel;

use crate::file_dialog::{pick_destination_env_file, pick_source_env_file};
use crate::qr;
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
        self.render_send_pairing_card(ui);

        ui.add_space(14.0);
        render_protocol_limits_card(ui);
    }

    fn render_send_source_and_manual_card(&mut self, ui: &mut egui::Ui) {
        let locked = self.state.active_session.is_some();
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
                if ui
                    .add_enabled(!locked, egui::Button::new("Seleccionar archivo .env..."))
                    .clicked()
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
                ui.add_enabled(
                    !locked,
                    egui::TextEdit::singleline(&mut self.state.manual_key_draft)
                        .desired_width(210.0)
                        .hint_text("NOMBRE_VARIABLE"),
                );
                ui.add_enabled(
                    !locked,
                    egui::TextEdit::singleline(&mut self.state.manual_value_draft)
                        .password(true)
                        .desired_width(280.0)
                        .hint_text("Valor secreto (oculto)"),
                );
                if ui
                    .add_enabled(!locked, egui::Button::new("Agregar"))
                    .clicked()
                {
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
        let locked = self.state.active_session.is_some();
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
                    .add_enabled(has_entries && !locked, egui::Button::new("Todas"))
                    .clicked()
                {
                    self.state.toggle_select_all(true);
                }
                if ui
                    .add_enabled(has_entries && !locked, egui::Button::new("Ninguna"))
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
                            if ui
                                .add_enabled(!locked, egui::Checkbox::without_text(&mut selected))
                                .changed()
                            {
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
                            if ui
                                .add_enabled(!locked, egui::Button::new("Quitar"))
                                .clicked()
                            {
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

            let can_prepare =
                self.state.selected_count() > 0 && self.state.active_session.is_none();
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

    fn render_send_pairing_card(&mut self, ui: &mut egui::Ui) {
        let session_active = self.state.active_session.is_some();
        let can_start = self.state.prepared_package.is_some() && !session_active;

        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Emparejamiento E2EE (Fase 4)").strong());
            ui.add_space(6.0);
            ui.label(
                RichText::new(
                    "Conecta mediante wss:// (o ws://localhost en desarrollo) y comparte la \
                     invitación efímera fuera de banda.",
                )
                .small()
                .color(TEXT_MUTED),
            );
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("URL del relay:").color(TEXT_MUTED));
                ui.add_enabled(
                    !session_active,
                    egui::TextEdit::singleline(&mut self.state.relay_url)
                        .desired_width(320.0)
                        .hint_text("wss://relay.ejemplo.com/ws"),
                );
            });

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(can_start, egui::Button::new("Iniciar sesión E2EE"))
                    .clicked()
                {
                    self.state.start_sender_pairing(Some(ui.ctx().clone()));
                }

                if session_active && ui.button("Cancelar sesión").clicked() {
                    self.state.cancel_pairing();
                }
            });

            if self.state.active_invite.is_some() {
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(8.0);

                if let Some(ttl) = self.state.session_ttl_secs {
                    ui.label(
                        RichText::new(format!("Invitación de un solo uso (expira en ~{ttl} s)"))
                            .small()
                            .color(WARN_FG),
                    );
                }

                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Código:").color(TEXT_MUTED));
                    if self.state.show_invite_code
                        && let Some(invite) = &self.state.active_invite
                    {
                        let shareable = invite.to_shareable_string();
                        ui.label(
                            RichText::new(shareable.expose_secret())
                                .monospace()
                                .strong()
                                .color(ACCENT),
                        );
                    } else {
                        ui.label(
                            RichText::new("••••••••••••••••••••")
                                .monospace()
                                .color(TEXT_MUTED),
                        );
                    }
                });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    let code_btn = if self.state.show_invite_code {
                        "Ocultar código"
                    } else {
                        "Mostrar código"
                    };
                    if ui.button(code_btn).clicked() {
                        self.state.show_invite_code = !self.state.show_invite_code;
                    }

                    let qr_btn = if self.state.show_qr {
                        "Ocultar QR"
                    } else {
                        "Mostrar QR"
                    };
                    if ui.button(qr_btn).clicked() {
                        self.state.show_qr = !self.state.show_qr;
                    }
                });

                if self.state.show_qr
                    && let Some(matrix) = &self.state.qr_matrix
                {
                    ui.add_space(10.0);
                    qr::paint_qr(ui, matrix, 180.0);
                }
            }
        });

        self.render_sas_verification_card(ui);
        self.render_sender_transfer_card(ui);
    }

    fn render_sender_transfer_card(&mut self, ui: &mut egui::Ui) {
        if !self.state.sas_verified && self.state.completed_applied_count.is_none() {
            return;
        }

        ui.add_space(14.0);
        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Transferencia E2EE de variables (Fase 5)").strong());
            ui.add_space(6.0);

            if let Some(applied_count) = self.state.completed_applied_count {
                ui.label(
                    RichText::new(format!(
                        "Transferencia completada ({applied_count} variables aplicadas en el receptor). \
                         Los buffers sensibles en memoria fueron limpiados (zeroize)."
                    ))
                    .strong()
                    .color(SUCCESS_FG),
                );
                return;
            }

            if self.state.session_state == SessionState::Transferring
                || self.state.sender_transfer_approved
            {
                ui.label(
                    RichText::new(
                        "Cifrando y enviando variables seleccionadas por el canal E2EE; \
                         esperando confirmación de escritura del receptor...",
                    )
                    .color(ACCENT),
                );
                return;
            }

            if self.state.sender_transfer_ready && !self.state.sender_transfer_approved {
                let count = self.state.prepared_package.as_ref().map_or(0, |pkg| pkg.len());
                ui.label(
                    RichText::new(format!(
                        "Doble autorización requerida: el receptor ya eligió destino y aprobó la recepción. \
                         ¿Autorizar el envío cifrado de {count} variables?"
                    ))
                    .strong()
                    .color(WARN_FG),
                );
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Autorizar y enviar valores").clicked() {
                        self.state.approve_sender_transfer();
                    }
                    if ui.button("Cancelar sesión").clicked() {
                        self.state.cancel_pairing();
                    }
                });
                return;
            }

            ui.label(
                RichText::new("Canal E2EE autenticado (XChaCha20-Poly1305)")
                    .strong()
                    .color(SUCCESS_FG),
            );
            ui.add_space(4.0);
            if let Some(pkg) = &self.state.prepared_package {
                ui.label(
                    RichText::new(format!(
                        "Manifiesto enviado ({} claves, sin valores): {}",
                        pkg.len(),
                        pkg.manifest_keys().join(", ")
                    ))
                    .monospace()
                    .small()
                    .color(TEXT_PRIMARY),
                );
                ui.add_space(4.0);
            }
            ui.label(
                RichText::new(
                    "Esperando a que el receptor seleccione el destino, revise conflictos \
                     y autorice la recepción...",
                )
                .small()
                .color(TEXT_MUTED),
            );
        });
    }

    fn render_sas_verification_card(&mut self, ui: &mut egui::Ui) {
        let Some(sas) = &self.state.active_sas else {
            return;
        };
        let sas_display = sas.display_combined();

        ui.add_space(14.0);
        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Verificación mutua de código SAS").strong());
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Confirma por voz, videollamada o en persona que ambos equipos muestran \
                     exactamente el mismo código:",
                )
                .small()
                .color(TEXT_MUTED),
            );
            ui.add_space(10.0);

            theme::badge_frame().show(ui, |ui| {
                ui.label(
                    RichText::new(sas_display)
                        .monospace()
                        .strong()
                        .size(18.0)
                        .color(ACCENT),
                );
            });

            if !self.state.sas_verified {
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            !self.state.local_sas_confirmed,
                            egui::Button::new("Los códigos coinciden"),
                        )
                        .clicked()
                    {
                        self.state.confirm_sas();
                    }

                    if ui.button("No coinciden — Abortar").clicked() {
                        self.state.reject_sas();
                    }
                });

                if self.state.local_sas_confirmed {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Esperando confirmación del par...")
                            .small()
                            .color(WARN_FG),
                    );
                }
            }
        });
    }

    fn render_receive_view(&mut self, ui: &mut egui::Ui) {
        let session_active = self.state.active_session.is_some();
        let locked = self.state.pake_guard.is_locked();

        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.heading("Recibir variables en un archivo local");
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Ingresa la URL del relay, el código de invitación de un solo uso y elige \
                     explícitamente la ruta local autorizada.",
                )
                .color(TEXT_MUTED),
            );
            ui.add_space(12.0);

            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("URL del relay:").color(TEXT_MUTED));
                ui.add_enabled(
                    !session_active,
                    egui::TextEdit::singleline(&mut self.state.relay_url)
                        .desired_width(320.0)
                        .hint_text("wss://relay.ejemplo.com/ws"),
                );
            });

            ui.add_space(10.0);
            ui.label(RichText::new("Código de invitación").strong());
            ui.add_space(4.0);
            ui.add_enabled(
                !session_active && !locked,
                egui::TextEdit::singleline(&mut self.state.invite_code_draft)
                    .password(true)
                    .desired_width(380.0)
                    .hint_text("<session_id>.<código> o envdrop://v1?..."),
            );

            if self.state.pake_guard.failed_attempts() > 0 {
                ui.add_space(8.0);
                if locked {
                    ui.label(
                        RichText::new(
                            "Bloqueado: se alcanzó el límite máximo de intentos PAKE fallidos.",
                        )
                        .small()
                        .strong()
                        .color(ERROR_FG),
                    );
                } else {
                    ui.label(
                        RichText::new(format!(
                            "Intentos PAKE fallidos: {} / {} (restantes: {})",
                            self.state.pake_guard.failed_attempts(),
                            MAX_PAKE_ATTEMPTS,
                            self.state.pake_guard.remaining_attempts()
                        ))
                        .small()
                        .color(WARN_FG),
                    );
                }
            }

            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                let can_connect = !locked && !session_active;
                if ui
                    .add_enabled(can_connect, egui::Button::new("Conectar y emparejar"))
                    .clicked()
                {
                    self.state.start_receiver_pairing(Some(ui.ctx().clone()));
                }

                if session_active && ui.button("Cancelar sesión").clicked() {
                    self.state.cancel_pairing();
                }

                if ui
                    .add_enabled(
                        !self.state.receiver_transfer_approved
                            && self.state.session_state != SessionState::Transferring,
                        egui::Button::new("Elegir destino local..."),
                    )
                    .clicked()
                    && let Some(selection) = pick_destination_env_file()
                {
                    self.state.apply_destination_selection(selection);
                }

                let has_data = self.state.selected_destination.is_some()
                    || !self.state.invite_code_draft.is_empty()
                    || self.state.active_session.is_some()
                    || self.state.active_sas.is_some();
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

        self.render_sas_verification_card(ui);
        self.render_receiver_transfer_card(ui);
    }

    fn render_receiver_transfer_card(&mut self, ui: &mut egui::Ui) {
        if !self.state.sas_verified && self.state.completed_applied_count.is_none() {
            return;
        }

        ui.add_space(14.0);
        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Recepción, Git Protection y Smart ENV Merge").strong());
            ui.add_space(6.0);

            if let Some(applied_count) = self.state.completed_applied_count {
                ui.label(
                    RichText::new(format!(
                        "Recepción completada: {applied_count} variables aplicadas de forma atómica \
                         con permisos restrictivos. Buffers sensibles limpiados (zeroize)."
                    ))
                    .strong()
                    .color(SUCCESS_FG),
                );
                return;
            }

            ui.label(
                RichText::new("Canal E2EE autenticado (XChaCha20-Poly1305)")
                    .strong()
                    .color(SUCCESS_FG),
            );
            ui.add_space(8.0);

            if self.state.incoming_manifest_keys.is_empty() {
                ui.label(
                    RichText::new("Esperando manifiesto de claves del emisor (sin valores)...")
                        .small()
                        .color(TEXT_MUTED),
                );
            } else {
                ui.label(
                    RichText::new(format!(
                        "Manifiesto recibido ({} claves, valores ocultos hasta doble autorización):",
                        self.state.incoming_manifest_keys.len()
                    ))
                    .small()
                    .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new(self.state.incoming_manifest_keys.join(", "))
                        .monospace()
                        .small()
                        .color(ACCENT),
                );
            }

            ui.add_space(10.0);
            if self.state.selected_destination.is_none() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Elige un archivo destino local para continuar.")
                            .small()
                            .color(WARN_FG),
                    );
                    if ui
                        .add_enabled(
                            !self.state.receiver_transfer_approved,
                            egui::Button::new("Elegir destino local..."),
                        )
                        .clicked()
                        && let Some(selection) = pick_destination_env_file()
                    {
                        self.state.apply_destination_selection(selection);
                    }
                });
            }

            if let Some(report) = &self.state.git_protection {
                ui.add_space(6.0);
                render_git_protection_banner(ui, report);
            }

            if !self.state.incoming_manifest_keys.is_empty()
                && self.state.selected_destination.is_some()
            {
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(8.0);
                ui.label(RichText::new("Smart ENV Merge").strong());
                ui.add_space(6.0);

                let locked = self.state.receiver_transfer_approved;
                let mut selected_mode = self.state.merge_mode;
                ui.horizontal_wrapped(|ui| {
                    ui.add_enabled_ui(!self.state.destination_exists && !locked, |ui| {
                        if ui
                            .selectable_label(selected_mode == MergeMode::Create, "Crear")
                            .clicked()
                        {
                            selected_mode = MergeMode::Create;
                        }
                    });
                    ui.add_enabled_ui(!locked, |ui| {
                        if ui
                            .selectable_label(selected_mode == MergeMode::Combine, "Combinar")
                            .clicked()
                        {
                            selected_mode = MergeMode::Combine;
                        }
                        if ui
                            .selectable_label(selected_mode == MergeMode::Replace, "Reemplazar")
                            .clicked()
                        {
                            selected_mode = MergeMode::Replace;
                        }
                    });
                });
                if selected_mode != self.state.merge_mode {
                    self.state.set_merge_mode(selected_mode);
                }

                if self.state.destination_exists {
                    ui.label(
                        RichText::new("Modo Crear deshabilitado porque el archivo destino ya existe.")
                            .small()
                            .color(TEXT_MUTED),
                    );
                }

                if let Some(preview) = &self.state.merge_preview {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!(
                            "Nuevas: {} | Conflictos: {} | Locales conservadas: {}",
                            preview.new_keys.len(),
                            preview.conflict_keys.len(),
                            preview.kept_local_keys.len()
                        ))
                        .small()
                        .color(TEXT_PRIMARY),
                    );

                    if self.state.merge_mode == MergeMode::Combine
                        && !preview.conflict_keys.is_empty()
                    {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(
                                "Resolución de conflictos (solo nombres de clave; valores ocultos):",
                            )
                            .small()
                            .color(WARN_FG),
                        );
                        ui.add_space(4.0);

                        let conflicts: Vec<(String, ConflictResolution)> = preview
                            .conflict_keys
                            .iter()
                            .map(|key| {
                                let res = self
                                    .state
                                    .conflict_resolutions
                                    .get(key)
                                    .copied()
                                    .unwrap_or(ConflictResolution::UseIncoming);
                                (key.clone(), res)
                            })
                            .collect();

                        for (key, current_res) in conflicts {
                            let mut next_res = current_res;
                            ui.push_id(&key, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(&key)
                                            .monospace()
                                            .strong()
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.add_enabled_ui(!locked, |ui| {
                                        if ui
                                            .radio(
                                                next_res == ConflictResolution::UseIncoming,
                                                "Usar entrante",
                                            )
                                            .clicked()
                                        {
                                            next_res = ConflictResolution::UseIncoming;
                                        }
                                        if ui
                                            .radio(
                                                next_res == ConflictResolution::KeepLocal,
                                                "Conservar local",
                                            )
                                            .clicked()
                                        {
                                            next_res = ConflictResolution::KeepLocal;
                                        }
                                    });
                                });
                            });
                            if next_res != current_res {
                                self.state.set_conflict_resolution(&key, next_res);
                            }
                        }
                    }
                }

                ui.add_space(10.0);
                if self.state.receiver_transfer_approved {
                    if self.state.session_state == SessionState::Transferring {
                        ui.label(
                            RichText::new(
                                "Descifrando valores y aplicando escritura atómica local...",
                            )
                            .color(ACCENT),
                        );
                    } else {
                        ui.label(
                            RichText::new(
                                "Recepción autorizada. Esperando la autorización final del emisor...",
                            )
                            .color(WARN_FG),
                        );
                    }
                } else {
                    let can_approve = self.state.can_approve_receiver_transfer();
                    if ui
                        .add_enabled(can_approve, egui::Button::new("Autorizar recepción"))
                        .clicked()
                    {
                        self.state.approve_receiver_transfer();
                    }
                }
            }
        });
    }
}

impl eframe::App for EnvDropApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.state.poll_session_events();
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

fn render_git_protection_banner(ui: &mut egui::Ui, report: &GitProtectionReport) {
    let (message, color) = if report.is_high_risk() {
        (
            "Alerta Git (riesgo alto): el archivo destino está rastreado o expuesto en Git.",
            ERROR_FG,
        )
    } else if report.is_warning() {
        (
            "Advertencia Git: el destino está dentro de un repositorio Git sin cobertura en .gitignore.",
            WARN_FG,
        )
    } else if matches!(report.status, GitProtectionStatus::IgnoredByGit) {
        (
            "Protección Git: el archivo destino está cubierto por .gitignore.",
            SUCCESS_FG,
        )
    } else {
        (
            "Protección Git: el archivo destino no se encuentra dentro de un repositorio Git.",
            TEXT_MUTED,
        )
    };

    ui.label(RichText::new(message).small().strong().color(color));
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

        ui.add_space(8.0);
        ui.label(
            RichText::new(
                "MVP v0.1.0 sin auditoría criptográfica externa — validar primero con fixtures ficticios.",
            )
            .small()
            .color(WARN_FG),
        );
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

    use envdrop_core::crypto::PakeHandshake;
    use envdrop_core::env_parser::parse_env_file;
    use envdrop_core::error::CoreError;
    use envdrop_core::invite::InviteCode;
    use envdrop_core::merge::{ConflictResolution, MergeMode};
    use envdrop_core::policy::AuthorizedPath;
    use envdrop_core::protocol::{SessionRole, SessionState};
    use envdrop_core::secret::{SecretEntry, SecretString};

    use crate::qr::QrMatrix;
    use crate::session_worker::{SessionController, SessionEvent, validate_relay_url};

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

    fn sample_conflict_fixture_path() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates directory")
            .parent()
            .expect("workspace root")
            .join("fixtures")
            .join("sample-conflict.env")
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

    #[test]
    fn validate_relay_url_allows_wss_and_localhost_rejects_remote_ws() {
        assert_eq!(
            validate_relay_url("  wss://relay.example.com/ws  "),
            Ok(String::from("wss://relay.example.com/ws"))
        );
        assert_eq!(
            validate_relay_url("WSS://relay.example.com:8443/ws"),
            Ok(String::from("wss://relay.example.com:8443/ws"))
        );
        assert_eq!(
            validate_relay_url("ws://127.0.0.1:8080/ws"),
            Ok(String::from("ws://127.0.0.1:8080/ws"))
        );
        assert_eq!(
            validate_relay_url("ws://localhost:8080/ws"),
            Ok(String::from("ws://localhost:8080/ws"))
        );
        assert_eq!(
            validate_relay_url("ws://[::1]:8080/ws"),
            Ok(String::from("ws://[::1]:8080/ws"))
        );

        assert_eq!(
            validate_relay_url("ws://example.com/ws"),
            Err("Usa wss:// para servidores remotos (ws:// solo permitido en localhost)")
        );
        assert_eq!(
            validate_relay_url("ws://user@localhost/ws"),
            Err("Usa wss:// para servidores remotos (ws:// solo permitido en localhost)")
        );
        assert_eq!(
            validate_relay_url("https://relay.example.com/ws"),
            Err("La URL del relay debe iniciar con wss:// o ws://localhost")
        );
        assert!(validate_relay_url("   ").is_err());
    }

    #[test]
    fn qr_matrix_encodes_invite_uri_and_redacts_debug() {
        let sid = String::from("0123456789abcdef0123456789abcdef");
        let invite = InviteCode::generate(sid).expect("should generate invite");
        let qr_uri = invite.to_qr_uri();
        let mut matrix = QrMatrix::encode(qr_uri.expose_secret()).expect("should encode QR");

        assert!(matrix.width() >= 21);
        let debug_output = format!("{matrix:?}");
        assert!(debug_output.contains("width"));
        assert!(!debug_output.contains("envdrop://"));
        assert!(!debug_output.contains(invite.expose_passphrase()));

        matrix.clear();
        assert_eq!(matrix.width(), 0);
        assert!(!matrix.is_dark(0, 0));
    }

    #[test]
    fn pake_guard_tracks_and_locks_after_max_attempts_in_app_state() {
        let mut state = AppState::default();
        assert!(!state.pake_guard.is_locked());
        assert_eq!(state.pake_guard.remaining_attempts(), MAX_PAKE_ATTEMPTS);

        for _ in 0..MAX_PAKE_ATTEMPTS {
            let _ = state.pake_guard.record_failure();
        }

        assert_eq!(state.pake_guard.failed_attempts(), MAX_PAKE_ATTEMPTS);
        assert_eq!(state.pake_guard.remaining_attempts(), 0);
        assert!(state.pake_guard.is_locked());
        assert!(matches!(
            state.pake_guard.record_failure(),
            Err(CoreError::PakeAttemptsExceeded { .. })
        ));

        state.set_mode(AppMode::Receive);
        state.clear_sensitive_state();
        assert!(state.pake_guard.is_locked());

        state.invite_code_draft =
            String::from("0123456789abcdef0123456789abcdef.test-passphrase-1234");
        state.start_receiver_pairing(None);
        assert!(state.active_session.is_none());
        assert!(state.invite_code_draft.is_empty());
        assert!(state.last_error.is_some());
    }

    #[test]
    fn clear_sensitive_state_wipes_active_invite_qr_and_sas() {
        let sid = String::from("0123456789abcdef0123456789abcdef");
        let invite =
            InviteCode::from_parts(sid.clone(), "dummy-passphrase-5678").expect("valid invite");
        let qr_uri = invite.to_qr_uri();
        let qr = QrMatrix::encode(qr_uri.expose_secret()).expect("encode QR");

        let (sender_hs, sender_msg) =
            PakeHandshake::start(SessionRole::Sender, sid.clone(), "dummy-passphrase-5678")
                .expect("sender PAKE start");
        let (receiver_hs, receiver_msg) =
            PakeHandshake::start(SessionRole::Receiver, sid, "dummy-passphrase-5678")
                .expect("receiver PAKE start");
        let sender_ch = sender_hs.finish(&receiver_msg).expect("sender finish");
        let _receiver_ch = receiver_hs.finish(&sender_msg).expect("receiver finish");
        let sas = sender_ch.sas().clone();

        let mut state = AppState::default();
        state.active_invite = Some(invite);
        state.qr_matrix = Some(qr);
        state.active_sas = Some(sas);
        state.show_invite_code = true;
        state.show_qr = true;
        state.local_sas_confirmed = true;
        state.sas_verified = true;
        state.session_ttl_secs = Some(SESSION_TTL_SECS);
        state.session_state = SessionState::ManifestReview;

        state.clear_sensitive_state();

        assert!(state.active_invite.is_none());
        assert!(state.qr_matrix.is_none());
        assert!(state.active_sas.is_none());
        assert!(!state.show_invite_code);
        assert!(!state.show_qr);
        assert!(!state.local_sas_confirmed);
        assert!(!state.sas_verified);
        assert!(state.session_ttl_secs.is_none());
        assert_eq!(state.session_state, SessionState::Idle);
    }

    #[test]
    fn app_state_debug_redacts_active_invite_passphrase() {
        let mut state = AppState::default();
        let invite = InviteCode::from_parts(
            String::from("0123456789abcdef0123456789abcdef"),
            "SECRET-PASSPHRASE-9999",
        )
        .expect("valid invite");
        state.active_invite = Some(invite);

        let debug_output = format!("{state:?}");
        assert!(!debug_output.contains("SECRET-PASSPHRASE-9999"));
        assert!(debug_output.contains("has_active_invite: true"));
    }

    #[test]
    fn phase5_receiver_merge_and_atomic_write_preserves_local_and_wipes_buffers() {
        let temp_dir = create_temp_test_dir("phase5_merge");
        let dest_path = temp_dir.join(".env.local");
        fs::copy(sample_conflict_fixture_path(), &dest_path).expect("copy sample-conflict fixture");

        let authorized_dest = AuthorizedPath::authorize_destination_file(dest_path.clone())
            .expect("authorize destination file");
        let authorized_source = AuthorizedPath::authorize_existing_file(sample_fixture_path())
            .expect("authorize sample fixture");
        let incoming_entries = parse_env_file(&authorized_source)
            .expect("parse sample fixture")
            .entries;
        let manifest_keys: Vec<String> = incoming_entries
            .iter()
            .map(|entry| entry.key.clone())
            .collect();

        let mut state = AppState::default();
        state.set_mode(AppMode::Receive);
        state.apply_destination_selection(Ok(authorized_dest));
        assert!(state.destination_exists);
        assert_eq!(state.merge_mode, MergeMode::Combine);
        assert_eq!(state.existing_destination_entries.len(), 4);

        state.sas_verified = true;
        state.incoming_manifest_keys = manifest_keys;
        state.recompute_merge_preview();
        state.set_conflict_resolution("DEMO_APP_PORT", ConflictResolution::KeepLocal);

        state.handle_received_bundle(incoming_entries);

        assert!(state.last_error.is_none());
        assert!(state.existing_destination_entries.is_empty());

        let written_auth =
            AuthorizedPath::authorize_existing_file(dest_path).expect("authorize written file");
        let written_entries = parse_env_file(&written_auth)
            .expect("parse written file")
            .entries;

        let find_val = |key: &str| -> String {
            written_entries
                .iter()
                .find(|entry| entry.key == key)
                .map(|entry| entry.value.expose_secret().to_owned())
                .unwrap_or_else(|| panic!("missing expected key {key}"))
        };

        assert_eq!(find_val("DEMO_LOCAL_ONLY_VAR"), "kept-during-merge");
        assert_eq!(find_val("DEMO_APP_PORT"), "9090");
        assert_eq!(
            find_val("DUMMY_DATABASE_URL"),
            "postgres://demo_user:demo_pass@localhost:5432/envdrop_demo"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn merge_mode_create_is_blocked_when_destination_exists() {
        let temp_dir = create_temp_test_dir("phase5_create_blocked");
        let dest_path = temp_dir.join(".env.local");
        fs::write(&dest_path, "EXISTING_KEY=existing-value\n").expect("write existing dest");

        let authorized_dest = AuthorizedPath::authorize_destination_file(dest_path)
            .expect("authorize existing destination");

        let mut state = AppState::default();
        state.set_mode(AppMode::Receive);
        state.apply_destination_selection(Ok(authorized_dest));
        state.sas_verified = true;
        state.incoming_manifest_keys = vec![String::from("NEW_KEY")];
        state.recompute_merge_preview();

        assert!(state.destination_exists);
        assert_eq!(state.merge_mode, MergeMode::Combine);
        assert!(state.can_approve_receiver_transfer());

        state.set_merge_mode(MergeMode::Create);
        assert!(!state.can_approve_receiver_transfer());

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn app_state_debug_redacts_existing_destination_entries() {
        let temp_dir = create_temp_test_dir("phase5_debug_redact");
        let dest_path = temp_dir.join(".env.local");
        fs::copy(sample_conflict_fixture_path(), &dest_path).expect("copy sample-conflict fixture");

        let authorized_dest = AuthorizedPath::authorize_destination_file(dest_path)
            .expect("authorize existing destination");

        let mut state = AppState::default();
        state.apply_destination_selection(Ok(authorized_dest));

        let debug_output = format!("{state:?}");
        assert!(debug_output.contains("existing_destination_entries_count: 4"));
        assert!(!debug_output.contains("local_dev_pass"));
        assert!(!debug_output.contains("local-placeholder-jwt-secret-override"));
        assert!(!debug_output.contains("kept-during-merge"));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn sender_entries_and_package_are_locked_while_session_active() {
        let authorized = AuthorizedPath::authorize_existing_file(sample_fixture_path())
            .expect("should authorize sample fixture");
        let conflict_auth = AuthorizedPath::authorize_existing_file(sample_conflict_fixture_path())
            .expect("should authorize conflict fixture");

        let mut state = AppState::default();
        state.apply_source_selection(Ok(authorized));
        state.prepare_transfer_package();

        let original_len = state.entries.len();
        let original_selected = state.selected_count();
        let first_id = state.entries[0].id;
        let pkg = state
            .prepared_package
            .clone()
            .expect("package should be prepared");

        state.active_session = Some(SessionController::start_sender(
            String::from("ws://127.0.0.1:0/ws"),
            pkg,
            None,
        ));

        state.apply_source_selection(Ok(conflict_auth));
        assert_eq!(state.entries.len(), original_len);

        state.manual_key_draft = String::from("LOCKED_TEST_KEY");
        state.manual_value_draft = String::from("locked-secret-value");
        state.add_manual_entry();
        assert_eq!(state.entries.len(), original_len);

        state.set_entry_selected(first_id, false);
        assert!(state.entries[0].entry.selected);

        state.toggle_select_all(false);
        assert_eq!(state.selected_count(), original_selected);

        state.remove_entry(first_id);
        assert_eq!(state.entries.len(), original_len);

        state.prepare_transfer_package();
        assert_eq!(
            state.prepared_package.as_ref().map(|p| p.len()),
            Some(original_selected)
        );

        state.toggle_reveal(first_id);
        assert!(state.entries[0].revealed);
        state.hide_all_values();
        assert!(!state.entries[0].revealed);

        state.clear_sensitive_state();
        assert!(state.active_session.is_none());
        assert!(state.entries.is_empty());
        assert!(state.prepared_package.is_none());
    }

    #[test]
    fn session_event_and_app_state_leak_audit() {
        let canary_secret = "CANARY_APP_SECRET_776655";
        let canary_passphrase = "CANARYPASS7766";
        let canary_dir_segment = "envdrop_canary_app_parent_dir";

        let bundle_event = SessionEvent::BundleReceived {
            entries: vec![SecretEntry {
                key: String::from("API_SECRET"),
                value: SecretString::new(canary_secret),
                selected: true,
            }],
        };
        let bundle_debug = format!("{bundle_event:?}");
        assert!(!bundle_debug.contains(canary_secret));
        assert!(!bundle_debug.contains(canary_passphrase));

        let invite = InviteCode::from_parts(
            String::from("0123456789abcdef0123456789abcdef"),
            canary_passphrase,
        )
        .expect("valid canary invite");
        let invite_event = SessionEvent::InviteReady {
            invite: invite.clone(),
            ttl_secs: 300,
        };
        let invite_debug = format!("{invite_event:?}");
        assert!(!invite_debug.contains(canary_secret));
        assert!(!invite_debug.contains(canary_passphrase));

        let temp_dir = create_temp_test_dir(canary_dir_segment);
        let source_path = temp_dir.join(".env");
        fs::write(&source_path, format!("SOURCE_KEY={canary_secret}\n"))
            .expect("should write canary source .env");
        let dest_path = temp_dir.join(".env.local");

        let mut state = AppState::default();
        state.selected_source = Some(
            AuthorizedPath::authorize_existing_file(source_path)
                .expect("should authorize canary source"),
        );
        state.selected_destination = Some(
            AuthorizedPath::authorize_destination_file(dest_path)
                .expect("should authorize canary destination"),
        );
        state.manual_value_draft = String::from(canary_secret);
        state.invite_code_draft = String::from(canary_secret);
        state.active_invite = Some(invite);
        state.existing_destination_entries = vec![SecretEntry {
            key: String::from("EXISTING_KEY"),
            value: SecretString::new(canary_secret),
            selected: true,
        }];

        let state_debug = format!("{state:?}");
        assert!(!state_debug.contains(canary_secret));
        assert!(!state_debug.contains(canary_passphrase));
        assert!(!state_debug.contains(canary_dir_segment));

        drop(state);
        let _ = fs::remove_dir_all(&temp_dir);
    }
}
