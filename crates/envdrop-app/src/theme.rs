//! Tema oscuro de alto contraste para la interfaz de EnvDrop.

use std::collections::BTreeMap;

use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Frame, Margin, Stroke, TextStyle, Visuals,
};

/// Color de fondo base de la ventana.
pub const BG_BASE: Color32 = Color32::from_rgb(13, 17, 23);
/// Color de fondo de las barras superior e inferior.
pub const BG_PANEL: Color32 = Color32::from_rgb(17, 22, 29);
/// Color de fondo de tarjetas principales.
pub const BG_SURFACE: Color32 = Color32::from_rgb(22, 27, 34);
/// Color de fondo de controles e inputs.
pub const BG_ELEVATED: Color32 = Color32::from_rgb(33, 38, 45);
/// Borde sutil para tarjetas y paneles.
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(48, 54, 61);
/// Acento principal cian para controles activos y foco.
pub const ACCENT: Color32 = Color32::from_rgb(56, 189, 248);
/// Relleno de selección y botones primarios activos.
pub const ACCENT_FILL: Color32 = Color32::from_rgb(14, 116, 144);
/// Texto principal de alto contraste.
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(230, 237, 243);
/// Texto secundario para descripciones y etiquetas.
pub const TEXT_MUTED: Color32 = Color32::from_rgb(139, 148, 158);
/// Fondo de insignias de seguridad.
pub const BADGE_BG: Color32 = Color32::from_rgb(20, 42, 54);
/// Texto de insignias de seguridad.
pub const BADGE_FG: Color32 = Color32::from_rgb(125, 211, 252);
/// Color semántico de confirmación.
pub const SUCCESS_FG: Color32 = Color32::from_rgb(74, 222, 128);
/// Color semántico de advertencia.
pub const WARN_FG: Color32 = Color32::from_rgb(251, 191, 36);
/// Color semántico de error.
pub const ERROR_FG: Color32 = Color32::from_rgb(248, 113, 113);

/// Aplica el tema oscuro minimalista y las métricas de tipografía sobre el contexto `egui`.
pub fn apply_theme(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        style.spacing.item_spacing = egui::vec2(10.0, 8.0);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        style.spacing.window_margin = Margin::same(16);
        style.spacing.interact_size = egui::vec2(44.0, 28.0);

        style.text_styles = BTreeMap::from([
            (
                TextStyle::Heading,
                FontId::new(19.0, FontFamily::Proportional),
            ),
            (TextStyle::Body, FontId::new(14.0, FontFamily::Proportional)),
            (
                TextStyle::Button,
                FontId::new(13.5, FontFamily::Proportional),
            ),
            (
                TextStyle::Small,
                FontId::new(12.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Monospace,
                FontId::new(13.0, FontFamily::Monospace),
            ),
        ]);

        let mut visuals = Visuals::dark();
        visuals.panel_fill = BG_BASE;
        visuals.window_fill = BG_SURFACE;
        visuals.extreme_bg_color = BG_BASE;
        visuals.faint_bg_color = BG_PANEL;
        visuals.override_text_color = Some(TEXT_PRIMARY);
        visuals.weak_text_color = Some(TEXT_MUTED);
        visuals.warn_fg_color = WARN_FG;
        visuals.error_fg_color = ERROR_FG;
        visuals.window_corner_radius = CornerRadius::same(8);
        visuals.menu_corner_radius = CornerRadius::same(8);
        visuals.window_stroke = Stroke::new(1.0, BORDER_SUBTLE);
        visuals.selection.bg_fill = ACCENT_FILL;
        visuals.selection.stroke = Stroke::new(1.0, ACCENT);

        visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
        visuals.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
        visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

        visuals.widgets.inactive.bg_fill = BG_ELEVATED;
        visuals.widgets.inactive.weak_bg_fill = BG_ELEVATED;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
        visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

        visuals.widgets.hovered.bg_fill = Color32::from_rgb(42, 49, 58);
        visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(42, 49, 58);
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.5, Color32::WHITE);
        visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

        visuals.widgets.active.bg_fill = ACCENT_FILL;
        visuals.widgets.active.weak_bg_fill = ACCENT_FILL;
        visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
        visuals.widgets.active.fg_stroke = Stroke::new(1.5, Color32::WHITE);
        visuals.widgets.active.corner_radius = CornerRadius::same(8);

        style.visuals = visuals;
    });
}

/// Marco estándar para tarjetas de contenido dentro del panel central.
pub fn card_frame() -> Frame {
    Frame::NONE
        .fill(BG_SURFACE)
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(16))
}

/// Marco estándar para las barras superior e inferior.
pub fn bar_frame() -> Frame {
    Frame::NONE
        .fill(BG_PANEL)
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .inner_margin(Margin::symmetric(16, 10))
}

/// Marco estándar para el área central principal.
pub fn central_frame() -> Frame {
    Frame::NONE.fill(BG_BASE).inner_margin(Margin::same(20))
}

/// Marco compacto para insignias de propiedades de seguridad.
pub fn badge_frame() -> Frame {
    Frame::NONE
        .fill(BADGE_BG)
        .stroke(Stroke::new(1.0, ACCENT_FILL))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(8, 3))
}
