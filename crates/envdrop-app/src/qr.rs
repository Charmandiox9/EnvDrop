//! Generador y renderizador local (sin red ni archivos en disco) de códigos QR para `egui`.

use std::fmt;

use eframe::egui::{self, Color32, CornerRadius, Rect, Sense, pos2, vec2};
use qrcode::{Color, QrCode};

const QUIET_ZONE_MODULES: usize = 2;

/// Matriz booleana en memoria de un código QR con limpieza explícita al descartarse.
#[derive(Clone)]
pub struct QrMatrix {
    width: usize,
    dark_modules: Vec<bool>,
}

impl fmt::Debug for QrMatrix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QrMatrix")
            .field("width", &self.width)
            .finish()
    }
}

impl Drop for QrMatrix {
    fn drop(&mut self) {
        self.clear();
    }
}

impl QrMatrix {
    /// Codifica `data` en una matriz QR local sin escribir archivos ni usar red.
    pub fn encode(data: &str) -> Option<Self> {
        let code = QrCode::new(data.as_bytes()).ok()?;
        let width = code.width();
        let mut dark_modules = Vec::with_capacity(width.saturating_mul(width));

        for y in 0..width {
            for x in 0..width {
                dark_modules.push(code[(x, y)] == Color::Dark);
            }
        }

        Some(Self {
            width,
            dark_modules,
        })
    }

    /// Devuelve el número de módulos por lado (sin incluir la zona de silencio).
    pub fn width(&self) -> usize {
        self.width
    }

    /// Indica si el módulo en `(x, y)` es oscuro.
    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        if x >= self.width || y >= self.width {
            return false;
        }
        y.checked_mul(self.width)
            .and_then(|row| row.checked_add(x))
            .and_then(|idx| self.dark_modules.get(idx))
            .copied()
            .unwrap_or(false)
    }

    /// Limpia la matriz de módulos oscuros en memoria.
    pub fn clear(&mut self) {
        self.dark_modules.fill(false);
        self.dark_modules.clear();
        self.width = 0;
    }
}

/// Pinta la matriz QR dentro de un área cuadrada de `target_size` píxeles lógicos.
pub fn paint_qr(ui: &mut egui::Ui, matrix: &QrMatrix, target_size: f32) {
    let size = target_size.max(32.0);
    let (rect, _response) = ui.allocate_exact_size(vec2(size, size), Sense::hover());

    let width = matrix.width();
    if width == 0 {
        return;
    }

    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::ZERO, Color32::WHITE);

    let total_modules = (width + QUIET_ZONE_MODULES * 2) as f32;
    let module_size = rect.width() / total_modules;

    for y in 0..width {
        for x in 0..width {
            if !matrix.is_dark(x, y) {
                continue;
            }
            let x0 = rect.min.x + (x + QUIET_ZONE_MODULES) as f32 * module_size;
            let y0 = rect.min.y + (y + QUIET_ZONE_MODULES) as f32 * module_size;
            let x1 = rect.min.x + (x + QUIET_ZONE_MODULES + 1) as f32 * module_size;
            let y1 = rect.min.y + (y + QUIET_ZONE_MODULES + 1) as f32 * module_size;
            painter.rect_filled(
                Rect::from_min_max(pos2(x0, y0), pos2(x1, y1)),
                CornerRadius::ZERO,
                Color32::BLACK,
            );
        }
    }
}
