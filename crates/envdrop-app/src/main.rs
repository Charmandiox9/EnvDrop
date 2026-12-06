//! Punto de entrada de la aplicación de escritorio EnvDrop.

mod app;
mod file_dialog;
mod qr;
mod session_worker;
mod state;
mod theme;

fn main() {
    envdrop_core::logging::init_safe_logging("info");
    envdrop_core::logging::install_safe_panic_hook();

    let options = app::build_native_options();
    if let Err(err) = eframe::run_native(
        "EnvDrop",
        options,
        Box::new(|cc| Ok(Box::new(app::EnvDropApp::new(cc)))),
    ) {
        tracing::error!(error = %err, "No se pudo iniciar la aplicación EnvDrop");
    }
}
