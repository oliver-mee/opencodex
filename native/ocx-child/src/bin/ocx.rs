//! Persistent Remote Link client entry point. Ephemeral attachments use ocx-child.
fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    std::process::ExitCode::from(ocx_child::managed_cli::run(&args))
}
