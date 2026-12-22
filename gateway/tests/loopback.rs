// Built by cargo test --test loopback --no-run, never by cargo build --bin awl-gateway.
#[cfg(test)]
#[path = "../src/service.rs"]
mod service;

#[cfg(test)]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    if std::env::args_os()
        .skip(1)
        .eq([std::ffi::OsString::from("--synthetic-loopback")])
    {
        service::run(service::Mode::Synthetic).await
    } else {
        std::process::ExitCode::FAILURE
    }
}
