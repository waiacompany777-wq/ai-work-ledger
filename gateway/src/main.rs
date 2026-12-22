mod service {
    include!("service.rs");

    #[cfg(test)]
    mod checks {
        include!("checks.rs");
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    service::run(service::Mode::Https).await
}
