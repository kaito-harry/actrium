#[tokio::main]
async fn main() -> anyhow::Result<()> {
    asp_agent::cli().await
}
