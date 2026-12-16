// ============================================================
// main.rs — Ponto de entrada do ISPFocus TCP/IP Analyzer
//
// VISÃO GERAL DO PROJETO:
// Este projeto é uma ferramenta de diagnóstico de rede que analisa a qualidade
// da conexão TCP/IP de cada visitante em tempo real. Quando um usuário acessa
// a página HTTPS, o servidor lê as métricas TCP diretamente do kernel Linux
// (via getsockopt TCP_INFO) e gera um relatório detalhado contendo:
//   - TCP MSS (Maximum Segment Size) efetivo e sua qualidade
//   - Opções TCP negociadas (Timestamps, SACK, Window Scaling, ECN)
//   - RTT (Round-Trip Time) medido pelo kernel
//   - Estimativa de BDP (Bandwidth-Delay Product)
//   - Retransmissões e qualidade do link
//   - Classificação de tipo IPv6 (nativo, Teredo, 6to4, etc.)
//
// ARQUITETURA DOS MÓDULOS:
//   config.rs     — Constantes de configuração (portas, caminhos, headers HTTP)
//   tcp_info.rs   — Estruturas C do kernel (LinuxTcpInfo), leitura via getsockopt,
//                   classificação de qualidade MSS e estruturas de resultado
//   analyzer.rs   — Medição passiva (coleta métricas do socket) e geração de
//                   findings (diagnósticos com recomendações por SO)
//   server.rs     — Servidor HTTPS (HTTP/1.1) + redirect HTTP→HTTPS, com
//                   sockets IPv4/IPv6 separados para leitura correta do MSS
//   tls.rs        — Gerenciamento de certificados TLS (carrega do disco ou
//                   gera auto-assinado com rcgen)
//   ratelimit.rs  — Rate limiter por IP com janela temporal deslizante
//   html.rs       — Renderização da página HTML com interface rica, gauges SVG,
//                   tabelas de classificação, findings colapsáveis e i18n (PT/EN)
//
// FLUXO PRINCIPAL:
//   1. Inicializa o provider criptográfico (aws-lc-rs com TLS 1.3 PQC / ML-KEM) para uso do rustls
//   2. Configura o logging estruturado com tracing (nível via RUST_LOG)
//   3. Carrega ou gera certificados TLS
//   4. Inicia dois servidores em paralelo via tokio::try_join!:
//      - HTTPS (porta 443): serve a página de análise e a API JSON
//      - HTTP  (porta 80):  redireciona todo tráfego para HTTPS (301)
// ============================================================

mod analyzer;
mod config;
mod html;
mod logo;
mod ratelimit;
mod server;
mod tcp_info;
mod tls;

use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Configura o logging estruturado com tracing (nível via RUST_LOG)
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("tcp_analyzer=info,warn")),
        )
        .with_target(false)
        .compact()
        .init();

    // Instala provedor criptográfico Pós-Quântico (aws-lc-rs + ML-KEM) antes de qualquer uso do rustls
    let active_kx_groups = tls::install_pqc_crypto_provider();
    if active_kx_groups.is_empty() {
        tracing::error!("Falha ao instalar CryptoProvider PQC");
        anyhow::bail!("falha ao instalar CryptoProvider");
    }
    tracing::info!(
        "Provedor TLS 1.3 Pós-Quântico (aws-lc-rs) ativo — kx_groups: {:?}",
        active_kx_groups
    );

    // Inicializa em memória e cache estático os assets visuais (logos)
    html::init_assets();

    tracing::info!("=== TCP/IP Analyzer v{} ===", env!("CARGO_PKG_VERSION"));
    tracing::info!(
        "HTTPS (v4): https://{}:{}",
        config::BIND_HOST_V4,
        config::HTTPS_PORT_V4
    );
    tracing::info!(
        "HTTPS (v6): https://{}:{}",
        config::BIND_HOST_V6,
        config::HTTPS_PORT_V6
    );
    tracing::info!(
        "Redirect (v4): http://{}:{}",
        config::BIND_HOST_V4,
        config::HTTP_PORT_V4
    );
    tracing::info!(
        "Redirect (v6): http://{}:{}",
        config::BIND_HOST_V6,
        config::HTTP_PORT_V6
    );

    let ck = tls::load_or_generate()?;

    tokio::try_join!(server::run_https(ck.clone()), server::run_redirect(),)?;

    Ok(())
}
