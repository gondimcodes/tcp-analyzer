// ============================================================
// tls.rs — Gerenciamento de certificados TLS
//
// Responsável por carregar certificados do disco ou gerar um
// certificado auto-assinado quando nenhum é encontrado.
//
// FLUXO:
//   1. load_or_generate() verifica se CERT_FILE e KEY_FILE existem no disco
//   2. Se existirem: carrega a cadeia PEM completa (leaf + intermediários)
//      e a chave privada (PKCS8, PKCS1 ou SEC1)
//   3. Se não existirem: gera um certificado auto-assinado via rcgen com
//      SANs para o hostname configurado, localhost, 127.0.0.1 e ::1,
//      e salva os arquivos PEM no disco para reutilização futura
//
// ESTRUTURA CertKey:
//   - cert_chain: Vec<Vec<u8>> — cadeia DER do certificado (leaf + intermediários)
//   - key_der: Vec<u8> — chave privada em formato DER
//
// build_tls_config() monta o ServerConfig do rustls com:
//   - Sem autenticação de cliente (with_no_client_auth)
//   - ALPN configurável (normalmente só "http/1.1" — HTTP/2 está desativado)
// ============================================================

use crate::config::{CERT_FILE, CERT_HOSTNAME, KEY_FILE};
use anyhow::{Context, Result};
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{fs, path::Path, sync::Arc};

/// Constrói o `CryptoProvider` `aws-lc-rs` priorizando grupos híbridos pós-quânticos (ML-KEM / NIST FIPS 203)
/// antes das curvas elípticas clássicas.
pub fn build_pqc_crypto_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
    ];
    provider
}

/// Instala o provedor TLS 1.3 Pós-Quântico como padrão do processo de forma idempotente
/// e retorna os nomes dos grupos de troca de chaves ativos.
pub fn install_pqc_crypto_provider() -> Vec<String> {
    let _ = build_pqc_crypto_provider().install_default();
    CryptoProvider::get_default()
        .map(|p| {
            p.kx_groups
                .iter()
                .map(|g| format!("{:?}", g.name()))
                .collect()
        })
        .unwrap_or_default()
}

/// Contém a cadeia de certificados e a chave privada em formato DER.
/// É clonável para ser compartilhado entre as tasks do tokio (IPv4 e IPv6).
#[derive(Clone)]
pub struct CertKey {
    pub cert_chain: Vec<Vec<u8>>, // cadeia completa: leaf + intermediários (em DER)
    pub key_der: Vec<u8>,         // chave privada em DER (PKCS8)
}

/// Carrega certificado do disco se existir, caso contrário gera auto-assinado.
/// Esta é a função chamada no main.rs durante a inicialização do servidor.
pub fn load_or_generate() -> Result<CertKey> {
    if Path::new(CERT_FILE).exists() && Path::new(KEY_FILE).exists() {
        tracing::info!("Carregando certificado de disco: {}", CERT_FILE);
        load_from_disk()
    } else {
        tracing::info!("Gerando certificado auto-assinado para: {}", CERT_HOSTNAME);
        generate()
    }
}

/// Gera um certificado auto-assinado com rcgen.
/// SANs (Subject Alternative Names) incluem o hostname configurado,
/// localhost e endereços de loopback (127.0.0.1 e ::1) para testes locais.
/// O certificado e a chave são salvos em disco para reutilização.
fn generate() -> Result<CertKey> {
    let sans = vec![
        CERT_HOSTNAME.to_string(),
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];

    let CertifiedKey { cert, key_pair } =
        generate_simple_self_signed(sans).context("gerar certificado")?;

    if let Some(p) = Path::new(CERT_FILE).parent() {
        if let Err(e) = fs::create_dir_all(p) {
            tracing::warn!("Falha ao criar diretório para certificados: {}", e);
        }
    }

    // ⚠️ Certificado auto-assinado (gerado para testes/fallback)
    if let Err(e) = fs::write(CERT_FILE, cert.pem()) {
        tracing::warn!("Falha ao salvar cert.pem em disco: {}", e);
    }
    if let Err(e) = fs::write(KEY_FILE, key_pair.serialize_pem()) {
        tracing::warn!("Falha ao salvar key.pem em disco: {}", e);
    }

    Ok(CertKey {
        cert_chain: vec![cert.der().to_vec()],
        key_der: key_pair.serialize_der(),
    })
}

/// Carrega certificado e chave privada do disco.
/// Suporta cadeias PEM com múltiplos certificados (leaf + intermediários),
/// o que é necessário para certificados emitidos por CAs reais (ex: Let's Encrypt).
/// A chave privada pode estar em formato PKCS8, PKCS1 ou SEC1.
fn load_from_disk() -> Result<CertKey> {
    let cpem = fs::read(CERT_FILE).context("ler cert.pem")?;
    let kpem = fs::read(KEY_FILE).context("ler key.pem")?;

    // ✅ lê TODA a cadeia PEM (leaf + intermediários) usando rustls-pki-types
    let cert_chain: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(&cpem)
        .collect::<Result<Vec<_>, _>>()
        .context("parse da cadeia PEM")?
        .into_iter()
        .map(|c| c.to_vec())
        .collect();

    if cert_chain.is_empty() {
        anyhow::bail!("sem certificados em {}", CERT_FILE);
    }

    let key = PrivateKeyDer::from_pem_slice(&kpem).context("ler chave")?;

    // Converte qualquer formato de chave privada para bytes DER
    let key_bytes = match key {
        PrivateKeyDer::Pkcs8(k) => k.secret_pkcs8_der().to_vec(),
        PrivateKeyDer::Pkcs1(k) => k.secret_pkcs1_der().to_vec(),
        PrivateKeyDer::Sec1(k) => k.secret_sec1_der().to_vec(),
        _ => anyhow::bail!("formato de chave não suportado"),
    };

    Ok(CertKey {
        cert_chain,
        key_der: key_bytes,
    })
}

/// Constrói a configuração TLS do rustls a partir de um CertKey.
///
/// Parâmetros:
///   - ck: certificado + chave privada
///   - alpn: lista de protocolos ALPN a anunciar (ex: &[b"http/1.1"])
///     HTTP/2 é intencionalmente desativado neste projeto para evitar
///     reuso invisível de conexões que distorceria as métricas TCP.
///
/// Retorna Arc<ServerConfig> que pode ser clonado entre múltiplas tasks.
pub fn build_tls_config(ck: &CertKey, alpn: &[&[u8]]) -> Result<Arc<rustls::ServerConfig>> {
    let _ = install_pqc_crypto_provider();
    // ✅ converte cadeia inteira corretamente
    let certs: Vec<CertificateDer> = ck
        .cert_chain
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();

    if certs.is_empty() {
        anyhow::bail!("cadeia de certificados vazia");
    }

    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_der.clone()));

    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("ServerConfig")?;

    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();

    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn test_pqc_crypto_provider_prioritizes_mlkem768() {
        let provider = build_pqc_crypto_provider();
        assert!(
            provider.kx_groups.len() >= 5,
            "Provedor TLS deve conter grupos PQC e clássicos"
        );
        assert_eq!(
            provider.kx_groups[0].name(),
            NamedGroup::X25519MLKEM768,
            "X25519MLKEM768 deve ser o primeiro grupo de troca de chaves"
        );
        assert_eq!(
            provider.kx_groups[1].name(),
            NamedGroup::secp256r1MLKEM768,
            "SECP256R1MLKEM768 deve ser o segundo grupo de troca de chaves"
        );
        let names: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert!(names.contains(&NamedGroup::X25519));
        assert!(names.contains(&NamedGroup::secp256r1));
        assert!(names.contains(&NamedGroup::secp384r1));
    }

    #[test]
    fn test_pqc_provider_install_default_is_idempotent() {
        let first = install_pqc_crypto_provider();
        let second = install_pqc_crypto_provider();
        assert_eq!(first, second);
        let provider =
            CryptoProvider::get_default().expect("CryptoProvider padrão deve estar instalado");
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }
}
