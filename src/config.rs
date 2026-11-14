// ============================================================
// config.rs — Constantes de configuração do TCP/IP Analyzer
//
// Todas as configurações do servidor são definidas aqui como constantes
// em tempo de compilação. Não há uso de variáveis de ambiente.
// Para alterar qualquer parâmetro, edite este arquivo e recompile.
// ============================================================

pub const BIND_HOST_V4: &str = "0.0.0.0"; // IP IPv4 exclusivo do tcp-analyzer
pub const BIND_HOST_V6: &str = "::"; // IP IPv6 exclusivo do tcp-analyzer

pub const HTTPS_PORT_V4: u16 = 443; // Porta HTTPS IPv4
pub const HTTPS_PORT_V6: u16 = 443; // Porta HTTPS IPv6

pub const HTTP_PORT_V4: u16 = 80; // Porta redirect HTTP IPv4
pub const HTTP_PORT_V6: u16 = 80; // Porta redirect HTTP IPv6

// ── Certificados TLS ──────────────────────────────────────────
// CERT_HOSTNAME: hostname usado para gerar o certificado auto-assinado
//   quando não existem arquivos de certificado no disco.
// CERT_FILE / KEY_FILE: caminhos relativos ao diretório de execução
//   para o certificado PEM (pode conter cadeia completa) e a chave privada.
pub const CERT_HOSTNAME: &str = "analyzer.local";
pub const CERT_FILE: &str = "certs/cert.pem";
pub const KEY_FILE: &str = "certs/key.pem";

// ── Logo do site ──────────────────────────────────────────────
// A logo está embutida diretamente no binário (src/logo.rs) como data URI
// base64, não necessitando de arquivo externo nem I/O de disco em runtime.
// URL para a qual o clique na logo redireciona o usuário
pub const LOGO_REDIRECT_URL: &str = "https://ispfocus.net.br";
/// Altura da logo no site em pixels (desktop). No mobile, ela será reduzida proporcionalmente.
pub const LOGO_HEIGHT: u32 = 64;

// ── Provedor de Hospedagem (Footer) ───────────────────────────
// HOSTING_PROVIDER_NAME: Nome da empresa que hospeda o TCP Analyzer.
// HOSTING_PROVIDER_URL: URL do site da empresa que hospeda.
pub const HOSTING_PROVIDER_NAME: &str = "TGlobal";
pub const HOSTING_PROVIDER_URL: &str = "https://tglobalnetworks.com/";
// HOSTING_PROVIDER_LOGO: Caminho para a imagem de logo do provedor no rodapé (ex: "hosting_logo.png")
//   Se o arquivo não existir, será exibido o nome em formato de texto.
pub const HOSTING_PROVIDER_LOGO: &str = "Tglobal_360x100px_1.png";
// Altura da logo no rodapé em pixels.
pub const HOSTING_PROVIDER_LOGO_HEIGHT: u32 = 25;

// ── Rate limiting ─────────────────────────────────────────────
// Limita o número de requisições por IP dentro de uma janela temporal.
// Se um IP exceder RATE_LIMIT_REQ requisições em RATE_LIMIT_SECS segundos,
// as conexões subsequentes são silenciosamente descartadas.
// Configurado em 180 req/60s para comportar testes de Web Ping e múltiplos clientes sob CGNAT.
pub const RATE_LIMIT_REQ: u32 = 180; // máximo de requisições por janela
pub const RATE_LIMIT_SECS: u64 = 60; // duração da janela em segundos

// ── Limites de conexão ────────────────────────────────────────
// MAX_REQUEST_BYTES: tamanho máximo do buffer de leitura do request HTTP.
//   Requisições maiores que isso são truncadas (mas a página funciona com GET simples).
// READ_TIMEOUT_SECS: timeout para operações de leitura (TLS handshake + HTTP request).
// MAX_CONCURRENT_CONNS: número máximo de conexões simultâneas aceitas pelo servidor.
//   Acima desse limite, novas conexões são recusadas imediatamente.
pub const MAX_REQUEST_BYTES: usize = 16 * 1024; // 16 KB
pub const READ_TIMEOUT_SECS: u64 = 15;
pub const MAX_CONCURRENT_CONNS: usize = 1024;

// ── Headers de segurança HTTP ─────────────────────────────────
// Estes headers são incluídos em todas as respostas HTTP do servidor
// para reforçar a segurança contra ataques comuns (XSS, clickjacking, etc.).
// HSTS: força o navegador a usar HTTPS por 1 ano (31536000 segundos)
pub const HSTS: &str = "max-age=31536000; includeSubDomains";
// CSP: Content Security Policy — restringe de onde recursos podem ser carregados
//   'unsafe-inline' é necessário para os estilos e scripts embutidos no HTML
pub const CSP:      &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'";
// XFO: X-Frame-Options — impede que a página seja embutida em iframes (anti-clickjacking)
pub const XFO: &str = "DENY";
// REF_POL: Referrer-Policy — não envia header Referer em navegação
pub const REF_POL: &str = "no-referrer";
// PERM_POL: Permissions-Policy — desabilita APIs sensíveis do navegador
pub const PERM_POL: &str = "geolocation=(), camera=(), microphone=()";
