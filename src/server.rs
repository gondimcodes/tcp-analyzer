// ============================================================
// server.rs — Servidor HTTPS (HTTP/1.1 ONLY) + redirect HTTP→HTTPS
//
// DECISÕES DE DESIGN IMPORTANTES:
//
// 1. HTTP/2 DESABILITADO: O servidor usa exclusivamente HTTP/1.1 porque o
//    HTTP/2 permite multiplexação de streams sobre uma única conexão TCP.
//    Isso faria com que múltiplas requisições compartilhassem as mesmas
//    métricas TCP (MSS, RTT, etc.), tornando os diagnósticos incorretos.
//    Cada requisição precisa de sua própria conexão TCP limpa.
//
// 2. SOCKETS IPv4/IPv6 SEPARADOS: Quando BIND_HOST é "[::]", o servidor cria
//    dois sockets independentes em vez de usar um único socket dual-stack:
//      - IPv4: bind em 0.0.0.0 (AF_INET nativo)
//      - IPv6: bind em [::] com IPV6_V6ONLY=true (AF_INET6 puro)
//    Isso é CRUCIAL porque o kernel Linux calcula o tcpi_snd_mss usando o
//    overhead do tipo de socket (AF_INET6=60 bytes vs AF_INET=40 bytes).
//    Sem essa separação, conexões IPv4 mapeadas (::ffff:x.x.x.x) em um
//    socket AF_INET6 mostrariam MSS 1440 em vez do correto 1460.
//
// 3. CONNECTION: CLOSE: Cada resposta inclui "Connection: close" e o
//    shutdown TLS é forçado. Isso garante que cada reload do navegador
//    abra uma nova conexão TCP com novas métricas do kernel.
//
// FLUXO DE UMA REQUISIÇÃO HTTPS:
//   1. accept() — aceita conexão TCP bruta
//   2. TLS handshake via tokio-rustls
//   3. Lê o request HTTP do cliente (antes de coletar métricas!)
//   4. Coleta métricas TCP do kernel via getsockopt(TCP_INFO) no fd
//   5. Processa a rota (/, /api/analyze, /health)
//   6. Envia a resposta HTTP e fecha a conexão
//
// ROTAS:
//   GET /             — Página HTML com análise visual completa
//   GET /api/analyze  — Mesma análise em formato JSON
//   GET /health       — Health check ("ok") — usado pelo Web Ping do JS
//   HEAD /health      — Health check sem corpo (para ping leve)
// ============================================================

use std::net::{IpAddr, SocketAddr};
use std::os::unix::io::AsRawFd;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;

use anyhow::Result;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::config::*;
use crate::ratelimit::RateLimiter;
use crate::tcp_info::FullAnalysis;
use crate::tls::CertKey;
use crate::{analyzer, html};

/// Contador atômico global de conexões simultâneas ativas.
/// Usado para impor o limite MAX_CONCURRENT_CONNS definido em config.rs.
/// Incrementado ao aceitar uma conexão, decrementado ao finalizá-la.
static ACTIVE_CONNS: AtomicUsize = AtomicUsize::new(0);

// ============================================================
// Socket binding helpers
// ============================================================

/// Cria um TcpListener IPv4 nativo (AF_INET) na porta especificada.
///
/// Usa a crate socket2 para ter controle fino sobre as opções do socket:
///   - SO_REUSEADDR: permite reusar a porta rapidamente após reinício
///   - Backlog de 1024: fila de conexões pendentes no kernel
///   - Non-blocking: necessário para integração com o runtime do tokio
///
/// Ao usar um socket AF_INET nativo, o kernel calcula o MSS com o
/// overhead correto de 40 bytes (IP 20 + TCP 20), resultando em
/// MSS de 1460 (sem timestamps) ou 1448 (com timestamps) para MTU 1500.
fn bind_ipv4(ip: std::net::Ipv4Addr, port: u16) -> Result<TcpListener> {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    let std_listener = std::net::TcpListener::from(socket);
    std_listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(std_listener)?;
    Ok(listener)
}

/// Cria um listener TCP para IPv6 com apenas IPv6 ativo (v6only).
///
/// A flag IPV6_V6ONLY=true é ESSENCIAL: sem ela, o socket IPv6 também
/// aceitaria conexões IPv4 mapeadas (::ffff:x.x.x.x), o que faria o
/// kernel usar overhead de 60 bytes para calcular o MSS de conexões
/// que na verdade são IPv4, resultando em valores incorretos (1440 vs 1460).
fn bind_ipv6(ip: std::net::Ipv6Addr, port: u16) -> Result<TcpListener> {
    let addr = SocketAddr::new(IpAddr::V6(ip), port);
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_only_v6(true)?;
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    let std_listener = std::net::TcpListener::from(socket);
    std_listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(std_listener)?;
    Ok(listener)
}

// ============================================================
// HTTP → HTTPS redirect
// ============================================================

/// Servidor HTTP que redireciona todo tráfego para HTTPS (301 Moved Permanently).
///
/// Quando BIND_HOST é "[::]", cria dois listeners (IPv4 + IPv6) rodando
/// em tasks paralelas via tokio::try_join!. Caso contrário, usa um único
/// listener no endereço especificado.
///
/// O redirect preserva o header Host do request original para construir
/// a URL de destino corretamente (importante para servidores com múltiplos domínios).
pub async fn run_redirect() -> Result<()> {
    let mut tasks = Vec::new();

    // Bind IPv4 redirect listener
    if let Ok(ip) = BIND_HOST_V4.parse::<std::net::Ipv4Addr>() {
        let listener = bind_ipv4(ip, HTTP_PORT_V4)?;
        tracing::info!(
            "HTTP redirect em http://{}",
            SocketAddr::new(IpAddr::V4(ip), HTTP_PORT_V4)
        );
        tasks.push(tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(async move {
                    handle_redirect_stream(&mut stream, HTTP_PORT_V4).await;
                });
            }
        }));
    }

    // Bind IPv6 redirect listener
    if let Ok(ip) = BIND_HOST_V6.parse::<std::net::Ipv6Addr>() {
        let listener = bind_ipv6(ip, HTTP_PORT_V6)?;
        tracing::info!(
            "HTTP redirect em http://{}",
            SocketAddr::new(IpAddr::V6(ip), HTTP_PORT_V6)
        );
        tasks.push(tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(async move {
                    handle_redirect_stream(&mut stream, HTTP_PORT_V6).await;
                });
            }
        }));
    }

    if tasks.is_empty() {
        return Err(anyhow::anyhow!(
            "Nenhum host de bind válido configurado para o Redirect"
        ));
    }

    for task in tasks {
        let _ = task.await;
    }
    Ok(())
}

/// Processa uma conexão HTTP individual enviando um redirect 301 para HTTPS.
/// Lê o request para extrair o header Host, monta a URL HTTPS de destino
/// e envia a resposta de redirecionamento.
async fn handle_redirect_stream(stream: &mut TcpStream, _port: u16) {
    let mut buf = [0u8; 512];
    let _ = timeout(Duration::from_secs(5), stream.read(&mut buf)).await;

    let host = extract_host(&buf).unwrap_or_else(|| CERT_HOSTNAME.to_string());
    let host_clean = host.split(':').next().unwrap_or(&host).trim().to_string();

    // Proteção contra Open Redirect: Aceita apenas o hostname oficial, localhost, IP de loopback ou os IPs de bind configurados
    let is_valid_host = host_clean.eq_ignore_ascii_case(CERT_HOSTNAME)
        || host_clean.eq_ignore_ascii_case("localhost")
        || host_clean.eq_ignore_ascii_case("127.0.0.1")
        || host_clean.eq_ignore_ascii_case("::1")
        || host_clean == BIND_HOST_V4
        || host_clean == BIND_HOST_V6;

    let target_host = if is_valid_host {
        host_clean
    } else {
        CERT_HOSTNAME.to_string()
    };

    // Determine the redirect port based on destination address type (using V6 port as fallback default)
    let redirect_port = if target_host.parse::<std::net::Ipv4Addr>().is_ok() {
        HTTPS_PORT_V4
    } else {
        HTTPS_PORT_V6
    };

    let port_part = if redirect_port == 443 {
        String::new()
    } else {
        format!(":{}", redirect_port)
    };

    let redir = format!(
        "HTTP/1.1 301 Moved Permanently\r\n\
         Location: https://{}{}\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\
         \r\n",
        target_host, port_part
    );

    let _ = stream.write_all(redir.as_bytes()).await;
}

/// Extrai o valor do header "Host:" de um request HTTP bruto.
/// Usado pelo redirect para preservar o hostname original na URL de destino.
fn extract_host(buf: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(buf).ok()?;
    s.lines()
        .find(|l| l.to_lowercase().starts_with("host:"))?
        .split_once(':')
        .map(|x| x.1)
        .map(|v| v.trim().to_string())
}

// ============================================================
// HTTPS principal (HTTP/1.1 ONLY)
// ============================================================

/// Servidor HTTPS principal que serve a página de análise TCP/IP.
///
/// Configura TLS com ALPN apenas para "http/1.1" (sem HTTP/2) e
/// inicia os listeners IPv4/IPv6 separados (quando BIND_HOST é "[::]").
///
/// Cada conexão aceita é tratada em uma task independente do tokio.
/// O contador ACTIVE_CONNS limita a concorrência máxima.
pub async fn run_https(ck: CertKey) -> Result<()> {
    // 🚨 IMPORTANTE: remove HTTP/2 completamente
    let tls_cfg = crate::tls::build_tls_config(&ck, &[b"http/1.1"])?;

    let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg);
    let rl = Arc::new(RateLimiter::new());

    let mut tasks = Vec::new();

    // Bind IPv4 HTTPS listener
    if let Ok(ip) = BIND_HOST_V4.parse::<std::net::Ipv4Addr>() {
        let listener = bind_ipv4(ip, HTTPS_PORT_V4)?;
        tracing::info!(
            "HTTPS (HTTP/1.1 only) em https://{}",
            SocketAddr::new(IpAddr::V4(ip), HTTPS_PORT_V4)
        );

        let acceptor = acceptor.clone();
        let rl = rl.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                let Ok((tcp, peer)) = listener.accept().await else {
                    continue;
                };
                if ACTIVE_CONNS.fetch_add(1, Ordering::Relaxed) >= MAX_CONCURRENT_CONNS {
                    ACTIVE_CONNS.fetch_sub(1, Ordering::Relaxed);
                    continue;
                }
                let acceptor = acceptor.clone();
                let rl = rl.clone();
                tokio::spawn(async move {
                    handle_conn(tcp, peer, acceptor, rl).await;
                    ACTIVE_CONNS.fetch_sub(1, Ordering::Relaxed);
                });
            }
        }));
    }

    // Bind IPv6 HTTPS listener
    if let Ok(ip) = BIND_HOST_V6.parse::<std::net::Ipv6Addr>() {
        let listener = bind_ipv6(ip, HTTPS_PORT_V6)?;
        tracing::info!(
            "HTTPS (HTTP/1.1 only) em https://{}",
            SocketAddr::new(IpAddr::V6(ip), HTTPS_PORT_V6)
        );

        let acceptor = acceptor.clone();
        let rl = rl.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                let Ok((tcp, peer)) = listener.accept().await else {
                    continue;
                };
                if ACTIVE_CONNS.fetch_add(1, Ordering::Relaxed) >= MAX_CONCURRENT_CONNS {
                    ACTIVE_CONNS.fetch_sub(1, Ordering::Relaxed);
                    continue;
                }
                let acceptor = acceptor.clone();
                let rl = rl.clone();
                tokio::spawn(async move {
                    handle_conn(tcp, peer, acceptor, rl).await;
                    ACTIVE_CONNS.fetch_sub(1, Ordering::Relaxed);
                });
            }
        }));
    }

    if tasks.is_empty() {
        return Err(anyhow::anyhow!(
            "Nenhum host de bind válido configurado para o HTTPS"
        ));
    }

    for task in tasks {
        let _ = task.await;
    }
    Ok(())
}

// ============================================================
// Connection handler (H1 only, sem reuse invisível)
// ============================================================

/// Handler principal de cada conexão HTTPS individual.
///
/// SEQUÊNCIA CRÍTICA de operações (a ordem importa para precisão das métricas):
///
///   1. Normaliza o IP (extrai IPv4 de endereços mapeados ::ffff:x.x.x.x)
///   2. Verifica rate limit do IP
///   3. Completa o TLS handshake (com timeout de READ_TIMEOUT_SECS)
///   4. Lê o request HTTP do cliente — ANTES de coletar métricas!
///      Isso permite que o TCP realize trocas de pacotes (SYN, SYN-ACK, dados)
///      para que as métricas do kernel estejam "aquecidas" e estabilizadas
///   5. Coleta as métricas TCP via getsockopt(TCP_INFO) no file descriptor
///      do socket TCP subjacente (acessado via tls.get_ref().0.as_raw_fd())
///   6. Roteia o request (/, /api/analyze, /health) e gera a resposta
///   7. Envia a resposta e força o shutdown TLS para fechar a conexão
async fn handle_conn(
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    rl: Arc<RateLimiter>,
) {
    let ip = normalize_ip(peer.ip());
    if !rl.allow(ip) {
        return;
    }

    let mut tls = match timeout(Duration::from_secs(READ_TIMEOUT_SECS), acceptor.accept(tcp)).await
    {
        Ok(Ok(s)) => s,
        _ => return,
    };

    let mut is_first = true;
    let mut passive_opt: Option<crate::tcp_info::PassiveMeasurement> = None;

    loop {
        // 1. Ler o request HTTP usando buffer no stack acumulando até ter a requisição completa (\r\n)
        // Usamos um timeout de 5s para o primeiro cabeçalho (anti-Slowloris) e 3s para requisições subsequentes Keep-Alive
        let mut buf = [0u8; MAX_REQUEST_BYTES];
        let mut bytes_read = 0;
        let start_time = std::time::Instant::now();
        let header_timeout = if is_first {
            Duration::from_secs(5)
        } else {
            Duration::from_secs(3)
        };

        loop {
            let elapsed = start_time.elapsed();
            if elapsed >= header_timeout {
                return;
            }
            let time_left = header_timeout - elapsed;

            let n = match timeout(time_left, tls.read(&mut buf[bytes_read..])).await {
                Ok(Ok(n)) if n > 0 => n,
                _ => return, // EOF, timeout ou erro: encerra conexão
            };

            bytes_read += n;

            // Verifica se completou pelo menos o cabeçalho/primeira linha ou buffer atingiu o limite
            let read_slice = &buf[..bytes_read];
            if read_slice.windows(2).any(|w| w == b"\r\n") || bytes_read >= MAX_REQUEST_BYTES {
                break;
            }
        }

        // 2. Coletar as métricas TCP passivas na primeira requisição
        if passive_opt.is_none() {
            let fd = tls.get_ref().0.as_raw_fd();
            let conn = &tls.get_ref().1;
            let tls_version = conn
                .protocol_version()
                .map(|v| format!("{:?}", v))
                .unwrap_or_else(|| "N/D".to_string());
            let tls_cipher = conn
                .negotiated_cipher_suite()
                .map(|c| format!("{:?}", c.suite()))
                .unwrap_or_else(|| "N/D".to_string());
            let proto = "HTTP/1.1";
            let server_host = match tls.get_ref().0.local_addr() {
                Ok(local) => {
                    let local_ip = normalize_ip(local.ip());
                    local_ip.to_string()
                }
                Err(_) => "SERVER-IP".to_string(),
            };
            passive_opt = Some(analyzer::measure_passive(
                fd,
                peer,
                proto,
                server_host,
                tls_version,
                tls_cipher,
            ));
        }

        // 3. Processar a requisição já lida e enviar resposta
        let req = &buf[..bytes_read];
        let (method, path) = parse_request_line(req);

        if method.is_empty() || path.is_empty() {
            let write_timeout = Duration::from_secs(5);
            let _ = timeout(
                write_timeout,
                tls.write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ),
            )
            .await;
            return;
        }

        if !matches!(method, "GET" | "HEAD") {
            let write_timeout = Duration::from_secs(10);
            let _ = timeout(
                write_timeout,
                tls.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
            )
            .await;
            return;
        }

        if path.len() > 256 || path.contains("..") {
            let write_timeout = Duration::from_secs(10);
            let _ = timeout(
                write_timeout,
                tls.write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ),
            )
            .await;
            return;
        }

        let is_health = path == "/health";
        let (response, keep_alive) = route(method, path, passive_opt.as_ref().unwrap(), is_health);

        let write_timeout = Duration::from_secs(10);
        let _ = timeout(write_timeout, tls.write_all(response.as_bytes())).await;

        if !keep_alive {
            // 🔥 força fechamento real da conexão com timeout para evitar slowloris
            let _ = timeout(write_timeout, tls.shutdown()).await;
            return;
        }

        is_first = false;
    }
}

// ============================================================
// Router
// ============================================================

/// Roteador de requisições HTTP.
///
/// Recebe o método, caminho e a medição passiva (já coletada) e retorna
/// uma tupla (resposta HTTP completa como String, keep_alive boolean).
fn route(
    method: &str,
    path: &str,
    passive: &crate::tcp_info::PassiveMeasurement,
    allow_keep_alive: bool,
) -> (String, bool) {
    let is_head = method == "HEAD";
    match (method, path) {
        ("GET", "/") | ("HEAD", "/") | ("GET", "/index.html") | ("HEAD", "/index.html") => {
            let (findings, score) = analyzer::generate_findings(passive);
            let analysis = FullAnalysis {
                passive: passive.clone(),
                findings,
                score,
            };

            (
                h1_resp(
                    200,
                    "text/html; charset=utf-8",
                    html::render_page(&analysis),
                    false, // sempre fecha após entregar a página para garantir medição nova no reload
                    is_head,
                ),
                false,
            )
        }

        ("GET", "/api/analyze") | ("HEAD", "/api/analyze") => {
            let (findings, score) = analyzer::generate_findings(passive);
            let analysis = FullAnalysis {
                passive: passive.clone(),
                findings,
                score,
            };

            (
                h1_resp(
                    200,
                    "application/json",
                    serde_json::to_string_pretty(&analysis).unwrap_or_default(),
                    false,
                    is_head,
                ),
                false,
            )
        }

        ("GET", "/health") | ("HEAD", "/health") => (
            h1_resp(
                200,
                "text/plain",
                "ok".into(),
                allow_keep_alive, // reutiliza conexão nos 10 pings consecutivos de Web Ping
                is_head,
            ),
            allow_keep_alive,
        ),

        _ => (
            h1_resp(404, "text/plain", "404 Not Found".into(), false, is_head),
            false,
        ),
    }
}

// ============================================================
// Response builder (debug-safe)
// ============================================================

/// Constrói uma resposta HTTP/1.1 completa com todos os headers de segurança.
///
/// Inclui automaticamente:
///   - Content-Type e Content-Length
///   - HSTS (HTTP Strict Transport Security)
///   - X-Content-Type-Options: nosniff (previne MIME sniffing)
///   - X-Frame-Options (previne clickjacking)
///   - CSP (Content Security Policy)
///   - Referrer-Policy e Permissions-Policy
///   - Cache-Control: no-store (cada visita gera métricas novas)
///   - Connection: keep-alive (para /health) ou close (para páginas)
fn h1_resp(status: u16, ct: &str, body: String, keep_alive: bool, is_head: bool) -> String {
    let body_len = body.len();
    let conn_header = if keep_alive {
        "Connection: keep-alive\r\nKeep-Alive: timeout=5, max=100"
    } else {
        "Connection: close"
    };
    let body_part = if is_head { "" } else { &body };
    format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Strict-Transport-Security: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: {}\r\n\
         Content-Security-Policy: {}\r\n\
         Referrer-Policy: {}\r\n\
         Permissions-Policy: {}\r\n\
         Cache-Control: no-store\r\n\
         {}\r\n\
         \r\n\
         {}",
        status,
        status_text(status),
        ct,
        body_len,
        HSTS,
        XFO,
        CSP,
        REF_POL,
        PERM_POL,
        conn_header,
        body_part
    )
}

/// Mapeia código de status HTTP numérico para sua descrição textual.
fn status_text(s: u16) -> &'static str {
    match s {
        200 => "OK",
        301 => "Moved Permanently",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    }
}

// ============================================================
// Helpers
// ============================================================

/// Normaliza endereços IPv6 mapeados para IPv4 (::ffff:x.x.x.x → x.x.x.x).
///
/// Isso é importante para:
///   - Exibir o IP correto na interface (sem prefixo ::ffff:)
///   - Rate limiting consistente (o mesmo IP não deve ter duas entradas)
///   - Determinar a versão real do IP para classificação de MSS
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Faz parse da primeira linha do request HTTP (ex: "GET / HTTP/1.1").
/// Retorna uma tupla (método, caminho) — query strings são removidas.
/// Retorna ("", "") se o payload não for UTF-8 válido ou se a linha estiver vazia.
fn parse_request_line(buf: &[u8]) -> (&str, &str) {
    let text = match std::str::from_utf8(buf) {
        Ok(t) => t,
        Err(_) => return ("", ""),
    };
    let first = match text.lines().next() {
        Some(l) if !l.trim().is_empty() => l.trim(),
        _ => return ("", ""),
    };

    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let path = path.split('?').next().unwrap_or("");

    (method, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_request_line_valid() {
        assert_eq!(parse_request_line(b"GET / HTTP/1.1\r\n"), ("GET", "/"));
        assert_eq!(
            parse_request_line(b"GET /health HTTP/1.1\r\nHost: localhost\r\n"),
            ("GET", "/health")
        );
        assert_eq!(
            parse_request_line(b"HEAD /api/analyze?test=1 HTTP/1.1\r\n"),
            ("HEAD", "/api/analyze")
        );
    }

    #[test]
    fn test_parse_request_line_invalid_and_malformed() {
        assert_eq!(parse_request_line(b""), ("", ""));
        assert_eq!(parse_request_line(b"\r\n\r\n"), ("", ""));
        assert_eq!(parse_request_line(&[0xFF, 0xFE, 0xFD]), ("", ""));
    }

    #[test]
    fn test_h1_resp_head_method_empty_body() {
        let resp = h1_resp(200, "text/plain", "hello world".into(), false, true);
        assert!(
            resp.contains("Content-Length: 11"),
            "Deve ter Content-Length correto"
        );
        assert!(resp.ends_with("\r\n\r\n"), "Body em HEAD deve ser vazio");
    }

    #[test]
    fn test_h1_resp_keep_alive_headers() {
        let resp_ka = h1_resp(200, "text/plain", "ok".into(), true, false);
        assert!(resp_ka.contains("Connection: keep-alive"));
        assert!(resp_ka.contains("Keep-Alive: timeout=5"));

        let resp_close = h1_resp(200, "text/plain", "ok".into(), false, false);
        assert!(resp_close.contains("Connection: close"));
    }
}
