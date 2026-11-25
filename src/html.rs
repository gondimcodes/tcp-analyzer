// ============================================================
// html.rs — Renderização da interface web do TCP/IP Analyzer
//
// Este módulo gera a página HTML completa com todas as métricas TCP,
// tabelas de classificação, gauges SVG, findings colapsáveis e
// internacionalização (PT/EN). Não usa templates — todo o HTML,
// CSS e JavaScript são gerados como strings Rust.
//
// ESTRUTURA DA PÁGINA:
//   1. HEADER      — Logo (carregada do disco), nome do app, porta, protocolo,
//                    botões de idioma (🇧🇷/🇺🇸)
//   2. IP/HERO     — IP do cliente, MSS em destaque, métricas resumidas,
//                    dois gauges SVG (qualidade MSS + score TCP geral)
//   3. TABELA MSS  — Tabela de classificação com todas as faixas de MSS,
//                    marcador "← você" na faixa atual
//   4. FLAGS TCP   — Badges visuais das opções negociadas (Timestamps, SACK, etc.)
//   5. DETALHES    — Tabela key-value com todas as métricas detalhadas
//   6. FINDINGS    — Cards colapsáveis com diagnósticos, correções e verificações
//                    por SO (Linux/Windows/macOS), com tabs por plataforma
//   7. FOOTER      — Resumo técnico e link para API JSON
//
// LOGO:
//   A logo do site está embutida diretamente no binário (src/logo.rs)
//   como data URI base64, eliminando a dependência do arquivo no disco.
//   A logo do provedor de hospedagem no rodapé permanece carregada do disco.
//
// i18n (INTERNACIONALIZAÇÃO):
//   O sistema suporta Português e Inglês. Funciona em três camadas:
//   - Elementos com data-i18n são traduzidos via JavaScript
//   - Blocos lang-pt/lang-en são alternados via CSS (display:none)
//   - Labels da tabela MSS e cenários têm dicionários separados
//   A preferência do usuário é salva no localStorage.
//
// WEB PING (JavaScript):
//   Após carregar a página, o JS executa 10 pings HTTP via fetch('/health')
//   para medir o RTT do navegador em tempo real. Se jitter alto for
//   detectado (>50% variação), o score é penalizado e um finding é
//   adicionado dinamicamente. Se RTT estável, um finding positivo aparece.
//
// DESIGN:
//   Tema dark minimalista com fonte monospace (JetBrains Mono + Inter).
//   Cores: verde (#22c55e), amarelo (#eab308), vermelho (#ef4444), roxo (#a855f7).
//   Grid responsivo com media query para mobile (< 680px).
// ============================================================

use crate::config::{
    HOSTING_PROVIDER_LOGO, HOSTING_PROVIDER_LOGO_HEIGHT, HOSTING_PROVIDER_NAME,
    HOSTING_PROVIDER_URL, LOGO_HEIGHT, LOGO_REDIRECT_URL,
};
use crate::logo::LOGO_SITE_DATA_URI;
use crate::tcp_info::{FullAnalysis, Severity};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

static CACHED_HOSTING_LOGO: OnceLock<Option<String>> = OnceLock::new();

/// Inicializa e armazena em cache estático as Data URIs das logos no startup,
/// eliminando I/O síncrono de disco e codificação Base64 repetida durante as requisições HTTP.
pub fn init_assets() {
    CACHED_HOSTING_LOGO.get_or_init(|| load_logo_from_path(HOSTING_PROVIDER_LOGO));
}

/// Obtém a Data URI da logo do site (embutida estaticamente no binário).
fn get_site_logo() -> Option<&'static str> {
    Some(LOGO_SITE_DATA_URI)
}

/// Obtém a Data URI da logo do provedor de hospedagem a partir do cache estático.
fn get_hosting_logo() -> Option<&'static str> {
    CACHED_HOSTING_LOGO
        .get_or_init(|| load_logo_from_path(HOSTING_PROVIDER_LOGO))
        .as_deref()
}

/// Carrega uma logo do disco a partir de um caminho e retorna como data URI base64.
///
/// A logo é embutida diretamente no HTML como `data:image/TYPE;base64,...`
/// para eliminar a necessidade de servir arquivos estáticos.
///
/// Formatos suportados: PNG, JPG/JPEG, SVG, GIF, WebP.
/// Se o arquivo não existir ou tiver extensão desconhecida, retorna None
/// e o header renderiza com fallback textual (graceful degradation).
fn load_logo_from_path(file_path: &str) -> Option<String> {
    let path = Path::new(file_path);
    let bytes = fs::read(path).ok()?;

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase());

    let mime = match ext.as_deref() {
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("svg") => "image/svg+xml",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        _ => return None,
    };

    let b64 = base64_encode(&bytes);
    Some(format!("data:{};base64,{}", mime, b64))
}

/// Codifica bytes em Base64 (RFC 4648) sem dependência externa.
/// Implementação manual para evitar adicionar a crate `base64` às dependências.
/// Processa os dados em chunks de 3 bytes, gerando 4 caracteres por chunk.
fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(CHARS[((n >> 18) & 63) as usize] as char);
        out.push(CHARS[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            CHARS[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            CHARS[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Renderiza a página HTML completa com todas as métricas, tabelas e findings.
///
/// Esta é a função principal do módulo. Recebe o FullAnalysis (medição + findings + score)
/// e gera uma String HTML de ~50-100 KB contendo toda a interface.
///
/// Etapas da renderização:
///   1. Calcula cores dos gauges baseado nos percentuais
///   2. Formata valores para exibição (RWIN, RTT, BDP, MTU gap)
///   3. Gera os gauges SVG com stroke-dasharray proporcional
///   4. Monta a tabela de classificação MSS com marcador na faixa atual
///   5. Renderiza os findings como cards colapsáveis com tabs por SO
///   6. Embute o CSS e JavaScript inline (constantes CSS e JS)
pub fn render_page(analysis: &FullAnalysis) -> String {
    let p = &analysis.passive;
    let g = &p.tcp_mss_grade;

    /// Mapeia percentual de qualidade para cor hexadecimal.
    /// Verde (90+), amarelo (80-89), vermelho (<80).
    fn grade_color(percent: u8) -> &'static str {
        match percent {
            90..=100 => "#22c55e",
            80..=89 => "#f59e0b",
            _ => "#ef4444",
        }
    }

    let pct_color = grade_color(g.percent);

    let score_color = match analysis.score {
        90..=100 => "#22c55e",
        70..=89 => "#84cc16",
        50..=69 => "#f59e0b",
        _ => "#ef4444",
    };

    let proto_badge = match p.protocol.as_str() {
        s if s.contains("HTTP/2") => r#"<span class="pill pill-green">HTTP/2 TLS</span>"#,
        _ => r#"<span class="pill pill-gray">HTTP/1.1 TLS</span>"#,
    };

    let rwin_display = if p.opt_wscale {
        format!("{} KB", p.client_rwin_max / 1024)
    } else {
        "64 KB (sem scaling)".to_string()
    };

    let rtt_display = if p.rtt_ms > 0.0 {
        format!("{:.1} ms", p.rtt_ms)
    } else {
        "N/D".to_string()
    };

    let bdp_display = if p.bdp_mbps > 0.0 {
        format!("{:.0} Mbps", p.bdp_mbps)
    } else {
        "N/A".to_string()
    };

    let path_mtu_str = p
        .path_mtu_pmtud
        .map(|m| format!("{} bytes (PMTUD)", m))
        .unwrap_or_else(|| "em descoberta...".to_string());

    let mtu_gap_note = if p.mtu_gap == 0 {
        "igual ao padrao Ethernet".to_string()
    } else if p.mtu_gap < 0 {
        format!("{} bytes abaixo do Ethernet", -p.mtu_gap)
    } else {
        format!("{} bytes acima (Jumbo)", p.mtu_gap)
    };

    let ipv6_row = if p.is_ipv6 {
        format!("<div class=\"dr\"><span class=\"dk\">Tipo IPv6</span><span class=\"dv\">{}</span></div>",
            p.ipv6_type.as_deref().unwrap_or("Global Unicast"))
    } else {
        String::new()
    };

    let ts_cls = if p.opt_timestamps {
        "flag on"
    } else {
        "flag off"
    };
    let sck_cls = if p.opt_sack {
        "flag on"
    } else {
        "flag warn-flag"
    };
    let ws_cls = if p.opt_wscale {
        "flag on"
    } else {
        "flag warn-flag"
    };
    let ecn_cls = if p.opt_ecn { "flag on" } else { "flag off" };

    let dash_score = (analysis.score as f64 / 100.0 * 169.6) as u32;
    let dash_pct = if g.percent == 100 {
        290
    } else {
        (g.percent as f64 / 100.0 * 290.0) as u32
    };

    let findings_html = render_findings(analysis);
    let mss_table = render_mss_table(p.is_ipv6, p.tcp_mss);

    // Logo: obtida diretamente embutida no binário (sem I/O nem re-encode a cada request)
    let logo_html = match get_site_logo() {
        Some(data_uri) if !data_uri.is_empty() => format!(
            "<a href=\"{}\" class=\"logo-link\"><img src=\"{}\" alt=\"Logo\" class=\"logo-img\"></a>",
            LOGO_REDIRECT_URL, data_uri
        ),
        _ => format!(
            "<a href=\"{}\" class=\"logo-link\"><div class=\"logo-fallback\">TCP Analyzer</div></a>",
            LOGO_REDIRECT_URL
        ),
    };

    let mut page = String::with_capacity(100 * 1024);
    page.push_str("<!DOCTYPE html>\n<html lang=\"pt-BR\">\n<head>\n");
    page.push_str("<meta charset=\"UTF-8\">\n");
    page.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n");
    page.push_str("<title>ISPFocus TCP/IP Analyzer</title>\n");
    page.push_str(CSS);
    page.push_str(&format!("<style>:root {{ --logo-height: {}px; }} .lang-btn svg {{ vertical-align: middle; }}</style>\n", LOGO_HEIGHT));
    page.push_str("</head>\n<body>\n<div class=\"wrap\">\n");

    // SVG inline das bandeiras — emojis de flag (Regional Indicator) não renderizam
    // no Windows (Chrome/Edge mostram quadrados vazios) e em algumas distros Linux
    // sem a fonte Noto Color Emoji. SVGs funcionam em 100% dos ambientes.
    let flag_br = "<svg viewBox='0 0 36 24' width='22' height='15'><rect width='36' height='24' rx='2' fill='#009b3a'/><polygon points='18,2 34,12 18,22 2,12' fill='#fedf00'/><circle cx='18' cy='12' r='6' fill='#002776'/><path d='M12.5,13.5 Q18,9 23.5,13' fill='none' stroke='#fff' stroke-width='0.8'/></svg>";
    let flag_us = "<svg viewBox='0 0 36 24' width='22' height='15'><rect width='36' height='24' rx='2' fill='#fff'/><g fill='#b22234'><rect y='0' width='36' height='1.85'/><rect y='3.7' width='36' height='1.85'/><rect y='7.4' width='36' height='1.85'/><rect y='11.1' width='36' height='1.85'/><rect y='14.8' width='36' height='1.85'/><rect y='18.5' width='36' height='1.85'/><rect y='22.2' width='36' height='1.85'/></g><rect width='14.4' height='12.9' fill='#3c3b6e'/><g fill='#fff' font-size='2'><text x='1.5' y='3.5'>★★★★★</text><text x='3' y='5.5'>★★★★</text><text x='1.5' y='7.5'>★★★★★</text><text x='3' y='9.5'>★★★★</text><text x='1.5' y='11.5'>★★★★★</text></g></svg>";

    // Header
    let version = env!("CARGO_PKG_VERSION");
    page.push_str("<header class=\"hdr\">\n");
    page.push_str(&format!(
        "  <div class=\"brand\">{}<div><div class=\"brand-sub\" data-i18n=\"network_diagnostics\">Network Diagnostics</div><div class=\"brand-title-wrap\"><span class=\"brand-name\">TCP/IP Analyzer</span><span class=\"brand-version\">v{}</span></div></div></div>\n",
        logo_html, version
    ));
    page.push_str(&format!("  <div class=\"hdr-right\"><div class=\"hdr-meta\"><div><span data-i18n=\"port_label\">porta</span> {}</div><div style=\"margin-top:4px\">{}</div></div><div class=\"lang-btns\"><button class=\"lang-btn active\" id=\"btn-pt\" onclick=\"setLang('pt')\" title=\"Português\">{}</button><button class=\"lang-btn\" id=\"btn-en\" onclick=\"setLang('en')\" title=\"English\">{}</button></div></div>\n",
        p.client_port, proto_badge, flag_br, flag_us));
    page.push_str("</header>\n");

    // IP do cliente
    page.push_str(&format!(
        "<div class=\"client-ip\">{} <span class=\"pill pill-blue\">IPv{}</span> {}</div>\n",
        he(&p.client_ip),
        p.ip_version,
        proto_badge
    ));

    // ── Painel principal: TCP MSS em destaque ────────────────
    page.push_str("<div class=\"mss-hero\">\n");

    // Métricas no estilo terminal
    page.push_str("  <div class=\"mss-metrics\">\n");
    page.push_str(&format!(
        "  <div class=\"mm-row mm-primary\"><span class=\"mm-key\" data-i18n=\"tcp_mss_label\">TCP MSS</span>\
         <span class=\"mm-val\" style=\"color:{c}\">{mss} bytes</span>\
         <span class=\"mm-note\">{e} {l} &bull; {p}%</span></div>\n",
        c = pct_color, mss = p.tcp_mss, e = g.emoji, l = g.label, p = g.percent
    ));
    page.push_str(&format!(
        "  <div class=\"mm-row\"><span class=\"mm-key\" data-i18n=\"tcp_wscale_label\">TCP Window Scale</span>\
         <span class=\"mm-val\">2^{ws} = {wf}x</span>\
         <span class=\"mm-note\">RFC 1323</span></div>\n",
        ws = p.client_wscale, wf = 1u32 << p.client_wscale
    ));
    page.push_str(&format!(
        "  <div class=\"mm-row\"><span class=\"mm-key\" data-i18n=\"rwin_label\">RWIN Maximo</span>\
         <span class=\"mm-val\">{rwin}</span>\
         <span class=\"mm-note\"><span data-i18n=\"rwin_note\">limite de recepcao do cliente</span></span></div>\n",
        rwin = rwin_display
    ));
    page.push_str(
        "  <div class=\"mm-row mm-ping\"><span class=\"mm-key\" data-i18n=\"rtt_ping_label\">Web Ping (Real-time)</span>\
         <span class=\"mm-val\" id=\"ping-val\"><span class=\"ping-pulse\"></span> Medindo...</span>\
         <span class=\"mm-note\" id=\"ping-note\">&nbsp;</span></div>\n",
    );
    page.push_str(&format!(
        "  <div class=\"mm-row\"><span class=\"mm-key\" data-i18n=\"retrans_label\">Retransmissoes</span>\
         <span class=\"mm-val {cls}\">{r}</span>\
         <span class=\"mm-note\"><span data-i18n=\"retrans_note\">nesta sessao TLS</span></span></div>\n",
        cls = if p.total_retrans > 0 { "warn" } else { "" },
        r = p.total_retrans
    ));
    page.push_str(&format!(
        "  <div class=\"mm-row mm-sep\"><span class=\"mm-key\" data-i18n=\"mtu_label\">MTU do caminho</span>\
         <span class=\"mm-val\">{mtu} bytes</span>\
         <span class=\"mm-note\">{note} &mdash; <span data-i18n=\"mtu_note_suffix\">informativo</span></span></div>\n",
        mtu = p.mtu_path, note = mtu_gap_note
    ));
    page.push_str(&format!(
        "  <div class=\"mm-row\"><span class=\"mm-key\" data-i18n=\"bdp_label\">Limite BDP (RWIN/RTT)</span>\
         <span class=\"mm-val info\">{bdp}</span>\
         <span class=\"mm-note\"><span data-i18n=\"bdp_note\">throughput maximo teorico</span></span></div>\n",
        bdp = bdp_display
    ));
    page.push_str("  </div>\n"); // mss-metrics

    // Gauges: qualidade MSS + score TCP
    page.push_str("  <div class=\"mss-gauges\">\n");

    // Gauge grande: % qualidade MSS
    page.push_str(&format!(
        "  <div class=\"gauge-wrap\">\
           <svg width=\"110\" height=\"110\" viewBox=\"0 0 110 110\">\
           <circle cx=\"55\" cy=\"55\" r=\"46\" fill=\"none\" stroke=\"#1c1c1c\" stroke-width=\"10\"/>\
           <circle cx=\"55\" cy=\"55\" r=\"46\" fill=\"none\" stroke=\"{c}\" stroke-width=\"10\"\
             stroke-dasharray=\"{d} 290\" stroke-linecap=\"round\" transform=\"rotate(-90 55 55)\"/>\
           </svg>\
           <div class=\"gauge-num\" style=\"color:{c}\">{p}%</div>\
           </div>\
           <div class=\"gauge-label\"><span data-i18n=\"quality_label\">Qualidade</span><br><span data-i18n=\"tcp_mss_label2\">TCP MSS</span></div>\n",
        c = pct_color, d = dash_pct, p = g.percent
    ));

    // Gauge pequeno: score geral
    page.push_str(&format!(
        "  <div class=\"score-mini\">\
           <div class=\"ring-wrap\">\
           <svg width=\"64\" height=\"64\" viewBox=\"0 0 64 64\">\
           <circle cx=\"32\" cy=\"32\" r=\"27\" fill=\"none\" stroke=\"#1c1c1c\" stroke-width=\"7\"/>\
           <circle id=\"score-circle\" cx=\"32\" cy=\"32\" r=\"27\" fill=\"none\" stroke=\"{c}\" stroke-width=\"7\"\
             stroke-dasharray=\"{d} 170\" stroke-linecap=\"round\" transform=\"rotate(-90 32 32)\"/>\
           </svg>\
           <div class=\"ring-num\" id=\"score-num\" style=\"color:{c};font-size:15px\">{s}</div>\
           </div>\
           <div class=\"score-mini-label\"><span data-i18n=\"score_label\">Score TCP</span></div>\
           </div>\n",
        c = score_color, d = dash_score, s = analysis.score
    ));

    page.push_str("  </div>\n"); // mss-gauges
    page.push_str("</div>\n"); // mss-hero

    // Tabela de classificação MSS
    page.push_str("<div class=\"sec\"><span data-i18n=\"sec_table\">Tabela de Classificacao TCP MSS</span></div>\n");
    page.push_str(&mss_table);

    // Flags TCP
    page.push_str("<div class=\"sec\"><span data-i18n=\"sec_options\">Opcoes TCP Negociadas no Handshake</span></div>\n");
    page.push_str("<div class=\"flags\">\n");
    page.push_str(&format!(
        "  <div class=\"{}\">Timestamps RFC1323: {}</div>\n",
        ts_cls,
        if p.opt_timestamps { "ON" } else { "OFF" }
    ));
    page.push_str(&format!(
        "  <div class=\"{}\">SACK RFC2018: {}</div>\n",
        sck_cls,
        if p.opt_sack { "ON" } else { "OFF" }
    ));
    page.push_str(&format!(
        "  <div class=\"{}\">Window Scaling: {}</div>\n",
        ws_cls,
        if p.opt_wscale { "ON" } else { "OFF" }
    ));
    page.push_str(&format!(
        "  <div class=\"{}\">ECN RFC3168: {}</div>\n",
        ecn_cls,
        if p.opt_ecn { "ON" } else { "OFF" }
    ));
    let (pmtud_spec, pmtud_val) = if p.is_ipv6 {
        (
            "RFC8201",
            if p.path_mtu_pmtud.is_some() {
                "ON"
            } else {
                "AUTO"
            },
        )
    } else {
        (
            "RFC1191",
            if p.path_mtu_pmtud.is_some() {
                "ON"
            } else {
                "AUTO"
            },
        )
    };
    page.push_str(&format!(
        "  <div class=\"flag on\">PMTUD {}: {}</div>\n",
        pmtud_spec, pmtud_val
    ));
    page.push_str("</div>\n");

    // Detalhes completos
    page.push_str(
        "<div class=\"sec\"><span data-i18n=\"sec_details\">Detalhes da Conexao</span></div>\n",
    );
    page.push_str("<div class=\"detail-block\">\n");
    dr_i18n(&mut page, "ip_client", "IP do Cliente", &he(&p.client_ip));
    dr_i18n(
        &mut page,
        "ip_version",
        "Versao IP",
        &format!("IPv{}", p.ip_version),
    );
    page.push_str(&ipv6_row);
    dr_i18n(&mut page, "http_proto", "Protocolo HTTP", &he(&p.protocol));
    dr_i18n(
        &mut page,
        "tls_version_lbl",
        "Versao TLS",
        &he(&p.tls_version),
    );
    dr_i18n(
        &mut page,
        "tls_cipher_lbl",
        "Cipher Suite TLS",
        &he(&p.tls_cipher),
    );
    dr_i18n(
        &mut page,
        "snd_mss",
        "tcpi_snd_mss (TCP MSS real da comunicacao)",
        &format!("{} bytes &larr; METRICA PRINCIPAL", p.raw_snd_mss),
    );
    dr_i18n(
        &mut page,
        "rcv_mss",
        "tcpi_rcv_mss (estimativa de recepcao)",
        &format!("{} bytes", p.raw_rcv_mss),
    );
    dr_i18n(
        &mut page,
        "adv_mss",
        "tcpi_advmss (MSS anunciado pelo servidor)",
        &format!(
            "{} bytes &rarr; MTU da interface: {} bytes",
            p.raw_adv_mss, p.mtu_server
        ),
    );
    dr_i18n(
        &mut page,
        "mtu_path",
        "MTU estimado do caminho",
        &format!(
            "{} bytes ({})",
            p.mtu_path,
            if p.path_mtu_pmtud
                .is_some_and(|pmtu| pmtu <= p.mtu_path && pmtu < p.mtu_server)
            {
                "descoberto via PMTUD".to_string()
            } else {
                format!(
                    "inferido do MSS real + {} overhead IP+TCP{}",
                    if p.is_ipv6 { "60B" } else { "40B" },
                    if p.opt_timestamps { " + 12B TS" } else { "" }
                )
            }
        ),
    );
    dr_i18n(
        &mut page,
        "mtu_expected",
        "MTU esperado (Ethernet)",
        "1500 bytes",
    );
    dr_i18n(
        &mut page,
        "mtu_diff",
        "Diferenca MTU",
        &format!(
            "{:+} bytes ({})",
            p.mtu_gap,
            if p.mtu_gap == 0 {
                "otimo"
            } else if p.mtu_gap < 0 {
                "reducao no caminho"
            } else {
                "jumbo"
            }
        ),
    );
    dr_i18n(&mut page, "path_mtu", "Path MTU (PMTUD)", &path_mtu_str);
    dr_i18n(
        &mut page,
        "wscale_client",
        "Window Scale (cliente)",
        &format!(
            "2^{} = {}x &rarr; RWIN max {}",
            p.client_wscale,
            1u32 << p.client_wscale,
            rwin_display
        ),
    );
    dr_i18n(
        &mut page,
        "wscale_server",
        "Window Scale (servidor)",
        &format!("2^{} = {}x", p.server_wscale, 1u32 << p.server_wscale),
    );
    dr_i18n(&mut page, "rtt_key", "RTT (media kernel)", &rtt_display);
    dr_i18n(
        &mut page,
        "rtt_var",
        "RTT variancia (jitter)",
        &format!("&plusmn;{:.1} ms", p.rttvar_ms),
    );
    dr_i18n(&mut page, "bdp_key", "Limite BDP (RWIN/RTT)", &bdp_display);
    dr_i18n(
        &mut page,
        "retrans_key",
        "Retransmissoes",
        &p.total_retrans.to_string(),
    );
    page.push_str("</div>\n");

    // Findings
    page.push_str("<div class=\"sec\"><span data-i18n=\"sec_findings\">Diagnostico e Recomendacoes</span></div>\n");
    page.push_str("<div id=\"findings-container\">\n");
    page.push_str(&findings_html);
    page.push_str("</div>\n");

    page.push_str("<div style=\"margin-top:20px\">\n");
    page.push_str("  <a class=\"api-link\" href=\"/api/analyze\">&rarr; <span data-i18n=\"api_link\">JSON: /api/analyze</span></a>\n");
    page.push_str("</div>\n");

    let hosting_logo_html = match get_hosting_logo() {
        Some(data_uri) => format!(
            "<img src=\"{}\" alt=\"{}\" style=\"height:{}px;vertical-align:middle;\">",
            data_uri,
            he(HOSTING_PROVIDER_NAME),
            HOSTING_PROVIDER_LOGO_HEIGHT
        ),
        None => he(HOSTING_PROVIDER_NAME),
    };

    page.push_str("<footer class=\"footer\">\n");
    page.push_str(&format!(
        "  <span>\
             <span class=\"lang-pt\">Hospedado por: <a href=\"{}\" target=\"_blank\">{}</a></span>\
             <span class=\"lang-en\">Hosted by: <a href=\"{}\" target=\"_blank\">{}</a></span>\
           </span>\n",
        HOSTING_PROVIDER_URL, hosting_logo_html, HOSTING_PROVIDER_URL, hosting_logo_html
    ));
    page.push_str("</footer>\n</div>\n");

    page.push_str(JS);
    page.push_str("\n</body>\n</html>");
    page
}

/// Gera uma linha de detalhe key-value com suporte a i18n.
/// Adiciona o atributo data-i18n na chave para que o JavaScript possa
/// traduzir o label ao alternar idiomas. O valor (val) não é traduzido
/// automaticamente pois geralmente contém números/unidades.
fn dr_i18n(page: &mut String, i18n_key: &str, pt_label: &str, val: &str) {
    page.push_str(&format!(
        "<div class=\"dr\"><span class=\"dk\" data-i18n=\"{i18n}\">{key}</span><span class=\"dv\">{val}</span></div>\n",
        i18n = i18n_key, key = pt_label, val = val
    ));
}

/// Renderiza a tabela de classificação TCP MSS.
///
/// A tabela mostra todas as faixas possíveis de MSS com seus cenários típicos.
/// A linha correspondente ao MSS atual do cliente é destacada com fundo roxo
/// e um marcador "← você" ao lado do valor.
///
/// Se o MSS indica Jumbo Frames (>1460 para IPv4 ou >1440 para IPv6),
/// exibe uma nota informativa acima da tabela.
///
/// A tabela é diferente para IPv4 e IPv6 (overheads diferentes).
fn render_mss_table(is_ipv6: bool, current_mss: u32) -> String {
    // Tuplas: (tcp_mss_snd, label, percent, mtu, cenario)
    let rows_v4: &[(u32, &str, u8, u32, &str)] = &[
        (1460, "Excelente", 100, 1500, "MTU 1500, timestamps OFF"),
        (
            1448,
            "Excelente",
            97,
            1500,
            "MTU 1500, timestamps ON  ← mais comum",
        ),
        (1452, "Muito Bom", 94, 1492, "MTU 1492, timestamps OFF"),
        (
            1440,
            "Muito Bom",
            91,
            1492,
            "MTU 1492, timestamps ON ou MTU 1480, timestamps OFF",
        ),
        (1428, "Bom", 88, 1480, "MTU 1480, timestamps ON"),
        (1400, "Bom", 85, 1440, "MTU 1440, timestamps OFF"),
        (1388, "Razoavel", 82, 1440, "MTU 1440, timestamps ON"),
        (
            1300,
            "Muito Ruim",
            79,
            1300,
            "MSS menor ou igual a 1300 bytes",
        ),
    ];
    let rows_v6: &[(u32, &str, u8, u32, &str)] = &[
        (1440, "Excelente", 100, 1500, "MTU 1500, timestamps OFF"),
        (
            1428,
            "Excelente",
            97,
            1500,
            "MTU 1500, timestamps ON  ← mais comum",
        ),
        (1432, "Muito Bom", 94, 1492, "MTU 1492, timestamps OFF"),
        (
            1420,
            "Muito Bom",
            91,
            1492,
            "MTU 1492, timestamps ON ou MTU 1480, timestamps OFF",
        ),
        (1408, "Bom", 88, 1480, "MTU 1480, timestamps ON"),
        (1380, "Bom", 85, 1440, "MTU 1440, timestamps OFF"),
        (1368, "Razoavel", 82, 1440, "MTU 1440, timestamps ON"),
        (
            1300,
            "Muito Ruim",
            79,
            1300,
            "MSS menor ou igual a 1300 bytes",
        ),
    ];

    let rows = if is_ipv6 { rows_v6 } else { rows_v4 };

    // Detecta Jumbo para exibir nota acima da tabela
    let is_jumbo = (is_ipv6 && current_mss > 1440) || (!is_ipv6 && current_mss > 1460);

    // Decide qual linha da tabela deve receber a setinha "<- você".
    // Antes o destaque era por igualdade com valores pontuais; agora usamos
    // os mesmos intervalos da classificacao para encontrar a linha correta.
    fn highlight_mss_for(current_mss: u32, is_ipv6: bool) -> Option<u32> {
        if is_ipv6 {
            match current_mss {
                1440..=u32::MAX => Some(1440),
                1428..=1431 => Some(1428),
                1432..=1439 => Some(1432),
                1420..=1427 => Some(1420),
                1408..=1419 => Some(1408),
                1380..=1407 => Some(1380),
                1368..=1379 => Some(1368),
                0..=1367 => Some(1300),
            }
        } else {
            match current_mss {
                1460..=u32::MAX => Some(1460),
                1448..=1451 => Some(1448),
                1452..=1459 => Some(1452),
                1440..=1447 => Some(1440),
                1428..=1439 => Some(1428),
                1400..=1427 => Some(1400),
                1388..=1399 => Some(1388),
                0..=1387 => Some(1300),
            }
        }
    }

    let highlighted = highlight_mss_for(current_mss, is_ipv6);

    let mut html = String::new();

    if is_jumbo {
        html.push_str(&format!(
            "<div class=\"jumbo-note\">\
            <span class=\"jumbo-icon\">🔵</span>\
            <div><strong class=\"jumbo-title\" data-i18n=\"jumbo_title\">Jumbo Frames detectado</strong> — TCP MSS = <strong>{mss_val} bytes</strong> \
            <span class=\"jumbo-body\" data-mss=\"{mss_val}\">(MTU ~{mtu_val} bytes). Acima do limite Ethernet padrao (1500 bytes). \
            A tabela abaixo e referencia para redes Ethernet convencionais. \
            Sua conexao esta operando em modo Jumbo Frames, que e o ideal para \
            redes internas e ambientes de data center.</span></div>\
            </div>\n",
            mss_val = current_mss,
            mtu_val = current_mss + if is_ipv6 { 72 } else { 52 }
        ));
    }

    html.push_str("<div class=\"table-wrap\">\n<table class=\"mss-table\">\n");
    html.push_str(
        "<thead><tr>\
        <th>TCP MSS (snd_mss)</th>\
        <th>MTU do Servidor</th>\
        <th>Qualidade</th>\
        <th>%</th>\
        <th data-i18n=\"tbl_scenario\">Cenario tipico</th>\
        </tr></thead>\n<tbody>\n",
    );

    for &(mss, label, pct, mtu, desc) in rows {
        let emoji = match label {
            "Excelente" | "Muito Bom" => "🟢",
            "Bom" | "Razoavel" => "🟡",
            _ => "🔴",
        };
        // Destaca a linha correspondente ao MSS atual (por intervalo)
        let is_cur = highlighted.map(|h| h == mss).unwrap_or(false);
        let row_cls = if is_cur { " class=\"row-cur\"" } else { "" };
        let col = match pct {
            90..=100 => "#22c55e",
            80..=89 => "#f59e0b",
            _ => "#ef4444",
        };
        let cur_marker = if is_cur {
            "<span class=\"you-marker\">&nbsp;&#9668;&nbsp;voc&ecirc;</span>"
        } else {
            ""
        };
        html.push_str(&format!(
            "<tr{cls}><td class=\"mono\">{mss}{cur}</td>\
             <td class=\"mono\">{mtu}</td>\
             <td>{e} <span class=\"mss-qlabel\" data-pt=\"{l_pt}\">{l}</span></td>\
             <td class=\"pct-cell\" style=\"color:{col}\">{pct}%</td>\
             <td class=\"desc\" data-pt=\"{d_pt}\">{desc}</td></tr>\n",
            cls = row_cls,
            mss = mss,
            cur = cur_marker,
            mtu = mtu,
            e = emoji,
            l_pt = label,
            l = label,
            col = col,
            pct = pct,
            d_pt = desc,
            desc = desc,
        ));
    }

    html.push_str("</tbody>\n</table>\n</div>\n");
    html
}

/// Renderiza todos os findings como cards HTML colapsáveis (accordion).
///
/// Cada finding é exibido como um card com:
///   - Header: ícone de severidade (🔴/🟡/🔵/🟢) + título bilíngue + categoria
///   - Body (oculto por padrão, abre ao clicar): descrição detalhada +
///     tabs por SO (Linux/Windows/macOS) com comandos de correção e verificação
///
/// O JavaScript controla o comportamento accordion (clique abre/fecha).
fn render_findings(analysis: &FullAnalysis) -> String {
    let mut html = String::new();
    for (i, f) in analysis.findings.iter().enumerate() {
        let (cls, icon) = match f.severity {
            Severity::Critical => ("finding finding-crit", "&#128308;"),
            Severity::Warning => ("finding finding-warn", "&#128993;"),
            Severity::Ok => ("finding finding-ok", "&#128994;"),
            Severity::Info => ("finding finding-info", "&#128309;"),
        };
        let tabs = render_tabs(
            i,
            &f.fix_linux,
            &f.fix_linux_en,
            &f.verify_linux,
            &f.verify_linux_en,
            &f.fix_windows,
            &f.fix_windows_en,
            &f.verify_windows,
            &f.verify_windows_en,
            &f.fix_macos,
            &f.fix_macos_en,
            &f.verify_macos,
            &f.verify_macos_en,
        );
        let desc_pt = he(&f.description).replace('\n', "<br>");
        let desc_en = he(&f.description_en).replace('\n', "<br>");
        html.push_str(&format!(
            "<div class=\"{cls}\"><div class=\"finding-hdr\">\
             <span class=\"finding-icon\">{icon}</span>\
             <span class=\"finding-title\"><span class=\"lang-pt\">{title}</span><span class=\"lang-en\">{title_en}</span></span>\
             <span class=\"finding-cat\">{cat}</span></div>\
             <div class=\"finding-body\"><div class=\"lang-pt\"><p>{desc_pt}</p></div><div class=\"lang-en\"><p>{desc_en}</p></div>{tabs}</div></div>\n",
             cls=cls, icon=icon, title=he(&f.title), title_en=he(&f.title_en),
             cat=f.category, desc_pt=desc_pt, desc_en=desc_en, tabs=tabs
        ));
    }
    html
}

/// Renderiza as tabs de correção por SO (Linux/Windows/macOS) dentro de um finding.
///
/// Cada tab contém:
///   - Comandos de correção (fix) — como resolver o problema
///   - Bloco de verificação (verify) — como confirmar que a correção funcionou
///
/// Ambos são bilíngues: blocos com classe lang-pt e lang-en são alternados pelo CSS.
/// A primeira tab com conteúdo é marcada como "active" por padrão.
/// Se nenhuma plataforma tem conteúdo, retorna string vazia.
#[allow(clippy::too_many_arguments)]
fn render_tabs(
    i: usize,
    linux_fix: &Option<String>,
    linux_fix_en: &Option<String>,
    linux_ver: &Option<String>,
    linux_ver_en: &Option<String>,
    win_fix: &Option<String>,
    win_fix_en: &Option<String>,
    win_ver: &Option<String>,
    win_ver_en: &Option<String>,
    mac_fix: &Option<String>,
    mac_fix_en: &Option<String>,
    mac_ver: &Option<String>,
    mac_ver_en: &Option<String>,
) -> String {
    let has_linux = linux_fix.is_some()
        || linux_fix_en.is_some()
        || linux_ver.is_some()
        || linux_ver_en.is_some();
    let has_win =
        win_fix.is_some() || win_fix_en.is_some() || win_ver.is_some() || win_ver_en.is_some();
    let has_mac =
        mac_fix.is_some() || mac_fix_en.is_some() || mac_ver.is_some() || mac_ver_en.is_some();

    if !has_linux && !has_win && !has_mac {
        return String::new();
    }

    let mut tabs = String::new();
    let mut cont = String::new();
    let mut first = true;

    let mut push = |lbl: &str,
                    id: &str,
                    fix: &Option<String>,
                    fix_en: &Option<String>,
                    ver: &Option<String>,
                    ver_en: &Option<String>| {
        let has_content = fix.is_some() || fix_en.is_some() || ver.is_some() || ver_en.is_some();
        if !has_content {
            return;
        }

        let a = if first { "active" } else { "" };
        tabs.push_str(&format!(
            "<div class=\"fix-tab {}\" data-target=\"fix-{}-{}\">{}</div>",
            a, i, id, lbl
        ));
        cont.push_str(&format!(
            "<div class=\"fix-content {}\" id=\"fix-{}-{}\">",
            a, i, id
        ));

        // Render fix commands (if present)
        if fix.is_some() || fix_en.is_some() {
            if let Some(c) = fix {
                cont.push_str(&format!("<pre class=\"lang-pt\">{}</pre>", he(c)));
            }
            if let Some(c_en) = fix_en {
                cont.push_str(&format!("<pre class=\"lang-en\">{}</pre>", he(c_en)));
            } else if let Some(c) = fix {
                cont.push_str(&format!("<pre class=\"lang-en\">{}</pre>", he(c)));
            }
        }

        // Render verify block (if present)
        if ver.is_some() || ver_en.is_some() {
            cont.push_str("<div class=\"verify-block\"><strong data-i18n=\"how_to_verify\">Como verificar:</strong>");
            if let Some(v) = ver {
                cont.push_str(&format!("<pre class=\"lang-pt\">{}</pre>", he(v)));
            }
            if let Some(v_en) = ver_en {
                cont.push_str(&format!("<pre class=\"lang-en\">{}</pre>", he(v_en)));
            } else if let Some(v) = ver {
                cont.push_str(&format!("<pre class=\"lang-en\">{}</pre>", he(v)));
            }
            cont.push_str("</div>");
        }

        cont.push_str("</div>");
        first = false;
    };

    push(
        "&#128039; Linux",
        "linux",
        linux_fix,
        linux_fix_en,
        linux_ver,
        linux_ver_en,
    );
    push(
        "&#129695; Windows",
        "win",
        win_fix,
        win_fix_en,
        win_ver,
        win_ver_en,
    );
    push(
        "&#127822; macOS",
        "mac",
        mac_fix,
        mac_fix_en,
        mac_ver,
        mac_ver_en,
    );

    format!("<div class=\"fix-tabs\">{}</div>{}", tabs, cont)
}

/// HTML escape — previne injeção de HTML/XSS ao inserir texto dinâmico na página.
/// Converte &, <, >, " para suas entidades HTML correspondentes.
fn he(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// JavaScript inline embutido na página HTML.
///
/// Responsabilidades:
///   1. ACCORDION — Controla abertura/fechamento dos findings ao clicar no header
///   2. TABS — Alterna entre plataformas (Linux/Windows/macOS) dentro de um finding
///   3. i18n — Sistema de internacionalização com dicionários PT e EN completos
///      - Traduz elementos com data-i18n via applyLang()
///      - Traduz labels MSS e cenários da tabela
///      - Salva preferência de idioma no localStorage
///   4. WEB PING — Executa 10 fetches para /health e calcula RTT/jitter real
///      - Se jitter > 50% e avg > 5ms: penaliza score e adiciona finding de jitter
///      - Caso contrário: adiciona finding de RTT estável
///   5. SCORE GAUGE — Atualiza dinamicamente o gauge SVG do score TCP
const JS: &str = r##"<script>
// ── Accordion dos findings ──────────────────────────────────
document.querySelectorAll('.finding-hdr').forEach(h => {
  h.addEventListener('click', () => h.nextElementSibling.classList.toggle('open'));
});
document.querySelectorAll('.fix-tab').forEach(tab => {
  tab.addEventListener('click', () => {
    const p = tab.closest('.finding-body');
    p.querySelectorAll('.fix-tab').forEach(t => t.classList.remove('active'));
    p.querySelectorAll('.fix-content').forEach(c => c.classList.remove('active'));
    tab.classList.add('active');
    p.querySelector('#' + tab.dataset.target).classList.add('active');
  });
});

// ── Internacionalização (i18n) ──────────────────────────────
const I18N = {
  pt: {
    // Header
    port_label:          'porta',
    network_diagnostics: 'Network Diagnostics',
    // Hero metrics labels
    tcp_mss_label:       'TCP MSS',
    tcp_mss_label2:      'TCP MSS',
    tcp_wscale_label:    'TCP Window Scale',
    rwin_label:          'RWIN Maximo',
    rtt_label:           'RTT (kernel)',
    rtt_ping_label:      'Web Ping (Real-time)',
    retrans_label:       'Retransmissoes',
    mtu_label:           'MTU do caminho',
    bdp_label:           'Limite BDP (RWIN/RTT)',
    // Hero metric notes
    rwin_note:           'limite de recepcao do cliente',
    retrans_note:        'nesta sessao TLS',
    mtu_note_suffix:     'informativo',
    bdp_note:            'throughput maximo teorico',
    // Gauges
    quality_label:       'Qualidade',
    score_label:         'Score TCP',
    // Section titles
    sec_table:           'Tabela de Classificacao TCP MSS',
    sec_options:         'Opcoes TCP Negociadas no Handshake',
    sec_details:         'Detalhes da Conexao',
    sec_findings:        'Diagnostico e Recomendacoes',
    // Table header
    tbl_mss:             'TCP MSS (snd_mss)',
    tbl_mtu:             'MTU do Caminho',
    tbl_quality:         'Qualidade',
    tbl_pct:             '%',
    tbl_scenario:        'Cenario tipico',
    tbl_your:            'voce',
    tbl_ref_v4:          'Referencia IPv4',
    tbl_ref_v6:          'Referencia IPv6',
    // Jumbo note
    jumbo_title:         'Jumbo Frames detectado',
    jumbo_body:          'acima do limite Ethernet padrao (1500 bytes). A tabela abaixo e referencia para redes Ethernet convencionais. Sua conexao opera em modo Jumbo Frames, ideal para redes internas e data centers.',
    // Detail block keys
    ip_client:           'IP do Cliente',
    ip_version:          'Versao IP',
    ipv6_type:           'Tipo IPv6',
    http_proto:          'Protocolo HTTP',
    tls_version_lbl:     'Versao TLS',
    tls_cipher_lbl:      'Cipher Suite TLS',
    snd_mss:             'tcpi_snd_mss (TCP MSS real da comunicacao)',
    rcv_mss:             'tcpi_rcv_mss (MSS para receber do cliente)',
    adv_mss:             'tcpi_advmss (MSS anunciado pelo servidor)',
    mtu_path:            'MTU estimado do caminho',
    mtu_expected:        'MTU esperado (Ethernet)',
    mtu_diff:            'Diferenca MTU',
    path_mtu:            'Path MTU (PMTUD)',
    wscale_client:       'Window Scale (cliente)',
    wscale_server:       'Window Scale (servidor)',
    rtt_key:             'RTT (media kernel)',
    rtt_var:             'RTT variancia (jitter)',
    bdp_key:             'Limite BDP (RWIN/RTT)',
    retrans_key:         'Retransmissoes',
    // Footer
    footer_tech:         'ISPFocus TCP/IP Analyzer \u2022 Rust \u2022 Linux TCP_INFO',
    // Values
    val_optimal:         'otimo',
    val_reduction:       'reducao no caminho',
    val_jumbo:           'jumbo',
    val_not_avail:       'N/D',
    val_measuring:       'em descoberta...',
    val_main_metric:     'METRICA PRINCIPAL',
    val_mtu_base:        'base para MTU do servidor',
    // Verify
    how_to_verify:       'Como verificar:',
    // API link
    api_link:            'JSON: /api/analyze',
  },
  en: {
    // Header
    port_label:          'port',
    network_diagnostics: 'Network Diagnostics',
    // Hero metrics labels
    tcp_mss_label:       'TCP MSS',
    tcp_mss_label2:      'TCP MSS',
    tcp_wscale_label:    'TCP Window Scale',
    rwin_label:          'Max RWIN',
    rtt_label:           'RTT (kernel)',
    rtt_ping_label:      'Web Ping (Real-time)',
    retrans_label:       'Retransmissions',
    mtu_label:           'Path MTU',
    bdp_label:           'BDP Limit (RWIN/RTT)',
    // Hero metric notes
    rwin_note:           'client receive limit',
    retrans_note:        'in this TLS session',
    mtu_note_suffix:     'informational',
    bdp_note:            'theoretical max throughput',
    // Gauges
    quality_label:       'Quality',
    score_label:         'TCP Score',
    // Section titles
    sec_table:           'TCP MSS Classification Table',
    sec_options:         'TCP Options Negotiated in Handshake',
    sec_details:         'Connection Details',
    sec_findings:        'Diagnostics and Recommendations',
    // Table header
    tbl_mss:             'TCP MSS (snd_mss)',
    tbl_mtu:             'Path MTU',
    tbl_quality:         'Quality',
    tbl_pct:             '%',
    tbl_scenario:        'Typical scenario',
    tbl_your:            'you',
    tbl_ref_v4:          'IPv4 Reference',
    tbl_ref_v6:          'IPv6 Reference',
    // Jumbo note
    jumbo_title:         'Jumbo Frames detected',
    jumbo_body:          'above the standard Ethernet limit (1500 bytes). The table below is a reference for conventional Ethernet networks. Your connection is running in Jumbo Frames mode, ideal for internal networks and data centers.',
    // Detail block keys
    ip_client:           'Client IP',
    ip_version:          'IP Version',
    ipv6_type:           'IPv6 Type',
    http_proto:          'HTTP Protocol',
    tls_version_lbl:     'TLS Version',
    tls_cipher_lbl:      'TLS Cipher Suite',
    snd_mss:             'tcpi_snd_mss (actual TCP MSS in use)',
    rcv_mss:             'tcpi_rcv_mss (MSS for receiving from client)',
    adv_mss:             'tcpi_advmss (MSS announced by server)',
    mtu_path:            'Estimated path MTU',
    mtu_expected:        'Expected MTU (Ethernet)',
    mtu_diff:            'MTU difference',
    path_mtu:            'Path MTU (PMTUD)',
    wscale_client:       'Window Scale (client)',
    wscale_server:       'Window Scale (server)',
    rtt_key:             'RTT (kernel average)',
    rtt_var:             'RTT variance (jitter)',
    bdp_key:             'BDP Limit (RWIN/RTT)',
    retrans_key:         'Retransmissions',
    // Footer
    footer_tech:         'ISPFocus TCP/IP Analyzer \u2022 Rust \u2022 Linux TCP_INFO',
    // Values
    val_optimal:         'optimal',
    val_reduction:       'path reduction',
    val_jumbo:           'jumbo',
    val_not_avail:       'N/A',
    val_measuring:       'measuring...',
    val_main_metric:     'MAIN METRIC',
    val_mtu_base:        'base for server MTU',
    // Verify
    how_to_verify:       'Como verificar:',
    // Verify
    how_to_verify:       'How to verify:',
    // API link
    api_link:            'JSON: /api/analyze',
  }
};

// MSS grade labels translation
const MSS_LABELS = {
  pt: { 'Excelente':'Excelente','Muito Bom':'Muito Bom','Bom':'Bom','Razoavel':'Razoavel','Muito Ruim':'Muito Ruim','Critico':'Critico','Jumbo Frames':'Jumbo Frames' },
  en: { 'Excelente':'Excellent','Muito Bom':'Very Good','Bom':'Good','Razoavel':'Fair','Muito Ruim':'Very Poor','Critico':'Critical','Jumbo Frames':'Jumbo Frames' }
};

// MSS table scenario translations — keyed by PT text
const MSS_SCENARIOS = {
  'MTU 1500, timestamps OFF':                               { en: 'MTU 1500, timestamps OFF' },
  'MTU 1500, timestamps ON  \u2190 mais comum':              { en: 'MTU 1500, timestamps ON  \u2190 most common' },
  'MTU 1492, timestamps OFF':                               { en: 'MTU 1492, timestamps OFF' },
  'MTU 1492, timestamps ON ou MTU 1480, timestamps OFF':    { en: 'MTU 1492, timestamps ON or MTU 1480, timestamps OFF' },
  'MTU 1480, timestamps ON':                                { en: 'MTU 1480, timestamps ON' },
  'MTU 1440, timestamps OFF':                               { en: 'MTU 1440, timestamps OFF' },
  'MTU 1440, timestamps ON':                                { en: 'MTU 1440, timestamps ON' },
  'MSS menor ou igual a 1300 bytes':                        { en: 'MSS less than or equal to 1300 bytes' },
};

function applyLang(lang) {
  const t = I18N[lang];
  if (!t) return;

  // Atualizar classe do body para exibir/ocultar blocos de tradução
  document.body.classList.remove('lang-pt', 'lang-en');
  document.body.classList.add('lang-' + lang);

  // Traduzir todos os elementos com data-i18n
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const key = el.dataset.i18n;
    if (t[key] !== undefined) el.textContent = t[key];
  });

  // Traduzir cabeçalho da tabela MSS
  const ths = document.querySelectorAll('.mss-table th');
  const thKeys = ['tbl_mss','tbl_mtu','tbl_quality','tbl_pct','tbl_scenario'];
  ths.forEach((th, i) => { if (thKeys[i] && t[thKeys[i]]) th.textContent = t[thKeys[i]]; });

  // Traduzir labels MSS na tabela
  document.querySelectorAll('.mss-table .mss-qlabel').forEach(el => {
    const pt = el.dataset.pt;
    if (MSS_LABELS[lang] && MSS_LABELS[lang][pt]) el.textContent = MSS_LABELS[lang][pt];
  });

  // Traduzir cenários da tabela
  document.querySelectorAll('.mss-table .desc').forEach(el => {
    const pt = el.dataset.pt;
    if (pt && MSS_SCENARIOS[pt] && MSS_SCENARIOS[pt][lang]) {
      el.textContent = MSS_SCENARIOS[pt][lang];
    }
  });

  // Traduzir marcador "voce" na tabela
  document.querySelectorAll('.you-marker').forEach(el => {
    el.textContent = ' \u25c4 ' + (lang === 'en' ? 'you' : 'voc\u00ea');
  });

  // Traduzir nota Jumbo se presente
  const jt = document.querySelector('.jumbo-title');
  const jb = document.querySelector('.jumbo-body');
  if (jt && t.jumbo_title) jt.textContent = t.jumbo_title;
  if (jb && t.jumbo_body)  jb.textContent = jb.dataset.mss + ' bytes — ' + t.jumbo_body;

  // Atualizar botões ativos
  document.querySelectorAll('.lang-btn').forEach(b => b.classList.remove('active'));
  const btn = document.getElementById('btn-' + lang);
  if (btn) btn.classList.add('active');

  // Salvar preferência
  try { localStorage.setItem('tcpa_lang', lang); } catch(e) {}
}

function setLang(lang) { applyLang(lang); }

// ── Web Ping (HTTP Keep-Alive) diagnostic ───────────────────────
function updateScoreGauge(score) {
  const circle = document.getElementById('score-circle');
  const num = document.getElementById('score-num');
  if (!circle || !num) return;
  const d = Math.round((score / 100.0) * 170.0);
  circle.setAttribute('stroke-dasharray', `${d} 170`);
  let color = "#ef4444";
  if (score >= 90) color = "#22c55e";
  else if (score >= 70) color = "#84cc16";
  else if (score >= 50) color = "#f59e0b";
  circle.setAttribute('stroke', color);
  num.textContent = score;
  num.style.color = color;
}

function addJitterFindingCard(avg, jitter, pct) {
  const container = document.getElementById('findings-container');
  if (!container) return;
  const div = document.createElement('div');
  div.className = 'finding finding-warn';
  div.innerHTML = `
    <div class="finding-hdr">
      <span class="finding-icon">&#128993;</span>
      <span class="finding-title">
        <span class="lang-pt">Jitter alto (Web Ping): ${avg.toFixed(1)}ms &plusmn;${jitter.toFixed(1)}ms (${pct.toFixed(0)}% de variacao)</span>
        <span class="lang-en">High Jitter (Web Ping): ${avg.toFixed(1)}ms &plusmn;${jitter.toFixed(1)}ms (${pct.toFixed(0)}% variation)</span>
      </span>
      <span class="finding-cat">Qualidade do Link</span>
    </div>
    <div class="finding-body">
      <div class="lang-pt">
        <p>Alta variabilidade na latencia de rede detectada pelo navegador. Isso geralmente e causado por roteador sobrecarregado, conexao Wi-Fi instavel, sinal de fibra oscilando ou bufferbloat no provedor.</p>
      </div>
      <div class="lang-en">
        <p>High latency variability detected in the browser. This is usually caused by an overloaded router, unstable Wi-Fi connection, fiber signal issues, or bufferbloat at the ISP level.</p>
      </div>
    </div>
  `;
  div.querySelector('.finding-hdr').addEventListener('click', () => {
    div.querySelector('.finding-body').classList.toggle('open');
  });
  container.insertBefore(div, container.firstChild);
}

function addStableRttCard(avg, jitter) {
  const container = document.getElementById('findings-container');
  if (!container) return;
  const div = document.createElement('div');
  div.className = 'finding finding-ok';
  div.innerHTML = `
    <div class="finding-hdr">
      <span class="finding-icon">&#128994;</span>
      <span class="finding-title">
        <span class="lang-pt">RTT estavel (Web Ping): ${avg.toFixed(1)}ms &plusmn;${jitter.toFixed(1)}ms</span>
        <span class="lang-en">Stable RTT (Web Ping): ${avg.toFixed(1)}ms &plusmn;${jitter.toFixed(1)}ms</span>
      </span>
      <span class="finding-cat">Qualidade do Link</span>
    </div>
    <div class="finding-body">
      <div class="lang-pt">
        <p>Sua latencia de rede esta estavel e com baixa variabilidade. Otimo para aplicacoes em tempo real como chamadas de voz/video, streaming e jogos online.</p>
      </div>
      <div class="lang-en">
        <p>Your network latency is stable with very low variability. Great for real-time applications like voice/video calls, streaming, and online gaming.</p>
      </div>
    </div>
  `;
  div.querySelector('.finding-hdr').addEventListener('click', () => {
    div.querySelector('.finding-body').classList.toggle('open');
  });
  container.insertBefore(div, container.firstChild);
}

async function runPingTest() {
  const pings = [];
  const totalPings = 10;
  const valEl = document.getElementById('ping-val');
  const noteEl = document.getElementById('ping-note');
  if (!valEl) return;
  
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  try {
    await fetch('/health');
    await sleep(50);
    for (let i = 0; i < totalPings; i++) {
      const start = performance.now();
      const res = await fetch('/health');
      const end = performance.now();
      if (res.ok) {
        pings.push(end - start);
      }
      await sleep(30);
    }
  } catch (err) {
    console.error("Ping test failed", err);
    valEl.textContent = 'Erro';
    return;
  }
  if (pings.length === 0) {
    valEl.textContent = 'Erro';
    return;
  }
  const min = Math.min(...pings);
  const max = Math.max(...pings);
  const avg = pings.reduce((sum, v) => sum + v, 0) / pings.length;
  const jitter = pings.reduce((sum, v) => sum + Math.abs(v - avg), 0) / pings.length;
  
  valEl.textContent = `${avg.toFixed(1)} ms`;
  noteEl.innerHTML = `&plusmn;${jitter.toFixed(1)} ms jitter &bull; min: ${min.toFixed(1)} ms &bull; max: ${max.toFixed(1)} ms`;
  
  const jitterPct = jitter / avg;
  if (jitterPct > 0.5 && avg > 5.0) {
    const currentScore = parseInt(document.getElementById('score-num').textContent) || 100;
    const finalScore = Math.max(0, currentScore - 10);
    updateScoreGauge(finalScore);
    addJitterFindingCard(avg, jitter, jitterPct * 100);
  } else {
    addStableRttCard(avg, jitter);
  }
}

// Aplicar idioma salvo ou padrão (PT)
(function() {
  let lang = 'pt';
  try { lang = localStorage.getItem('tcpa_lang') || 'pt'; } catch(e) {}
  applyLang(lang);
  runPingTest();
})();
</script>"##;

/// CSS inline embutido na página HTML.
///
/// Design system com variáveis CSS no :root:
///   - Backgrounds: três níveis de cinza escuro (bg, bg2, bg3)
///   - Borders: dois níveis de cinza (border, border2)
///   - Texto: três níveis de brilho (text, text2=muted, text3=dim)
///   - Cores semânticas: green/red/blue/purple/yellow para status
///   - Fontes: JetBrains Mono (dados técnicos), Inter (texto geral)
///
/// Layout responsivo com media query @media (max-width: 680px)
/// para reorganizar o grid hero e ocultar notas em mobile.
///
/// Componentes estilizados:
///   - .mss-hero: grid com métricas + gauges SVG
///   - .mss-table: tabela de classificação MSS
///   - .finding: cards colapsáveis com accordion
///   - .flags: badges de opções TCP
///   - .detail-block: tabela key-value de detalhes
///   - .ping-pulse: animação pulsante do indicador de ping
const CSS: &str = r##"<style>
:root {
  --bg:     #0d0d0d; --bg2: #141414; --bg3: #1c1c1c;
  --border: #252525; --border2: #303030;
  --text:   #e8e8e8; --text2: #999; --text3: #555;
  --accent: #a855f7; --adim: rgba(168,85,247,.12);
  --green:  #22c55e; --red: #ef4444; --blue: #3b82f6;
  --purple: #a855f7; --yellow: #eab308;
  --mono: 'JetBrains Mono','Fira Code',ui-monospace,monospace;
  --sans: 'Inter','IBM Plex Sans',system-ui,sans-serif;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { background: var(--bg); color: var(--text); font-family: var(--sans); font-size: 14px; line-height: 1.6; }
body.lang-pt .lang-en { display: none !important; }
body.lang-en .lang-pt { display: none !important; }
body::before { content:''; position:fixed; inset:0;
  background-image: linear-gradient(rgba(168,85,247,.025) 1px,transparent 1px),
                    linear-gradient(90deg,rgba(168,85,247,.025) 1px,transparent 1px);
  background-size: 48px 48px; pointer-events:none; z-index:0; }
.wrap { max-width: 960px; margin: 0 auto; padding: 40px 20px; position: relative; z-index: 1; }

/* Header */
.hdr { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap;
       gap:16px; border-bottom:1px solid var(--border2); padding-bottom:12px; margin-bottom:24px; }
.brand { display:flex; align-items:center; gap:14px; }
.logo-link { display: inline-flex; text-decoration: none; color: inherit; }
.logo-link:hover .logo-fallback { border-color: var(--purple); color: var(--purple); }
.logo-img { height: var(--logo-height, 68px); width:auto; }
.logo-fallback { font-family:var(--mono); font-size:12px; color:var(--text3);
                 padding:8px 12px; border:1px dashed var(--border2); }
.brand-sub  { font-family:var(--mono); font-size:10px; color:var(--text3); letter-spacing:.15em; text-transform:uppercase; }
.brand-title-wrap { display:flex; align-items:baseline; gap:8px; }
.brand-name { font-family:var(--mono); font-size:17px; font-weight:700; color:var(--purple); }
.brand-version { font-family:var(--mono); font-size:11px; font-weight:600; color:var(--text3); background:rgba(255,255,255,0.06); padding:1px 6px; border-radius:3px; border:1px solid var(--border); }
.hdr-right { display:flex; align-items:center; gap:16px; }
.hdr-meta { text-align:right; font-family:var(--mono); font-size:11px; color:var(--text3); }
.lang-btns { display:flex; gap:6px; }
.lang-btn { background:transparent; border:1px solid var(--border2); border-radius:4px;
            font-size:0; padding:5px 8px; cursor:pointer; opacity:0.5;
            transition:opacity .15s, border-color .15s; line-height:1;
            display:inline-flex; align-items:center; justify-content:center; }
.lang-btn:hover { opacity:0.85; }
.lang-btn.active { opacity:1; border-color:var(--purple); box-shadow:0 0 0 1px var(--purple); }

/* IP */
.client-ip { font-family:var(--mono); font-size:26px; font-weight:700; letter-spacing:-.03em;
             display:flex; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:24px; }
.pill { font-family:var(--mono); font-size:10px; padding:3px 10px; border:1px solid; letter-spacing:.08em; border-radius:2px; }
.pill-green  { border-color:var(--green);  color:var(--green); }
.pill-purple { border-color:var(--purple); color:var(--purple); }
.pill-gray   { border-color:var(--text3);  color:var(--text3); }
.pill-blue   { border-color:var(--blue);   color:var(--blue); }

/* Hero */
.mss-hero { display:grid; grid-template-columns:1fr auto; gap:28px;
            background:var(--bg2); border:1px solid var(--border2); padding:24px 28px;
            margin-bottom:28px; }
.mss-metrics { display:flex; flex-direction:column; gap:0; }
.mm-row { display:grid; grid-template-columns:210px 160px 1fr; gap:12px; align-items:baseline;
          font-family:var(--mono); font-size:13px; padding:7px 0;
          border-bottom:1px solid var(--border); }
.mm-row:last-child { border-bottom:none; }
.mm-row.mm-primary { padding:10px 0 9px; }
.mm-row.mm-primary .mm-key { color:var(--text); font-weight:700; font-size:14px; }
.mm-row.mm-primary .mm-val { font-size:24px; font-weight:700; letter-spacing:-.02em; }
.mm-row.mm-sep { border-top:1px solid var(--border2); margin-top:4px; padding-top:10px; opacity:.7; }
.mm-key  { color:var(--text3); }
.mm-val  { color:var(--text); font-weight:600; }
.mm-note { color:var(--text3); font-size:11px; }
.mm-val.warn { color:var(--yellow); }
.mm-val.info { color:var(--blue); }

/* Gauges */
.mss-gauges { display:flex; flex-direction:column; align-items:center; gap:20px; }
.gauge-wrap { position:relative; width:110px; height:110px; }
.gauge-num  { position:absolute; inset:0; display:flex; align-items:center; justify-content:center;
              font-family:var(--mono); font-size:22px; font-weight:700; }
.gauge-label { font-family:var(--mono); font-size:9px; color:var(--text3); text-align:center;
               letter-spacing:.1em; text-transform:uppercase; line-height:1.4; }
.score-mini { display:flex; flex-direction:column; align-items:center; gap:4px; }
.ring-wrap  { position:relative; width:64px; height:64px; }
.ring-num   { position:absolute; inset:0; display:flex; align-items:center; justify-content:center;
              font-family:var(--mono); font-weight:700; }
.score-mini-label { font-family:var(--mono); font-size:9px; color:var(--text3);
                    letter-spacing:.1em; text-transform:uppercase; }

/* MSS Table */
.table-wrap { overflow-x:auto; margin-bottom:28px; }
.mss-table { width:100%; border-collapse:collapse; font-size:13px; border:1px solid var(--border); }
.mss-table th { background:var(--bg3); padding:10px 14px; text-align:left; font-family:var(--mono);
                font-size:10px; font-weight:600; color:var(--text3); letter-spacing:.1em;
                text-transform:uppercase; border-bottom:1px solid var(--border2); white-space:nowrap; }
.mss-table td { padding:9px 14px; border-bottom:1px solid var(--border); color:var(--text2); vertical-align:middle; }
.mss-table tr:last-child td { border-bottom:none; }
.mss-table tr:hover td { background:var(--bg3); color:var(--text); }
.mss-table tr.row-cur td { background:rgba(168,85,247,.08); }
.mss-table tr.row-cur .mono { color:var(--purple); font-weight:700; }
.mss-table .mono     { font-family:var(--mono); }
.mss-table .pct-cell { font-family:var(--mono); font-weight:700; }
.mss-table .desc     { color:var(--text3); font-size:12px; }

/* Flags */
.flags { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:24px; }
.flag { font-family:var(--mono); font-size:11px; padding:6px 14px; border:1px solid var(--border2); }
.flag.on        { border-color:var(--green);  color:var(--green);  background:rgba(34,197,94,.05); }
.flag.off       { border-color:var(--border2); color:var(--text3); }
.flag.warn-flag { border-color:var(--yellow); color:var(--yellow); background:rgba(234,179,8,.05); }

/* Detail block */
.detail-block { background:var(--bg2); border:1px solid var(--border); margin-bottom:24px; }
.dr { display:flex; justify-content:space-between; align-items:baseline;
      padding:9px 16px; border-bottom:1px solid var(--border); font-family:var(--mono); font-size:12px; flex-wrap:wrap; gap:8px; }
.dr:last-child { border-bottom:none; }
.dk { color:var(--text3); flex-shrink:0; }
.dv { color:var(--text2); text-align:right; }

/* Section title */
.sec { font-family:var(--mono); font-size:10px; letter-spacing:.2em; text-transform:uppercase;
       color:var(--text3); margin-bottom:12px; display:flex; align-items:center; gap:8px; }
.sec::after { content:''; flex:1; height:1px; background:var(--border); }

/* Findings */
.finding { border:1px solid var(--border); margin-bottom:10px; overflow:hidden; }
.finding-hdr { padding:13px 18px; display:flex; align-items:flex-start; gap:10px;
               cursor:pointer; user-select:none; }
.finding-hdr:hover { background:var(--bg3); }
.finding-icon  { font-size:13px; flex-shrink:0; }
.finding-title { font-weight:600; font-size:13px; flex:1; }
.finding-cat   { font-family:var(--mono); font-size:10px; color:var(--text3);
                 margin-left:auto; white-space:nowrap; padding-left:12px; }
.finding-body  { padding:0 18px 14px; font-size:13px; color:var(--text2);
                 border-top:1px solid var(--border); display:none; }
.finding-body.open { display:block; }
.finding-body p   { margin-top:10px; line-height:1.7; }
.finding-body pre { background:var(--bg3); border:1px solid var(--border2); padding:12px;
                    font-family:var(--mono); font-size:11px; line-height:1.7;
                    overflow-x:auto; margin-top:8px; white-space:pre-wrap; word-break:break-all; }
.fix-tabs { display:flex; margin-top:12px; border-bottom:1px solid var(--border2); }
.fix-tab  { font-family:var(--mono); font-size:11px; padding:6px 14px; cursor:pointer;
            color:var(--text3); border-bottom:2px solid transparent; }
.fix-tab.active     { color:var(--purple); border-bottom-color:var(--purple); }
.fix-content        { display:none; }
.fix-content.active { display:block; }
.verify-block { margin-top:12px; padding:10px 14px; background:var(--adim);
                border-left:2px solid var(--purple); font-family:var(--mono);
                font-size:11px; color:var(--text2); }
.finding-crit { border-color:rgba(239,68,68,.3); }
.finding-crit .finding-hdr { background:rgba(239,68,68,.04); }
.finding-warn { border-color:rgba(234,179,8,.3); }
.finding-warn .finding-hdr { background:rgba(234,179,8,.04); }
.finding-ok   { border-color:rgba(34,197,94,.2); }
.finding-info { border-color:rgba(59,130,246,.2); }
.good { color:var(--green); } .warn { color:var(--yellow); }
.bad  { color:var(--red);   } .info { color:var(--blue);   }

.jumbo-note { display:flex; gap:14px; align-items:flex-start;
              background:rgba(59,130,246,.08); border:1px solid rgba(59,130,246,.3);
              border-left:3px solid var(--blue); padding:14px 18px; margin-bottom:12px;
              font-size:13px; color:var(--text2); line-height:1.6; }
.jumbo-note strong { color:var(--blue); }
.jumbo-icon { font-size:20px; flex-shrink:0; line-height:1; }

.api-link { display:inline-block; font-family:var(--mono); font-size:11px; color:var(--text3);
            border:1px solid var(--border2); padding:6px 14px; text-decoration:none; }
.api-link:hover { color:var(--purple); border-color:var(--purple); }
.footer { margin-top:40px; padding-top:16px; border-top:1px solid var(--border);
          font-family:var(--mono); font-size:10px; color:var(--text3);
          display:flex; justify-content:center; flex-wrap:wrap; gap:8px; }
.footer a { color: var(--text2); text-decoration: none; }
.footer a:hover { color: var(--purple); text-decoration: underline; }

.ping-pulse {
  display: inline-block;
  width: 8px;
  height: 8px;
  background-color: var(--accent);
  border-radius: 50%;
  margin-right: 6px;
  animation: pulse 1.2s infinite ease-in-out;
}
@keyframes pulse {
  0% { transform: scale(0.8); opacity: 0.5; }
  50% { transform: scale(1.2); opacity: 1; }
  100% { transform: scale(0.8); opacity: 0.5; }
}

@media (max-width: 680px) {
  .mss-hero { grid-template-columns: 1fr; }
  .mss-gauges { flex-direction: row; justify-content: center; }
  .mm-row { grid-template-columns: 140px 1fr; }
  .mm-note { display: none; }
  .client-ip { font-size: 18px; }
  .logo-img { height: calc(var(--logo-height, 68px) * 0.76); }
}
</style>"##;
