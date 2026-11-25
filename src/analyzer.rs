// ============================================================
// analyzer.rs — Medição passiva TCP e geração de findings (diagnósticos)
//
// Este módulo é responsável por duas funções principais:
//
// 1. MEDIÇÃO PASSIVA (measure_passive):
//    Extrai métricas TCP diretamente do kernel Linux usando getsockopt(TCP_INFO)
//    no file descriptor do socket da conexão ativa. Não injeta tráfego de teste —
//    analisa apenas o que a conexão do cliente já negociou naturalmente.
//
//    Métricas coletadas:
//    - TCP MSS (Maximum Segment Size) efetivo — métrica principal
//    - Opções TCP negociadas (Timestamps, SACK, Window Scaling, ECN)
//    - RTT (Round-Trip Time) e variância (jitter)
//    - Window Scaling e RWIN máximo teórico
//    - BDP (Bandwidth-Delay Product) — throughput máximo teórico
//    - Path MTU estimado e via PMTUD
//    - Retransmissões acumuladas
//    - Tipo de endereço IPv6 (se aplicável)
//
// 2. GERAÇÃO DE FINDINGS (generate_findings):
//    Analisa as métricas coletadas e gera diagnósticos bilíngues (PT/EN)
//    com recomendações de correção para Linux, Windows e macOS.
//
//    Findings gerados (7 categorias):
//    ① TCP MSS — qualidade do MSS e cenário inferido (PPPoE, VPN, etc.)
//    ② Window Scaling — se está habilitado e se o fator é suficiente
//    ③ SACK — se a retransmissão seletiva está ativa
//    ④ Timestamps — se RFC 1323 está ativo (benefícios vs. custo de 12 bytes)
//    ⑤ ECN — se a notificação explícita de congestionamento está ativa
//    ⑥ RTT/Retransmissões — qualidade do link de rede
//    ⑦ IPv6 — tipo de endereço (nativo vs. túneis como Teredo/6to4)
//
// SISTEMA DE SCORING:
//    Cada finding pode aplicar uma penalidade ao score (0-100):
//    - MSS degradado: -5 a -30 pontos dependendo da faixa
//    - Window Scaling OFF: -40 pontos (severo — limita a 64 KB)
//    - Window Scaling baixo: -15 pontos
//    - SACK OFF: -20 pontos
//    - Retransmissões: -3 por retransmissão (max -15)
//    - IPv6 via túnel: -10 pontos
//    Score final = max(0, min(100, 100 - total_penalidades))
//
// MACRO finding!:
//    Macro auxiliar para criar structs Finding de forma legível,
//    com todos os campos bilíngues e multi-plataforma.
// ============================================================

use crate::tcp_info::*;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::io::RawFd;

/// Calcula o MTU estimado do caminho `(mtu_path, inferred_mtu)` evitando que o
/// `IP_MTU`/`IPV6_MTU` da rota local (ex: 1500) mascare reduções causadas por
/// *MSS Clamping* onde não há ICMP Fragmentation Needed.
pub fn compute_mtu_path(
    path_mtu_pmtud: Option<u32>,
    tcp_mss: u32,
    overhead: u32,
    opt_timestamps: bool,
) -> (u32, u32) {
    let inferred_mtu = if tcp_mss > 0 {
        tcp_mss + overhead + if opt_timestamps { 12 } else { 0 }
    } else {
        1500
    };
    let mtu_path = path_mtu_pmtud
        .map(|pmtu| pmtu.min(inferred_mtu))
        .unwrap_or(inferred_mtu);
    (mtu_path, inferred_mtu)
}

/// Coleta métricas TCP passivas do kernel Linux para uma conexão ativa.
///
/// Parâmetros:
///   - fd: file descriptor do socket TCP (obtido via .as_raw_fd())
///   - peer: endereço do cliente (IP + porta)
///   - protocol: string do protocolo (sempre "HTTP/1.1" neste projeto)
///   - server_host: IP local do servidor (usado nos comandos de diagnóstico)
///
/// Retorno: PassiveMeasurement com todos os dados preenchidos.
///
/// NOTA SOBRE A MÉTRICA MESTRA DE MSS:
///   O campo `tcp_mss` usa diretamente `tcpi_snd_mss`, que reflete o MSS efetivo
///   real de envio negociado no handshake (já considerando MSS Clamping, opções
///   TCP ativas e eventuais reduções por PMTUD). O `tcpi_rcv_mss` é mantido apenas
///   como campo informativo bruto.
pub fn measure_passive(
    fd: RawFd,
    peer: SocketAddr,
    protocol: &str,
    server_host: String,
    tls_version: String,
    tls_cipher: String,
) -> PassiveMeasurement {
    // Lê as métricas TCP do kernel via getsockopt(TCP_INFO)
    let info = read_tcp_info(fd);
    let raw_ip = peer.ip();

    // Verifica se o socket é genuinamente IPv6 (não IPv4-mapped como ::ffff:x.x.x.x).
    // Isso é crucial para determinar o overhead correto dos cabeçalhos (40 vs 60 bytes).
    let is_socket_ipv6 = matches!(raw_ip,
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none() && v6.to_ipv4().is_none()
    );

    // Normaliza o IP para exibição: extrai IPv4 de endereços mapeados (::ffff:x.x.x.x → x.x.x.x)
    // e determina se a conexão é realmente IPv6 para classificação correta do MSS.
    let (display_ip, is_ipv6) = match raw_ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
            Some(v4) => (v4.to_string(), false),
            None => (v6.to_string(), true),
        },
        IpAddr::V4(v4) => (v4.to_string(), false),
    };

    // Overhead dos cabeçalhos IP+TCP:
    // IPv4: IP(20) + TCP(20) = 40 bytes
    // IPv6: IP(40) + TCP(20) = 60 bytes
    let overhead: u32 = if is_socket_ipv6 { 60 } else { 40 };

    let raw_snd_mss = info.map(|i| i.tcpi_snd_mss).unwrap_or(0);
    let raw_rcv_mss = info.map(|i| i.tcpi_rcv_mss).unwrap_or(0);
    let raw_adv_mss = info.map(|i| i.tcpi_advmss).unwrap_or(0);

    // ── PATH MTU via PMTUD ────────────────────────────────────────────────────
    // Tenta ler o Path MTU descoberto pelo kernel via PMTUD.
    // Para IPv6, tenta primeiro IPV6_MTU e faz fallback para IP_MTU.
    let path_mtu_pmtud = if is_socket_ipv6 {
        read_path_mtu_v6(fd)
            .filter(|&m| m > 0)
            .or_else(|| read_path_mtu_v4(fd).filter(|&m| m > 0))
    } else {
        read_path_mtu_v4(fd).filter(|&m| m > 0)
    };

    // ── EXTRAÇÃO DE OPÇÕES TCP NEGOCIADAS ─────────────────────────────────────
    // tcpi_options é uma bitmask de 8 bits. Cada bit indica se uma opção foi
    // negociada com sucesso no 3-way handshake (ambos os lados devem concordar).
    let opts = info.map(|i| i.tcpi_options).unwrap_or(0);
    let opt_timestamps = (opts & 0x01) != 0; // Bit 0: TCP Timestamps (RFC 1323)
    let opt_sack = (opts & 0x02) != 0; // Bit 1: SACK (RFC 2018)
    let opt_wscale = (opts & 0x04) != 0; // Bit 2: Window Scaling (RFC 1323)
    let opt_ecn = (opts & 0x08) != 0; // Bit 3: ECN (RFC 3168)

    // ── TCP MSS — MÉTRICA MESTRA ─────────────────────────────────────────────
    // tcpi_snd_mss é o MSS efetivo real com o qual o servidor envia segmentos ao cliente.
    // Ele reflete a negociação de handshake e restrições reais de MTU/PMTUD do caminho.
    let tcp_mss = raw_snd_mss;

    let mut tcp_mss_grade = if is_ipv6 {
        classify_mss_v6(tcp_mss)
    } else {
        classify_mss_v4(tcp_mss)
    };

    // ── ESTIMATIVA DE MTU DO CAMINHO ──────────────────────────────────────────
    // Calcula o MTU inferido a partir do snd_mss real e aplica o mínimo com o
    // IP_MTU/IPV6_MTU para que o dst_mtu da rota (ex: 1500) não mascare reduções
    // causadas por MSS Clamping (onde não ocorre ICMP Fragmentation Needed).
    let (mtu_path, inferred_mtu) =
        compute_mtu_path(path_mtu_pmtud, tcp_mss, overhead, opt_timestamps);
    if tcp_mss > 0 {
        tcp_mss_grade.mtu_implied = inferred_mtu;
    }

    // MTU da interface do servidor: advmss + overhead (reflete a interface local do host)
    let mtu_server = if raw_adv_mss > 0 {
        raw_adv_mss + overhead
    } else {
        1500
    };

    let mtu_expected = 1500u32; // MTU padrão Ethernet
    let mtu_gap = mtu_path as i32 - mtu_expected as i32; // negativo = redução real no caminho (PPPoE, VPN, etc.)

    // ── WINDOW SCALING ───────────────────────────────────────────────────────
    // O byte tcpi_snd_wscale_rcv_wscale empacota dois nibbles (4 bits cada):
    //   bits 7-4: fator de escala do servidor (snd_wscale)
    //   bits 3-0: fator de escala do cliente (rcv_wscale)
    // RWIN máximo do cliente = 65535 * 2^wscale (com wscale=7 → 8 MB)
    let wbyte = info.map(|i| i.tcpi_snd_wscale_rcv_wscale).unwrap_or(0);
    let server_wscale = (wbyte >> 4) & 0x0F;
    let client_wscale = wbyte & 0x0F;

    let client_rwin_max: u64 = if opt_wscale {
        65535u64 * (1u64 << client_wscale)
    } else {
        65535
    }; // sem wscale, janela máxima é 64 KB (campo de 16 bits)

    let rtt_us = info.map(|i| i.tcpi_rtt).unwrap_or(0);
    let rttvar_us = info.map(|i| i.tcpi_rttvar).unwrap_or(0);
    let retrans = info.map(|i| i.tcpi_total_retrans).unwrap_or(0);

    // ── BDP (Bandwidth-Delay Product) ─────────────────────────────────────────
    // Calcula o throughput máximo teórico em Mbps baseado na janela TCP e RTT.
    // Fórmula: BDP = (RWIN_max * 8 bits) / RTT_segundos / 1_000_000
    // Exemplo: RWIN=2MB, RTT=10ms → BDP = 1600 Mbps
    // Representa o gargalo teórico imposto pela camada de transporte TCP.
    let bdp_mbps = if rtt_us > 0 {
        (client_rwin_max as f64 * 8.0) / (rtt_us as f64 / 1_000_000.0) / 1_000_000.0
    } else {
        0.0
    };

    let ipv6_type = if is_ipv6 {
        if let IpAddr::V6(v6) = raw_ip {
            Some(classify_ipv6_type(&v6))
        } else {
            None
        }
    } else {
        None
    };

    PassiveMeasurement {
        client_ip: display_ip,
        client_port: peer.port(),
        is_ipv6,
        ip_version: if is_ipv6 { 6 } else { 4 },
        protocol: protocol.to_string(),
        tcp_mss,
        tcp_mss_grade,
        raw_snd_mss,
        raw_rcv_mss,
        raw_adv_mss,
        mtu_path,
        mtu_server,
        mtu_expected,
        mtu_gap,
        path_mtu_pmtud,
        opt_timestamps,
        opt_sack,
        opt_wscale,
        opt_ecn,
        client_wscale,
        server_wscale,
        client_rwin_max,
        rtt_us,
        rtt_ms: rtt_us as f64 / 1000.0,
        rttvar_us,
        rttvar_ms: rttvar_us as f64 / 1000.0,
        bdp_mbps,
        total_retrans: retrans,
        ipv6_type,
        server_host,
        tls_version,
        tls_cipher,
    }
}

/// Macro auxiliar para criar structs Finding de forma legível.
/// Evita a repetição dos 18 campos da struct Finding, organizando-os
/// em uma sintaxe nomeada que mapeia diretamente para os campos.
macro_rules! finding {
    (
        severity: $sev:expr,
        category: $cat:expr,
        title_pt: $tpt:expr,
        title_en: $ten:expr,
        desc_pt:  $dpt:expr,
        desc_en:  $den:expr,
        fix_linux:      $fl:expr,
        fix_linux_en:   $fl_en:expr,
        fix_windows:    $fw:expr,
        fix_windows_en: $fw_en:expr,
        fix_macos:      $fm:expr,
        fix_macos_en:   $fm_en:expr,
        verify_linux:      $vl:expr,
        verify_linux_en:   $vl_en:expr,
        verify_windows:    $vw:expr,
        verify_windows_en: $vw_en:expr,
        verify_macos:      $vm:expr,
        verify_macos_en:   $vm_en:expr,
    ) => {
        Finding {
            severity: $sev,
            category: $cat,
            title: $tpt,
            title_en: $ten,
            description: $dpt,
            description_en: $den,
            fix_linux: $fl,
            fix_linux_en: $fl_en,
            fix_windows: $fw,
            fix_windows_en: $fw_en,
            fix_macos: $fm,
            fix_macos_en: $fm_en,
            verify_linux: $vl,
            verify_linux_en: $vl_en,
            verify_windows: $vw,
            verify_windows_en: $vw_en,
            verify_macos: $vm,
            verify_macos_en: $vm_en,
        }
    };
}

/// Analisa as métricas passivas e gera uma lista de findings (diagnósticos).
///
/// Cada finding contém:
///   - Severidade (Critical/Warning/Info/Ok) — afeta o score e a cor na UI
///   - Categoria (TCP MSS, TCP Window, etc.) — agrupa findings relacionados
///   - Título e descrição bilíngues (PT/EN)
///   - Comandos de correção para Linux, Windows e macOS
///   - Comandos de verificação para confirmar a correção
///
/// Retorna (findings, score) onde score é 0-100 (100 = conexão perfeita).
pub fn generate_findings(p: &PassiveMeasurement) -> (Vec<Finding>, u8) {
    let mut findings = Vec::new();
    let mut penalty: i32 = 0;

    // ── 1. TCP MSS ────────────────────────────────────────────────────────────
    let g = &p.tcp_mss_grade;
    let ref_mss: u32 = if p.is_ipv6 {
        if p.opt_timestamps {
            1428
        } else {
            1440
        }
    } else {
        if p.opt_timestamps {
            1448
        } else {
            1460
        }
    };
    let reduction = ref_mss.saturating_sub(p.tcp_mss);
    let cause_pt = if reduction > 0 {
        mtu_cause_pt(reduction)
    } else {
        ""
    };
    let cause_en = if reduction > 0 {
        mtu_cause_en(reduction)
    } else {
        ""
    };

    let sev = match g.label {
        "Jumbo Frames" => Severity::Ok,
        "Excelente" | "Muito Bom" => Severity::Ok,
        "Bom" => Severity::Info,
        "Razoavel" => {
            penalty += 5;
            Severity::Info
        }
        "Ruim" => {
            penalty += 15;
            Severity::Warning
        }
        "Indeterminado" => Severity::Info,
        _ => {
            penalty += 30;
            Severity::Critical
        }
    };

    let grade_en = mss_label_en(g.label);

    let host = &p.server_host;
    // ss(8) exige colchetes em endereços IPv6: ss -tin dst [2001:db8::1]
    let host_ss = if p.is_ipv6 {
        format!("[{}]", host)
    } else {
        host.clone()
    };

    let mss_desc_pt = format!(
        "{}\n\nTCP MSS (tcpi_snd_mss): {} bytes  \u{2190} MSS real usado nos segmentos\n\
          tcpi_rcv_mss:           {} bytes  \u{2190} estimativa de recepcao do kernel\n\
          tcpi_advmss:            {} bytes  \u{2190} MSS anunciado pelo servidor (MTU local: {} bytes)\n\
          MTU estimado do caminho: {} bytes\n\
          Reducao vs. Ethernet puro: {} bytes{}",
        g.description,
        p.raw_snd_mss,
        p.raw_rcv_mss,
        p.raw_adv_mss,
        p.mtu_server,
        p.mtu_path,
        reduction,
        if !cause_pt.is_empty() {
            format!("\nCausa provavel: {}", cause_pt)
        } else {
            String::new()
        }
    );

    let mss_desc_en = format!(
        "{}\n\nTCP MSS (tcpi_snd_mss): {} bytes  \u{2190} actual MSS used in segments\n\
          tcpi_rcv_mss:           {} bytes  \u{2190} kernel receiver estimate\n\
          tcpi_advmss:            {} bytes  \u{2190} server announced MSS (local MTU: {} bytes)\n\
          Estimated path MTU: {} bytes\n\
          Reduction vs. pure Ethernet: {} bytes{}",
        g.description,
        p.raw_snd_mss,
        p.raw_rcv_mss,
        p.raw_adv_mss,
        p.mtu_server,
        p.mtu_path,
        reduction,
        if !cause_en.is_empty() {
            format!("\nLikely cause: {}", cause_en)
        } else {
            String::new()
        }
    );

    let fix_linux_mss = if reduction > 0 {
        Some(format!(
            "# Descobrir qual interface e usada para o destino:\n\
         ip route get {host}\n\n\
         # Verificar o MSS atual na conexao ativa:\n\
         ss -tin dst {host_ss} | grep mss\n\n\
         # Capturar SYN e verificar o MSS negociado:\n\
         sudo tcpdump -i any -nn 'tcp[13] & 2 != 0' -v 2>/dev/null | grep mss\n\n\
         # Verificar o MTU da interface:\nip link show\n\n\
         # Verificar tuneis/VPNs ativos:\n\
         ip tunnel show\nip link show type wireguard\nip link show type tun\n\n\
         # Ajustar o MTU da interface (ex: eth0):\nip link set dev eth0 mtu 1500\n\n\
         # Para WireGuard:\nip link set dev wg0 mtu {wg_mtu}",
            host = host,
            host_ss = host_ss,
            wg_mtu = if p.is_ipv6 { 1400 } else { 1420 }
        ))
    } else {
        None
    };

    let fix_linux_mss_en = if reduction > 0 {
        Some(format!(
            "# Find which interface is used for the destination:\n\
         ip route get {host}\n\n\
         # Verify actual MSS on active connection:\n\
         ss -tin dst {host_ss} | grep mss\n\n\
         # Capture SYN and check negotiated MSS:\n\
         sudo tcpdump -i any -nn 'tcp[13] & 2 != 0' -v 2>/dev/null | grep mss\n\n\
         # Check interface MTU:\nip link show\n\n\
         # Check active tunnels/VPNs:\n\
         ip tunnel show\nip link show type wireguard\nip link show type tun\n\n\
         # Set interface MTU (e.g. eth0):\nip link set dev eth0 mtu 1500\n\n\
         # For WireGuard:\nip link set dev wg0 mtu {wg_mtu}",
            host = host,
            host_ss = host_ss,
            wg_mtu = if p.is_ipv6 { 1400 } else { 1420 }
        ))
    } else {
        None
    };

    let fix_win_mss = if reduction > 0 {
        Some(if p.is_ipv6 {
            format!(
                "# Verificar o MTU em todas as interfaces (IPv6):\n\
             netsh interface ipv6 show subinterface\n\n\
             # Ajustar o MTU (substitua \"Ethernet\" pelo nome obtido acima):\n\
             netsh interface ipv6 set subinterface \"Ethernet\" mtu=1500 store=persistent\n\n\
             # Testar fragmentacao (payload maximo de 1452 para MTU 1500 em IPv6):\n\
             ping -6 -l 1452 {host}",
                host = host
            )
        } else {
            format!(
                "# Verificar o MTU em todas as interfaces (IPv4):\n\
             netsh interface ipv4 show subinterface\n\n\
             # Ajustar o MTU (substitua \"Ethernet\" pelo nome obtido acima):\n\
             netsh interface ipv4 set subinterface \"Ethernet\" mtu=1500 store=persistent\n\n\
             # Testar fragmentacao (payload maximo de 1472 para MTU 1500 em IPv4):\n\
             ping -f -l 1472 {host}",
                host = host
            )
        })
    } else {
        None
    };

    let fix_win_mss_en = if reduction > 0 {
        Some(if p.is_ipv6 {
            format!(
                "# Check MTU on all interfaces (IPv6):\n\
             netsh interface ipv6 show subinterface\n\n\
             # Set MTU (replace \"Ethernet\" with the name found above):\n\
             netsh interface ipv6 set subinterface \"Ethernet\" mtu=1500 store=persistent\n\n\
             # Test fragmentation (maximum payload of 1452 for 1500 MTU over IPv6):\n\
             ping -6 -l 1452 {host}",
                host = host
            )
        } else {
            format!(
                "# Check MTU on all interfaces (IPv4):\n\
             netsh interface ipv4 show subinterface\n\n\
             # Set MTU (replace \"Ethernet\" with the name found above):\n\
             netsh interface ipv4 set subinterface \"Ethernet\" mtu=1500 store=persistent\n\n\
             # Test fragmentation (maximum payload of 1472 for 1500 MTU over IPv4):\n\
             ping -f -l 1472 {host}",
                host = host
            )
        })
    } else {
        None
    };

    let fix_mac_mss = if reduction > 0 {
        Some(if p.is_ipv6 {
            format!(
                "# Verificar o MTU:\nifconfig | grep mtu\nnetworksetup -getMTU en0\n\n\
             # Ajustar o MTU:\nsudo networksetup -setMTU en0 1500\n\n\
             # Testar fragmentacao no IPv6 (payload maximo de 1452):\n\
             ping6 -s 1452 {host}",
                host = host
            )
        } else {
            format!(
                "# Verificar o MTU:\nifconfig | grep mtu\nnetworksetup -getMTU en0\n\n\
             # Ajustar o MTU:\nsudo networksetup -setMTU en0 1500\n\n\
             # Testar fragmentacao (payload maximo de 1472, deve passar):\n\
             ping -D -s 1472 {host}\n\
             # Testar fragmentacao (payload de 1473, deve falhar/fragmentar):\n\
             ping -D -s 1473 {host}",
                host = host
            )
        })
    } else {
        None
    };

    let fix_mac_mss_en = if reduction > 0 {
        Some(if p.is_ipv6 {
            format!(
                "# Check MTU:\nifconfig | grep mtu\nnetworksetup -getMTU en0\n\n\
             # Set MTU:\nsudo networksetup -setMTU en0 1500\n\n\
             # Test fragmentation over IPv6 (maximum payload of 1452):\n\
             ping6 -s 1452 {host}",
                host = host
            )
        } else {
            format!(
                "# Check MTU:\nifconfig | grep mtu\nnetworksetup -getMTU en0\n\n\
             # Set MTU:\nsudo networksetup -setMTU en0 1500\n\n\
             # Test fragmentation (maximum payload of 1472, should pass):\n\
             ping -D -s 1472 {host}\n\
             # Test fragmentation (payload of 1473, should fail/fragment):\n\
             ping -D -s 1473 {host}",
                host = host
            )
        })
    } else {
        None
    };

    findings.push(finding! {
        severity: sev,
        category: "TCP MSS",
        title_pt: format!("{} — TCP MSS {} bytes ({}% de qualidade)", g.label, p.tcp_mss, g.percent),
        title_en: format!("{} — TCP MSS {} bytes ({}% quality)", grade_en, p.tcp_mss, g.percent),
        desc_pt:  mss_desc_pt,
        desc_en:  mss_desc_en,
        fix_linux:      fix_linux_mss,
        fix_linux_en:   fix_linux_mss_en,
        fix_windows:    fix_win_mss,
        fix_windows_en: fix_win_mss_en,
        fix_macos:      fix_mac_mss,
        fix_macos_en:   fix_mac_mss_en,
        verify_linux: Some(format!(
            "# Confirmar se o ss mostra o mesmo TCP MSS:\n\
             ss -tin dst {host_ss} | grep mss\n\
             # 'mss:XXXX' deve corresponder ao valor exibido acima",
            host_ss = host_ss
        )),
        verify_linux_en: Some(format!(
            "# Confirm ss shows same TCP MSS:\n\
             ss -tin dst {host_ss} | grep mss\n\
             # 'mss:XXXX' must match the value shown above",
            host_ss = host_ss
        )),
        verify_windows: Some(format!(
            "# Windows:\n\
             netsh interface tcp show global\n\
             Get-NetTCPConnection -RemoteAddress {host} | Select-Object LocalAddress, RemoteAddress, State, AppliedSetting",
            host = host
        )),
        verify_windows_en: Some(format!(
            "# Windows:\n\
             netsh interface tcp show global\n\
             Get-NetTCPConnection -RemoteAddress {host} | Select-Object LocalAddress, RemoteAddress, State, AppliedSetting",
            host = host
        )),
        verify_macos: Some("# macOS:\n\
             sysctl net.inet.tcp.mssdflt\n\
             sysctl net.inet.tcp.v6mssdflt".to_string().to_string()),
        verify_macos_en: Some("# macOS:\n\
             sysctl net.inet.tcp.mssdflt\n\
             sysctl net.inet.tcp.v6mssdflt".to_string().to_string()),
    });

    // ── 2. Window Scaling ─────────────────────────────────────────────────────
    if !p.opt_wscale {
        penalty += 40;
        findings.push(finding! {
            severity: Severity::Critical,
            category: "TCP Window",
            title_pt: "Window Scaling DESABILITADO — RWIN limitado a 64 KB".to_string(),
            title_en: "Window Scaling DISABLED — RWIN limited to 64 KB".to_string(),
            desc_pt: format!(
                "RWIN maximo sem scaling = 65535 bytes (64 KB).\n\
                 Limite de throughput pelo RWIN:\n\
                 - A 10ms:  {:.0} Mbps\n- A 50ms:  {:.0} Mbps\n\
                 - A 100ms: {:.0} Mbps\n- A 200ms: {:.0} Mbps",
                (65535.0*8.0)/0.010/1e6, (65535.0*8.0)/0.050/1e6,
                (65535.0*8.0)/0.100/1e6, (65535.0*8.0)/0.200/1e6,
            ),
            desc_en: format!(
                "Maximum RWIN without scaling = 65535 bytes (64 KB).\n\
                 Throughput limit by RWIN:\n\
                 - At 10ms:  {:.0} Mbps\n- At 50ms:  {:.0} Mbps\n\
                 - At 100ms: {:.0} Mbps\n- At 200ms: {:.0} Mbps",
                (65535.0*8.0)/0.010/1e6, (65535.0*8.0)/0.050/1e6,
                (65535.0*8.0)/0.100/1e6, (65535.0*8.0)/0.200/1e6,
            ),
            fix_linux:      Some("sysctl -w net.ipv4.tcp_window_scaling=1\nsysctl -w net.core.rmem_max=134217728\nsysctl -w net.ipv4.tcp_rmem='4096 131072 134217728'".to_string()),
            fix_linux_en:   Some("sysctl -w net.ipv4.tcp_window_scaling=1\nsysctl -w net.core.rmem_max=134217728\nsysctl -w net.ipv4.tcp_rmem='4096 131072 134217728'".to_string()),
            fix_windows:    Some("netsh interface tcp set global autotuning=normal".to_string()),
            fix_windows_en: Some("netsh interface tcp set global autotuning=normal".to_string()),
            fix_macos:      Some("sudo sysctl -w net.inet.tcp.rfc1323=1\nsudo sysctl -w net.inet.tcp.recvspace=1048576".to_string()),
            fix_macos_en:   Some("sudo sysctl -w net.inet.tcp.rfc1323=1\nsudo sysctl -w net.inet.tcp.recvspace=1048576".to_string()),
            verify_linux: Some("# Linux:\n\
                 sysctl net.ipv4.tcp_window_scaling\n\
                 # Capturar SYN:\n\
                 sudo tcpdump -i any -nn 'tcp[13] & 2 != 0' -v 2>/dev/null | grep wscale".to_string()),
            verify_linux_en: Some("# Linux:\n\
                 sysctl net.ipv4.tcp_window_scaling\n\
                 # Capture SYN:\n\
                 sudo tcpdump -i any -nn 'tcp[13] & 2 != 0' -v 2>/dev/null | grep wscale".to_string()),
            verify_windows: Some("# Windows:\nnetsh interface tcp show global".to_string()),
            verify_windows_en: Some("# Windows:\nnetsh interface tcp show global".to_string()),
            verify_macos: Some("# macOS:\n\
                 sysctl net.inet.tcp.rfc1323\n\n\
                 # Capturar SYN:\n\
                 sudo tcpdump -i en0 -nn 'tcp[13] & 2 != 0' -v 2>/dev/null | grep wscale".to_string()),
            verify_macos_en: Some("# macOS:\n\
                 sysctl net.inet.tcp.rfc1323\n\n\
                 # Capture SYN:\n\
                 sudo tcpdump -i en0 -nn 'tcp[13] & 2 != 0' -v 2>/dev/null | grep wscale".to_string()),
        });
    } else {
        let rwin_kb = p.client_rwin_max / 1024;
        let low = p.client_wscale < 4;
        if low {
            penalty += 15;
        }
        findings.push(finding! {
            severity: if low { Severity::Warning } else { Severity::Ok },
            category: "TCP Window",
            title_pt: format!("Window Scaling 2^{} = {}x | RWIN max {} KB{}",
                p.client_wscale, 1u32 << p.client_wscale, rwin_kb,
                if low { " — fator baixo" } else { "" }),
            title_en: format!("Window Scaling 2^{} = {}x | Max RWIN {} KB{}",
                p.client_wscale, 1u32 << p.client_wscale, rwin_kb,
                if low { " — low factor" } else { "" }),
            desc_pt: format!(
                "RWIN maximo: {} bytes ({} KB).\nLimite de throughput:\n\
                 - A 10ms:  {:.0} Mbps\n- A 50ms:  {:.0} Mbps\n\
                 - A 100ms: {:.0} Mbps\n- A 200ms: {:.0} Mbps{}",
                p.client_rwin_max, rwin_kb,
                (p.client_rwin_max as f64*8.0)/0.010/1e6,
                (p.client_rwin_max as f64*8.0)/0.050/1e6,
                (p.client_rwin_max as f64*8.0)/0.100/1e6,
                (p.client_rwin_max as f64*8.0)/0.200/1e6,
                if low { "\n\nLow scale factor. For Gigabit at 10ms RTT: RWIN >= 1.25 MB (wscale >= 5)." } else { "" }
            ),
            desc_en: format!(
                "Maximum RWIN: {} bytes ({} KB).\nThroughput limit:\n\
                 - At 10ms:  {:.0} Mbps\n- At 50ms:  {:.0} Mbps\n\
                 - At 100ms: {:.0} Mbps\n- At 200ms: {:.0} Mbps{}",
                p.client_rwin_max, rwin_kb,
                (p.client_rwin_max as f64*8.0)/0.010/1e6,
                (p.client_rwin_max as f64*8.0)/0.050/1e6,
                (p.client_rwin_max as f64*8.0)/0.100/1e6,
                (p.client_rwin_max as f64*8.0)/0.200/1e6,
                if low { "\n\nLow scale factor. For Gigabit at 10ms RTT: RWIN >= 1.25 MB (wscale >= 5)." } else { "" }
            ),
            fix_linux:      if low { Some("sysctl -w net.core.rmem_max=134217728\nsysctl -w net.ipv4.tcp_rmem='4096 131072 134217728'".to_string()) } else { None },
            fix_linux_en:   if low { Some("sysctl -w net.core.rmem_max=134217728\nsysctl -w net.ipv4.tcp_rmem='4096 131072 134217728'".to_string()) } else { None },
            fix_windows:    if low { Some("netsh interface tcp set global autotuning=normal".to_string()) } else { None },
            fix_windows_en: if low { Some("netsh interface tcp set global autotuning=normal".to_string()) } else { None },
            fix_macos:      if low { Some("sudo sysctl -w net.inet.tcp.recvspace=1048576\nsudo sysctl -w net.inet.tcp.maxsockbuf=8388608".to_string()) } else { None },
            fix_macos_en:   if low { Some("sudo sysctl -w net.inet.tcp.recvspace=1048576\nsudo sysctl -w net.inet.tcp.maxsockbuf=8388608".to_string()) } else { None },
            verify_linux: Some(format!(
                "# Linux:\n\
                 sysctl net.ipv4.tcp_rmem\n\
                 ss -tin dst {host_ss} | grep -E 'wscale|rcvq'",
                host_ss = host_ss
            )),
            verify_linux_en: Some(format!(
                "# Linux:\n\
                 sysctl net.ipv4.tcp_rmem\n\
                 ss -tin dst {host_ss} | grep -E 'wscale|rcvq'",
                host_ss = host_ss
            )),
            verify_windows: Some("# Windows:\nnetsh interface tcp show global".to_string()),
            verify_windows_en: Some("# Windows:\nnetsh interface tcp show global".to_string()),
            verify_macos: Some("# macOS:\n\
                 sysctl net.inet.tcp.recvspace\n\
                 sysctl net.inet.tcp.maxsockbuf".to_string()),
            verify_macos_en: Some("# macOS:\n\
                 sysctl net.inet.tcp.recvspace\n\
                 sysctl net.inet.tcp.maxsockbuf".to_string()),
        });
    }

    // ── 3. SACK ───────────────────────────────────────────────────────────────
    if !p.opt_sack {
        penalty += 20;
        findings.push(finding! {
            severity: Severity::Warning,
            category: "TCP SACK",
            title_pt: "SACK desabilitado — recuperacao de perdas ineficiente".to_string(),
            title_en: "SACK disabled — inefficient loss recovery".to_string(),
            desc_pt: "Sem SACK (RFC 2018), em caso de perda o TCP retransmite tudo a partir do segmento perdido.\nCom SACK, apenas os segmentos perdidos sao retransmitidos.\nImpacto significativo em links com perda > 0.1%.".to_string(),
            desc_en: "Without SACK (RFC 2018), TCP retransmits everything from the lost segment.\nWith SACK, only lost segments are retransmitted.\nSignificant impact on links with loss > 0.1%.".to_string(),
            fix_linux:      Some("sysctl -w net.ipv4.tcp_sack=1\necho 'net.ipv4.tcp_sack=1' >> /etc/sysctl.conf".to_string()),
            fix_linux_en:   Some("sysctl -w net.ipv4.tcp_sack=1\necho 'net.ipv4.tcp_sack=1' >> /etc/sysctl.conf".to_string()),
            fix_windows:    Some("netsh interface tcp set global rss=enabled".to_string()), // just a placeholder/sensible command
            fix_windows_en: Some("netsh interface tcp set global rss=enabled".to_string()),
            fix_macos:      Some("sudo sysctl -w net.inet.tcp.sack=1".to_string()),
            fix_macos_en:   Some("sudo sysctl -w net.inet.tcp.sack=1".to_string()),
            verify_linux: Some("# Linux:\n\
                 sysctl net.ipv4.tcp_sack\n\n\
                 # Capturar SYN:\n\
                 sudo tcpdump -i any -nn 'tcp[13] & 2 != 0' -v 2>/dev/null | grep -i sack".to_string()),
            verify_linux_en: Some("# Linux:\n\
                 sysctl net.ipv4.tcp_sack\n\n\
                 # Capture SYN:\n\
                 sudo tcpdump -i any -nn 'tcp[13] & 2 != 0' -v 2>/dev/null | grep -i sack".to_string()),
            verify_windows: Some("# Windows:\n\
                 netsh interface tcp show global\n\n\
                 # Capturar SYN (instalar Wireshark/tshark ou pktmon):\n\
                 pktmon filter add -p 6\n\
                 pktmon start --etw".to_string()),
            verify_windows_en: Some("# Windows:\n\
                 netsh interface tcp show global\n\n\
                 # Capture SYN (requires Wireshark/tshark or pktmon):\n\
                 pktmon filter add -p 6\n\
                 pktmon start --etw".to_string()),
            verify_macos: Some("# macOS:\n\
                 sysctl net.inet.tcp.sack\n\n\
                 # Capturar SYN:\n\
                 sudo tcpdump -i en0 -nn 'tcp[13] & 2 != 0' -v 2>/dev/null | grep -i sack".to_string()),
            verify_macos_en: Some("# macOS:\n\
                 sysctl net.inet.tcp.sack\n\n\
                 # Capture SYN:\n\
                 sudo tcpdump -i en0 -nn 'tcp[13] & 2 != 0' -v 2>/dev/null | grep -i sack".to_string()),
        });
    } else {
        findings.push(finding! {
            severity: Severity::Ok,
            category: "TCP SACK",
            title_pt: "SACK habilitado (RFC 2018)".to_string(),
            title_en: "SACK enabled (RFC 2018)".to_string(),
            desc_pt: "Retransmissao seletiva ativa. Apenas segmentos perdidos sao reenviados.".to_string(),
            desc_en: "Selective retransmission active. Only lost segments are resent.".to_string(),
            fix_linux: None, fix_linux_en: None, fix_windows: None, fix_windows_en: None, fix_macos: None, fix_macos_en: None,
            verify_linux: Some("sysctl net.ipv4.tcp_sack".to_string()),
            verify_linux_en: Some("sysctl net.ipv4.tcp_sack".to_string()),
            verify_windows: Some("netsh interface tcp show global".to_string()),
            verify_windows_en: Some("netsh interface tcp show global".to_string()),
            verify_macos: Some("sysctl net.inet.tcp.sack".to_string()),
            verify_macos_en: Some("sysctl net.inet.tcp.sack".to_string()),
        });
    }

    // ── 4. Timestamps ────────────────────────────────────────────────────────
    findings.push(finding! {
        severity: Severity::Info,
        category: "TCP Timestamps",
        title_pt: if p.opt_timestamps {
            format!("Timestamps RFC 1323 ativos — reduz TCP MSS em 12 bytes (snd_mss={}, advmss={})",
                p.raw_snd_mss, p.raw_adv_mss)
        } else {
            "Timestamps RFC 1323 desabilitados".to_string()
        },
        title_en: if p.opt_timestamps {
            format!("Timestamps RFC 1323 active — reduces TCP MSS by 12 bytes (snd_mss={}, advmss={})",
                p.raw_snd_mss, p.raw_adv_mss)
        } else {
            "Timestamps RFC 1323 disabled".to_string()
        },
        desc_pt: if p.opt_timestamps {
            format!(
                "Timestamps ativos explicam a diferenca entre os campos:\n\
                 tcpi_snd_mss = {} bytes  (MSS efetivo — com desconto de 12 bytes)\n\
                 tcpi_advmss  = {} bytes  (MSS base — sem desconto de timestamps)\n\n\
                 Beneficios: medicao precisa de RTT (RTTM) e protecao PAWS.\n\
                 Custo: 12 bytes por segmento ({:.1}% do payload).\n\
                 Recomendacao: manter ativo — o custo e negligenciavel.",
                p.raw_snd_mss, p.raw_adv_mss, 12.0 / p.raw_snd_mss as f64 * 100.0
            )
        } else {
            format!(
                "Timestamps desabilitados.\n\
                 tcpi_snd_mss = {} bytes  (sem desconto de timestamps)\n\
                 tcpi_advmss  = {} bytes  (deve ser igual ao snd_mss sem timestamps)\n\n\
                 Sem timestamps, RTT e estimado com menos precisao.",
                p.raw_snd_mss, p.raw_adv_mss
            )
        },
        desc_en: if p.opt_timestamps {
            format!(
                "Active timestamps explain the difference between fields:\n\
                 tcpi_snd_mss = {} bytes  (effective MSS — 12 bytes deducted)\n\
                 tcpi_advmss  = {} bytes  (base MSS — no timestamp deduction)\n\n\
                 Benefits: precise RTT measurement (RTTM) and PAWS protection.\n\
                 Cost: 12 bytes per segment ({:.1}% of payload).\n\
                 Recomendation: keep active — the cost is negligible.",
                p.raw_snd_mss, p.raw_adv_mss, 12.0 / p.raw_snd_mss as f64 * 100.0
            )
        } else {
            format!(
                "Timestamps disabled.\n\
                 tcpi_snd_mss = {} bytes  (no timestamp deduction)\n\
                 tcpi_advmss  = {} bytes  (should equal snd_mss without timestamps)\n\n\
                 Without timestamps, RTT is estimated with less precision.",
                p.raw_snd_mss, p.raw_adv_mss
            )
        },
        fix_linux: None, fix_linux_en: None, fix_windows: None, fix_windows_en: None, fix_macos: None, fix_macos_en: None,
        verify_linux: Some(format!(
            "# Linux:\n\
             sysctl net.ipv4.tcp_timestamps\n\
             # 0=desligado, 1=ligado, 2=ligado sem echo\n\n\
             # Confirmar diferenca entre snd_mss e advmss:\n\
             ss -tin dst {host_ss}",
            host_ss = host_ss
        )),
        verify_linux_en: Some(format!(
            "# Linux:\n\
             sysctl net.ipv4.tcp_timestamps\n\
             # 0=off, 1=on, 2=on without echo\n\n\
             # Confirm snd_mss vs advmss difference:\n\
             ss -tin dst {host_ss}",
            host_ss = host_ss
        )),
        verify_windows: Some("# Windows:\nnetsh interface tcp show global".to_string()),
        verify_windows_en: Some("# Windows:\nnetsh interface tcp show global".to_string()),
        verify_macos: Some(format!(
            "# Capturar o handshake TCP com verbosidade maxima:\n\
             sudo tcpdump -i any -nn -vvv 'host {host} and tcp[tcpflags] & tcp-syn != 0'\n\n\
             # Observe na lista de 'options [...]' do pacote se existe o campo 'TS val <numero> ecr <numero>' para confirmar se esta ativo.",
            host = host
        )),
        verify_macos_en: Some(format!(
            "# Capture the TCP handshake with maximum verbosity:\n\
             sudo tcpdump -i any -nn -vvv 'host {host} and tcp[tcpflags] & tcp-syn != 0'\n\n\
             # Look at the 'options [...]' list in the packet to see if 'TS val <number> ecr <number>' is present to confirm if it is active.",
            host = host
        )),
    });

    // ── 5. ECN ────────────────────────────────────────────────────────────────
    findings.push(finding! {
        severity: if p.opt_ecn { Severity::Ok } else { Severity::Info },
        category: "ECN",
        title_pt: if p.opt_ecn { "ECN habilitado (RFC 3168)".to_string() }
                  else { "ECN desabilitado".to_string() },
        title_en: if p.opt_ecn { "ECN enabled (RFC 3168)".to_string() }
                  else { "ECN disabled".to_string() },
        desc_pt: if p.opt_ecn {
            "Congestionamento sinalizado sem descartar pacotes. Benefico com AQM (CAKE, FQ-CoDel).".to_string()
        } else {
            "Opcional. Util em redes com QoS/AQM modernos.".to_string()
        },
        desc_en: if p.opt_ecn {
            "Congestion signaled without dropping packets. Beneficial with AQM (CAKE, FQ-CoDel).".to_string()
        } else {
            "Optional. Useful in networks with modern QoS/AQM.".to_string()
        },
        fix_linux:      if !p.opt_ecn { Some("sysctl -w net.ipv4.tcp_ecn=1".to_string()) } else { None },
        fix_linux_en:   if !p.opt_ecn { Some("sysctl -w net.ipv4.tcp_ecn=1".to_string()) } else { None },
        fix_windows:    if !p.opt_ecn { Some("netsh interface tcp set global ecncapability=enabled".to_string()) } else { None },
        fix_windows_en: if !p.opt_ecn { Some("netsh interface tcp set global ecncapability=enabled".to_string()) } else { None },
        fix_macos:      if !p.opt_ecn { Some("sudo sysctl -w net.inet.tcp.ecn_initiate_out=1".to_string()) } else { None },
        fix_macos_en:   if !p.opt_ecn { Some("sudo sysctl -w net.inet.tcp.ecn_initiate_out=1".to_string()) } else { None },
        verify_linux: Some("sysctl net.ipv4.tcp_ecn".to_string()),
        verify_linux_en: Some("sysctl net.ipv4.tcp_ecn".to_string()),
        verify_windows: Some("netsh interface tcp show global".to_string()),
        verify_windows_en: Some("netsh interface tcp show global".to_string()),
        verify_macos: Some("sysctl net.inet.tcp.ecn_initiate_out".to_string()),
        verify_macos_en: Some("sysctl net.inet.tcp.ecn_initiate_out".to_string()),
    });

    // ── 6. RTT / Retransmissoes ────────────────────────────────────────────────
    if p.total_retrans > 2 {
        penalty += std::cmp::min(p.total_retrans * 3, 15) as i32;
        findings.push(finding! {
            severity: if p.total_retrans > 10 { Severity::Warning } else { Severity::Info },
            category: "Qualidade do Link",
            title_pt: format!("{} retransmissoes nesta sessao", p.total_retrans),
            title_en: format!("{} retransmissions in this session", p.total_retrans),
            desc_pt: "Indica perda de pacotes, congestionamento ou WiFi com interferencia.".to_string(),
            desc_en: "Indicates packet loss, congestion or WiFi interference.".to_string(),
            fix_linux:      Some("ss -s | grep retrans\nnstat -az TcpRetransSegs".to_string()),
            fix_linux_en:   Some("ss -s | grep retrans\nnstat -az TcpRetransSegs".to_string()),
            fix_windows:    Some("netstat -s -p tcp | findstr Retransmit".to_string()),
            fix_windows_en: Some("netstat -s -p tcp | findstr Retransmit".to_string()),
            fix_macos:      Some("netstat -s -p tcp | grep retransmit".to_string()),
            fix_macos_en:   Some("netstat -s -p tcp | grep retransmit".to_string()),
            verify_linux: Some("nstat -az | grep TcpRetrans".to_string()),
            verify_linux_en: Some("nstat -az | grep TcpRetrans".to_string()),
            verify_windows: Some("netstat -s -p tcp | findstr Retransmit".to_string()),
            verify_windows_en: Some("netstat -s -p tcp | findstr Retransmit".to_string()),
            verify_macos: Some("netstat -s -p tcp | grep retransmit".to_string()),
            verify_macos_en: Some("netstat -s -p tcp | grep retransmit".to_string()),
        });
    }

    // ── 7. IPv6 ───────────────────────────────────────────────────────────────
    if p.is_ipv6 {
        if let Some(ref t) = p.ipv6_type {
            if t.contains("Teredo") || t.contains("6to4") {
                penalty += 10;
                findings.push(finding! {
                    severity: Severity::Warning,
                    category: "IPv6",
                    title_pt: format!("Conexao via mecanismo de transicao legado: {}", t),
                    title_en: format!("Connection via legacy transition mechanism: {}", t),
                    desc_pt: "Tunelamento IPv6-sobre-IPv4 com overhead e latencia maiores.\nUse IPv6 nativo do ISP para melhor performance.".to_string(),
                    desc_en: "IPv6-over-IPv4 tunneling with additional overhead and higher latency.\nUse native IPv6 from your ISP for better performance.".to_string(),
                    fix_linux:      Some("ip -6 addr show\n# Solicitar IPv6 nativo do provedor".to_string()),
                    fix_linux_en:   Some("ip -6 addr show\n# Request native IPv6 from ISP".to_string()),
                    fix_windows:    Some("netsh interface teredo set state disabled".to_string()),
                    fix_windows_en: Some("netsh interface teredo set state disabled".to_string()),
                    fix_macos:      Some("networksetup -getinfo en0".to_string()),
                    fix_macos_en:   Some("networksetup -getinfo en0".to_string()),
                    verify_linux: Some("ip -6 addr show scope global".to_string()),
                    verify_linux_en: Some("ip -6 addr show scope global".to_string()),
                    verify_windows: Some("netsh interface ipv6 show addresses".to_string()),
                    verify_windows_en: Some("netsh interface ipv6 show addresses".to_string()),
                    verify_macos: Some("ifconfig | grep inet6".to_string()),
                    verify_macos_en: Some("ifconfig | grep inet6".to_string()),
                });
            } else if t.contains("NAT64") {
                findings.push(finding! {
                    severity: Severity::Ok,
                    category: "IPv6",
                    title_pt: "Conexao IPv6 com Traducao NAT64 (RFC 6052)".to_string(),
                    title_en: "IPv6 Connection with NAT64 Translation (RFC 6052)".to_string(),
                    desc_pt: "Prefixo 64:ff9b::/96 detectado. Padrao comum em redes moveis 464XLAT/DNS64 sem tunelamento legado.".to_string(),
                    desc_en: "Prefix 64:ff9b::/96 detected. Standard in mobile 464XLAT/DNS64 networks without legacy tunneling.".to_string(),
                    fix_linux: None, fix_linux_en: None, fix_windows: None, fix_windows_en: None, fix_macos: None, fix_macos_en: None,
                    verify_linux: Some("ip -6 addr show".to_string()),
                    verify_linux_en: Some("ip -6 addr show".to_string()),
                    verify_windows: Some("netsh interface ipv6 show addresses".to_string()),
                    verify_windows_en: Some("netsh interface ipv6 show addresses".to_string()),
                    verify_macos: Some("ifconfig | grep inet6".to_string()),
                    verify_macos_en: Some("ifconfig | grep inet6".to_string()),
                });
            } else if t.contains("Unique Local") {
                findings.push(finding! {
                    severity: Severity::Info,
                    category: "IPv6",
                    title_pt: "Endereco IPv6 Local Unico (ULA - fc00::/7)".to_string(),
                    title_en: "Unique Local IPv6 Address (ULA - fc00::/7)".to_string(),
                    desc_pt: "Endereco privado de escopo local (equivalente ao RFC 1918 no IPv4).".to_string(),
                    desc_en: "Private address with local scope (equivalent to RFC 1918 in IPv4).".to_string(),
                    fix_linux: None, fix_linux_en: None, fix_windows: None, fix_windows_en: None, fix_macos: None, fix_macos_en: None,
                    verify_linux: Some("ip -6 addr show".to_string()),
                    verify_linux_en: Some("ip -6 addr show".to_string()),
                    verify_windows: Some("netsh interface ipv6 show addresses".to_string()),
                    verify_windows_en: Some("netsh interface ipv6 show addresses".to_string()),
                    verify_macos: Some("ifconfig | grep inet6".to_string()),
                    verify_macos_en: Some("ifconfig | grep inet6".to_string()),
                });
            } else if t.contains("Link-local") {
                findings.push(finding! {
                    severity: Severity::Info,
                    category: "IPv6",
                    title_pt: "Endereco IPv6 Link-Local (fe80::/10)".to_string(),
                    title_en: "Link-Local IPv6 Address (fe80::/10)".to_string(),
                    desc_pt: "Endereco valido exclusivamente no enlace local.".to_string(),
                    desc_en: "Address valid exclusively on the local link.".to_string(),
                    fix_linux: None, fix_linux_en: None, fix_windows: None, fix_windows_en: None, fix_macos: None, fix_macos_en: None,
                    verify_linux: Some("ip -6 addr show".to_string()),
                    verify_linux_en: Some("ip -6 addr show".to_string()),
                    verify_windows: Some("netsh interface ipv6 show addresses".to_string()),
                    verify_windows_en: Some("netsh interface ipv6 show addresses".to_string()),
                    verify_macos: Some("ifconfig | grep inet6".to_string()),
                    verify_macos_en: Some("ifconfig | grep inet6".to_string()),
                });
            } else {
                findings.push(finding! {
                    severity: Severity::Ok,
                    category: "IPv6",
                    title_pt: "Conexao IPv6 nativa — Global Unicast".to_string(),
                    title_en: "Native IPv6 connection — Global Unicast".to_string(),
                    desc_pt: format!("Tipo: {}. Sem tunelamento.", t),
                    desc_en: format!("Type: {}. No tunneling.", t),
                    fix_linux: None, fix_linux_en: None, fix_windows: None, fix_windows_en: None, fix_macos: None, fix_macos_en: None,
                    verify_linux: Some("ip -6 addr show scope global".to_string()),
                    verify_linux_en: Some("ip -6 addr show scope global".to_string()),
                    verify_windows: Some("netsh interface ipv6 show addresses".to_string()),
                    verify_windows_en: Some("netsh interface ipv6 show addresses".to_string()),
                    verify_macos: Some("ifconfig | grep inet6".to_string()),
                    verify_macos_en: Some("ifconfig | grep inet6".to_string()),
                });
            }
        }
    }

    let score = (100i32 - penalty).clamp(0, 100) as u8;
    (findings, score)
}

/// Identifica a causa provável da redução de MTU (em português).
/// A redução é calculada como: MSS_referência - MSS_medido.
/// Cada valor de redução corresponde a um cenário de rede típico.
fn mtu_cause_pt(reduction: u32) -> &'static str {
    match reduction {
        8 => "PPPoE (overhead 8 bytes) ou MSS Clamping no provedor.",
        20 => "Tunel IPv6-in-IPv4 (6in4) ou GRE basico.",
        28 => "PPPoE + overhead adicional.",
        40 => "GRE com flags, double-NAT ou MSS Clamping (MTU 1460).",
        60..=80 => "VPN — WireGuard (~80 bytes), OpenVPN (~60 bytes) ou MSS Clamping.",
        81..=100 => "VPN com overhead alto (IPSec, OpenVPN com compressao/criptografia).",
        _ => {
            "Multiplos encapsulamentos (ex: PPPoE + VPN) ou regra de MSS Clamping no roteador/BRAS."
        }
    }
}

/// Identifica a causa provável da redução de MTU (em inglês).
fn mtu_cause_en(reduction: u32) -> &'static str {
    match reduction {
        8 => "PPPoE (8-byte overhead) or ISP MSS Clamping.",
        20 => "IPv6-in-IPv4 tunnel (6in4) or basic GRE.",
        28 => "PPPoE + additional overhead.",
        40 => "GRE with flags, double-NAT or MSS Clamping (MTU 1460).",
        60..=80 => "VPN — WireGuard (~80 bytes), OpenVPN (~60 bytes) or MSS Clamping.",
        81..=100 => "VPN with high overhead (IPSec, OpenVPN with compression/encryption).",
        _ => "Multiple encapsulation levels (e.g. PPPoE + VPN) or router/BRAS MSS Clamping rule.",
    }
}

/// Traduz o label de qualidade do MSS de português para inglês.
/// Usado na geração de findings bilíngues.
fn mss_label_en(pt: &'static str) -> &'static str {
    match pt {
        "Excelente" => "Excellent",
        "Muito Bom" => "Very Good",
        "Bom" => "Good",
        "Razoavel" => "Fair",
        "Ruim" => "Poor",
        "Muito Ruim" => "Very Poor",
        "Critico" => "Critical",
        "Jumbo Frames" => "Jumbo Frames",
        "Indeterminado" => "Indeterminate",
        _ => pt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_mss_v4_ranges() {
        assert_eq!(classify_mss_v4(1460).label, "Excelente");
        assert_eq!(classify_mss_v4(1460).percent, 100);
        assert_eq!(classify_mss_v4(1448).label, "Excelente");
        assert_eq!(classify_mss_v4(1448).percent, 97);
        assert_eq!(classify_mss_v4(1452).label, "Muito Bom");
        assert_eq!(classify_mss_v4(1440).label, "Muito Bom");
        assert_eq!(classify_mss_v4(1428).label, "Bom");
        assert_eq!(classify_mss_v4(1400).label, "Bom");
        assert_eq!(classify_mss_v4(1390).label, "Razoavel");
        assert_eq!(classify_mss_v4(1350).label, "Ruim");
        assert_eq!(classify_mss_v4(1350).percent, 75);
        assert_eq!(classify_mss_v4(1200).label, "Muito Ruim");
        assert_eq!(classify_mss_v4(1200).percent, 65);
        assert_eq!(classify_mss_v4(0).label, "Indeterminado");
        assert_eq!(classify_mss_v4(0).percent, 0);
    }

    #[test]
    fn test_classify_mss_v6_ranges() {
        assert_eq!(classify_mss_v6(1440).label, "Excelente");
        assert_eq!(classify_mss_v6(1440).percent, 100);
        assert_eq!(classify_mss_v6(1428).label, "Excelente");
        assert_eq!(classify_mss_v6(1428).percent, 97);
        assert_eq!(classify_mss_v6(1432).label, "Muito Bom");
        assert_eq!(classify_mss_v6(1420).label, "Muito Bom");
        assert_eq!(classify_mss_v6(1410).label, "Bom");
        assert_eq!(classify_mss_v6(1370).label, "Razoavel");
        assert_eq!(classify_mss_v6(1300).label, "Ruim");
        assert_eq!(classify_mss_v6(1300).percent, 75);
        assert_eq!(classify_mss_v6(1200).label, "Muito Ruim");
        assert_eq!(classify_mss_v6(1200).percent, 65);
        assert_eq!(classify_mss_v6(0).label, "Indeterminado");
        assert_eq!(classify_mss_v6(0).percent, 0);
    }

    #[test]
    fn test_generate_findings_brackets_in_ss_ipv6() {
        let p = PassiveMeasurement {
            client_ip: "2001:db8::100".to_string(),
            client_port: 54321,
            is_ipv6: true,
            ip_version: 6,
            protocol: "HTTP/1.1".to_string(),
            tcp_mss: 1428,
            tcp_mss_grade: classify_mss_v6(1428),
            raw_snd_mss: 1428,
            raw_rcv_mss: 1428,
            raw_adv_mss: 1440,
            mtu_path: 1500,
            mtu_server: 1500,
            mtu_expected: 1500,
            mtu_gap: 0,
            path_mtu_pmtud: None,
            opt_timestamps: true,
            opt_sack: true,
            opt_wscale: true,
            opt_ecn: false,
            client_wscale: 7,
            server_wscale: 7,
            client_rwin_max: 8388480,
            rtt_us: 15000,
            rtt_ms: 15.0,
            rttvar_us: 1000,
            rttvar_ms: 1.0,
            bdp_mbps: 4473.85,
            total_retrans: 0,
            ipv6_type: Some("Global Unicast (2000::/3)".to_string()),
            server_host: "2001:db8::1".to_string(),
            tls_version: "TLS1.3".to_string(),
            tls_cipher: "TLS_AES_256_GCM_SHA384".to_string(),
        };

        let (findings, score) = generate_findings(&p);
        assert_eq!(score, 100);

        // Verifica finding de MSS
        let mss_finding = findings
            .iter()
            .find(|f| f.category == "TCP MSS")
            .expect("finding MSS presente");
        let verify_linux = mss_finding
            .verify_linux
            .as_ref()
            .expect("verify linux presente");

        // No IPv6, ss deve conter [2001:db8::1] com colchetes
        assert!(
            verify_linux.contains("ss -tin dst [2001:db8::1]"),
            "ss deve conter brackets para IPv6"
        );

        // No Windows, Get-NetTCPConnection deve conter o IP sem colchetes
        let verify_windows = mss_finding
            .verify_windows
            .as_ref()
            .expect("verify windows presente");
        assert!(
            verify_windows.contains("Get-NetTCPConnection -RemoteAddress 2001:db8::1"),
            "Windows sem brackets"
        );
    }

    #[test]
    fn test_generate_findings_ipv4_no_brackets() {
        let p = PassiveMeasurement {
            client_ip: "203.0.113.50".to_string(),
            client_port: 54321,
            is_ipv6: false,
            ip_version: 4,
            protocol: "HTTP/1.1".to_string(),
            tcp_mss: 1448,
            tcp_mss_grade: classify_mss_v4(1448),
            raw_snd_mss: 1448,
            raw_rcv_mss: 1448,
            raw_adv_mss: 1460,
            mtu_path: 1500,
            mtu_server: 1500,
            mtu_expected: 1500,
            mtu_gap: 0,
            path_mtu_pmtud: None,
            opt_timestamps: true,
            opt_sack: true,
            opt_wscale: true,
            opt_ecn: true,
            client_wscale: 7,
            server_wscale: 7,
            client_rwin_max: 8388480,
            rtt_us: 10000,
            rtt_ms: 10.0,
            rttvar_us: 500,
            rttvar_ms: 0.5,
            bdp_mbps: 6710.0,
            total_retrans: 0,
            ipv6_type: None,
            server_host: "198.51.100.1".to_string(),
            tls_version: "TLS1.3".to_string(),
            tls_cipher: "TLS_AES_256_GCM_SHA384".to_string(),
        };

        let (findings, score) = generate_findings(&p);
        assert_eq!(score, 100);

        let mss_finding = findings
            .iter()
            .find(|f| f.category == "TCP MSS")
            .expect("finding MSS");
        let verify_linux = mss_finding.verify_linux.as_ref().expect("verify linux");
        assert!(
            verify_linux.contains("ss -tin dst 198.51.100.1"),
            "IPv4 não deve usar brackets no ss"
        );
    }

    #[test]
    fn test_generate_findings_ipv6_nat64_and_ula() {
        let mut p = PassiveMeasurement {
            client_ip: "64:ff9b::cb00:7132".to_string(),
            client_port: 54321,
            is_ipv6: true,
            ip_version: 6,
            protocol: "HTTP/1.1".to_string(),
            tcp_mss: 1428,
            tcp_mss_grade: classify_mss_v6(1428),
            raw_snd_mss: 1428,
            raw_rcv_mss: 1428,
            raw_adv_mss: 1440,
            mtu_path: 1500,
            mtu_server: 1500,
            mtu_expected: 1500,
            mtu_gap: 0,
            path_mtu_pmtud: None,
            opt_timestamps: true,
            opt_sack: true,
            opt_wscale: true,
            opt_ecn: true,
            client_wscale: 7,
            server_wscale: 7,
            client_rwin_max: 8388480,
            rtt_us: 10000,
            rtt_ms: 10.0,
            rttvar_us: 500,
            rttvar_ms: 0.5,
            bdp_mbps: 6710.0,
            total_retrans: 0,
            ipv6_type: Some("NAT64 (64:ff9b::/96)".to_string()),
            server_host: "64:ff9b::1".to_string(),
            tls_version: "TLS1.3".to_string(),
            tls_cipher: "TLS_AES_256_GCM_SHA384".to_string(),
        };

        let (findings, _) = generate_findings(&p);
        let ipv6_finding = findings
            .iter()
            .find(|f| f.category == "IPv6")
            .expect("finding IPv6");
        assert!(
            ipv6_finding.title.contains("NAT64"),
            "NAT64 não deve ser chamado de Global Unicast"
        );

        p.ipv6_type = Some("Unique Local / Privado (fc00::/7)".to_string());
        let (findings_ula, _) = generate_findings(&p);
        let ula_finding = findings_ula
            .iter()
            .find(|f| f.category == "IPv6")
            .expect("finding IPv6");
        assert!(
            ula_finding.title.contains("Local Unico"),
            "ULA não deve ser chamado de Global Unicast"
        );
    }

    #[test]
    fn test_compute_mtu_path_clamping_not_masked_by_ip_mtu() {
        // PPPoE com MSS Clamping (snd_mss=1440, IPv4+TS -> inferred=1492) e IP_MTU da rota=1500
        let (mtu_path, inferred) = compute_mtu_path(Some(1500), 1440, 40, true);
        assert_eq!(inferred, 1492);
        assert_eq!(mtu_path, 1492);
        assert_eq!(mtu_path as i32 - 1500, -8);

        // IPv6 sem timestamps com MSS Clamping (snd_mss=1420, IPv6 -> inferred=1480) e IPV6_MTU=1500
        let (mtu_path_v6, inferred_v6) = compute_mtu_path(Some(1500), 1420, 60, false);
        assert_eq!(inferred_v6, 1480);
        assert_eq!(mtu_path_v6, 1480);
    }

    #[test]
    fn test_compute_mtu_path_pmtud_lower_than_inferred() {
        // PMTUD real descobriu gargalo menor (1400) que o MSS negociado no handshake (1448 -> 1500)
        let (mtu_path, inferred) = compute_mtu_path(Some(1400), 1448, 40, true);
        assert_eq!(inferred, 1500);
        assert_eq!(mtu_path, 1400);
    }

    #[test]
    fn test_classify_mss_mtu_implied_no_timestamps() {
        assert_eq!(classify_mss_v4(1460).mtu_implied, 1500);
        assert_eq!(classify_mss_v4(1452).mtu_implied, 1492);
        assert_eq!(classify_mss_v4(1448).mtu_implied, 1500);

        assert_eq!(classify_mss_v6(1440).mtu_implied, 1500);
        assert_eq!(classify_mss_v6(1432).mtu_implied, 1492);
        assert_eq!(classify_mss_v6(1428).mtu_implied, 1500);
    }
}
