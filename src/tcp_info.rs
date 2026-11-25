// ============================================================
// tcp_info.rs — Estruturas de dados do kernel e leitura via getsockopt
//
// Este módulo é o coração da medição do analisador. Ele interage
// diretamente com o kernel Linux para extrair métricas TCP de cada
// conexão ativa via a chamada de sistema getsockopt(fd, IPPROTO_TCP, TCP_INFO).
//
// ── OS TRÊS CAMPOS DE MSS NO KERNEL LINUX (linux/tcp.h) ──────
//
//   tcpi_snd_mss  — MSS efetivo usado para ENVIAR ao cliente.
//                   Calculado como: MTU_do_caminho - overhead_IP_TCP - opcoes_TCP_ativas
//                   Com timestamps ativos: advmss - 12 bytes
//                   É o MSS real da comunicação — o que o ss(8) mostra como "mss:XXXX"
//                   ESTE É O CAMPO QUE USAMOS COMO MÉTRICA PRINCIPAL.
//                   ⚠️ Pode ser reduzido dinamicamente pelo PMTUD (Path MTU Discovery)
//                   após o início do tráfego de dados.
//
//   tcpi_rcv_mss  — MSS usado para RECEBER do cliente.
//                   Calculado localmente pelo servidor com base no que o cliente anunciou.
//                   Pode diferir do snd_mss em conexões assimétricas.
//                   Mais estável que snd_mss (não é afetado pelo PMTUD de envio).
//
//   tcpi_advmss   — MSS que o SERVIDOR anunciou ao cliente no SYN-ACK.
//                   Reflete o MTU da interface do servidor, não o caminho completo.
//                   Usado apenas como referência para calcular MTU informativo.
//
// ── OVERHEAD DE CABEÇALHOS ────────────────────────────────────
//
//   IPv4: IP(20) + TCP(20) = 40 bytes → MSS = MTU - 40
//   IPv6: IP(40) + TCP(20) = 60 bytes → MSS = MTU - 60
//   TCP Timestamps (RFC 1323): +12 bytes → MSS = MTU - overhead - 12
//
// ── EXEMPLOS PARA MTU 1500 (Ethernet padrão) ─────────────────
//
//   IPv4 sem timestamps: 1500 - 40 = 1460 bytes (melhor caso IPv4)
//   IPv4 com timestamps: 1500 - 40 - 12 = 1448 bytes (mais comum)
//   IPv6 sem timestamps: 1500 - 60 = 1440 bytes (melhor caso IPv6)
//   IPv6 com timestamps: 1500 - 60 - 12 = 1428 bytes (mais comum)
//
// ── OPÇÕES TCP (campo tcpi_options, bitmask) ─────────────────
//
//   Bit 0 (0x01): TIMESTAMPS — RFC 1323, medição precisa de RTT
//   Bit 1 (0x02): SACK       — RFC 2018, retransmissão seletiva
//   Bit 2 (0x04): WSCALE     — RFC 1323, janela > 64 KB
//   Bit 3 (0x08): ECN        — RFC 3168, sinalização de congestionamento
// ============================================================

use libc::{c_void, getsockopt, socklen_t, IPPROTO_TCP};
use serde::Serialize;
use std::mem;
use std::os::unix::io::RawFd;

/// Estrutura que espelha o struct tcp_info do kernel Linux (linux/tcp.h).
/// Mapeada bit-a-bit com #[repr(C)] para leitura via getsockopt().
///
/// Campos são preenchidos pelo kernel com métricas da conexão TCP corrente.
/// Nem todos os campos são usados pelo analisador — os mais importantes
/// estão documentados individualmente abaixo.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxTcpInfo {
    /// Estado atual da conexão TCP (ESTABLISHED, CLOSE_WAIT, etc.)
    pub tcpi_state: u8,
    /// Estado do algoritmo de controle de congestionamento
    pub tcpi_ca_state: u8,
    /// Número de retransmissões sem ACK do último segmento
    pub tcpi_retransmits: u8,
    /// Número de probes keepalive enviados
    pub tcpi_probes: u8,
    /// Backoff exponencial de retransmissão
    pub tcpi_backoff: u8,
    /// Bitmask de opções TCP negociadas no handshake:
    ///   Bit 0 (0x01) = TIMESTAMPS (RFC 1323)
    ///   Bit 1 (0x02) = SACK (RFC 2018)
    ///   Bit 2 (0x04) = WSCALE (RFC 1323)
    ///   Bit 3 (0x08) = ECN (RFC 3168)
    pub tcpi_options: u8,
    /// Byte que empacota dois valores de 4 bits (nibbles, layout little-endian de linux/tcp.h):
    ///   Low nibble  (bits 3-0) = tcpi_snd_wscale (fator de escala de recepção anunciado pelo cliente)
    ///   High nibble (bits 7-4) = tcpi_rcv_wscale (fator de escala de recepção do servidor)
    /// Usado para calcular a janela de recepção máxima: 65535 * 2^wscale
    pub tcpi_snd_wscale_rcv_wscale: u8,
    /// 1 se a taxa de entrega está limitada pela aplicação (não pela rede)
    pub tcpi_delivery_rate_app_limited: u8,
    /// Retransmission Timeout em microsegundos
    pub tcpi_rto: u32,
    /// ACK Timeout — delayed ACK em microsegundos
    pub tcpi_ato: u32,
    /// ★ MSS efetivo para ENVIAR ao cliente (MÉTRICA PRINCIPAL do analisador)
    /// Calculado como: MTU_do_caminho - overhead_IP_TCP - opções_TCP_ativas
    /// Pode ser reduzido pelo PMTUD durante a vida da conexão.
    pub tcpi_snd_mss: u32,
    /// MSS usado para RECEBER do cliente.
    /// Baseado no anúncio do cliente no SYN. Mais estável que snd_mss.
    pub tcpi_rcv_mss: u32,
    /// Segmentos enviados sem ACK recebido
    pub tcpi_unacked: u32,
    /// Segmentos marcados como SACKed pelo receptor
    pub tcpi_sacked: u32,
    /// Segmentos considerados perdidos pelo algoritmo de congestionamento
    pub tcpi_lost: u32,
    /// Segmentos atualmente em retransmissão
    pub tcpi_retrans: u32,
    /// Forward ACKs (obsoleto em kernels modernos)
    pub tcpi_fackets: u32,
    /// Tempo desde o último envio de dados (em jiffies)
    pub tcpi_last_data_sent: u32,
    /// Tempo desde o último envio de ACK (em jiffies)
    pub tcpi_last_ack_sent: u32,
    /// Tempo desde o último recebimento de dados (em jiffies)
    pub tcpi_last_data_recv: u32,
    /// Tempo desde o último recebimento de ACK (em jiffies)
    pub tcpi_last_ack_recv: u32,
    /// Path MTU descoberto pelo kernel via PMTUD
    pub tcpi_pmtu: u32,
    /// Slow-start threshold da janela de recepção
    pub tcpi_rcv_ssthresh: u32,
    /// ★ RTT médio ponderado (SRTT) em microsegundos — usado pelo analisador
    pub tcpi_rtt: u32,
    /// Variância do RTT (RTTVAR) em microsegundos — indica jitter
    pub tcpi_rttvar: u32,
    /// Slow-start threshold do congestionamento
    pub tcpi_snd_ssthresh: u32,
    /// Congestion window atual (em segmentos)
    pub tcpi_snd_cwnd: u32,
    /// ★ MSS que o servidor ANUNCIOU ao cliente no SYN-ACK (informativo)
    /// Reflete o MTU da interface do servidor (sem desconto de timestamps).
    /// Usado para estimar o MTU do caminho: advmss + overhead.
    pub tcpi_advmss: u32,
    /// Nível de reordenação de pacotes detectado
    pub tcpi_reordering: u32,
    /// RTT estimado do receptor (para auto-tuning do buffer)
    pub tcpi_rcv_rtt: u32,
    /// Espaço do buffer de recepção alocado pelo kernel
    pub tcpi_rcv_space: u32,
    /// ★ Total de retransmissões acumuladas nesta conexão
    pub tcpi_total_retrans: u32,
    /// Taxa de envio atual (pacing rate) em bytes/segundo
    pub tcpi_pacing_rate: u64,
    /// Taxa de envio máxima configurada em bytes/segundo
    pub tcpi_max_pacing_rate: u64,
    /// Total de bytes confirmados (ACKed) pelo receptor
    pub tcpi_bytes_acked: u64,
    /// Total de bytes recebidos
    pub tcpi_bytes_received: u64,
    /// Total de segmentos enviados (inclui retransmissões)
    pub tcpi_segs_out: u32,
    /// Total de segmentos recebidos
    pub tcpi_segs_in: u32,
    /// Bytes no buffer de envio ainda não transmitidos
    pub tcpi_notsent_bytes: u32,
    /// RTT mínimo observado em microsegundos
    pub tcpi_min_rtt: u32,
    /// Segmentos de dados recebidos (sem ACKs puros)
    pub tcpi_data_segs_in: u32,
    /// Segmentos de dados enviados (sem ACKs puros)
    pub tcpi_data_segs_out: u32,
    /// Taxa de entrega estimada em bytes/segundo
    pub tcpi_delivery_rate: u64,
    /// Tempo que a conexão esteve "ocupada" transmitindo (em microsegundos)
    pub tcpi_busy_time: u64,
    /// Tempo limitado pela janela do receptor (RWND) em microsegundos
    pub tcpi_rwnd_limited: u64,
    /// Tempo limitado pelo buffer de envio em microsegundos
    pub tcpi_sndbuf_limited: u64,
    /// Segmentos entregues à camada de transporte
    pub tcpi_delivered: u32,
    /// Segmentos entregues com marca CE (ECN Congestion Experienced)
    pub tcpi_delivered_ce: u32,
    /// Total de bytes enviados
    pub tcpi_bytes_sent: u64,
    /// Total de bytes retransmitidos
    pub tcpi_bytes_retrans: u64,
    /// Duplicatas DSACK recebidas
    pub tcpi_dsack_dups: u32,
    /// Reordenações observadas
    pub tcpi_reord_seen: u32,
    /// Pacotes fora de ordem recebidos
    pub tcpi_rcv_ooopack: u32,
    /// Janela de envio atual (send window) em bytes
    pub tcpi_snd_wnd: u32,
}

/// Constante do kernel para a opção TCP_INFO usada em getsockopt().
/// Valor 11 corresponde a TCP_INFO em linux/tcp.h.
const TCP_INFO_OPT: libc::c_int = 11;

/// Lê as métricas TCP do kernel para um socket ativo via getsockopt().
///
/// Parâmetros:
///   fd — file descriptor do socket TCP (obtido via .as_raw_fd())
///
/// Retorno:
///   Some(LinuxTcpInfo) se a leitura foi bem-sucedida e retornou pelo menos
///   32 bytes (mínimo para campos essenciais como snd_mss e opções).
///   None em caso de erro (socket inválido, conexão já fechada, etc.)
///
/// SEGURANÇA: usa unsafe para a chamada FFI ao kernel via libc::getsockopt.
/// É seguro porque o fd vem de um socket Rust válido e a struct é zerada antes do uso.
pub fn read_tcp_info(fd: RawFd) -> Option<LinuxTcpInfo> {
    let mut info: LinuxTcpInfo = unsafe { mem::zeroed() };
    let mut len = mem::size_of::<LinuxTcpInfo>() as socklen_t;
    let ret = unsafe {
        getsockopt(
            fd,
            IPPROTO_TCP,
            TCP_INFO_OPT,
            &mut info as *mut _ as *mut c_void,
            &mut len,
        )
    };
    if ret == 0 && len >= 32 {
        Some(info)
    } else {
        None
    }
}

/// Lê o Path MTU descoberto pelo kernel para conexões IPv4.
///
/// Usa a opção IP_MTU (valor 14) do nível IPPROTO_IP.
/// Retorna None se o PMTUD ainda não concluiu ou se o socket é IPv6.
///
/// O Path MTU é o maior tamanho de pacote que pode trafegar sem fragmentação
/// entre o servidor e o cliente. O kernel descobre isso enviando pacotes com
/// a flag DF (Don't Fragment) e processando os ICMPs "Fragmentation Needed".
pub fn read_path_mtu_v4(fd: RawFd) -> Option<u32> {
    let mut mtu: libc::c_int = 0;
    let mut len = mem::size_of::<libc::c_int>() as socklen_t;
    let ret = unsafe {
        getsockopt(
            fd,
            libc::IPPROTO_IP,
            14,
            &mut mtu as *mut _ as *mut c_void,
            &mut len,
        )
    };
    if ret == 0 && mtu > 0 {
        Some(mtu as u32)
    } else {
        None
    }
}

/// Lê o Path MTU para conexões IPv6.
/// Usa a opção IPV6_MTU (valor 24) do nível IPPROTO_IPV6.
pub fn read_path_mtu_v6(fd: RawFd) -> Option<u32> {
    let mut mtu: libc::c_int = 0;
    let mut len = mem::size_of::<libc::c_int>() as socklen_t;
    let ret = unsafe {
        getsockopt(
            fd,
            libc::IPPROTO_IPV6,
            24,
            &mut mtu as *mut _ as *mut c_void,
            &mut len,
        )
    };
    if ret == 0 && mtu > 0 {
        Some(mtu as u32)
    } else {
        None
    }
}

// ============================================================
// Classificação de qualidade do TCP MSS
//
// O MSS é classificado em faixas que correspondem a cenários comuns
// de rede (MTU 1500, PPPoE 1492, VPN 1440, etc.).
// Cada faixa recebe um label, emoji, percentual de qualidade e
// uma descrição do cenário típico que a causa.
//
// A classificação é separada para IPv4 e IPv6 porque os overheads
// de cabeçalho são diferentes (40 vs 60 bytes).
// ============================================================

/// Resultado da classificação do MSS: contém o valor medido, label de qualidade,
/// percentual, MTU inferido e descrição do cenário.
#[derive(Debug, Clone, Serialize)]
pub struct MssGrade {
    pub mss: u32,                  // valor do MSS medido
    pub label: &'static str,       // "Excelente", "Muito Bom", "Bom", "Razoavel", "Muito Ruim"
    pub emoji: &'static str,       // 🟢, 🟡 ou 🔴
    pub percent: u8,               // percentual de qualidade (79-100)
    pub mtu_implied: u32,          // MTU inferido: snd_mss + overhead + opções
    pub description: &'static str, // descrição do cenário (ex: "MTU 1500, timestamps ON")
}

/// Classifica o MSS para conexões IPv4.
///
/// Referência ideal: snd_mss=1460 (MTU 1500, sem timestamps)
/// Referência comum: snd_mss=1448 (MTU 1500, com timestamps, -12 bytes)
///
/// O MTU inferido soma 52 bytes ao MSS (40 de overhead IP+TCP + 12 de timestamps),
/// o que é uma estimativa conservadora do MTU real do caminho.
///
/// Faixas e cenários típicos:
///   1460+   → Excelente 100% — MTU 1500, timestamps OFF
///   1448-51 → Excelente  97% — MTU 1500, timestamps ON (mais comum na internet)
///   1452-59 → Muito Bom  94% — MTU 1492, timestamps OFF (PPPoE sem timestamps)
///   1440-47 → Muito Bom  91% — MTU 1492 TS ON, ou MTU 1480 TS OFF
///   1428-39 → Bom        88% — MTU 1480, timestamps ON
///   1400-27 → Bom        85% — MTU 1440/1480, timestamps OFF
///   1388-99 → Razoavel   82% — MTU 1440, timestamps ON
///   0-1387  → Muito Ruim 79% — MSS muito baixo (VPN pesada, múltiplos túneis)
pub fn classify_mss_v4(snd_mss: u32) -> MssGrade {
    match snd_mss {
        1460..=u32::MAX => MssGrade {
            mss: snd_mss,
            label: "Excelente",
            emoji: "🟢",
            percent: 100,
            mtu_implied: snd_mss + 40,
            description: "MTU 1500, timestamps OFF.",
        },
        1452..=1459 => MssGrade {
            mss: snd_mss,
            label: "Muito Bom",
            emoji: "🟢",
            percent: 94,
            mtu_implied: snd_mss + 40,
            description: "MTU 1492, timestamps OFF.",
        },
        1448..=1451 => MssGrade {
            mss: snd_mss,
            label: "Excelente",
            emoji: "🟢",
            percent: 97,
            mtu_implied: snd_mss + 52,
            description: "MTU 1500, timestamps ON — mais comum.",
        },
        1440..=1447 => MssGrade {
            mss: snd_mss,
            label: "Muito Bom",
            emoji: "🟢",
            percent: 91,
            mtu_implied: snd_mss + 52,
            description: "MTU 1492, timestamps ON ou MTU 1480, timestamps OFF.",
        },
        1428..=1439 => MssGrade {
            mss: snd_mss,
            label: "Bom",
            emoji: "🟡",
            percent: 88,
            mtu_implied: snd_mss + 52,
            description: "MTU 1480, timestamps ON.",
        },
        1400..=1427 => MssGrade {
            mss: snd_mss,
            label: "Bom",
            emoji: "🟡",
            percent: 85,
            mtu_implied: snd_mss + 52,
            description: "MTU 1440 ou 1480, timestamps OFF.",
        },
        1388..=1399 => MssGrade {
            mss: snd_mss,
            label: "Razoavel",
            emoji: "🟡",
            percent: 82,
            mtu_implied: snd_mss + 52,
            description: "MTU 1440, timestamps ON.",
        },
        1300..=1387 => MssGrade {
            mss: snd_mss,
            label: "Ruim",
            emoji: "🟡",
            percent: 75,
            mtu_implied: snd_mss + 52,
            description: "MSS reduzido (tunel VPN, PPPoE ou MSS clamping no provedor).",
        },
        1..=1299 => MssGrade {
            mss: snd_mss,
            label: "Muito Ruim",
            emoji: "🔴",
            percent: 65,
            mtu_implied: snd_mss + 52,
            description: "MSS muito baixo (<= 1300 bytes) ou multiplos encapsulamentos.",
        },
        0 => MssGrade {
            mss: 0,
            label: "Indeterminado",
            emoji: "⚪",
            percent: 0,
            mtu_implied: 0,
            description: "Metricas TCP nao disponiveis na conexao.",
        },
    }
}

/// Classifica o MSS para conexões IPv6.
///
/// Similar ao IPv4 mas com overhead de 60 bytes (IPv6 40 + TCP 20) em vez de 40.
/// O MTU inferido soma 72 bytes (60 overhead + 12 timestamps).
///
/// Faixas ajustadas para IPv6:
///   1440+   → Excelente 100% — MTU 1500, timestamps OFF
///   1428-31 → Excelente  97% — MTU 1500, timestamps ON (mais comum)
///   etc.
pub fn classify_mss_v6(snd_mss: u32) -> MssGrade {
    match snd_mss {
        1440..=u32::MAX => MssGrade {
            mss: snd_mss,
            label: "Excelente",
            emoji: "🟢",
            percent: 100,
            mtu_implied: snd_mss + 60,
            description: "MTU 1500, timestamps OFF.",
        },
        1432..=1439 => MssGrade {
            mss: snd_mss,
            label: "Muito Bom",
            emoji: "🟢",
            percent: 94,
            mtu_implied: snd_mss + 60,
            description: "MTU 1492, timestamps OFF.",
        },
        1428..=1431 => MssGrade {
            mss: snd_mss,
            label: "Excelente",
            emoji: "🟢",
            percent: 97,
            mtu_implied: snd_mss + 72,
            description: "MTU 1500, timestamps ON — mais comum.",
        },
        1420..=1427 => MssGrade {
            mss: snd_mss,
            label: "Muito Bom",
            emoji: "🟢",
            percent: 91,
            mtu_implied: snd_mss + 72,
            description: "MTU 1492, timestamps ON ou MTU 1480, timestamps OFF.",
        },
        1408..=1419 => MssGrade {
            mss: snd_mss,
            label: "Bom",
            emoji: "🟡",
            percent: 88,
            mtu_implied: snd_mss + 72,
            description: "MTU 1480, timestamps ON.",
        },
        1388..=1407 => MssGrade {
            mss: snd_mss,
            label: "Bom",
            emoji: "🟡",
            percent: 85,
            mtu_implied: snd_mss + 72,
            description: "MTU 1440, timestamps OFF/ON.",
        },
        1380..=1387 => MssGrade {
            mss: snd_mss,
            label: "Bom",
            emoji: "🟡",
            percent: 85,
            mtu_implied: snd_mss + 72,
            description: "MTU 1440, timestamps OFF.",
        },
        1368..=1379 => MssGrade {
            mss: snd_mss,
            label: "Razoavel",
            emoji: "🟡",
            percent: 82,
            mtu_implied: snd_mss + 72,
            description: "MTU 1440, timestamps ON.",
        },
        1280..=1367 => MssGrade {
            mss: snd_mss,
            label: "Ruim",
            emoji: "🟡",
            percent: 75,
            mtu_implied: snd_mss + 72,
            description: "MSS IPv6 reduzido (tuneis ou MSS clamping no provedor).",
        },
        1..=1279 => MssGrade {
            mss: snd_mss,
            label: "Muito Ruim",
            emoji: "🔴",
            percent: 65,
            mtu_implied: snd_mss + 72,
            description: "MSS IPv6 abaixo do MTU minimo de 1280 bytes.",
        },
        0 => MssGrade {
            mss: 0,
            label: "Indeterminado",
            emoji: "⚪",
            percent: 0,
            mtu_implied: 0,
            description: "Metricas TCP nao disponiveis na conexao.",
        },
    }
}

// ============================================================
// Estruturas de resultado
//
// Estas structs são usadas para transportar os dados de análise
// entre o analyzer, o servidor e o renderizador HTML/JSON.
// Todas implementam Serialize para exportação via /api/analyze.
// ============================================================

/// Resultado completo da medição passiva de uma conexão TCP.
/// Contém todos os dados extraídos do kernel e calculados pelo analyzer.
/// É preenchida por analyzer::measure_passive() e consumida pelo HTML/JSON.
#[derive(Debug, Clone, Serialize)]
pub struct PassiveMeasurement {
    // ── Identificação do cliente ──────────────────────────────
    pub client_ip: String, // IP do cliente (normalizado: sem prefixo ::ffff:)
    pub client_port: u16,  // porta efêmera do cliente
    pub is_ipv6: bool,     // true se é uma conexão IPv6 nativa
    pub ip_version: u8,    // 4 ou 6
    pub protocol: String,  // "HTTP/1.1" (sempre, pois HTTP/2 está desativado)

    // ── TCP MSS — métrica principal ───────────────────────────
    /// MSS efetivo da conexão: tcpi_snd_mss real de envio negociado no handshake
    pub tcp_mss: u32,
    /// Classificação de qualidade do MSS (label, emoji, percentual, cenário)
    pub tcp_mss_grade: MssGrade,

    // ── Campos raw do kernel (para transparência) ─────────────
    /// tcpi_snd_mss bruto — MSS efetivo de envio
    pub raw_snd_mss: u32,
    /// tcpi_rcv_mss bruto — estimativa de segmento recebido pelo kernel
    pub raw_rcv_mss: u32,
    /// tcpi_advmss bruto — MSS que o servidor anunciou (base para MTU da interface do servidor)
    pub raw_adv_mss: u32,

    // ── MTU informativo ───────────────────────────────────────
    /// MTU estimado do caminho (PMTUD ou inferido a partir do snd_mss real)
    pub mtu_path: u32,
    /// MTU da interface local do servidor (advmss + overhead)
    pub mtu_server: u32,
    /// MTU esperado para Ethernet padrão: 1500 bytes
    pub mtu_expected: u32,
    /// Diferença entre MTU estimado e esperado (negativo = redução no caminho)
    pub mtu_gap: i32,
    /// Path MTU descoberto via PMTUD (se disponível)
    pub path_mtu_pmtud: Option<u32>,

    // ── Opções TCP negociadas no 3-way handshake ──────────────
    pub opt_timestamps: bool, // RFC 1323 — medição precisa de RTT, custo de 12 bytes/segmento
    pub opt_sack: bool,       // RFC 2018 — retransmissão seletiva de pacotes perdidos
    pub opt_wscale: bool,     // RFC 1323 — janela de recepção > 64 KB
    pub opt_ecn: bool,        // RFC 3168 — notificação explícita de congestionamento

    // ── Window Scaling ────────────────────────────────────────
    /// Fator de escala da janela do cliente (0-14). RWIN max = 65535 * 2^wscale
    pub client_wscale: u8,
    /// Fator de escala da janela do servidor
    pub server_wscale: u8,
    /// Janela de recepção máxima do cliente em bytes: 65535 * 2^client_wscale
    pub client_rwin_max: u64,

    // ── RTT (Round-Trip Time) ─────────────────────────────────
    /// RTT médio ponderado (SRTT) do kernel em microsegundos
    pub rtt_us: u32,
    /// RTT em milissegundos (rtt_us / 1000, para exibição)
    pub rtt_ms: f64,
    /// Variância do RTT em microsegundos (indica jitter/instabilidade)
    pub rttvar_us: u32,
    /// Variância em milissegundos
    pub rttvar_ms: f64,

    // ── BDP (Bandwidth-Delay Product) ─────────────────────────
    /// Throughput máximo teórico em Mbps: (RWIN_max * 8) / RTT
    /// Representa o limite de velocidade imposto pela janela TCP e latência.
    pub bdp_mbps: f64,

    // ── Retransmissões ────────────────────────────────────────
    /// Total de retransmissões acumuladas nesta conexão TCP
    pub total_retrans: u32,

    // ── IPv6 ──────────────────────────────────────────────────
    /// Tipo de endereço IPv6 (Global Unicast, Teredo, 6to4, etc.)
    pub ipv6_type: Option<String>,

    // ── Hostname do servidor ──────────────────────────────────
    /// IP local do servidor (para gerar comandos de diagnóstico)
    pub server_host: String,

    // ── Informações TLS ───────────────────────────────────────
    pub tls_version: String,
    pub tls_cipher: String,
}

/// Resultado completo da análise: medição passiva + findings + score.
/// Serializado para JSON em /api/analyze e passado para o renderizador HTML.
#[derive(Debug, Clone, Serialize)]
pub struct FullAnalysis {
    pub passive: PassiveMeasurement, // dados medidos
    pub findings: Vec<Finding>,      // diagnósticos e recomendações
    pub score: u8,                   // score geral 0-100 (100 = perfeito)
}

/// Um finding é um diagnóstico individual com recomendações de correção.
/// Cada finding é bilíngue (PT/EN) e contém comandos de correção/verificação
/// para Linux, Windows e macOS.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity, // nível de severidade (Critical, Warning, Info, Ok)
    pub category: &'static str, // categoria (ex: "TCP MSS", "TCP Window", "ECN")
    pub title: String,      // título em português
    pub title_en: String,   // título em inglês
    pub description: String, // descrição detalhada em português
    pub description_en: String, // descrição detalhada em inglês
    pub fix_linux: Option<String>, // comandos de correção para Linux (PT)
    pub fix_linux_en: Option<String>, // comandos de correção para Linux (EN)
    pub fix_windows: Option<String>, // comandos de correção para Windows (PT)
    pub fix_windows_en: Option<String>,
    pub fix_macos: Option<String>, // comandos de correção para macOS (PT)
    pub fix_macos_en: Option<String>,
    pub verify_linux: Option<String>, // comandos de verificação para Linux (PT)
    pub verify_linux_en: Option<String>,
    pub verify_windows: Option<String>,
    pub verify_windows_en: Option<String>,
    pub verify_macos: Option<String>,
    pub verify_macos_en: Option<String>,
}

/// Níveis de severidade dos findings, do mais grave ao mais suave.
///   Critical — problema sério que afeta significativamente o desempenho
///   Warning  — problema moderado que merece atenção
///   Info     — informação relevante sem impacto direto
///   Ok       — tudo está bem configurado
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Severity {
    Critical,
    Warning,
    Info,
    Ok,
}

/// Classifica o tipo de endereço IPv6 com base nos primeiros segmentos.
///
/// Tipos identificados:
///   - Loopback (::1)
///   - Link-local (fe80::/10) — apenas para comunicação local
///   - Unique Local (fc00::/7) — equivalente ao RFC 1918 do IPv4
///   - Teredo (2001::/32) — túnel IPv6-sobre-IPv4 via Microsoft
///   - 6to4 (2002::/16) — túnel automático (descontinuado)
///   - NAT64 (64:ff9b::/96) — tradução IPv4↔IPv6
///   - Global Unicast (2000::/3) — endereço IPv6 nativo (ideal)
pub fn classify_ipv6_type(addr: &std::net::Ipv6Addr) -> String {
    let s = addr.segments();
    if addr.is_loopback() {
        return "Loopback (::1)".into();
    }
    if s[0] == 0xfe80 {
        return "Link-local (fe80::/10)".into();
    }
    if s[0] & 0xfe00 == 0xfc00 {
        return "Unique Local / Privado (fc00::/7)".into();
    }
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return "Teredo (2001::/32)".into();
    }
    if s[0] == 0x2002 {
        return "6to4 (2002::/16) — descontinuado".into();
    }
    if s[0] == 0x0064 && s[1] == 0xff9b {
        return "NAT64 (64:ff9b::/96)".into();
    }
    if s[0] & 0xe000 == 0x2000 {
        return "Global Unicast (2000::/3)".into();
    }
    "Reservado / Desconhecido".into()
}
