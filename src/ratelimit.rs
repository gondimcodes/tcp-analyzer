// ============================================================
// ratelimit.rs — Rate limiter por IP com janela temporal deslizante
//
// Protege o servidor contra abuso/DoS limitando o número de requisições
// que cada endereço IP pode fazer dentro de uma janela de tempo configurável.
//
// FUNCIONAMENTO:
//   - Cada IP tem um contador e um timestamp de início da janela
//   - Quando um IP faz uma requisição, o rate limiter verifica:
//     1. Se a janela expirou (> RATE_LIMIT_SECS): reseta o contador a 1
//     2. Se o contador está abaixo do limite (< RATE_LIMIT_REQ): incrementa e permite
//     3. Se o contador atingiu o limite: bloqueia (retorna false)
//   - Uma task de limpeza periódica (a cada RATE_LIMIT_SECS * 2) remove
//     entradas expiradas do HashMap para evitar vazamento de memória
//
// CONFIGURAÇÃO (via config.rs):
//   RATE_LIMIT_REQ  = 60  — máximo de requisições por janela
//   RATE_LIMIT_SECS = 60  — duração da janela em segundos
//
// THREAD-SAFETY:
//   O HashMap interno é protegido por Arc<Mutex<>> para acesso seguro
//   entre múltiplas tasks do tokio.
// ============================================================

use crate::config::{RATE_LIMIT_REQ, RATE_LIMIT_SECS};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Entrada interna do rate limiter: contador de requisições e início da janela.
struct Entry {
    count: u32,
    window_start: Instant,
}

const SHARDS: usize = 32;

/// Rate limiter por IP. Clonável (via Arc interno) para ser compartilhado
/// entre múltiplas tasks do tokio que aceitam conexões.
#[derive(Clone)]
pub struct RateLimiter {
    shards: Arc<[Mutex<HashMap<IpAddr, Entry>>; SHARDS]>,
}

impl RateLimiter {
    /// Cria um novo rate limiter e inicia uma task de limpeza periódica
    /// em background que remove IPs cujas janelas já expiraram.
    pub fn new() -> Self {
        let shards = Arc::new(std::array::from_fn(|_| {
            Mutex::new(HashMap::<IpAddr, Entry>::new())
        }));
        let shards_clone = shards.clone();

        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(RATE_LIMIT_SECS * 2));
            loop {
                tick.tick().await;
                let w = Duration::from_secs(RATE_LIMIT_SECS);
                for shard in shards_clone.iter() {
                    if let Ok(mut m) = shard.lock() {
                        m.retain(|_, e| e.window_start.elapsed() < w);
                    }
                    // Cede o controle entre shards para evitar latência em tasks HTTP
                    tokio::task::yield_now().await;
                }
            }
        });

        Self { shards }
    }

    /// Retorna o índice do shard correspondente ao IP.
    fn get_shard_index(&self, ip: &IpAddr) -> usize {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        ip.hash(&mut hasher);
        (hasher.finish() % SHARDS as u64) as usize
    }

    /// Verifica se um IP pode fazer mais uma requisição.
    /// Retorna true se permitido, false se o limite foi atingido.
    /// Em caso de erro ao adquirir o lock (mutex poisoned), permite por segurança.
    pub fn allow(&self, ip: IpAddr) -> bool {
        let idx = self.get_shard_index(&ip);
        let mut m = match self.shards[idx].lock() {
            Ok(m) => m,
            Err(_) => return true,
        };

        let w = Duration::from_secs(RATE_LIMIT_SECS);
        let e = m.entry(ip).or_insert(Entry {
            count: 0,
            window_start: Instant::now(),
        });

        if e.window_start.elapsed() >= w {
            e.count = 1;
            e.window_start = Instant::now();
            return true;
        }

        if e.count < RATE_LIMIT_REQ {
            e.count += 1;
            true
        } else {
            false
        }
    }
}
