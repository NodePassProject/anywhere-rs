use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anywhere_runtime::monotonic_clock::Instant;
use anywhere_runtime::timing::{TimerPrecision, sleep};

use crate::models::ProxyConfiguration;
use crate::networking::protocols::http2::Client;

const MAX_SESSIONS: usize = 128;
const IDLE_TIMEOUT: Duration = Duration::from_secs(180);

struct Session {
    config: ProxyConfiguration,
    trust_revision: u64,
    client: Client,
    last_used: Instant,
}

#[derive(Default)]
struct State {
    sessions: Vec<Session>,
    generation: u64,
    sweeping: bool,
}

#[derive(Clone, Default)]
pub(in crate::networking::protocols) struct Pool(Arc<Mutex<State>>);

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RfcPool")
            .field("sessions", &self.lock().sessions.len())
            .finish()
    }
}

impl Pool {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn clear(&self) {
        let sessions = {
            let mut state = self.lock();
            state.generation = state.generation.wrapping_add(1);
            std::mem::take(&mut state.sessions)
        };
        for session in sessions {
            session.client.cancel();
        }
    }

    pub(super) fn checkout(
        &self,
        config: &ProxyConfiguration,
        revision: u64,
    ) -> (u64, Option<Client>) {
        let mut state = self.lock();
        state.sessions.retain(|s| s.client.is_ready());
        let client = state
            .sessions
            .iter_mut()
            .find(|s| s.trust_revision == revision && s.config == *config)
            .map(|s| {
                s.last_used = Instant::now();
                s.client.clone()
            });
        (state.generation, client)
    }

    pub(super) fn adopt(
        &self,
        client: Client,
        config: &ProxyConfiguration,
        trust_revision: u64,
        generation: u64,
    ) -> bool {
        let mut state = self.lock();
        if state.generation != generation {
            return false;
        }
        if state.sessions.len() < MAX_SESSIONS {
            state.sessions.push(Session {
                client,
                config: config.clone(),
                trust_revision,
                last_used: Instant::now(),
            });
            if !state.sweeping {
                state.sweeping = true;
                self.start_sweeper();
            }
        }
        true
    }

    fn start_sweeper(&self) {
        let weak = Arc::downgrade(&self.0);
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(30), TimerPrecision::Relaxed).await;
                let Some(pool) = weak.upgrade() else { break };
                let mut state = pool.lock().unwrap_or_else(PoisonError::into_inner);
                let now = Instant::now();
                state.sessions.retain_mut(|session| {
                    if !session.client.is_idle() {
                        session.last_used = now;
                    }
                    session.client.is_ready()
                        && now.duration_since(session.last_used) < IDLE_TIMEOUT
                });
                if state.sessions.is_empty() {
                    state.sweeping = false;
                    break;
                }
            }
        });
    }
}
