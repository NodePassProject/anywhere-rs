use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anywhere_runtime::timing::{TimerPrecision, sleep};
use tokio::sync::{Notify, OnceCell};
use tokio::task::AbortHandle;

use super::{Session, error};
use crate::models::ProxyConfiguration;
use crate::networking::protocols::core::{
    AnyProxyConnection, ProxyConnection, ProxyRequest, handshake_timeout,
};
use crate::networking::transport::Dialer;
use crate::{ProxyError, Result, Traced, Wire};

const MAX_ROUTES: usize = 128;

struct Route {
    config: ProxyConfiguration,
    prefix: Vec<ProxyConfiguration>,
    revision: u64,
    slot: Arc<OnceCell<Session>>,
}

impl Route {
    fn matches(
        &self,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        revision: u64,
    ) -> bool {
        self.revision == revision && self.config == *config && self.prefix == prefix
    }

    fn live(&self) -> bool {
        match self.slot.get() {
            Some(session) => session.is_ready() && !session.expired(),
            None => Arc::strong_count(&self.slot) > 1,
        }
    }
}

#[derive(Default)]
struct State {
    routes: Vec<Route>,
    cleanup: Option<AbortHandle>,
}

impl Drop for State {
    fn drop(&mut self) {
        if let Some(task) = self.cleanup.take() {
            task.abort();
        }
    }
}

#[derive(Default, Clone)]
pub(in crate::networking::protocols) struct Pool {
    state: Arc<Mutex<State>>,
    cleared: Arc<Notify>,
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HysteriaPool").finish_non_exhaustive()
    }
}

impl Pool {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn reserve(
        &self,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        dialer: &Dialer,
    ) -> Option<Session> {
        let revision = dialer.certificate_policy().revision();
        self.lock()
            .routes
            .iter()
            .find(|route| route.matches(config, prefix, revision) && route.live())?
            .slot
            .get()
            .cloned()
    }

    fn slot(
        &self,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        revision: u64,
    ) -> Result<Arc<OnceCell<Session>>> {
        let mut state = self.lock();
        state.routes.retain(Route::live);
        if let Some(route) = state
            .routes
            .iter()
            .find(|route| route.matches(config, prefix, revision))
        {
            return Ok(route.slot.clone());
        }
        if state.routes.len() >= MAX_ROUTES {
            return Err(error(ProxyError::NotReady));
        }
        let slot = Arc::new(OnceCell::new());
        state.routes.push(Route {
            config: config.clone(),
            prefix: prefix.to_vec(),
            revision,
            slot: slot.clone(),
        });
        if state.cleanup.is_none() {
            let pool = Arc::downgrade(&self.state);
            state.cleanup = Some(
                tokio::spawn(async move {
                    loop {
                        sleep(Duration::from_secs(30), TimerPrecision::Relaxed).await;
                        let Some(pool) = pool.upgrade() else { return };
                        let mut state = pool.lock().unwrap_or_else(PoisonError::into_inner);
                        state.routes.retain(Route::live);
                        if state.routes.is_empty() {
                            state.cleanup = None;
                            return;
                        }
                    }
                })
                .abort_handle(),
            );
        }
        Ok(slot)
    }

    pub async fn connect(
        &self,
        dialer: &Dialer,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        tunnel: Option<AnyProxyConnection>,
        request: ProxyRequest<'_>,
    ) -> Result<AnyProxyConnection> {
        let session = self.session(dialer, config, prefix, tunnel).await.traced(
            Wire::Hysteria,
            "session",
            Some(format!("{}:{}", config.server_address, config.server_port)),
        )?;
        session.open(dialer, request).await
    }

    async fn session(
        &self,
        dialer: &Dialer,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        mut tunnel: Option<AnyProxyConnection>,
    ) -> Result<Session> {
        let cleared = self.cleared.notified();
        let revision = dialer.certificate_policy().revision();
        let slot = self.slot(config, prefix, revision)?;
        let session = tokio::select! {
            biased;
            () = cleared => return Err(error(ProxyError::StreamClosed)),
            result = handshake_timeout(dialer, Wire::Hysteria, slot.get_or_try_init(|| {
                Session::start(dialer, config, tunnel.take())
            })) => result?,
        };
        if let Some(unused) = tunnel {
            unused.cancel();
        }
        if dialer.certificate_policy().revision() != revision
            || !self
                .lock()
                .routes
                .iter()
                .any(|route| Arc::ptr_eq(&route.slot, &slot))
        {
            session.close();
            return Err(error(ProxyError::StreamClosed));
        }
        Ok(session.clone())
    }

    pub fn clear(&self) {
        let routes = {
            let mut state = self.lock();
            self.cleared.notify_waiters();
            if let Some(task) = state.cleanup.take() {
                task.abort();
            }
            std::mem::take(&mut state.routes)
        };
        for route in routes {
            if let Some(session) = route.slot.get() {
                session.close();
            }
        }
    }
}
