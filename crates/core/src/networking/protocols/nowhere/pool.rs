use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::OnceCell;

use super::ember::Ember;
use super::protocol::{CLOSE_OK, Request};
use super::session::{Reservation, Session};
use super::{NowhereNetwork, closed, invalid, stream};
use crate::models::ProxyConfiguration;
use crate::networking::protocols::core::{
    AnyProxyConnection, ProxyConnection, ProxyRequest, handshake_timeout,
};
use crate::networking::transport::Dialer;
use crate::{Result, Traced, Wire};

pub(super) const MAX_ROUTES: usize = 128;

struct Route {
    config: ProxyConfiguration,
    prefix: Vec<ProxyConfiguration>,
    revision: u64,
    retired: AtomicBool,
    session: OnceCell<Arc<Session>>,
}

impl Route {
    fn matches(
        &self,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        dialer: &Dialer,
    ) -> bool {
        self.revision == dialer.certificate_policy().revision()
            && self.config == *config
            && self.prefix == prefix
    }
}

#[derive(Clone, Default)]
pub(crate) struct Pool {
    sessions: Arc<Mutex<Vec<Arc<Route>>>>,
    ember: Ember,
}

impl fmt::Debug for Pool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Pool")
            .field("routes", &self.routes().len())
            .finish()
    }
}

impl Pool {
    fn routes(&self) -> MutexGuard<'_, Vec<Arc<Route>>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn disable_ember(&mut self) {
        self.ember.disable();
    }

    pub(crate) fn clear_standbys(&self) {
        self.ember.clear();
    }

    pub fn clear(&self) {
        self.ember.clear();
        let entries = std::mem::take(&mut *self.routes());
        for route in entries {
            route.retired.store(true, Ordering::Release);
            if let Some(session) = route.session.get() {
                session.connection.close_with_error(CLOSE_OK, "");
            }
        }
    }

    pub fn reserve(
        &self,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        dialer: &Dialer,
    ) -> Option<Reservation> {
        let routes = self.routes();
        let entry = routes
            .iter()
            .find(|entry| entry.matches(config, prefix, dialer))?;
        entry.session.get()?.reserve()
    }

    fn route(
        &self,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        dialer: &Dialer,
    ) -> Arc<Route> {
        let mut routes = self.routes();
        routes.retain(|entry| entry.session.get().is_none_or(|session| session.is_ready()));
        if let Some(entry) = routes
            .iter()
            .find(|entry| entry.matches(config, prefix, dialer))
        {
            return entry.clone();
        }
        if routes.len() >= MAX_ROUTES {
            routes.remove(0);
        }
        let entry = Arc::new(Route {
            config: config.clone(),
            prefix: prefix.to_vec(),
            revision: dialer.certificate_policy().revision(),
            retired: AtomicBool::new(false),
            session: OnceCell::new(),
        });
        routes.push(entry.clone());
        entry
    }

    pub async fn connect(
        &self,
        dialer: &Dialer,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        mut tunnel: Option<AnyProxyConnection>,
        request: ProxyRequest<'_>,
    ) -> Result<AnyProxyConnection> {
        let settings = config
            .nowhere()
            .filter(|settings| !settings.key.is_empty())
            .ok_or_else(|| invalid("missing Nowhere key"))?;
        let request = Request::new(request)?;
        let server = format!("{}:{}", config.server_address, config.server_port);
        handshake_timeout(dialer, Wire::Nowhere, async {
            if settings.network == NowhereNetwork::Tcp {
                let route = (prefix.is_empty() && tunnel.is_none())
                    .then(|| self.ember.route(config, dialer))
                    .flatten();
                return stream::connect(dialer, config, settings, tunnel, request, route)
                    .await
                    .traced(Wire::Nowhere, "carrier open", Some(server));
            }
            let reservation = async {
                let route = self.route(config, prefix, dialer);
                let session = route
                    .session
                    .get_or_try_init(|| Session::new(dialer, config, settings, tunnel.take()))
                    .await?;
                if let Some(unused) = tunnel {
                    unused.cancel();
                }
                if route.retired.load(Ordering::Acquire) {
                    session.connection.close_with_error(CLOSE_OK, "");
                    return Err(closed());
                }
                session.reserve().ok_or_else(closed)
            };
            reservation
                .await
                .traced(Wire::Nowhere, "session", Some(server))?
                .start(request)
                .await
        })
        .await
    }
}
