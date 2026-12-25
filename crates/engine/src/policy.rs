use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use anywhere_core::models::ProxyConfiguration;
use anywhere_core::networking::dns::{
    DnsInterceptor, DnsUpstream, DomainVerdict, Interception, SyntheticAddressPool,
};
use anywhere_core::networking::routing::{
    RouteMatch, RouteTarget, RoutingPayload, RoutingScope, TieredRouteMatcher,
};
use anywhere_core::settings::{NetworkContext, QuicPolicy, TunnelSettings};
use anywhere_core::utilities::uuid::Uuid;

use crate::{Decision, DnsService, Resolver, Route, Router, TunnelConfig};

const REQUEST_LOG_CAPACITY: usize = 500;

pub const RESOLVER_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 1);

impl TunnelConfig {
    pub fn from_settings(
        settings: &TunnelSettings,
        network: &NetworkContext,
        payload: &RoutingPayload,
        default: Route,
    ) -> Self {
        let mode = settings.effective_proxy_mode(network);
        let default = if mode.sends_directly() {
            Route::Direct
        } else {
            default
        };
        let purify = mode.applies_purify();
        let mut config = Self {
            block_udp: purify && settings.block_udp,
            block_stun: purify && settings.block_webrtc,
            quic_policy: if purify {
                settings.quic_policy
            } else {
                QuicPolicy::Unblocked
            },
            sniffing: mode.follows_routing_rules() || mode.applies_purify(),
            flow_log_capacity: REQUEST_LOG_CAPACITY,
            ..Self::default()
        };
        config.router = if mode.applies_purify() {
            let scope = if mode.follows_routing_rules() {
                RoutingScope::AllRules
            } else {
                RoutingScope::AdBlockOnly
            };
            Arc::new(
                RuleRouter::with_scope(payload, default, scope)
                    .with_ip_fallback(!settings.prevent_dns_leak),
            )
        } else {
            Arc::new(default)
        };
        let dns = DnsInterceptor::default()
            .with_hosts(settings.dns_hosts())
            .with_excluded_suffixes(&settings.synthetic_address_excluded_domain_suffixes);
        let resolver = Resolver {
            address: RESOLVER_ADDRESS.into(),
            upstream: settings.dns_forwarding_server(),
        };
        let mut servers: Vec<IpAddr> = [[8, 8, 8, 8], [8, 8, 4, 4]].map(IpAddr::from).into();
        servers.extend(
            [0x8888, 0x8844].map(|last| IpAddr::from([0x2001, 0x4860, 0x4860, 0, 0, 0, 0, last])),
        );
        let upstreams = [
            settings.proxy_dns_upstream(),
            settings.request_dns_upstream(),
            settings.ech_dns_upstream(),
        ]
        .into_iter()
        .chain(settings.subscription_proxy_dns_upstreams().into_values());
        for upstream in upstreams {
            if let DnsUpstream::Udp(address) = upstream {
                servers.retain(|ip| *ip != address.ip());
            }
        }
        config.with_dns(TunnelDns::new(dns, resolver, servers))
    }
}

#[derive(Clone, Debug)]
pub struct TunnelDns {
    interceptor: DnsInterceptor,
    resolver: Resolver,
    servers: HashSet<IpAddr>,
}

impl TunnelDns {
    pub fn new(
        interceptor: DnsInterceptor,
        resolver: Resolver,
        servers: impl IntoIterator<Item = IpAddr>,
    ) -> Self {
        Self {
            interceptor,
            resolver,
            servers: servers.into_iter().collect(),
        }
    }
}

impl DnsService for TunnelDns {
    fn intercept(
        &self,
        server: IpAddr,
        payload: &[u8],
        router: &dyn Router,
    ) -> Option<Interception> {
        if server != self.resolver.address && !self.servers.contains(&server) {
            return None;
        }
        self.interceptor.intercept(payload, |domain| DomainVerdict {
            matched: router.match_domain(domain),
            version: router.version(),
        })
    }

    fn resolver(&self) -> Option<Resolver> {
        Some(self.resolver)
    }

    fn pool(&self) -> Option<&SyntheticAddressPool> {
        Some(self.interceptor.pool())
    }

    fn with_synthetic_pool(&self, pool: SyntheticAddressPool) -> Option<Arc<dyn DnsService>> {
        Some(Arc::new(Self {
            interceptor: self.interceptor.clone().with_pool(pool),
            resolver: self.resolver,
            servers: self.servers.clone(),
        }))
    }
}

static VERSION: AtomicU64 = AtomicU64::new(1);

pub struct RuleRouter {
    matcher: TieredRouteMatcher,
    configurations: HashMap<Uuid, Arc<ProxyConfiguration>>,
    names: Vec<Option<Arc<str>>>,
    unresolved: Vec<String>,
    default: Route,
    ip_fallback: bool,
    version: u64,
}

impl RuleRouter {
    pub fn new(payload: &RoutingPayload, default: Route) -> Self {
        Self::with_scope(payload, default, RoutingScope::AllRules)
    }

    pub fn with_scope(payload: &RoutingPayload, default: Route, scope: RoutingScope) -> Self {
        let mut configurations = HashMap::new();
        for (id, mut config) in payload.configurations() {
            if let Route::Proxy(ambient) = &default
                && config.chain.is_none()
                && let Some(chain) = &ambient.chain
                && !chain.is_empty()
            {
                config.chain = Some(chain.clone());
            }
            configurations.insert(id, Arc::new(config));
        }
        if let Route::Proxy(ambient) = &default {
            configurations
                .entry(ambient.id)
                .or_insert_with(|| ambient.clone());
        }
        let names = payload
            .entries
            .iter()
            .map(|entry| (!entry.name.is_empty()).then(|| Arc::from(entry.name.as_str())))
            .collect();
        let unresolved = payload
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                scope == RoutingScope::AllRules
                    && entry
                        .action
                        .configuration_id()
                        .is_some_and(|id| !configurations.contains_key(&id))
            })
            .map(|(index, entry)| {
                if entry.name.is_empty() {
                    format!("#{index}")
                } else {
                    entry.name.clone()
                }
            })
            .collect();
        Self {
            matcher: TieredRouteMatcher::with_scope(&payload.entries, scope),
            configurations,
            names,
            unresolved,
            default,
            ip_fallback: false,
            version: VERSION.fetch_add(1, Relaxed),
        }
    }

    pub fn with_ip_fallback(mut self, enabled: bool) -> Self {
        self.ip_fallback = enabled;
        self
    }
}

impl Router for RuleRouter {
    fn default_decision(&self) -> Decision {
        Decision::new(self.default.clone())
    }

    fn version(&self) -> u64 {
        self.version
    }

    fn match_domain(&self, domain: &str) -> Option<RouteMatch> {
        self.matcher.match_domain(domain)
    }

    fn match_ip(&self, ip: IpAddr) -> Option<RouteMatch> {
        self.matcher.match_ip(ip)
    }

    fn decide(&self, matched: RouteMatch) -> Option<Decision> {
        let route = match matched.action {
            RouteTarget::Default | RouteTarget::DefaultProxy => self.default.clone(),
            RouteTarget::Direct => Route::Direct,
            RouteTarget::Reject => Route::Reject,
            RouteTarget::Proxy(id) => Route::Proxy(self.configurations.get(&id)?.clone()),
        };
        Some(Decision {
            route,
            rule_set: self.rule_set(matched),
        })
    }

    fn rule_set(&self, matched: RouteMatch) -> Option<Arc<str>> {
        self.names.get(matched.entry_index).cloned().flatten()
    }

    fn falls_back_to_ip(&self) -> bool {
        self.ip_fallback
    }

    fn unresolved_rule_sets(&self) -> Vec<String> {
        self.unresolved.clone()
    }

    fn default_proxy_id(&self) -> Option<Uuid> {
        self.default.default_proxy_id()
    }
}

impl fmt::Debug for RuleRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleRouter")
            .field("configurations", &self.configurations.len())
            .field("ip_fallback", &self.ip_fallback)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}
