use std::io;

use anywhere_core::networking::transport::Dialer;
use anywhere_core::settings::SettingsSnapshot;
use http::{Request, Uri, header};

use crate::fetch::{download, parse_url};
use crate::{
    Catalog, DataStore, FetchClient, HttpClient, MAX_RULE_COUNT, RoutingRuleSet, Subscription,
    SubscriptionDocument, Timestamp, UpdateError, Uuid, ajson, parse_subscription,
};

pub async fn fetch_subscription(
    client: &impl FetchClient,
    url: &str,
    settings: &SettingsSnapshot,
) -> Result<SubscriptionDocument, UpdateError> {
    let mut request = Request::get(parse_url(url)?)
        .header(header::USER_AGENT, "Anywhere/3.0 clash-verge/v2.6.0")
        .header(header::ACCEPT_ENCODING, "identity")
        .header("x-anywhere-format", ajson::FORMAT_HEADER_VALUE);
    if let Some(hwid) = settings.hwid_header() {
        request = request.header("x-hwid", hwid);
    }
    let request = request.body(()).map_err(|_| UpdateError::InvalidResponse)?;
    let response = download(client, request, settings).await?;
    blocking(move || {
        let headers = response
            .headers()
            .iter()
            .filter_map(|(name, value)| Some((name.as_str(), value.to_str().ok()?)));
        Ok(parse_subscription(response.body(), headers)?)
    })
    .await
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSubscription {
    pub url: String,
    pub rule_set: RoutingRuleSet,
}

#[derive(Clone, Debug)]
pub struct UpdateService<C = HttpClient> {
    store: DataStore,
    client: C,
}

impl UpdateService<HttpClient> {
    pub fn new(store: DataStore, dialer: Dialer) -> Self {
        Self::with_client(store, HttpClient::new(dialer))
    }
}

impl<C: FetchClient> UpdateService<C> {
    pub fn with_client(store: DataStore, client: C) -> Self {
        Self { store, client }
    }

    pub async fn fetch_subscription(&self, url: &str) -> Result<SubscriptionDocument, UpdateError> {
        fetch_subscription(&self.client, url, &self.store.snapshot().settings).await
    }

    pub async fn subscribe(&self, url: &str, fallback_name: &str) -> Result<Uuid, UpdateError> {
        let document = self.fetch_subscription(url).await?;
        let mut sub = Subscription::new(fallback_name, url.trim());
        let id = sub.id;
        self.commit(move |catalog| {
            sub.apply_refresh(document, &mut catalog.configurations, Timestamp::now())?;
            catalog.subscriptions.push(sub);
            Ok(id)
        })
        .await
    }

    pub async fn refresh_subscription(&self, id: Uuid) -> Result<Vec<Uuid>, UpdateError> {
        let (url, last_update) = self
            .store
            .snapshot()
            .subscriptions
            .iter()
            .find(|s| s.id == id && s.revision.deleted_at.is_none())
            .map(|s| (s.url.clone(), s.last_update))
            .ok_or(UpdateError::NotFound)?;
        let document = self.fetch_subscription(&url).await?;
        self.commit(move |catalog| {
            let sub = catalog
                .subscriptions
                .iter()
                .find(|s| s.id == id && s.revision.deleted_at.is_none())
                .ok_or(UpdateError::NotFound)?;
            if sub.url != url || sub.last_update != last_update {
                return Err(UpdateError::StaleUpdate);
            }
            catalog.refresh_subscription(id, document, Timestamp::now())
        })
        .await
    }

    pub async fn subscribe_rules(&self, url: &str) -> Result<Uuid, UpdateError> {
        let subscription = self.fetch_rule_subscription(url).await?;
        self.add_rule_subscription(subscription).await
    }

    pub async fn fetch_rule_subscription(
        &self,
        url: &str,
    ) -> Result<RuleSubscription, UpdateError> {
        let uri = rule_url(url)?;
        let mut rule_set = self.fetch_rules(&uri).await?;
        if rule_set.name.is_empty() {
            let segment = uri.path().rsplit('/').next().unwrap_or_default();
            rule_set.name = segment
                .rsplit_once('.')
                .map(|(name, _)| name)
                .filter(|s| !s.is_empty())
                .or(uri.host())
                .unwrap_or("Subscription")
                .into();
        }
        Ok(RuleSubscription {
            url: uri.to_string(),
            rule_set,
        })
    }

    pub async fn add_rule_subscription(
        &self,
        subscription: RuleSubscription,
    ) -> Result<Uuid, UpdateError> {
        self.commit(move |catalog| {
            let RuleSubscription { url, rule_set } = subscription;
            let name = rule_set.name.clone();
            catalog.import_rules(rule_set, &name, Some(url), Timestamp::now())
        })
        .await
    }

    pub async fn refresh_rules(&self, id: Uuid) -> Result<bool, UpdateError> {
        let (url, revision) = self
            .store
            .snapshot()
            .custom_rule_sets
            .iter()
            .find(|set| set.id == id && set.revision.deleted_at.is_none())
            .and_then(|set| Some((set.subscription_url.clone()?, set.revision)))
            .ok_or(UpdateError::NotFound)?;
        let parsed = self.fetch_rules(&rule_url(&url)?).await?;
        self.commit(move |catalog| {
            let current = catalog
                .custom_rule_sets
                .iter_mut()
                .find(|set| set.id == id && set.revision.deleted_at.is_none())
                .ok_or(UpdateError::NotFound)?;
            if current.subscription_url.as_deref() != Some(&url) || current.revision != revision {
                return Err(UpdateError::StaleUpdate);
            }
            current.apply_refresh(parsed, Timestamp::now())
        })
        .await
    }

    async fn fetch_rules(&self, uri: &Uri) -> Result<RoutingRuleSet, UpdateError> {
        let request = Request::get(uri)
            .header(header::ACCEPT_ENCODING, "identity")
            .body(())
            .map_err(|_| UpdateError::InvalidUrl)?;
        let response = download(&self.client, request, &self.store.snapshot().settings).await?;
        blocking(move || {
            let text =
                std::str::from_utf8(response.body()).map_err(|_| UpdateError::InvalidResponse)?;
            let parsed = RoutingRuleSet::parse(text.trim_start_matches('\u{feff}'));
            if parsed.rules.len() > MAX_RULE_COUNT {
                return Err(UpdateError::TooManyRules);
            }
            Ok(parsed)
        })
        .await
    }

    async fn commit<R: Send + 'static>(
        &self,
        apply: impl FnOnce(&mut Catalog) -> Result<R, UpdateError> + Send + 'static,
    ) -> Result<R, UpdateError> {
        let store = self.store.clone();
        blocking(move || store.update(apply)).await
    }
}

async fn blocking<R: Send + 'static>(
    operation: impl FnOnce() -> Result<R, UpdateError> + Send + 'static,
) -> Result<R, UpdateError> {
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(io::Error::other)?
}

fn rule_url(url: &str) -> Result<Uri, UpdateError> {
    let uri = parse_url(url)?;
    if !uri.path().to_ascii_lowercase().ends_with(".arrs") {
        return Err(UpdateError::InvalidUrl);
    }
    Ok(uri)
}
