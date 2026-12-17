use crate::{ProxyChain, ProxyConfiguration, Uuid};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProxySelection {
    selected: Option<ProxyConfiguration>,
    chain_id: Option<Uuid>,
}

impl ProxySelection {
    pub fn restore(
        configuration_id: Option<Uuid>,
        chain_id: Option<Uuid>,
        pool: &[ProxyConfiguration],
        chains: &[ProxyChain],
    ) -> Self {
        let mut selection = Self::default();
        if let Some(chain) = chains.iter().find(|c| Some(c.id) == chain_id)
            && selection.select_chain(chain, pool)
        {
            return selection;
        }
        selection.selected = pool
            .iter()
            .find(|c| Some(c.id) == configuration_id && c.deleted_at.is_none())
            .or_else(|| pool.iter().find(|c| c.deleted_at.is_none()))
            .cloned();
        selection
    }

    pub fn selected_configuration(&self) -> Option<&ProxyConfiguration> {
        self.selected.as_ref()
    }

    pub fn configuration_id(&self) -> Option<Uuid> {
        self.selected
            .as_ref()
            .filter(|_| self.chain_id.is_none())
            .map(|c| c.id)
    }

    pub fn chain_id(&self) -> Option<Uuid> {
        self.chain_id
    }

    pub fn select(&mut self, configuration: &ProxyConfiguration) {
        self.selected = Some(configuration.clone());
        self.chain_id = None;
    }

    pub fn select_if_none(&mut self, configuration: &ProxyConfiguration) -> bool {
        if self.selected.is_some() || configuration.deleted_at.is_some() {
            return false;
        }
        self.select(configuration);
        true
    }

    pub fn select_chain(&mut self, chain: &ProxyChain, pool: &[ProxyConfiguration]) -> bool {
        let Some(composite) = chain.resolve_composite(pool) else {
            return false;
        };
        self.selected = Some(composite);
        self.chain_id = Some(chain.id);
        true
    }

    pub fn revalidate(&mut self, pool: &[ProxyConfiguration], chains: &[ProxyChain]) -> bool {
        let next = Self::restore(self.configuration_id(), self.chain_id, pool, chains);
        if *self == next {
            return false;
        }
        *self = next;
        true
    }
}
