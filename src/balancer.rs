//! Sticky-per-DC domain balancer with shuffled fallback iteration.
//!
//! Fixes the upstream Python `IndexError` when updating to an empty domain list.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use rand::seq::SliceRandom;
use rand::Rng;

use crate::protocol::KNOWN_DCS;

#[derive(Debug, Default)]
struct BalancerState {
    domains: Vec<String>,
    dc_to_domain: HashMap<u16, String>,
}

/// Thread-safe per-DC domain balancer for Cloudflare proxy fallbacks.
#[derive(Debug, Default)]
pub struct DomainBalancer {
    state: Mutex<BalancerState>,
}

impl DomainBalancer {
    /// Creates an empty balancer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a balancer pre-populated with `domains`.
    #[must_use]
    pub fn with_domains(domains: Vec<String>) -> Self {
        let balancer = Self::new();
        balancer.update_domains_list(&domains);
        balancer
    }

    /// Replaces the active domain list when its multiset differs from the current list.
    ///
    /// If `domains` is empty, clears both the domain list and sticky DC assignments
    /// without panicking.
    pub fn update_domains_list(&self, domains: &[String]) {
        let mut rng = rand::thread_rng();
        self.update_domains_list_with_rng(domains, &mut rng);
    }

    /// Deterministic variant of [`Self::update_domains_list`].
    pub fn update_domains_list_with_rng<R: Rng + ?Sized>(&self, domains: &[String], rng: &mut R) {
        let mut guard = self.state.lock().expect("balancer mutex poisoned");
        if multiset(&guard.domains) == multiset(domains) {
            return;
        }
        guard.domains = domains.to_vec();
        guard.dc_to_domain.clear();
        if guard.domains.is_empty() {
            return;
        }
        let chosen: Vec<(u16, String)> = KNOWN_DCS
            .iter()
            .filter_map(|&dc| guard.domains.choose(rng).map(|domain| (dc, domain.clone())))
            .collect();
        for (dc, domain) in chosen {
            guard.dc_to_domain.insert(dc, domain);
        }
    }

    /// Pins `domain` as the preferred first choice for `dc_id`.
    /// Returns `true` if the mapping changed.
    pub fn update_domain_for_dc(&self, dc_id: u16, domain: &str) -> bool {
        let mut guard = self.state.lock().expect("balancer mutex poisoned");
        if guard.dc_to_domain.get(&dc_id).map(String::as_str) == Some(domain) {
            return false;
        }
        guard.dc_to_domain.insert(dc_id, domain.to_owned());
        true
    }

    /// Returns candidate domains for `dc_id`: the sticky domain first (if set),
    /// followed by all remaining domains in randomized order.
    #[must_use]
    pub fn get_domains_for_dc(&self, dc_id: u16) -> Vec<String> {
        let mut rng = rand::thread_rng();
        self.get_domains_for_dc_with_rng(dc_id, &mut rng)
    }

    /// Deterministic variant of [`Self::get_domains_for_dc`].
    #[must_use]
    pub fn get_domains_for_dc_with_rng<R: Rng + ?Sized>(
        &self,
        dc_id: u16,
        rng: &mut R,
    ) -> Vec<String> {
        let guard = self.state.lock().expect("balancer mutex poisoned");
        let current = guard.dc_to_domain.get(&dc_id).cloned();
        let mut shuffled = guard.domains.clone();
        drop(guard);

        shuffled.shuffle(rng);

        let mut out = Vec::with_capacity(shuffled.len() + usize::from(current.is_some()));
        if let Some(ref cur) = current {
            out.push(cur.clone());
        }
        for domain in shuffled {
            if current.as_deref() != Some(domain.as_str()) {
                out.push(domain);
            }
        }
        out
    }

    /// Returns `true` if no domains are currently configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.state
            .lock()
            .expect("balancer mutex poisoned")
            .domains
            .is_empty()
    }
}

fn multiset(items: &[String]) -> BTreeMap<&str, usize> {
    let mut map = BTreeMap::new();
    for item in items {
        *map.entry(item.as_str()).or_insert(0) += 1;
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    #[test]
    fn empty_update_clears_without_panic() {
        let b = DomainBalancer::with_domains(vec!["a.example".into(), "b.example".into()]);
        assert!(!b.is_empty());
        b.update_domains_list(&[]);
        assert!(b.is_empty());
        assert!(b.get_domains_for_dc(2).is_empty());
    }

    #[test]
    fn sticky_domain_comes_first() {
        let mut rng = StdRng::seed_from_u64(42);
        let b = DomainBalancer::new();
        b.update_domains_list_with_rng(
            &["a.example".into(), "b.example".into(), "c.example".into()],
            &mut rng,
        );
        assert!(
            b.update_domain_for_dc(4, "c.example") || b.get_domains_for_dc(4)[0] == "c.example"
        );
        assert!(!b.update_domain_for_dc(4, "c.example"));
        let order = b.get_domains_for_dc_with_rng(4, &mut rng);
        assert_eq!(order.len(), 3);
        assert_eq!(order[0], "c.example");
    }
}
