//! Allocation-free Contact Graph Routing (CGR) over a static contact plan.
//!
//! [`CgrIntervalTree`](crate::routing::interval_tree::CgrIntervalTree) selects a
//! single-hop interval from a local contact list. This module goes one step
//! further: it models contacts between arbitrary nodes and computes the
//! earliest-arrival route to a destination, including routes that must wait for
//! a future contact or traverse several intermediate nodes. The algorithm is a
//! time-dependent Dijkstra relaxation bounded by `NODES` and `CONTACTS`, with
//! all state in caller-owned const arrays.
//!
//! ```
//! use dtn_core::routing::cgr::{Contact, ContactGraph};
//!
//! let mut graph = ContactGraph::<4, 3>::new();
//! graph.insert_contact(Contact::new(1, 2, 0, 1_000, 100)).unwrap();
//! graph.insert_contact(Contact::new(2, 3, 500, 2_000, 100)).unwrap();
//! let route = graph.route(1, 3, 0, 1_000).unwrap();
//! assert_eq!(route.next_hop, 2);
//! assert_eq!(route.arrival_time, 510); // 500 ms wait + 10 ms transmit
//! ```

use crate::error::{DtnError, DtnResult};

/// One scheduled, directed contact between two nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contact {
    /// Sending node identifier.
    pub from_node: u32,
    /// Receiving node identifier.
    pub to_node: u32,
    /// Contact start, in DTN milliseconds.
    pub start_time: u64,
    /// Contact end (inclusive), in DTN milliseconds.
    pub end_time: u64,
    /// Transmission rate in bits per millisecond; `0` means unconstrained.
    pub rate_bits_per_ms: u64,
}

impl Contact {
    /// Creates a contact.
    pub const fn new(
        from_node: u32,
        to_node: u32,
        start_time: u64,
        end_time: u64,
        rate_bits_per_ms: u64,
    ) -> Self {
        Self { from_node, to_node, start_time, end_time, rate_bits_per_ms }
    }

    /// Returns `true` when the contact can carry `volume_bits` at time `t`.
    pub fn can_transfer_at(&self, t: u64, volume_bits: u64) -> bool {
        if t < self.start_time || t > self.end_time {
            return false;
        }
        match self.transmission_time(volume_bits) {
            Some(tx) => t.saturating_add(tx) <= self.end_time,
            None => false,
        }
    }

    /// Returns the transmission time for `volume_bits`, or `None` on overflow.
    pub fn transmission_time(&self, volume_bits: u64) -> Option<u64> {
        if volume_bits == 0 || self.rate_bits_per_ms == 0 {
            return Some(0);
        }
        volume_bits
            .checked_add(self.rate_bits_per_ms - 1)
            .map(|rounded| rounded / self.rate_bits_per_ms)
    }
}

/// Result of a multi-hop route computation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    /// First hop the source node must transmit to.
    pub next_hop: u32,
    /// Earliest arrival time at the destination, in DTN milliseconds.
    pub arrival_time: u64,
    /// Number of contacts in the selected path.
    pub hop_count: usize,
}

/// Static contact graph with fixed capacity.
#[derive(Debug, Clone, Copy)]
pub struct ContactGraph<const CONTACTS: usize, const NODES: usize> {
    contacts: [Option<Contact>; CONTACTS],
    node_ids: [u32; NODES],
    contact_count: usize,
    node_count: usize,
}

impl<const CONTACTS: usize, const NODES: usize> ContactGraph<CONTACTS, NODES> {
    /// Creates an empty graph in a `const` context.
    pub const fn new() -> Self {
        Self {
            contacts: [None; CONTACTS],
            node_ids: [0u32; NODES],
            contact_count: 0,
            node_count: 0,
        }
    }

    /// Number of contacts currently stored.
    pub const fn contact_count(&self) -> usize {
        self.contact_count
    }

    /// Number of distinct nodes currently known.
    pub const fn node_count(&self) -> usize {
        self.node_count
    }

    /// Adds a contact, returning it unchanged when the graph is full.
    pub fn insert_contact(&mut self, contact: Contact) -> Result<(), Contact> {
        if self.contact_count >= CONTACTS {
            return Err(contact);
        }
        let mut new_nodes = 0usize;
        for id in [contact.from_node, contact.to_node] {
            if !self.node_ids[..self.node_count].contains(&id) {
                new_nodes += 1;
            }
        }
        if self.node_count + new_nodes > NODES {
            return Err(contact);
        }
        for id in [contact.from_node, contact.to_node] {
            if !self.node_ids[..self.node_count].contains(&id) {
                self.node_ids[self.node_count] = id;
                self.node_count += 1;
            }
        }
        self.contacts[self.contact_count] = Some(contact);
        self.contact_count += 1;
        Ok(())
    }

    /// Removes every contact, restoring the empty graph.
    pub fn clear(&mut self) {
        for slot in self.contacts.iter_mut() {
            *slot = None;
        }
        self.contact_count = 0;
        self.node_count = 0;
    }

    fn node_index(&self, id: u32) -> Option<usize> {
        self.node_ids[..self.node_count].iter().position(|&node| node == id)
    }

    /// Computes the earliest-arrival multi-hop route from `source` to `dest`.
    ///
    /// `now` is the current DTN time and `volume_bits` the bundle to transmit
    /// through each contact. A contact is only usable when the bundle fits in
    /// its remaining window; a route may wait for a future contact. Returns
    /// `None` when no path exists or when either endpoint is unknown.
    pub fn route(&self, source: u32, dest: u32, now: u64, volume_bits: u64) -> Option<Route> {
        let source_idx = self.node_index(source)?;
        let dest_idx = self.node_index(dest)?;
        if source == dest {
            return Some(Route { next_hop: dest, arrival_time: now, hop_count: 0 });
        }

        let mut best = [u64::MAX; NODES];
        let mut first_hop = [u32::MAX; NODES];
        let mut hop_count = [0usize; NODES];
        let mut visited = [false; NODES];
        best[source_idx] = now;
        first_hop[source_idx] = source;

        for _ in 0..NODES {
            let mut current = None;
            for i in 0..self.node_count {
                if !visited[i] && best[i] != u64::MAX && current.map_or(true, |c| best[i] < best[c]) {
                    current = Some(i);
                }
            }
            let Some(i) = current else { break; };
            if i == dest_idx {
                break;
            }
            visited[i] = true;
            let departure = best[i];
            for slot in self.contacts.iter().take(self.contact_count).flatten() {
                let Some(from) = self.node_index(slot.from_node) else { continue; };
                let Some(to) = self.node_index(slot.to_node) else { continue; };
                if from != i || visited[to] {
                    continue;
                }
                let Some(tx) = slot.transmission_time(volume_bits) else { continue; };
                let start = departure.max(slot.start_time);
                if start > slot.end_time {
                    continue;
                }
                let arrival = match start.checked_add(tx) {
                    Some(value) if value <= slot.end_time => value,
                    _ => continue,
                };
                if arrival < best[to] {
                    best[to] = arrival;
                    first_hop[to] = if i == source_idx { slot.to_node } else { first_hop[i] };
                    hop_count[to] = hop_count[i].saturating_add(1);
                }
            }
        }

        if best[dest_idx] == u64::MAX {
            return None;
        }
        Some(Route {
            next_hop: first_hop[dest_idx],
            arrival_time: best[dest_idx],
            hop_count: hop_count[dest_idx],
        })
    }

    /// Returns the next hop selected for a bundle, or a domain error when the
    /// graph cannot route it.
    pub fn require_route(
        &self,
        source: u32,
        dest: u32,
        now: u64,
        volume_bits: u64,
    ) -> DtnResult<Route> {
        self.route(source, dest, now, volume_bits).ok_or(DtnError::NoRoute)
    }
}

impl<const CONTACTS: usize, const NODES: usize> Default for ContactGraph<CONTACTS, NODES> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_hop_route_waits_for_future_contact() {
        let mut graph = ContactGraph::<4, 3>::new();
        graph.insert_contact(Contact::new(1, 2, 0, 1_000, 100)).unwrap();
        graph.insert_contact(Contact::new(2, 3, 500, 2_000, 100)).unwrap();
        assert_eq!(
            graph.route(1, 3, 0, 1_000),
            Some(Route { next_hop: 2, arrival_time: 510, hop_count: 2 })
        );
        assert_eq!(graph.route(3, 1, 0, 1_000), None); // all contacts are directed
    }

    #[test]
    fn alternate_path_with_faster_first_hop_wins() {
        let mut graph = ContactGraph::<4, 4>::new();
        graph.insert_contact(Contact::new(1, 2, 0, 100, 10)).unwrap();
        graph.insert_contact(Contact::new(2, 4, 0, 100, 10)).unwrap();
        graph.insert_contact(Contact::new(1, 3, 0, 100, 1_000)).unwrap();
        graph.insert_contact(Contact::new(3, 4, 0, 100, 1_000)).unwrap();
        let route = graph.route(1, 4, 0, 1_000).unwrap();
        assert_eq!(route.next_hop, 3);
        assert_eq!(route.arrival_time, 2);
        assert_eq!(route.hop_count, 2);
    }

    #[test]
    fn oversized_bundle_cannot_use_a_short_contact() {
        let mut graph = ContactGraph::<2, 2>::new();
        graph.insert_contact(Contact::new(1, 2, 0, 5, 100)).unwrap();
        assert!(graph.route(1, 2, 0, 1_000).is_none());
        assert_eq!(
            graph.route(1, 2, 0, 400),
            Some(Route { next_hop: 2, arrival_time: 4, hop_count: 1 })
        );
    }

    #[test]
    fn capacity_and_clear_are_exact() {
        let mut graph = ContactGraph::<1, 2>::new();
        let contact = Contact::new(1, 2, 0, 10, 0);
        assert_eq!(graph.insert_contact(contact), Ok(()));
        assert_eq!(graph.insert_contact(contact), Err(contact));
        assert_eq!(graph.contact_count(), 1);
        assert_eq!(graph.node_count(), 2);
        graph.clear();
        assert_eq!(graph.contact_count(), 0);
        assert_eq!(graph.node_count(), 0);
        assert!(graph.route(1, 2, 0, 0).is_none());
    }

    #[test]
    fn destination_is_reachable_with_zero_volume() {
        let graph = ContactGraph::<1, 2>::new();
        let mut graph = graph;
        graph.insert_contact(Contact::new(7, 9, 20, 30, 0)).unwrap();
        assert_eq!(
            graph.route(7, 9, 0, 0),
            Some(Route { next_hop: 9, arrival_time: 20, hop_count: 1 })
        );
        assert_eq!(
            graph.require_route(7, 9, 0, 0).unwrap().next_hop,
            9
        );
    }
}
