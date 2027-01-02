//! A memory for ids that were seen, which forgets the oldest one when it is full.

use std::collections::{HashMap, VecDeque};

type Id = [u8; 16];

pub(crate) struct Recent<V> {
    entries: HashMap<Id, V>,
    /// Exactly the ids in `entries`, the oldest first.
    order: VecDeque<Id>,
    capacity: usize,
}

impl<V> Recent<V> {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    pub(crate) fn get(&self, id: &Id) -> Option<&V> {
        self.entries.get(id)
    }

    /// Returns whether the id is new. A known id keeps its age and gets the new value.
    pub(crate) fn insert(&mut self, id: Id, value: V) -> bool {
        if self.entries.insert(id, value).is_some() {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        true
    }

    pub(crate) fn remove(&mut self, id: &Id) {
        if self.entries.remove(id).is_some() {
            self.order.retain(|known| known != id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_memory_forgets_only_the_oldest() {
        let mut recent = Recent::new(3);
        for id in 1..=3 {
            assert!(recent.insert([id; 16], id));
        }
        assert!(!recent.insert([1; 16], 10), "known");
        assert_eq!(recent.get(&[1; 16]), Some(&10));

        assert!(recent.insert([4; 16], 4));
        assert_eq!(recent.get(&[1; 16]), None);
        for id in 2..=4 {
            assert_eq!(recent.get(&[id; 16]), Some(&id));
        }

        // An id that was removed and comes back counts as the newest one.
        recent.remove(&[2; 16]);
        assert!(recent.insert([2; 16], 2));
        assert!(recent.insert([5; 16], 5));
        assert_eq!(recent.get(&[3; 16]), None);
        assert_eq!(recent.get(&[2; 16]), Some(&2));
        assert_eq!(recent.order.len(), recent.entries.len());
    }
}
