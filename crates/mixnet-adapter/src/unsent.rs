//! Limits how many answers of a relay wait inside `nym-sdk`.
//!
//! `nym-sdk` takes every answer at once. One that it cannot send, because the peer gave too few
//! reply SURBs or because the line is busy, stays in memory, and nothing limits how many. How many
//! SURBs came with a message is known only from the peer that sent it, so a peer can claim more
//! than it gave, and the relay would then collect frames for it until the memory is full.
//!
//! What really is there can be seen in the SURB storage, which the relay shares with its client.
//! An answer costs one SURB. So answers that were handed over while the stock did not change are
//! still waiting.

use std::collections::HashMap;
use std::time::Duration;

use tokio::time::Instant;

/// Answers that may wait for one peer beyond its SURBs. Some always do for a moment: a message
/// can arrive before its SURBs are in the storage.
const MAX_WAITING: usize = 64;

/// From this many peers on, those without an answer for a long time are forgotten. `nym-sdk`
/// drops what waits for them as well.
const MANY_PEERS: usize = 4096;
const FORGET_AFTER: Duration = Duration::from_secs(600);

#[derive(Default)]
pub(crate) struct Unsent(HashMap<[u8; 16], Waiting>);

struct Waiting {
    /// Usable SURBs when the last answer was handed over.
    stock: usize,
    answers: usize,
    last: Instant,
}

impl Unsent {
    /// Whether one more answer may be handed over for the peer with this sender tag, which has
    /// `stock` usable SURBs now.
    pub(crate) fn admit(&mut self, tag: [u8; 16], stock: usize) -> bool {
        let now = Instant::now();
        if self.0.len() >= MANY_PEERS && !self.0.contains_key(&tag) {
            self.0
                .retain(|_, waiting| now.duration_since(waiting.last) < FORGET_AFTER);
        }
        let waiting = self.0.entry(tag).or_insert(Waiting {
            stock,
            answers: 0,
            last: now,
        });
        // Fewer SURBs: that many answers left. More SURBs: they serve waiting answers first.
        waiting.answers = waiting
            .answers
            .saturating_sub(waiting.stock.abs_diff(stock));
        waiting.stock = stock;
        waiting.last = now;
        if waiting.answers >= stock + MAX_WAITING {
            return false;
        }
        waiting.answers += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG: [u8; 16] = [1; 16];

    /// The client of a relay, as far as it matters here.
    #[derive(Default)]
    struct Client {
        unsent: Unsent,
        stock: usize,
        waiting: usize,
        sent: usize,
    }

    impl Client {
        fn work(&mut self) {
            let now = self.waiting.min(self.stock);
            self.waiting -= now;
            self.stock -= now;
            self.sent += now;
        }

        fn answer(&mut self) -> bool {
            let admitted = self.unsent.admit(TAG, self.stock);
            self.waiting += usize::from(admitted);
            admitted
        }
    }

    #[tokio::test]
    async fn surbs_that_are_only_claimed_do_not_fill_the_memory() {
        let mut client = Client::default();
        for round in 0..1000 {
            for _ in 0..256 {
                client.answer();
                client.work();
            }
            // One real SURB now and then keeps what waits alive in `nym-sdk`.
            client.stock += usize::from(round % 10 == 0);
            client.work();
            assert!(client.waiting <= MAX_WAITING, "{}", client.waiting);
        }
    }

    #[tokio::test]
    async fn real_surbs_do_not_help_when_the_line_is_too_slow() {
        let mut client = Client {
            stock: 250,
            ..Client::default()
        };
        for _ in 0..10_000 {
            client.answer();
            if client.sent < 200 && client.waiting > 300 {
                client.waiting -= 1;
                client.stock -= 1;
                client.sent += 1;
            }
            assert!(client.waiting <= 250 + MAX_WAITING, "{}", client.waiting);
        }
    }

    #[tokio::test]
    async fn an_honest_peer_is_never_refused() {
        // The first answers can be handed over before their SURBs are in the storage.
        let mut client = Client::default();
        for _ in 0..25 {
            assert!(client.answer());
        }
        client.stock += 39;
        client.work();

        // Then it always gives a little more than it uses, in batches, also during bursts.
        for round in 0..2000 {
            client.stock = (client.stock + 25).min(256);
            for i in 0..21 {
                assert!(client.answer(), "round {round}, answer {i}");
                if round % 3 != 0 {
                    client.work();
                }
            }
            client.work();
            assert_eq!(client.waiting, 0);
        }
    }

    #[tokio::test]
    async fn a_peer_that_ran_dry_can_go_on_with_new_surbs() {
        let mut client = Client::default();
        while client.answer() {}
        assert_eq!(client.waiting, MAX_WAITING);
        client.stock += MAX_WAITING + 25;
        client.work();
        for _ in 0..25 {
            assert!(client.answer());
            client.work();
        }
        assert_eq!(client.waiting, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn old_peers_are_forgotten_when_there_are_many() {
        let mut unsent = Unsent::default();
        for peer in 0..MANY_PEERS as u128 {
            assert!(unsent.admit(peer.to_le_bytes(), 1));
        }
        tokio::time::advance(FORGET_AFTER).await;
        assert!(unsent.admit([255; 16], 1));
        assert_eq!(unsent.0.len(), 1);
    }
}
