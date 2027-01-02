//! Brings the answers of relays to the requests that they belong to.
//!
//! Several requests are often on their way at the same time, and answers come in any order, also
//! after the next attempt has begun. Only the id of the request tells which relay answered.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rand::{rngs::OsRng, RngCore};
use tokio::sync::mpsc;
use wire::{RelayMessage, RequestId};

/// Answers that may wait until somebody reads them. Further ones are dropped.
const MAX_UNREAD: usize = 16;

type Waiting = HashMap<RequestId, mpsc::Sender<RelayMessage>>;

/// All requests of an endpoint that wait for an answer.
#[derive(Default)]
pub(crate) struct Requests(Mutex<Waiting>);

impl Requests {
    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait for the answers to `count` new requests, until the result is dropped.
    pub(crate) fn expect(self: &Arc<Self>, count: usize) -> Answers {
        let (sender, unread) = mpsc::channel(MAX_UNREAD);
        let ids: Vec<RequestId> = (0..count)
            .map(|_| {
                let mut id = RequestId::default();
                OsRng.fill_bytes(&mut id);
                id
            })
            .collect();
        self.waiting()
            .extend(ids.iter().map(|id| (*id, sender.clone())));
        Answers {
            requests: Arc::clone(self),
            ids,
            unread,
        }
    }

    /// Wait for the answer to one new request.
    pub(crate) fn expect_one(self: &Arc<Self>) -> (RequestId, Answers) {
        let answers = self.expect(1);
        (answers.ids[0], answers)
    }

    /// An answer has arrived. Without a request that waits for it, it is ignored.
    pub(crate) fn answer(&self, id: &RequestId, message: RelayMessage) {
        if let Some(sender) = self.waiting().get(id) {
            let _ = sender.try_send(message);
        }
    }
}

pub(crate) struct Answers {
    requests: Arc<Requests>,
    ids: Vec<RequestId>,
    unread: mpsc::Receiver<RelayMessage>,
}

impl Answers {
    pub(crate) fn ids(&self) -> &[RequestId] {
        &self.ids
    }

    /// The next answer. `None` never comes as long as `self` lives.
    pub(crate) async fn next(&mut self) -> Option<RelayMessage> {
        self.unread.recv().await
    }
}

impl Drop for Answers {
    fn drop(&mut self) {
        let mut waiting = self.requests.waiting();
        for id in &self.ids {
            waiting.remove(id);
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn answer(request_id: RequestId, delivered: bool) -> RelayMessage {
        RelayMessage::DeliverIntroAck {
            request_id,
            delivered,
            reject_reason: None,
        }
    }

    #[tokio::test]
    async fn every_answer_finds_its_own_request() {
        let requests = Arc::new(Requests::default());
        let (first_id, mut first) = requests.expect_one();
        let (second_id, mut second) = requests.expect_one();

        // In the other order, and one that nobody asked for.
        requests.answer(&[0; 16], answer([0; 16], false));
        requests.answer(&second_id, answer(second_id, true));
        requests.answer(&first_id, answer(first_id, false));
        assert_eq!(first.next().await, Some(answer(first_id, false)));
        assert_eq!(second.next().await, Some(answer(second_id, true)));

        // A late answer to a request that was given up does not reach another one.
        drop(first);
        requests.answer(&first_id, answer(first_id, false));
        assert!(second.unread.try_recv().is_err());
        drop(second);
        assert!(requests.waiting().is_empty());
    }

    #[tokio::test]
    async fn too_many_answers_are_dropped() {
        let requests = Arc::new(Requests::default());
        let (id, mut answers) = requests.expect_one();
        for _ in 0..MAX_UNREAD * 2 {
            requests.answer(&id, answer(id, true));
        }
        for _ in 0..MAX_UNREAD {
            assert!(answers.unread.try_recv().is_ok());
        }
        assert!(answers.unread.try_recv().is_err());
    }
}
