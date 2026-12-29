//! The memory that queued mux payloads hold, counted over the whole process.
//!
//! How much a session's queues may hold says little about what they do hold: data
//! waits in them only while one side is slower than the other. Reserving the most
//! for every accepted connection left a 1 GiB host with nine connections. A payload
//! is charged when it is about to be queued and released once it has left its queue.
//! While the whole heap is in use a sender waits, as it does behind a full queue.

use std::{ops::Deref, sync::OnceLock};

use tokio::sync::{Semaphore, SemaphorePermit};

use crate::{tls::record::MAX_TLS_RECORD_PAYLOAD, transport::tcp::queue_heap_budget};

/// The process's queue heap in records. A payload counts as a whole record, the size
/// at which its buffer is pooled.
fn queue_heap() -> &'static Semaphore {
    static HEAP: OnceLock<Semaphore> = OnceLock::new();
    HEAP.get_or_init(|| Semaphore::new(queue_heap_budget() / MAX_TLS_RECORD_PAYLOAD))
}

/// One record's share of the queue heap, given back on drop.
pub(super) struct HeapCharge(#[allow(dead_code)] SemaphorePermit<'static>);

/// Waits for room for one payload.
pub(super) async fn charge() -> HeapCharge {
    charge_from(queue_heap()).await
}

/// Takes room for one payload if there is any.
pub(super) fn try_charge() -> Option<HeapCharge> {
    queue_heap().try_acquire().ok().map(HeapCharge)
}

async fn charge_from(heap: &'static Semaphore) -> HeapCharge {
    HeapCharge(heap.acquire().await.expect("the queue heap stays open"))
}

/// A queued item with the heap it holds. An item without a payload, such as a Fin,
/// holds none and so passes however much is queued.
pub(super) struct Charged<T> {
    item: T,
    _charge: Option<HeapCharge>,
}

impl<T> Charged<T> {
    pub(super) fn new(item: T, charge: Option<HeapCharge>) -> Self {
        Self {
            item,
            _charge: charge,
        }
    }

    /// Takes the item out of its queue and gives its heap back.
    pub(super) fn into_inner(self) -> T {
        self.item
    }
}

impl<T> Deref for Charged<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.item
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::{sync::mpsc, time::timeout};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_full_heap_holds_payloads_back_until_one_leaves_its_queue() {
        let heap: &'static Semaphore = Box::leak(Box::new(Semaphore::new(2)));
        let (tx, mut rx) = mpsc::channel(8);
        for item in ["first", "second"] {
            let charge = charge_from(heap).await;
            assert!(tx.try_send(Charged::new(item, Some(charge))).is_ok());
        }

        let mut third = Box::pin(charge_from(heap));
        assert!(timeout(Duration::from_secs(60), &mut third).await.is_err());
        // Control items hold nothing, so they pass a full heap.
        assert!(tx.try_send(Charged::new("fin", None)).is_ok());

        assert_eq!(rx.recv().await.unwrap().into_inner(), "first");
        let charge = timeout(Duration::from_secs(1), third)
            .await
            .expect("the first payload left its queue");
        drop(charge);
        drop(rx);
        assert_eq!(heap.available_permits(), 2, "a closed queue keeps no heap");
    }
}
