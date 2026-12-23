//! Synchronous workers used by the process-wide AEAD pool.
//!
//! This implementation is also compiled directly by the concurrency verifier.
//! Its synchronization facade uses only `std` in the application.

use std::{
    collections::VecDeque,
    panic::{catch_unwind, resume_unwind, AssertUnwindSafe},
};

use crate::concurrency::{
    thread::{self, JoinHandle},
    Arc, Condvar, Mutex,
};

// Keep `crate::concurrency::mpsc` referenced so `src/concurrency.rs` (shared
// with the concurrency verifier) compiles warning-free without editing it.
#[allow(dead_code)]
const _: fn() = || {
    let _ = crate::concurrency::mpsc::channel::<()>;
};

type Job = Box<dyn FnOnce() + Send + 'static>;

struct State {
    jobs: VecDeque<Job>,
    idle_workers: usize,
    shutdown: bool,
}

struct Shared {
    state: Mutex<State>,
    available: Condvar,
}

/// A fixed set of worker threads that execute `'static` closures.
pub struct CryptoPool {
    shared: Arc<Shared>,
    workers: Vec<JoinHandle<()>>,
    width: usize,
}

impl CryptoPool {
    /// Creates a pool with `width` worker threads (at least one).
    pub fn new(width: usize) -> Self {
        let width = width.max(1);
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                jobs: VecDeque::with_capacity(width.saturating_mul(2)),
                idle_workers: 0,
                shutdown: false,
            }),
            available: Condvar::new(),
        });
        let mut workers = Vec::with_capacity(width);
        for _ in 0..width {
            let shared = Arc::clone(&shared);
            workers.push(thread::spawn(move || worker_loop(&shared)));
        }
        Self {
            shared,
            workers,
            width,
        }
    }

    /// Number of worker threads, i.e. the maximum fan-out width.
    pub fn width(&self) -> usize {
        self.width
    }

    /// Enqueues a whole batch of jobs under a SINGLE lock acquisition, then
    /// wakes one worker per job. The old path took the lock once per job (one
    /// `lock`+`notify_one` round-trip each); for an N-record fan-out this
    /// collapses the N-1 lock acquisitions — the cross-tunnel enqueue
    /// serialization point — into one, while keeping the exact same wake pattern
    /// (precise `notify_one`, so no thundering herd when the pool is wider than
    /// the batch).
    fn submit_all(&self, jobs: Vec<Job>) {
        let job_count = jobs.len();
        if job_count == 0 {
            return;
        }
        let wakes = {
            let mut state = self
                .shared
                .state
                .lock()
                .expect("crypto pool mutex poisoned");
            state.jobs.extend(jobs);
            job_count.min(state.idle_workers)
        };
        for _ in 0..wakes {
            self.shared.available.notify_one();
        }
    }

    /// Runs `jobs` and returns their results in the original order, blocking
    /// the calling thread until all have completed.
    ///
    /// The first job runs inline on the caller (so the caller is never idle),
    /// the rest fan out to the worker threads. Because the pool threads do not
    /// depend on the Tokio runtime, it is safe to call this while blocking a
    /// runtime worker; wrap it in `dispatch_blocking` so a multi-threaded
    /// runtime can keep scheduling other tasks meanwhile.
    pub fn run_ordered<T, F>(&self, jobs: Vec<F>) -> Vec<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let n = jobs.len();
        if n == 0 {
            return Vec::new();
        }
        if self.width <= 1 || n == 1 {
            // Inline path. Catch each job so one panicking job cannot abort the
            // batch mid-iteration; re-raise the first panic on the caller after
            // running the rest (uniform with the parallel path below).
            let mut first_panic = None;
            let mut out = Vec::with_capacity(n);
            for job in jobs {
                match catch_unwind(AssertUnwindSafe(job)) {
                    Ok(value) => out.push(value),
                    Err(panic) => {
                        first_panic.get_or_insert(panic);
                    }
                }
            }
            if let Some(panic) = first_panic {
                resume_unwind(panic);
            }
            return out;
        }

        struct BatchState<T> {
            slots: Vec<Option<thread::Result<T>>>,
            remaining: usize,
        }
        struct BatchCompletion<T> {
            state: Mutex<BatchState<T>>,
            done: Condvar,
        }

        // Each job's result is captured as a `thread::Result` so a panicking job
        // is contained on its worker thread: the worker catches the unwind,
        // records the panic in its slot, and stays alive to serve future jobs.
        // A single completion condvar wakes the caller once when the last worker
        // finishes, avoiding per-job mpsc node allocations and wakeups.
        let mut slots: Vec<Option<thread::Result<T>>> = Vec::with_capacity(n);
        slots.resize_with(n, || None);
        let completion = Arc::new(BatchCompletion {
            state: Mutex::new(BatchState {
                slots,
                remaining: n - 1,
            }),
            done: Condvar::new(),
        });

        let mut jobs = jobs.into_iter().enumerate();
        let (first_idx, first_job) = jobs.next().expect("n >= 1 checked above");
        let mut batch: Vec<Job> = Vec::with_capacity(n - 1);
        for (idx, job) in jobs {
            let completion = Arc::clone(&completion);
            batch.push(Box::new(move || {
                let result = catch_unwind(AssertUnwindSafe(job));
                let notify = {
                    let mut state = completion
                        .state
                        .lock()
                        .expect("crypto pool completion mutex poisoned");
                    state.slots[idx] = Some(result);
                    state.remaining -= 1;
                    state.remaining == 0
                };
                if notify {
                    completion.done.notify_one();
                }
            }));
        }
        // Enqueue the entire fan-out under one lock acquisition + worker wakeups.
        self.submit_all(batch);

        let first_result = catch_unwind(AssertUnwindSafe(first_job));

        let mut results = {
            let mut state = completion
                .state
                .lock()
                .expect("crypto pool completion mutex poisoned");
            while state.remaining > 0 {
                state = completion
                    .done
                    .wait(state)
                    .expect("crypto pool completion condvar poisoned");
            }
            std::mem::take(&mut state.slots)
        };
        results[first_idx] = Some(first_result);

        let mut first_panic = None;
        let mut out = Vec::with_capacity(n);
        for slot in results {
            match slot.expect("every dispatched job reports a result") {
                Ok(value) => out.push(value),
                Err(panic) => {
                    first_panic.get_or_insert(panic);
                }
            }
        }
        if let Some(panic) = first_panic {
            resume_unwind(panic);
        }
        out
    }
}

impl Drop for CryptoPool {
    fn drop(&mut self) {
        {
            let mut state = self
                .shared
                .state
                .lock()
                .expect("crypto pool mutex poisoned");
            state.shutdown = true;
        }
        self.shared.available.notify_all();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

fn worker_loop(shared: &Shared) {
    loop {
        let job = {
            let mut state = shared.state.lock().expect("crypto pool mutex poisoned");
            loop {
                if let Some(job) = state.jobs.pop_front() {
                    break Some(job);
                }
                if state.shutdown {
                    break None;
                }
                state.idle_workers += 1;
                state = shared
                    .available
                    .wait(state)
                    .expect("crypto pool condvar poisoned");
                state.idle_workers -= 1;
            }
        };
        match job {
            Some(job) => job(),
            None => break,
        }
    }
}
