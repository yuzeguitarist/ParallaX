use super::tests::padded_codec;
use super::*;
use rand::{rngs::StdRng, SeedableRng};
use tokio::io::duplex;

#[tokio::test]
async fn client_run_rejects_non_loopback_listen_before_binding() {
    // F-021 regression: client::runtime::run must enforce Config::validate
    // (including loopback-only SOCKS5 listen) even when callers construct or
    // mutate Config programmatically.
    use crate::config::{ClientConfig, CryptoConfig, SecretSource, TransportConfig, UdpConfig};
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let mut psk = [0u8; 32];
    for (i, b) in psk.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(13);
    }
    let cfg =
        Config {
            mode: Mode::Client,
            crypto: CryptoConfig {
                psk: SecretSource::Inline(STANDARD.encode(psk)),
                absolute_key: None,
            },
            traffic: TrafficConfig::default(),
            udp: UdpConfig::default(),
            transport: TransportConfig::default(),
            client: Some(ClientConfig {
                listen: "0.0.0.0:0".parse().unwrap(),
                server_addr: "127.0.0.1:443".to_owned(),
                sni: "example.com".to_owned(),
                server_public_key: STANDARD.encode([0x11u8; 32]),
                server_identity_public_key: STANDARD
                    .encode(vec![0x22u8; crate::crypto::mldsa::public_key_bytes()]),
                pq_mode: crate::crypto::pq::PqMode::Legacy,
                data_aead: crate::config::DataAeadPolicy::Auto,
                accept_language: None,
            }),
            server: None,
        };
    let err = run(cfg).await.unwrap_err();
    assert!(
        matches!(err, ClientRuntimeError::Config(ConfigError::UnsafeClientListen(addr)) if !addr.ip().is_loopback()),
        "expected UnsafeClientListen, got {err:?}"
    );
}

#[tokio::test]
async fn single_stream_download_aborts_local_writer_on_codec_failure_and_unauthenticated_tcp_eof() {
    // F-022 & F-024 regressions:
    // 1. Single-record codec corruption must call LocalWriter::abort().
    // 2. Record-aligned TCP EOF without an authenticated EOF marker must call
    //    LocalWriter::abort() and return Err (never graceful shutdown).
    // 3. Valid records + authenticated EOF marker must call LocalWriter::shutdown()
    //    cleanly and return Ok.
    // 4. Truncated trailing TLS record bytes after an authenticated EOF marker
    //    (deferred_read_error) must reject and abort rather than succeeding cleanly.
    // 5. A stalled LocalWriter::shutdown() after authenticated EOF must abort
    //    and return Err rather than reporting Ok.
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;
    use std::task::{Context, Poll};
    use tokio::io::AsyncWrite;

    struct RecordingWriter {
        written: Arc<std::sync::Mutex<Vec<u8>>>,
        aborted: Arc<AtomicBool>,
        shut_down: Arc<AtomicBool>,
        fail_shutdown: bool,
    }
    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.written.lock().unwrap().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.fail_shutdown {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "simulated shutdown failure",
                )));
            }
            self.shut_down.store(true, Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }
    }
    impl LocalWriter for RecordingWriter {
        fn abort(self: Box<Self>) {
            self.aborted.store(true, Ordering::SeqCst);
        }
    }

    let make_codec = || {
        DataRecordCodec::new(
            crate::crypto::session::AeadCodec::new([0x31u8; 32], [0x42u8; 12]),
            crate::traffic::PaddingProfile::new(0, 0).unwrap(),
            crate::protocol::data::SERVER_TO_CLIENT_AAD,
        )
    };
    let mut rng = StdRng::seed_from_u64(0xF022);

    // Case 1: single-record codec corruption -> aborted, not shut down.
    let mut seal = make_codec();
    let rec1 = seal.seal(b"prefix-", &mut rng).unwrap();
    let mut bad_rec2 = seal.seal(b"corrupted", &mut rng).unwrap();
    *bad_rec2.last_mut().unwrap() ^= 0xff;
    let (mut tx, rx) = duplex(8192);
    tx.write_all(&rec1).await.unwrap();
    tx.write_all(&bad_rec2).await.unwrap();
    drop(tx);
    let aborted = Arc::new(AtomicBool::new(false));
    let shut_down = Arc::new(AtomicBool::new(false));
    let mut writer = Some(RecordingWriter {
        written: Arc::new(std::sync::Mutex::new(Vec::new())),
        aborted: Arc::clone(&aborted),
        shut_down: Arc::clone(&shut_down),
        fail_shutdown: false,
    });
    let res = client_download_loop(
        TcpLegReader::buffered(rx),
        &mut writer,
        make_codec(),
        Arc::new(AtomicU64::new(relay_now_millis())),
        1,
        ClientRelayLimits::STANDARD,
    )
    .await;
    assert!(res.is_err());
    assert!(
        aborted.load(Ordering::SeqCst),
        "codec failure must abort local writer"
    );
    assert!(!shut_down.load(Ordering::SeqCst));

    // Case 2: record-aligned TCP EOF without authenticated EOF record -> aborted + Err.
    let mut seal = make_codec();
    let rec1 = seal.seal(b"partial-response", &mut rng).unwrap();
    let (mut tx, rx) = duplex(8192);
    tx.write_all(&rec1).await.unwrap();
    drop(tx);
    let aborted = Arc::new(AtomicBool::new(false));
    let shut_down = Arc::new(AtomicBool::new(false));
    let written = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut writer = Some(RecordingWriter {
        written: Arc::clone(&written),
        aborted: Arc::clone(&aborted),
        shut_down: Arc::clone(&shut_down),
        fail_shutdown: false,
    });
    let res = client_download_loop(
        TcpLegReader::buffered(rx),
        &mut writer,
        make_codec(),
        Arc::new(AtomicU64::new(relay_now_millis())),
        2,
        ClientRelayLimits::STANDARD,
    )
    .await;
    assert!(
        res.is_err(),
        "bare record-aligned TCP EOF must fail as truncation"
    );
    assert!(
        aborted.load(Ordering::SeqCst),
        "truncated TCP EOF must abort local writer"
    );
    assert!(!shut_down.load(Ordering::SeqCst));
    assert_eq!(*written.lock().unwrap(), b"partial-response");

    // Case 3: valid records + authenticated EOF record -> clean shutdown + Ok.
    let mut seal = make_codec();
    let mut wire = seal.seal(b"full-", &mut rng).unwrap();
    wire.extend_from_slice(&seal.seal(b"response", &mut rng).unwrap());
    seal.seal_eof_into(&mut rng, &mut wire).unwrap();
    let (mut tx, rx) = duplex(8192);
    tx.write_all(&wire).await.unwrap();
    drop(tx);
    let aborted = Arc::new(AtomicBool::new(false));
    let shut_down = Arc::new(AtomicBool::new(false));
    let written = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut writer = Some(RecordingWriter {
        written: Arc::clone(&written),
        aborted: Arc::clone(&aborted),
        shut_down: Arc::clone(&shut_down),
        fail_shutdown: false,
    });
    let res = client_download_loop(
        TcpLegReader::buffered(rx),
        &mut writer,
        make_codec(),
        Arc::new(AtomicU64::new(relay_now_millis())),
        3,
        ClientRelayLimits::STANDARD,
    )
    .await;
    assert!(res.is_ok(), "authenticated EOF must succeed");
    assert!(!aborted.load(Ordering::SeqCst));
    assert!(shut_down.load(Ordering::SeqCst));
    assert_eq!(*written.lock().unwrap(), b"full-response");

    // Case 4: truncated trailing TLS record bytes immediately after an
    // authenticated EOF record (both single-record and batched paths) must
    // surface deferred_read_error and abort instead of closing cleanly.
    for batched in [false, true] {
        let mut seal = make_codec();
        let mut wire = Vec::new();
        if batched {
            wire.extend_from_slice(&seal.seal(b"batch-body", &mut rng).unwrap());
        }
        seal.seal_eof_into(&mut rng, &mut wire).unwrap();
        // Append a truncated 3-byte TLS header fragment so try_read_record_into
        // records a non-clean-close deferred_read_error.
        wire.extend_from_slice(&[0x17, 0x03, 0x03]);
        let (mut tx, rx) = duplex(8192);
        tx.write_all(&wire).await.unwrap();
        drop(tx);
        let aborted = Arc::new(AtomicBool::new(false));
        let shut_down = Arc::new(AtomicBool::new(false));
        let mut writer = Some(RecordingWriter {
            written: Arc::new(std::sync::Mutex::new(Vec::new())),
            aborted: Arc::clone(&aborted),
            shut_down: Arc::clone(&shut_down),
            fail_shutdown: false,
        });
        let res = client_download_loop(
            TcpLegReader::buffered(rx),
            &mut writer,
            make_codec(),
            Arc::new(AtomicU64::new(relay_now_millis())),
            4,
            ClientRelayLimits::STANDARD,
        )
        .await;
        assert!(
            res.is_err(),
            "truncated trailing record after EOF must fail (batched={batched})"
        );
        assert!(
            aborted.load(Ordering::SeqCst),
            "truncated trailing record after EOF must abort local writer (batched={batched})"
        );
        assert!(!shut_down.load(Ordering::SeqCst));
    }

    // Case 5: failing/timed-out shutdown on authenticated EOF aborts AND returns Err.
    let mut seal = make_codec();
    let mut wire = Vec::new();
    seal.seal_eof_into(&mut rng, &mut wire).unwrap();
    let (mut tx, rx) = duplex(8192);
    tx.write_all(&wire).await.unwrap();
    drop(tx);
    let aborted = Arc::new(AtomicBool::new(false));
    let shut_down = Arc::new(AtomicBool::new(false));
    let mut writer = Some(RecordingWriter {
        written: Arc::new(std::sync::Mutex::new(Vec::new())),
        aborted: Arc::clone(&aborted),
        shut_down: Arc::clone(&shut_down),
        fail_shutdown: true,
    });
    let res = client_download_loop(
        TcpLegReader::buffered(rx),
        &mut writer,
        make_codec(),
        Arc::new(AtomicU64::new(relay_now_millis())),
        5,
        ClientRelayLimits::STANDARD,
    )
    .await;
    assert!(
        res.is_err(),
        "failed local writer shutdown must propagate Err after abort"
    );
    assert!(aborted.load(Ordering::SeqCst));
    assert!(!shut_down.load(Ordering::SeqCst));
}

#[tokio::test]
async fn mux_download_shutdown_is_bounded_and_interruptible_after_fin() {
    // F-023 regression: a LocalWriter that stalls inside poll_shutdown()
    // after server Fin must be aborted on both idle deadline expiry and
    // per-stream cancellation (even after the route was removed on Fin).
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;
    use std::task::{Context, Poll};
    use tokio::io::AsyncWrite;

    struct StallingShutdownWriter {
        aborted: Arc<AtomicBool>,
        shutdown_started: Arc<tokio::sync::Notify>,
    }
    impl AsyncWrite for StallingShutdownWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdown_started.notify_one();
            Poll::Pending
        }
    }
    impl LocalWriter for StallingShutdownWriter {
        fn abort(self: Box<Self>) {
            self.aborted.store(true, Ordering::SeqCst);
        }
    }

    // 1. Deadline expiry aborts stalled shutdown and releases the task.
    let aborted = Arc::new(AtomicBool::new(false));
    let shutdown_started = Arc::new(tokio::sync::Notify::new());
    let (tx, rx) = mpsc::channel(4);
    let terminal = StreamTerminal::new();
    let (outcome_tx, outcome_rx) = oneshot::channel();
    let task = tokio::spawn(client_mux_download_loop(
        MuxDownloadWriter::new(StallingShutdownWriter {
            aborted: Arc::clone(&aborted),
            shutdown_started: Arc::clone(&shutdown_started),
        }),
        rx,
        terminal.clone(),
        outcome_tx,
        Duration::from_millis(60),
        None,
        None,
    ));
    tx.send(DownloadEvent(b"body".to_vec())).await.unwrap();
    terminal.set(DownloadOutcome::Fin);
    drop(tx);
    timeout(Duration::from_secs(2), shutdown_started.notified())
        .await
        .expect("local shutdown must start");
    let outcome = timeout(Duration::from_secs(2), outcome_rx)
        .await
        .expect("stalled shutdown must hit idle deadline")
        .unwrap();
    assert!(matches!(outcome, DownloadOutcome::Reset));
    task.await.unwrap();
    assert!(aborted.load(Ordering::SeqCst));

    // 2. Per-stream cancellation aborts stalled shutdown immediately even
    //    with a long idle timeout and after Fin already closed events.
    let aborted = Arc::new(AtomicBool::new(false));
    let shutdown_started = Arc::new(tokio::sync::Notify::new());
    let (tx, rx) = mpsc::channel(4);
    let terminal = StreamTerminal::new();
    let (outcome_tx, outcome_rx) = oneshot::channel();
    let (cancel_tx, cancel_rx) = oneshot::channel();
    let task = tokio::spawn(client_mux_download_loop(
        MuxDownloadWriter::new(StallingShutdownWriter {
            aborted: Arc::clone(&aborted),
            shutdown_started: Arc::clone(&shutdown_started),
        }),
        rx,
        terminal.clone(),
        outcome_tx,
        Duration::from_secs(600),
        None,
        Some(cancel_rx),
    ));
    terminal.set(DownloadOutcome::Fin);
    drop(tx);
    timeout(Duration::from_secs(2), shutdown_started.notified())
        .await
        .expect("local shutdown must start");
    drop(cancel_tx);
    let outcome = timeout(Duration::from_secs(2), outcome_rx)
        .await
        .expect("per-stream cancel must interrupt stalled shutdown")
        .unwrap();
    assert!(matches!(outcome, DownloadOutcome::Reset));
    task.await.unwrap();
    assert!(aborted.load(Ordering::SeqCst));
}

#[tokio::test]
async fn mux_download_requires_an_explicit_fin_when_the_sender_disappears() {
    let (tx, rx) = oneshot::channel();
    drop(tx);
    assert!(matches!(
        client_mux_await_download(rx, 1).await,
        Err(ClientRuntimeError::Io(err)) if err.kind() == io::ErrorKind::ConnectionReset
    ));
}

#[tokio::test]
async fn mux_reader_resets_unfinished_streams_on_record_aligned_carrier_eof() {
    // F-024 regression: record-aligned carrier TCP EOF must mark streams
    // that did not receive an authenticated MuxFrameKind::Fin as Reset,
    // while streams that did receive Fin stay Fin.
    let (register_tx, register_rx) = mpsc::channel::<ClientStreamControl>(4);
    let (fin_tx, fin_rx) = oneshot::channel();
    let (inflight_tx, inflight_rx) = oneshot::channel();
    let (_app1, w1) = duplex(1024);
    let (_app2, w2) = duplex(1024);
    register_tx
        .send(ClientStreamControl::Register(ClientStreamRegistration {
            stream_id: 1,
            local_write: MuxDownloadWriter::new(w1),
            outcome_tx: fin_tx,
            epoch: None,
            cancel_rx: None,
            upload_abort_tx: None,
        }))
        .await
        .unwrap();
    register_tx
        .send(ClientStreamControl::Register(ClientStreamRegistration {
            stream_id: 3,
            local_write: MuxDownloadWriter::new(w2),
            outcome_tx: inflight_tx,
            epoch: None,
            cancel_rx: None,
            upload_abort_tx: None,
        }))
        .await
        .unwrap();
    drop(register_tx);

    let (mut peer_write, reader_io) = duplex(8192);
    let mut seal = padded_codec(0x73);
    let mut rng = StdRng::seed_from_u64(0xF024);
    let mut plain = Vec::new();
    MuxFrame::encode_borrowed_into(1, MuxFrameKind::Data, b"ok", &mut plain).unwrap();
    MuxFrame::encode_borrowed_into(1, MuxFrameKind::Fin, b"", &mut plain).unwrap();
    MuxFrame::encode_borrowed_into(3, MuxFrameKind::Data, b"truncated", &mut plain).unwrap();
    let rec = seal.seal(&plain, &mut rng).unwrap();
    peer_write.write_all(&rec).await.unwrap();
    // Record-aligned TCP EOF with stream 3 still unfinished (no MuxFrameKind::Fin).
    drop(peer_write);

    let loop_res = client_mux_reader_loop(
        SessionLegReader::new(reader_io, None),
        padded_codec(0x73),
        register_rx,
        99,
        Duration::from_secs(30),
        Arc::new(MuxCarrierHealth::new()),
        MUX_CARRIER_WATCHDOG,
        ClientRelayLimits::STANDARD,
    )
    .await;
    assert!(loop_res.is_ok());
    assert!(matches!(fin_rx.await.unwrap(), DownloadOutcome::Fin));
    assert!(matches!(inflight_rx.await.unwrap(), DownloadOutcome::Reset));
}
