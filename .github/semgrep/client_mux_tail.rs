// AST fixtures for the reviewed private TCP producer. Runtime behavior is
// covered separately by actual sockets and paused-time tests.

// ok: parallax-client-mux-tail-window, parallax-client-mux-tail-private-window
const CLIENT_TCP_MUX_TAIL_HOLD: Duration = Duration::from_millis(1);
// ruleid: parallax-client-mux-tail-window
const CLIENT_TCP_MUX_TAIL_HOLD: Duration = Duration::from_millis(50);
// ruleid: parallax-client-mux-tail-private-window
pub const CLIENT_TCP_MUX_TAIL_HOLD: Duration = Duration::from_millis(1);

// ok: parallax-client-mux-tail-capacity
fn client_mux_tail_append_len(buffered: usize, available: usize, capacity: usize) -> usize {
    available.min(capacity - buffered)
}

// ok: parallax-client-mux-tail-cancel-cleanup
impl Drop for ClientMuxUploadTail {
    fn drop(&mut self) {
        // Cancellation never sends asynchronously; recycle only uncommitted
        // local bytes, including a tail parked behind channel backpressure.
        self.pool.put(std::mem::take(&mut self.bytes));
    }
}

// ok: parallax-client-mux-tail-flush
async fn flush_client_mux_upload_tail(
    frame_tx: &ClientMuxStreamTx,
    stream_id: u32,
    tail: &mut ClientMuxUploadTail,
    deadline: &mut Option<Instant>,
) -> Result<(), ClientRuntimeError> {
    *deadline = None;
    if !tail.bytes.is_empty() {
        // Reserve first so cancellation or receiver closure leaves the bytes
        // owned by the synchronous pool-return guard, never a pending send.
        let slot = frame_tx
            .reserve()
            .await
            .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;
        let payload = std::mem::replace(&mut tail.bytes, tail.pool.take());
        slot.send(MuxFrame {
            stream_id,
            kind: MuxFrameKind::Data,
            payload,
        });
    }
    Ok(())
}

// ok: parallax-client-mux-tail-producer
async fn client_mux_upload_loop<L>(
    mut local_read: L,
    frame_tx: ClientMuxStreamTx,
    stream_id: u32,
    chunk_size: usize,
    cid: u64,
    payload_pool: MuxPayloadPool,
    hold: Duration,
    read_buffer_len: usize,
    // Set once the stream's Reset is in its queue, so that the caller sends no other.
    reset_queued: &AtomicBool,
) -> Result<(), ClientRuntimeError>
where
    L: LocalReader,
{
    let mut local_buf = vec![0_u8; read_buffer_len];
    let max_payload_len = MuxFrame::max_payload_len(chunk_size);
    if max_payload_len == 0 {
        return Err(ClientRuntimeError::TlsRecord(
            crate::tls::record::TlsRecordError::PayloadTooLarge(0),
        ));
    }
    let mut tail = ClientMuxUploadTail {
        bytes: if hold.is_zero() {
            Vec::new()
        } else {
            payload_pool.take()
        },
        pool: payload_pool.clone(),
    };
    let mut tail_deadline = None;

    loop {
        // Check before polling even an always-ready socket. New input must not
        // postpone the oldest byte, and timeout_at alone polls its I/O first.
        let read = if let Some(deadline) = tail_deadline {
            if Instant::now() >= deadline {
                flush_client_mux_upload_tail(&frame_tx, stream_id, &mut tail, &mut tail_deadline)
                    .await?;
                continue;
            }
            match timeout_at(deadline, local_read.read(&mut local_buf)).await {
                Ok(read) => read,
                Err(_) => {
                    flush_client_mux_upload_tail(
                        &frame_tx,
                        stream_id,
                        &mut tail,
                        &mut tail_deadline,
                    )
                    .await?;
                    continue;
                }
            }
        } else {
            local_read.read(&mut local_buf).await
        };
        let mut n = match read {
            Ok(n) => n,
            Err(err) => {
                // What was read before a local RST still belongs to the server, so
                // the stream's Reset takes its turn behind it, as a Fin would.
                flush_client_mux_upload_tail(&frame_tx, stream_id, &mut tail, &mut tail_deadline)
                    .await?;
                send_mux_frame(&frame_tx, stream_id, MuxFrameKind::Reset, Vec::new()).await?;
                reset_queued.store(true, Ordering::Release);
                return Err(err.into());
            }
        };
        #[cfg(test)]
        CLIENT_MUX_UPLOAD_READ_BYTES.fetch_add(n as u64, Ordering::Relaxed);
        if n == 0 {
            if !tail.bytes.is_empty() && frame_tx.max_capacity() >= 2 {
                // Reserve both slots up front so the writer sees tail Data + Fin
                // back-to-back and coalesces them into a single outer TLS record
                // when they fit, while cancellation still recycles uncommitted bytes.
                let mut slots = frame_tx
                    .reserve_many(2)
                    .await
                    .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;
                let payload = std::mem::replace(&mut tail.bytes, tail.pool.take());
                slots.next().expect("reserved data slot").send(MuxFrame {
                    stream_id,
                    kind: MuxFrameKind::Data,
                    payload,
                });
                slots.next().expect("reserved fin slot").send(MuxFrame {
                    stream_id,
                    kind: MuxFrameKind::Fin,
                    payload: Vec::new(),
                });
                return Ok(());
            }
            flush_client_mux_upload_tail(&frame_tx, stream_id, &mut tail, &mut tail_deadline)
                .await?;
            send_mux_frame(&frame_tx, stream_id, MuxFrameKind::Fin, Vec::new()).await?;
            return Ok(());
        }
        let received_at = Instant::now();
        if !hold.is_zero() && tail.bytes.is_empty() {
            tail_deadline = Some(received_at + hold);
        }
        // Held reads are appended before polling again: the drain helper's Err
        // cannot report a successfully consumed partial prefix. The zero-hold
        // path keeps its original opportunistic-drain behavior.
        if hold.is_zero() {
            n = local_read.drain_ready(&mut local_buf, n)?;
            for chunk in local_buf[..n].chunks(max_payload_len) {
                send_mux_frame(
                    &frame_tx,
                    stream_id,
                    MuxFrameKind::Data,
                    payload_pool.take_filled(chunk),
                )
                .await?;
            }
        } else {
            let mut input = &local_buf[..n];
            while !input.is_empty() {
                if tail.bytes.is_empty() {
                    // Full-frame sends can block; a remaining short suffix
                    // keeps this read's original receipt time, never a new hold.
                    tail_deadline = Some(received_at + hold);
                }
                let take =
                    client_mux_tail_append_len(tail.bytes.len(), input.len(), max_payload_len);
                tail.bytes.extend_from_slice(&input[..take]);
                input = &input[take..];
                if tail.bytes.len() == max_payload_len {
                    flush_client_mux_upload_tail(
                        &frame_tx,
                        stream_id,
                        &mut tail,
                        &mut tail_deadline,
                    )
                    .await?;
                }
            }
        }
        tracing::trace!(
            cid,
            stream_id,
            bytes = n,
            "queued client mux upload payload"
        );
    }
}

// ok: parallax-client-mux-tail-socks-boundary
async fn handle_local_mux_connection_with_cid(
    mut local: TcpStream,
    mux_pool: ClientMuxPool,
    cid: u64,
) -> Result<(), ClientRuntimeError> {
    tune_tcp_stream(&local)?;
    let request = accept_local_socks_connect(&mut local).await?;
    tracing::debug!(
        cid,
        task_name = "client-mux-connection",
        "accepted SOCKS connection for mux session"
    );
    let (local_read, local_write) = local.into_split();
    relay_mux_stream(
        request.host,
        request.port,
        local_read,
        local_write,
        &mux_pool,
        cid,
    )
    .await
}

// ok: parallax-client-mux-tail-tcp-boundary
pub(crate) async fn relay_mux_stream<L, W>(
    host: String,
    port: u16,
    mut local_read: L,
    local_write: W,
    mux_pool: &ClientMuxPool,
    cid: u64,
) -> Result<(), ClientRuntimeError>
where
    L: LocalReader,
    W: LocalWriter,
{
    let mut local_write = Some(local_write);
    let mut connect_request: Option<ConnectRequest> = None;
    let mut retried = false;

    let (mux, stream_permit, stream_id, frame_tx, outcome_rx, cancel_tx, upload_abort_rx) = loop {
        // Reserve a substream slot on a session that has one free, opening a new
        // session if every existing session is saturated. The permit is held for the
        // whole connection: it bounds each session to `max_concurrent_streams`
        // substreams WITHOUT capping the client's total concurrent connections.
        let (mux, stream_permit) = mux_pool.acquire().await?;
        let req = match connect_request.take() {
            Some(existing) => existing,
            None => {
                let initial_payload_cap =
                    MuxFrame::max_open_initial_payload_len(&host, mux.chunk_size);
                let initial_payload =
                    initial_payload::read_initial_payload(&mut local_read, initial_payload_cap)
                        .await
                        .map_err(ClientRuntimeError::Io)?;
                ConnectRequest {
                    host: host.clone(),
                    port,
                    initial_payload,
                }
            }
        };

        // QUIC fast plane: open a dedicated bidi for this substream and relay it
        // natively (its own per-substream codec), independent of every other substream.
        if let MuxCarrier::Quic {
            conn,
            session_keys,
            traffic,
            authority,
            accept_language,
            ..
        } = &mux.carrier
        {
            if conn.is_closed()
                || conn.relay_failed()
                || mux_pool.signals.current_epoch() != mux.epoch
            {
                mux_pool.observe_relay_path_stall(conn, mux.epoch);
                drop(stream_permit);
                drop(mux);
                if !retried && !mux_pool.is_shut_down() {
                    tracing::debug!(
                        cid,
                        "pooled QUIC mux carrier died before Open; retrying on a fresh session"
                    );
                    connect_request = Some(req);
                    retried = true;
                    continue;
                }
                abort_local_writer(&mut local_write);
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "QUIC mux carrier closed before Open",
                )
                .into());
            }
            let _stream_permit = stream_permit;
            return client_mux_quic_substream(
                local_read,
                local_write.take().expect("local_write present"),
                conn.clone(),
                session_keys,
                *traffic,
                req,
                authority,
                accept_language.as_deref(),
                cid,
                mux_pool,
                mux.epoch,
            )
            .await;
        }

        // TCP path: serialize this substream's frames onto the shared record stream.
        let MuxCarrier::Tcp {
            uplink,
            register_tx,
            ..
        } = &mux.carrier
        else {
            unreachable!("QUIC carrier handled above");
        };
        let connect_payload = req.encode()?;

        // Wait for BOTH writer and reader queue capacity before consuming
        // `local_write` or queuing `Open`: if a pooled session died before
        // `Open` is committed, retry ONCE on a fresh session with the exact
        // same `ConnectRequest` (`initial_payload`) and untouched `local_write`.
        let open_slot = match uplink.control.reserve().await {
            Ok(slot) => slot,
            Err(err) => {
                if !retried && !mux_pool.is_shut_down() {
                    tracing::debug!(
                        cid,
                        "pooled TCP mux writer died before Open; retrying on a fresh session"
                    );
                    connect_request = Some(req);
                    retried = true;
                    continue;
                }
                abort_local_writer(&mut local_write);
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()).into());
            }
        };
        let register_slot = match register_tx.reserve().await {
            Ok(slot) => slot,
            Err(_) => {
                drop(open_slot);
                if !retried && !mux_pool.is_shut_down() {
                    tracing::debug!(
                        cid,
                        "pooled TCP mux reader died before Open; retrying on a fresh session"
                    );
                    connect_request = Some(req);
                    retried = true;
                    continue;
                }
                abort_local_writer(&mut local_write);
                return Err(
                    io::Error::new(io::ErrorKind::BrokenPipe, "client mux reader is gone").into(),
                );
            }
        };
        if uplink.is_closed()
            || register_tx.is_closed()
            || mux_pool.signals.current_epoch() != mux.epoch
        {
            drop(register_slot);
            drop(open_slot);
            if !retried && !mux_pool.is_shut_down() {
                tracing::debug!(
                    cid,
                    "pooled TCP mux carrier closed before Open; retrying on a fresh session"
                );
                connect_request = Some(req);
                retried = true;
                continue;
            }
            abort_local_writer(&mut local_write);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "client mux carrier closed before Open",
            )
            .into());
        }

        // The application's first bytes are in `connect_payload` now; do not
        // hold a second copy for as long as the stream lives.
        drop(req);
        let stream_id = next_mux_stream_id(&mux.next_stream_id);
        let open_frame = MuxFrame {
            stream_id,
            kind: MuxFrameKind::Open,
            payload: connect_payload,
        };
        let stream_permit = Arc::new(stream_permit);
        let (frame_tx, data_rx) = uplink.new_byte_stream_channel(Some(Arc::clone(&stream_permit)));
        let (outcome_tx, outcome_rx) = oneshot::channel();
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let (upload_abort_tx, upload_abort_rx) = oneshot::channel();
        // Synchronous, non-yielding commit: register the download half with the
        // reader BEFORE announcing the stream, so an immediate server response
        // can never race ahead of the write half.
        register_slot.send(ClientStreamControl::Register(ClientStreamRegistration {
            stream_id,
            local_write: MuxDownloadWriter::new(local_write.take().expect("local_write present")),
            outcome_tx,
            epoch: Some((mux_pool.signals.epoch.subscribe(), mux.epoch)),
            cancel_rx: Some(cancel_rx),
            upload_abort_tx: Some(upload_abort_tx),
        }));
        open_slot.send(ClientUplinkControl::Open {
            frame: open_frame,
            data_rx,
        });
        break (
            mux,
            stream_permit,
            stream_id,
            frame_tx,
            outcome_rx,
            cancel_tx,
            upload_abort_rx,
        );
    };

    let MuxCarrier::Tcp {
        uplink,
        register_tx,
        payload_pool,
    } = &mux.carrier
    else {
        unreachable!("QUIC carrier returned above");
    };
    // From here the stream exists on both ends. If the caller drops this future
    // (an embedder cancelling a flow), the guard still resets the server side,
    // cancels any detached local writer shutdown, releases the reader's
    // download half, and holds `stream_permit` until PurgeAndReset/Deregister
    // are enqueued so a waiting Open cannot jump ahead of Reset on the wire.
    let mut teardown = MuxStreamTeardown::armed(
        uplink.clone(),
        register_tx.clone(),
        stream_id,
        Some(cancel_tx),
        Some(stream_permit),
    );

    let upload_reset_queued = AtomicBool::new(false);
    let upload = client_mux_upload_loop(
        local_read,
        frame_tx,
        stream_id,
        mux.chunk_size,
        cid,
        payload_pool.clone(),
        if mux_pool.traffic.max_delay_ms == 0 {
            CLIENT_TCP_MUX_TAIL_HOLD
        } else {
            Duration::ZERO
        },
        mux_pool
            .limits
            .read_buffer_len(MuxFrame::max_payload_len(mux.chunk_size)),
        &upload_reset_queued,
    );
    let download = client_mux_await_download(outcome_rx, cid);
    // Wait for BOTH halves. A clean server Fin (DownloadOutcome::Fin -> Ok)
    // resolves the download future but must NOT cancel the upload: the local app
    // may still be sending (TCP half-close), and the server deliberately keeps
    // its client->target write half open on Fin. Once download finishes cleanly,
    // keep draining the upload until local EOF while also waking promptly if the
    // server later sends Reset for this stream or the carrier closes.
    let relay = async {
        let mut upload = std::pin::pin!(upload);
        let mut download = std::pin::pin!(download);
        enum FirstDone {
            Upload(Result<(), ClientRuntimeError>),
            Download(Result<(), ClientRuntimeError>),
        }
        let first = tokio::select! {
            res = &mut upload => FirstDone::Upload(res),
            res = &mut download => FirstDone::Download(res),
        };
        match first {
            FirstDone::Upload(Err(err)) | FirstDone::Download(Err(err)) => Err(err),
            FirstDone::Upload(Ok(())) => download.await,
            FirstDone::Download(Ok(())) => {
                let upload_aborted = async {
                    if upload_abort_rx.await.is_ok() {
                        return;
                    }
                    std::future::pending::<()>().await;
                };
                tokio::select! {
                    // Check a finished upload ahead of trailing carrier closure
                    // so simultaneous Fin/close does not clobber a completed stream.
                    biased;
                    res = &mut upload => res,
                    () = upload_aborted => Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "mux stream reset or carrier ended during half-closed upload",
                    )
                    .into()),
                    () = uplink.closed() => Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "TCP mux carrier closed during half-closed upload",
                    )
                    .into()),
                }
            }
        }
    };
    let mut epoch = mux_pool.signals.epoch.subscribe();
    let result = tokio::select! {
        biased;
        // After a clean download FIN there is no writer task left to report
        // retirement. The remaining upload can be parked on the local reader.
        () = epoch_left(&mut epoch, mux.epoch) => {
            teardown.cancel_download();
            teardown.disarm();
            return Err(io::Error::new(io::ErrorKind::ConnectionReset, "TCP mux carrier retired").into());
        }
        res = relay => res,
    };

    // Tear the stream down on both ends so it cannot leak when it ended without a
    // server Fin/Reset (e.g. the local upload half errored before a clean Fin).
    // On error, delegate PurgeAndReset/Deregister to `MuxStreamTeardown::drop`
    // (which uses non-blocking `try_send` and spawns a bounded detached task
    // holding `stream_permit` only when a channel is full) so callers never
    // block up to `CLIENT_MUX_WRITE_STALL_TIMEOUT` behind a stalling carrier.
    if result.is_err() {
        teardown.cancel_download();
        if upload_reset_queued.load(Ordering::Acquire) {
            teardown.clear_reset();
        }
        if mux_pool.signals.current_epoch() != mux.epoch {
            teardown.disarm();
        }
        return result;
    }
    teardown.clear_reset();
    let _ = register_tx
        .send(ClientStreamControl::Deregister(stream_id))
        .await;
    teardown.disarm();
    result
}

// A reviewed-looking tail does not excuse rewriting the caller's traffic policy.
// ruleid: parallax-client-mux-tail-tcp-boundary
pub(crate) async fn relay_mux_stream<L, W>(local_read: L, mux_pool: &ClientMuxPool, cid: u64) {
    open_slot.send(open_frame);
    // ruleid: parallax-client-mux-tail-gate-immutable
    let mut mux_pool = mux_pool.clone();
    // ruleid: parallax-client-mux-tail-gate-immutable
    mux_pool.traffic.max_delay_ms = 0;
    {
        // ruleid: parallax-client-mux-tail-gate-immutable
        let mux_pool = mux_pool.clone();
    }
    // ruleid: parallax-client-mux-tail-gate-immutable
    let (mut mux_pool, _unused) = (mux_pool, ());
    // ruleid: parallax-client-mux-tail-gate-immutable
    let policy = &mut mux_pool.traffic;
    // ruleid: parallax-client-mux-tail-gate-immutable
    mux_pool.traffic.max_delay_ms &= 0;
    let upload = client_mux_upload_loop(
        local_read,
        frame_tx,
        stream_id,
        mux.chunk_size,
        cid,
        payload_pool.clone(),
        // ok: parallax-client-mux-tail-gate-immutable
        if mux_pool.traffic.max_delay_ms == 0 {
            CLIENT_TCP_MUX_TAIL_HOLD
        } else {
            Duration::ZERO
        },
        mux_pool
            .limits
            .read_buffer_len(MuxFrame::max_payload_len(mux.chunk_size)),
        &upload_reset_queued,
    );
    let download = client_mux_await_download(outcome_rx, cid);
}

// A retry without a bound that also forgets the bytes already read.
// ruleid: parallax-client-mux-tail-tcp-boundary
pub(crate) async fn relay_mux_stream<L, W>(local_read: L, mux_pool: &ClientMuxPool, cid: u64) {
    loop {
        let (mux, stream_permit) = mux_pool.acquire().await?;
        let open_slot = match frame_tx.reserve().await {
            Ok(slot) => slot,
            Err(_) => continue,
        };
        open_slot.send(open_frame);
        break;
    }
}

// Data and Fin queued separately, with Fin first and a failure ignored.
// ruleid: parallax-client-mux-tail-producer
async fn client_mux_upload_loop() {
    if n == 0 {
        let _ = send_mux_frame(&frame_tx, stream_id, MuxFrameKind::Fin, Vec::new()).await;
        flush_client_mux_upload_tail(&frame_tx, stream_id, &mut tail, &mut tail_deadline).await?;
        return Ok(());
    }
}

// ruleid: parallax-client-mux-tail-capacity
fn client_mux_tail_append_len(buffered: usize, available: usize, capacity: usize) -> usize { available }
// ruleid: parallax-client-mux-tail-cancel-cleanup
impl Drop for ClientMuxUploadTail { fn drop(&mut self) {} }
// ruleid: parallax-client-mux-tail-flush
async fn flush_client_mux_upload_tail() { Ok(()) }
// ruleid: parallax-client-mux-tail-producer
async fn client_mux_upload_loop() { Ok(()) }
// ruleid: parallax-client-mux-tail-tcp-boundary
async fn relay_mux_stream() { Ok(()) }
// ruleid: parallax-client-mux-tail-socks-boundary
async fn handle_local_mux_connection_with_cid() { Ok(()) }
// ruleid: parallax-client-mux-tail-socks-boundary
async fn handle_local_mux_connection_with_cid(mut local: TcpStream, mux_pool: ClientMuxPool, cid: u64) {
    tune_tcp_stream(&local)?;
    let (local_read, local_write) = local.into_split();
    relay_mux_stream(String::new(), 0, local_read, local_write, &mux_pool, cid).await
}
fn bad_caller() {
  // ruleid: parallax-client-mux-tail-callsite
  client_mux_upload_loop(local_read, frame_tx.clone(), stream_id, mux.chunk_size, cid, payload_pool.clone(), Duration::from_millis(mux_pool.traffic.max_delay_ms));
}
