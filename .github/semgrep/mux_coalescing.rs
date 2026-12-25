// AST-only fragments, not compiled Rust. Runtime socket tests verify behavior.

// ok: parallax-mux-tail-capacity
fn mux_tail_append_len(buffered: usize, available: usize, capacity: usize) -> usize {
    available.min(capacity - buffered)
}
// ruleid: parallax-mux-tail-capacity
fn mux_tail_append_len(buffered: usize, available: usize, capacity: usize) -> usize {
    available
}
// ok: parallax-mux-tail-window
const SERVER_MUX_TAIL_HOLD: Duration = Duration::from_millis(5);
// ruleid: parallax-mux-tail-window
const SERVER_MUX_TAIL_HOLD: Duration = Duration::from_secs(5);

// ruleid: parallax-mux-tail-ready-deadline, parallax-mux-tail-full-fast-path, parallax-mux-tail-eof-source
async fn server_mux_target_reader_loop() {
    // ruleid: parallax-mux-tail-oldest-deadline
    tail_deadline = Some(Instant::now() + SERVER_MUX_TAIL_HOLD);
    // ruleid: parallax-mux-tail-eof-order
    downlink.send(MuxFrameKind::Fin, Vec::new()).await?;
    // ruleid: parallax-mux-tail-eof-order
    downlink.send_data_and_fin(payload).await?;
    // ruleid: parallax-mux-tail-bounded-append
    tail.extend_from_slice(input);
    // ruleid: parallax-mux-tail-ready-eof, parallax-mux-tail-eof-source
    if eof_ready {
        downlink.send(MuxFrameKind::Fin, Vec::new()).await?;
        return Ok(());
    }
}

// ok: parallax-mux-tail-ready-deadline, parallax-mux-tail-full-fast-path, parallax-mux-tail-eof-source
async fn server_mux_target_reader_loop() {
    loop {
        let read = if let Some(deadline) = tail_deadline {
            if Instant::now() >= deadline {
                flush_server_mux_tail(&downlink, &payload_pool, &mut tail, &mut tail_deadline).await?;
                continue;
            }
            match timeout_at(deadline, target_read.read(&mut target_buf)).await {
                Ok(read) => read,
                Err(_) => {
                    flush_server_mux_tail(&downlink, &payload_pool, &mut tail, &mut tail_deadline).await?;
                    continue;
                }
            }
        } else {
            target_read.read(&mut target_buf).await
        };
        if n == 0 {
            if !tail.is_empty() {
                let payload = std::mem::replace(&mut tail, payload_pool.take());
                // ok: parallax-mux-tail-eof-order
                downlink.send_data_and_fin(payload).await?;
            } else {
                // ok: parallax-mux-tail-eof-order
                downlink.send(MuxFrameKind::Fin, Vec::new()).await?;
            }
            payload_pool.put(tail);
            return Ok(());
        }
        let (n, eof_ready) = match drain_ready_tcp_read_detecting_eof(&target_read, &mut target_buf, n) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = downlink.reset().await;
                return Err(HandshakeServerError::Io(err));
            }
        };
        let delay = timing.sample_delay(&mut rng);
        if !delay.is_zero() {
            sleep(delay).await;
        }
        // ok: parallax-mux-tail-ready-eof, parallax-mux-tail-eof-source
        if eof_ready {
            let mut input = &target_buf.as_slice()[..n];
            if !tail.is_empty() {
                let take = mux_tail_append_len(tail.len(), input.len(), max_payload_len);
                // ok: parallax-mux-tail-bounded-append
                tail.extend_from_slice(&input[..take]);
                input = &input[take..];
                if input.is_empty() {
                    let payload = std::mem::replace(&mut tail, payload_pool.take());
                    downlink.send_data_and_fin(payload).await?;
                    payload_pool.put(tail);
                    return Ok(());
                }
                flush_server_mux_tail(&downlink, &payload_pool, &mut tail, &mut tail_deadline).await?;
            }
            let mut chunks = input.chunks(max_payload_len).peekable();
            while let Some(chunk) = chunks.next() {
                if chunks.peek().is_none() {
                    // ok: parallax-mux-tail-eof-order
                    downlink.send_data_and_fin(payload_pool.take_filled(chunk)).await?;
                } else {
                    downlink.send(MuxFrameKind::Data, payload_pool.take_filled(chunk)).await?;
                }
            }
            payload_pool.put(tail);
            return Ok(());
        }
        while !input.is_empty() {
            if tail.is_empty() && input.len() >= max_payload_len {
                downlink.send(MuxFrameKind::Data, payload_pool.take_filled(&input[..max_payload_len])).await?;
                input = &input[max_payload_len..];
                continue;
            }
            if tail.is_empty() {
                // ok: parallax-mux-tail-oldest-deadline
                tail_deadline = Some(received_at + SERVER_MUX_TAIL_HOLD);
            }
            // ruleid: parallax-mux-tail-bounded-append
            tail.extend_from_slice(input);
            if !input.is_empty() {
                // ruleid: parallax-mux-tail-bounded-append
                tail.extend_from_slice(input);
            }
            let take = mux_tail_append_len(tail.len(), input.len(), max_payload_len);
            // ok: parallax-mux-tail-bounded-append
            tail.extend_from_slice(&input[..take]);
            input = &input[take..];
            if tail.len() == max_payload_len {
                flush_server_mux_tail(&downlink, &payload_pool, &mut tail, &mut tail_deadline).await?;
            }
            // ruleid: parallax-mux-tail-bounded-append
            tail.extend_from_slice(input);
            if let Err(_) = Err::<(), ()>(()) {
                // ruleid: parallax-mux-tail-bounded-append
                tail.extend_from_slice(input);
            }
            if !input.is_empty() {
                // ruleid: parallax-mux-tail-bounded-append
                tail.extend_from_slice(&input[..take]);
            }
        }
    }
}

// ok: parallax-mux-tail-eof-detection
fn drain_ready_tcp_read_detecting_eof() {
    while filled < buf.len() {
        match reader.try_read(&mut buf.as_mut_slice()[filled..]) {
            Ok(0) => return Ok((filled, true)),
            Ok(n) => {
                filled += n;
                buf.note_written(filled);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
            Err(err) => return Err(err),
        }
    }
    Ok((filled, false))
}
// ruleid: parallax-mux-tail-eof-detection
fn drain_ready_tcp_read_detecting_eof() {
    match reader.try_read(&mut buf.as_mut_slice()[filled..]) {
        Ok(0) => Ok((filled, true)),
        Ok(n) => Ok((filled + n, false)),
        Err(_) => Ok((filled, true)),
    }
}

// ok: parallax-mux-tail-flush
async fn flush_server_mux_tail() {
    *deadline = None;
    if !tail.is_empty() {
        let payload = std::mem::replace(tail, payload_pool.take());
        downlink.send(MuxFrameKind::Data, payload).await?;
    }
    Ok(())
}
// ruleid: parallax-mux-tail-flush
async fn flush_server_mux_tail() {
    *deadline = None;
    tail.clear();
    Ok(())
}
