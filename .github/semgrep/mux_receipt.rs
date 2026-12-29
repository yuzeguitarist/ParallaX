// AST fixtures; channel/socket tests establish the runtime publication contract.
// ok: parallax-mux-receipt-monotone-claim
fn claim_mux_publication(first_publication: &AtomicBool) -> bool {
    !first_publication.swap(true, Ordering::AcqRel)
}
// ruleid: parallax-mux-receipt-monotone-claim
fn claim_mux_publication(first_publication: &AtomicBool) -> bool { true }

impl ServerMuxStreamTx {
    // ok: parallax-mux-receipt-normal-publication
    async fn send() {
        let charge = match payload.is_empty() { true => None, false => Some(charge().await) };
        let permit = self.frames.reserve().await.map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;
        if matches!(kind, MuxFrameKind::Data | MuxFrameKind::Datagram | MuxFrameKind::Fin | MuxFrameKind::Reset) { claim_mux_publication(&self.first_publication); }
        let frame = MuxFrame { stream_id: self.stream_id, kind, payload };
        permit.send(Charged::new(frame, charge));
        self.wake.notify_one();
        Ok(())
    }
    // ruleid: parallax-mux-receipt-normal-publication
    async fn send() { if claim_mux_publication(&self.first_publication) { permit.send(frame); } }
    // ok: parallax-mux-receipt-fallback-publication
    async fn send_receipt_if_unanswered() {
        if self.first_publication.load(Ordering::Acquire) { return Ok(()); }
        let permit = self.frames.reserve().await.map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;
        if claim_mux_publication(&self.first_publication) {
            let receipt = MuxFrame { stream_id: self.stream_id, kind: MuxFrameKind::Data, payload: Vec::new() };
            permit.send(Charged::new(receipt, None));
            self.wake.notify_one();
        }
        Ok(())
    }
    // ruleid: parallax-mux-receipt-fallback-publication
    async fn send_receipt_if_unanswered() { self.frames.send(frame).await; }
    // ok: parallax-mux-receipt-paired-publication
    async fn send_data_and_fin() {
        if self.frames.max_capacity() >= 2 {
            let charge = charge().await;
            let mut permits = self.frames.reserve_many(2).await.map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;
            claim_mux_publication(&self.first_publication);
            if let Some(data_permit) = permits.next() {
                let data = MuxFrame { stream_id: self.stream_id, kind: MuxFrameKind::Data, payload };
                data_permit.send(Charged::new(data, Some(charge)));
            }
            if let Some(fin_permit) = permits.next() {
                let fin = MuxFrame { stream_id: self.stream_id, kind: MuxFrameKind::Fin, payload: Vec::new() };
                fin_permit.send(Charged::new(fin, None));
            }
            self.wake.notify_one();
            return Ok(());
        }
        self.send(MuxFrameKind::Data, payload).await?;
        self.send(MuxFrameKind::Fin, Vec::new()).await
    }
    // ruleid: parallax-mux-receipt-paired-publication
    async fn send_data_and_fin() { self.frames.reserve_many(2).await?.next().unwrap().send(frame); }
    fn bypass() {
        // ruleid: parallax-mux-receipt-no-state-bypass
        self.first_publication.store(false, Ordering::Release);
        // ruleid: parallax-mux-receipt-no-state-bypass
        self.receipt_deadline = Instant::now();
    }
}
async fn handle_local_mux_connection_with_cid() {
    // ruleid: parallax-mux-receipt-no-client-upload-gate
    tokio::time::sleep(MUX_CARRIER_SUSPECT_AFTER).await;
    // ruleid: parallax-mux-receipt-no-client-upload-gate
    time::sleep(MUX_CARRIER_SUSPECT_AFTER).await;
    // ruleid: parallax-mux-receipt-no-client-upload-gate
    time::sleep_until(deadline).await;
}
async fn relay_mux_stream() {
    // ruleid: parallax-mux-receipt-no-client-upload-gate
    sleep(MUX_CARRIER_SUSPECT_AFTER).await;
    // ruleid: parallax-mux-receipt-no-client-upload-gate
    tokio::time::sleep_until(deadline).await;
}
