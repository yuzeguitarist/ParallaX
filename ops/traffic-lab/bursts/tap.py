"""Records the TLS records of every connection that passes, as an observer on the wire would.

usage: tap.py OUT.jsonl socks PORT              direct arm: a SOCKS5 proxy
       tap.py OUT.jsonl fwd PORT HOST PORT      tunnel arm: a relay in front of the server
Each output line: flow, host, records [[ms, +up/-down length, type], ...]
"""
import asyncio, json, sys, time, signal
out, mode, port = open(sys.argv[1], "a", buffering=1), sys.argv[2], int(sys.argv[3])
flows, live = 0, {}

class Side:
    def __init__(s, sign, recs, t0): s.sign, s.recs, s.t0, s.head, s.skip, s.tls = sign, recs, t0, b"", 0, True
    def feed(s, d):
        i, n = 0, len(d)
        while i < n and s.tls:
            if s.skip:
                k = min(s.skip, n - i); s.skip -= k; i += k
                if s.skip == 0: s.recs.append([round((time.monotonic() - s.t0) * 1000, 1), s.sign * s.len, s.typ])
                continue
            k = min(5 - len(s.head), n - i); s.head += d[i:i+k]; i += k
            if len(s.head) == 5:
                s.typ, s.len = s.head[0], int.from_bytes(s.head[3:5], "big"); s.head = b""
                if s.typ not in (20, 21, 22, 23) or not 0 < s.len <= 16640: s.tls = False
                s.skip = s.len

async def pump(r, w, side):
    try:
        while d := await r.read(65536):
            side.feed(d); w.write(d); await w.drain()
        w.write_eof()
    except (OSError, RuntimeError): 
        w.close()

async def conn(r, w):
    global flows
    try:
        if mode == "socks":
            n = (await r.readexactly(2))[1]; await r.readexactly(n); w.write(b"\5\0")
            h = await r.readexactly(4)
            if h[3] == 3: host = (await r.readexactly((await r.readexactly(1))[0])).decode()
            elif h[3] == 1: host = ".".join(map(str, await r.readexactly(4)))
            else: await r.readexactly(16); w.close(); return
            p = int.from_bytes(await r.readexactly(2), "big")
            try: ur, uw = await asyncio.wait_for(asyncio.open_connection(host, p), 10)
            except Exception: w.write(b"\5\4\0\1" + bytes(6)); w.close(); return
            w.write(b"\5\0\0\1" + bytes(6))
        else:
            host, p = "server", 0; ur, uw = await asyncio.open_connection(sys.argv[4], int(sys.argv[5]))
    except Exception: w.close(); return
    flows += 1; me = flows; recs, t0 = [], time.monotonic(); live[me] = (host, recs, t0)
    await asyncio.gather(pump(r, uw, Side(1, recs, t0)), pump(ur, w, Side(-1, recs, t0)))
    save(me); w.close(); uw.close()

def save(me):
    if me in live:
        host, recs, t0 = live.pop(me); out.write(json.dumps({"flow": me, "host": host, "start": round(t0, 3), "records": recs}) + "\n")

async def main():
    s = await asyncio.start_server(conn, "127.0.0.1", port, backlog=256); stop = asyncio.Event()
    for g in (signal.SIGTERM, signal.SIGINT): asyncio.get_running_loop().add_signal_handler(g, stop.set)
    print("tap ready", flush=True); await stop.wait()
    for me in list(live): save(me)
    out.flush(); import os; os._exit(0)
asyncio.run(main())
