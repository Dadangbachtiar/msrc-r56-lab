"""R55 H3 raw-frame probes over QUIC (aioquic client, raw stream bytes).
Kestrel H3 endpoint: 127.0.0.1:18084 (self-signed cert, ALPN h3).
QPACK via pylsqpack (static table only — matches Kestrel's no-dynamic-table).
Desync detector: clean GET on a NEW bidi stream on the SAME connection after probe.
Log: $MSRC_LOGDIR/h3probe_results.txt (default logs/)
"""
import asyncio, ssl, sys, time, os
from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived, StreamReset, ConnectionTerminated
from pylsqpack import Encoder, Decoder

LOGDIR = os.environ.get('MSRC_LOGDIR', 'logs')
HOST = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 18084
results = []
connected = [0]  # probes that got past QUIC connect (0 => vacuous run, exit 1)
def log(m):
    print(m, flush=True); results.append(m)

# --- QUIC varint (RFC 9000 s16) ---
def varint(n):
    if n < 0x40: return bytes([n])
    if n < 0x4000: return (0x4000 | n).to_bytes(2, 'big')
    if n < 0x40000000: return (0x80000000 | n).to_bytes(4, 'big')
    return (0xC000000000000000 | n).to_bytes(8, 'big')
def parse_varint(buf, pos):
    b0 = buf[pos]
    ln = 1 << (b0 >> 6)
    val = int.from_bytes(buf[pos:pos+ln], 'big') & (0x3FFFFFFFFFFFFFFF >> (8 - ln) * 8 if ln < 8 else 0x3FFFFFFFFFFFFFFF)
    # simpler: mask off top 2 bits
    val = int.from_bytes(buf[pos:pos+ln], 'big') & ((1 << (8 * ln - 2)) - 1)
    return val, pos + ln
def h3frame(ftype, payload=b''):
    return varint(ftype) + varint(len(payload)) + payload
def parse_frames(buf):
    """Parse H3 frames from bytes; return (list[(type, payload)], remainder)."""
    out = []
    pos = 0
    while pos < len(buf):
        try:
            ftype, pos = parse_varint(buf, pos)
            flen, pos = parse_varint(buf, pos)
        except IndexError:
            break
        if pos + flen > len(buf):
            break
        out.append((ftype, buf[pos:pos+flen]))
        pos += flen
    return out, buf[pos:]

FTYPE = {0x0: 'DATA', 0x1: 'HEADERS', 0x3: 'CANCEL_PUSH', 0x4: 'SETTINGS',
         0x5: 'PUSH_PROMISE', 0x7: 'GOAWAY', 0xD: 'MAX_PUSH_ID'}

class ProbeClient(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.quic = self._quic
        self.stream_data = {}
        self.stream_ended = {}
        self.resets = {}
        self.conn_terminated = None
        self.event = asyncio.Event()
        self.t0 = time.monotonic()
    def quic_event_received(self, event):
        t = time.monotonic() - self.t0
        if isinstance(event, StreamDataReceived):
            log(f"  EVT {t:.2f} DATA stream={event.stream_id} len={len(event.data)} end={event.end_stream}")
            self.stream_data.setdefault(event.stream_id, bytearray()).extend(event.data)
            if event.end_stream:
                self.stream_ended[event.stream_id] = True
            self.event.set()
        elif isinstance(event, StreamReset):
            log(f"  EVT {t:.2f} RST stream={event.stream_id} err={event.error_code}")
            self.resets[event.stream_id] = event.error_code
            self.event.set()
        elif isinstance(event, ConnectionTerminated):
            log(f"  EVT {t:.2f} CONN-TERM err={event.error_code} reason={event.reason_phrase!r}")
            self.conn_terminated = (event.error_code, event.reason_phrase)
            self.event.set()
        else:
            log(f"  EVT {t:.2f} {type(event).__name__}")

def qpack_block(sid, headers):
    enc = Encoder()
    enc_stream, blk = enc.encode(sid, [(k.encode() if isinstance(k, str) else k,
                                        v.encode() if isinstance(v, str) else v) for k, v in headers])
    assert enc_stream == b'', f"encoder stream data unexpected: {enc_stream!r}"
    return blk

def headers_frame(sid, headers, end_stream=True):
    return h3frame(0x1, qpack_block(sid, headers))

AUTH = '127.0.0.1:18084'
def get_headers(path='/'):
    return [(':method', 'GET'), (':path', path), (':scheme', 'https'), (':authority', AUTH)]
def post_headers(path='/echo', extra=()):
    return [(':method', 'POST'), (':path', path), (':scheme', 'https'), (':authority', AUTH)] + list(extra)

async def wait_quiet(client, seconds=1.5):
    """Wait for events to settle."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            await asyncio.wait_for(client.event.wait(), timeout=end - time.monotonic())
        except asyncio.TimeoutError:
            break
        client.event.clear()

def describe(client):
    lines = []
    qd = Decoder(4096, 100)
    for sid in sorted(client.stream_data):
        raw = bytes(client.stream_data[sid])
        frames, _ = parse_frames(raw)
        for ftype, payload in frames:
            name = FTYPE.get(ftype, f'TYPE-{ftype:#x}')
            if ftype == 0x1:
                try:
                    _, hdrs = qd.feed_header(sid, payload)
                    lines.append(f"  HEADERS stream={sid} {hdrs}")
                except Exception as e:
                    lines.append(f"  HEADERS stream={sid} QPACK-DECODE-ERR {type(e).__name__}: {e}")
            elif ftype == 0x0:
                lines.append(f"  DATA stream={sid} len={len(payload)} bytes={payload!r}")
            else:
                lines.append(f"  {name} stream={sid} len={len(payload)} payload={payload.hex()}")
    for sid, code in client.resets.items():
        lines.append(f"  RST_STREAM stream={sid} err={code}")
    if client.conn_terminated is not None:
        lines.append(f"  CONNECTION-TERMINATED err={client.conn_terminated[0]} reason={client.conn_terminated[1]!r}")
    return lines

async def open_control(client):
    """Open client control stream (unidi) + empty SETTINGS, like a real client.
    RFC 9114 s6.2: a peer MUST also open its QPACK encoder (0x02) and decoder
    (0x03) streams. Run #9 showed Kestrel never processes requests when only
    the control stream is opened (0 HTTP/3 requests in kestrel.log, baseline
    C0 unanswered) — open all three, like a real client.
    """
    sid = client.quic.get_next_available_stream_id(is_unidirectional=True)
    client.quic.send_stream_data(sid, varint(0x00) + h3frame(0x04, b''), end_stream=False)
    enc_sid = client.quic.get_next_available_stream_id(is_unidirectional=True)
    client.quic.send_stream_data(enc_sid, varint(0x02), end_stream=False)
    dec_sid = client.quic.get_next_available_stream_id(is_unidirectional=True)
    client.quic.send_stream_data(dec_sid, varint(0x03), end_stream=False)

async def clean_get(client, sid):
    client.quic.send_stream_data(sid, headers_frame(sid, get_headers('/'), end_stream=True), end_stream=True)
    await wait_quiet(client, 3.0)
    # Run #10 lesson: check ONLY the clean-GET stream's bytes. Checking all
    # streams re-reads the probe's own 'kestrel-ok' (C0 false-positive OK-200).
    ok = b'kestrel-ok' in bytes(client.stream_data.get(sid, b''))
    return ok

async def run_probe(label, send_fn):
    log(f"\n=== {label} ===")
    config = QuicConfiguration(is_client=True, alpn_protocols=["h3"])
    config.verify_mode = ssl.CERT_NONE
    try:
        async with connect(HOST, PORT, configuration=config, create_protocol=ProbeClient) as client:
            connected[0] += 1
            await open_control(client)
            # Run #11 lesson: C0 is flaky (answered run #10, silent run #11).
            # Prime suspect: a race — Kestrel may drop request streams that
            # arrive before the client's SETTINGS are processed. Make it
            # deterministic: wait until the SERVER's control-stream SETTINGS
            # have arrived (proves the H3 layer is up both ways), then give
            # the server a full second to process our SETTINGS before probing.
            for _ in range(40):
                if 3 in client.stream_data:
                    break
                await asyncio.sleep(0.05)
            await asyncio.sleep(1.0)
            try:
                await send_fn(client)
            except Exception as e:
                log(f"  SEND-ERR {type(e).__name__}: {e}")
            await wait_quiet(client, 3.0)
            for l in describe(client):
                log(l)
            if client.conn_terminated is None:
                sid = client.quic.get_next_available_stream_id()
                ok = await clean_get(client, sid)
                log(f"  clean-GET stream {sid}: {'OK-200' if ok else 'FAILED'}")
                for l in describe(client):
                    log(f"  [after clean] {l}")
            else:
                log("  clean-GET: SKIPPED (connection terminated)")
    except Exception as e:
        log(f"  CONNECT-ERR {type(e).__name__}: {e}")

async def main():
    # C0 baseline
    async def c0(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, get_headers('/'), True), end_stream=True)
    await run_probe("C0 baseline GET /", c0)

    # C1 duplicate CL
    async def c1(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, post_headers(extra=[('content-length', '5'), ('content-length', '10')]), False), end_stream=False)
        c.quic.send_stream_data(sid, h3frame(0x0, b'12345'), end_stream=True)
    await run_probe("C1 duplicate CL 5 and 10 + DATA 5", c1)

    # C2 TE chunked + CL
    async def c2(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, post_headers(extra=[('te', 'chunked'), ('content-length', '5')]), False), end_stream=False)
        c.quic.send_stream_data(sid, h3frame(0x0, b'12345'), end_stream=True)
    await run_probe("C2 TE chunked + CL=5", c2)

    # C3 DATA after END_STREAM
    async def c3(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, post_headers(extra=[('content-length', '5')]), True), end_stream=True)
        c.quic.send_stream_data(sid, h3frame(0x0, b'12345'), end_stream=True)
    await run_probe("C3 DATA after END_STREAM", c3)

    # C4 unknown frame 0x1F on request stream
    async def c4(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, post_headers(extra=[('content-length', '5')]), False), end_stream=False)
        c.quic.send_stream_data(sid, h3frame(0x1F, b'\x01\x02\x03'), end_stream=False)
        c.quic.send_stream_data(sid, h3frame(0x0, b'12345'), end_stream=True)
    await run_probe("C4 unknown frame 0x1F on request stream", c4)

    # C5 GET with DATA body
    async def c5(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, get_headers('/'), False), end_stream=False)
        c.quic.send_stream_data(sid, h3frame(0x0, b'12345'), end_stream=True)
    await run_probe("C5 GET with DATA body (no CL)", c5)

    # C6 SETTINGS frame on request stream
    async def c6(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, get_headers('/'), False), end_stream=False)
        c.quic.send_stream_data(sid, h3frame(0x04, b''), end_stream=False)
    await run_probe("C6 SETTINGS frame on request stream", c6)

    # C7 QPACK dynamic-table reference (RIC=1, Base=0, dynamic indexed field 0)
    async def c7(c):
        sid = c.quic.get_next_available_stream_id()
        blk = b'\x01\x00\x80'
        c.quic.send_stream_data(sid, h3frame(0x1, blk), end_stream=True)
    await run_probe("C7 QPACK dynamic-table reference (RIC=1, idx 0)", c7)

    # C8 CL=5, DATA 10 bytes
    async def c8(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, post_headers(extra=[('content-length', '5')]), False), end_stream=False)
        c.quic.send_stream_data(sid, h3frame(0x0, b'1234567890'), end_stream=True)
    await run_probe("C8 CL=5, DATA 10 bytes (overflow)", c8)

    # C9 :method with space
    async def c9(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, [(':method', 'GE T'), (':path', '/'), (':scheme', 'https'), (':authority', AUTH)], True), end_stream=True)
    await run_probe("C9 :method 'GE T'", c9)

    # C10 :scheme uppercase
    async def c10(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, [(':method', 'GET'), (':path', '/'), (':scheme', 'HTTPS'), (':authority', AUTH)], True), end_stream=True)
    await run_probe("C10 :scheme 'HTTPS' uppercase", c10)

    # C11 duplicate :path
    async def c11(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, [(':method', 'GET'), (':path', '/'), (':path', '/x'), (':scheme', 'https'), (':authority', AUTH)], True), end_stream=True)
    await run_probe("C11 duplicate :path", c11)

    # C12 connection-specific header
    async def c12(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, get_headers('/') + [('connection', 'keep-alive')], True), end_stream=True)
    await run_probe("C12 'connection: keep-alive' header", c12)

    # C13 no :authority
    async def c13(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, [(':method', 'GET'), (':path', '/'), (':scheme', 'https')], True), end_stream=True)
    await run_probe("C13 no :authority", c13)

    # C14 second SETTINGS on control stream
    async def c14(c):
        sid = c.quic.get_next_available_stream_id(is_unidirectional=True)
        c.quic.send_stream_data(sid, varint(0x00) + h3frame(0x04, b''), end_stream=False)
        await asyncio.sleep(0.2)
        c.quic.send_stream_data(sid, h3frame(0x04, b''), end_stream=False)
    await run_probe("C14 second SETTINGS on control stream", c14)

    # C15 DATA frame on control stream
    async def c15(c):
        sid = c.quic.get_next_available_stream_id(is_unidirectional=True)
        c.quic.send_stream_data(sid, varint(0x00) + h3frame(0x04, b'') + h3frame(0x0, b'12345'), end_stream=False)
    await run_probe("C15 DATA frame on control stream", c15)

    # C16 duplicate QPACK encoder stream
    async def c16(c):
        s1 = c.quic.get_next_available_stream_id(is_unidirectional=True)
        c.quic.send_stream_data(s1, varint(0x02), end_stream=False)
        await asyncio.sleep(0.2)
        s2 = c.quic.get_next_available_stream_id(is_unidirectional=True)
        c.quic.send_stream_data(s2, varint(0x02), end_stream=False)
    await run_probe("C16 duplicate QPACK encoder stream (type 0x02)", c16)

    # C17 truncated QPACK block (1 byte)
    async def c17(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, h3frame(0x1, b'\x00'), end_stream=True)
    await run_probe("C17 truncated QPACK block (1 byte 0x00)", c17)

    # C18 :path empty
    async def c18(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, [(':method', 'GET'), (':path', ''), (':scheme', 'https'), (':authority', AUTH)], True), end_stream=True)
    await run_probe("C18 :path empty", c18)

    # C19 unknown SETTINGS id 0x1F on control stream
    async def c19(c):
        sid = c.quic.get_next_available_stream_id(is_unidirectional=True)
        c.quic.send_stream_data(sid, varint(0x00) + h3frame(0x04, varint(0x1F) + varint(4) + b'\x00\x00\x00\x01'), end_stream=False)
    await run_probe("C19 unknown SETTINGS id 0x1F on control stream", c19)

    # C20 reserved H2 SETTINGS id 0x02 on control stream
    async def c20(c):
        sid = c.quic.get_next_available_stream_id(is_unidirectional=True)
        c.quic.send_stream_data(sid, varint(0x00) + h3frame(0x04, varint(0x02) + varint(4) + b'\x00\x00\x00\x01'), end_stream=False)
    await run_probe("C20 reserved H2 SETTINGS id 0x02 on control stream", c20)

    # C21 reserved frame 0x02 (PRIORITY) on request stream
    async def c21(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, post_headers(extra=[('content-length', '5')]), False), end_stream=False)
        c.quic.send_stream_data(sid, h3frame(0x02, b'\x00\x00\x00\x00\x00'), end_stream=False)
        c.quic.send_stream_data(sid, h3frame(0x0, b'12345'), end_stream=True)
    await run_probe("C21 reserved frame 0x02 (PRIORITY) on request stream", c21)

    # C22 trailers (legal)
    async def c22(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, post_headers(extra=[('te', 'trailers'), ('content-length', '5')]), False), end_stream=False)
        c.quic.send_stream_data(sid, h3frame(0x0, b'12345'), end_stream=False)
        c.quic.send_stream_data(sid, headers_frame(sid, [('x-trailer', '1')], True), end_stream=True)
    await run_probe("C22 te: trailers + DATA + trailer HEADERS (legal)", c22)

    # C23 MAX_PUSH_ID huge on control stream
    async def c23(c):
        sid = c.quic.get_next_available_stream_id(is_unidirectional=True)
        c.quic.send_stream_data(sid, varint(0x00) + h3frame(0x04, b'') + h3frame(0x0D, varint(2**62 - 1)), end_stream=False)
    await run_probe("C23 MAX_PUSH_ID 2^62-1 on control stream", c23)

    # C24 :status pseudo-header in request
    async def c24(c):
        sid = c.quic.get_next_available_stream_id()
        c.quic.send_stream_data(sid, headers_frame(sid, [(':method', 'GET'), (':path', '/'), (':scheme', 'https'), (':authority', AUTH), (':status', '200')], True), end_stream=True)
    await run_probe("C24 :status pseudo-header in request", c24)

    open(os.path.join(LOGDIR, 'h3probe_results.txt'), 'w').write('\n'.join(results))
    if connected[0] == 0:
        log("FATAL: no probe connected (vacuous run) — see CONNECT-ERR lines above")
        sys.exit(1)
    log("\nDONE")

asyncio.run(main())
