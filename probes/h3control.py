"""H3 CONTROL experiment (R56 run #10).
Proper aioquic H3 client: plain GET / against Kestrel 18084, using
aioquic.h3.connection.H3Connection (real QPACK, real stream handling).
Purpose: decide whether run #9's h3 vacuity (0 HTTP/3 requests in
kestrel.log, baseline C0 unanswered) is a RAW-HARNESS bug or a SERVER bug.
  - CONTROL-OK ('kestrel-ok' received)  -> server H3 works; raw h3probe.py is buggy.
  - CONTROL-FAIL (no response)          -> server H3 itself never answers; H3 leg untestable this way.
Writes $MSRC_LOGDIR/h3control_results.txt. Exit 0 always (verdict is judged by a human).
"""
import asyncio, os, ssl, sys

from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated

HOST = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 18084
LOGDIR = os.environ.get('MSRC_LOGDIR', 'logs')


class H3ControlClient(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = None
        self.headers = None
        self.body = bytearray()
        self.ended = asyncio.Event()

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self._http = H3Connection(self._quic)
        if self._http is not None:
            for http_event in self._http.handle_event(event):
                if isinstance(http_event, HeadersReceived):
                    self.headers = http_event.headers
                elif isinstance(http_event, DataReceived):
                    self.body.extend(http_event.data)
                    if http_event.stream_ended:
                        self.ended.set()


async def main():
    lines = []
    config = QuicConfiguration(is_client=True, alpn_protocols=["h3"])
    config.verify_mode = ssl.CERT_NONE
    try:
        async with connect(HOST, PORT, configuration=config, create_protocol=H3ControlClient) as client:
            for _ in range(100):
                if client._http is not None:
                    break
                await asyncio.sleep(0.05)
            if client._http is None:
                lines.append("CONTROL-FAIL: H3Connection never created (no ProtocolNegotiated)")
            else:
                sid = client._quic.get_next_available_stream_id()
                client._http.send_headers(sid, [
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", f"{HOST}:{PORT}".encode()),
                    (b":path", b"/"),
                ], end_stream=True)
                try:
                    await asyncio.wait_for(client.ended.wait(), timeout=10)
                    lines.append(f"CONTROL: headers={client.headers!r}")
                    lines.append(f"CONTROL: body={bytes(client.body)!r}")
                    if b'kestrel-ok' in bytes(client.body):
                        lines.append("CONTROL-OK: 'kestrel-ok' received")
                    else:
                        lines.append("CONTROL-FAIL: response ended without 'kestrel-ok'")
                except asyncio.TimeoutError:
                    lines.append("CONTROL-FAIL: TIMEOUT 10s, no response (headers=%r body=%r)" % (client.headers, bytes(client.body)))
    except Exception as e:
        lines.append(f"CONTROL-FAIL: CONNECT-ERR {type(e).__name__}: {e}")
    os.makedirs(LOGDIR, exist_ok=True)
    with open(os.path.join(LOGDIR, 'h3control_results.txt'), 'w') as f:
        f.write('\n'.join(lines) + '\n')
    print('\n'.join(lines), flush=True)


asyncio.run(main())
