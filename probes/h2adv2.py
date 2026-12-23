"""R56 H2 advanced framing probes — series C (NEW variants, not in R55 A-series).
Targets: SETTINGS frame-size/unknown, WINDOW_UPDATE overflow, PRIORITY
self-dependency/length, header-block cancel via RST, DATA/HEADERS padding,
pseudo-header ordering, method casing, absolute-form :path, obs-text,
HPACK dynamic-table-size update, even stream id, PING ACK, double SETTINGS,
CONTINUATION after END_HEADERS, legal HEADERS+CONTINUATION split.
Desync detector: clean GET on a NEW stream on the SAME connection after probe.
Run: python3 h2adv2.py [host] [port]  (deps: pip install hpack; default 127.0.0.1:18083)
"""
import sys, socket, struct, time, ssl, os
from hpack import Encoder, Decoder

LOGDIR = os.environ.get('MSRC_LOGDIR', 'logs')
HOST = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 18083
USE_TLS = len(sys.argv) > 3 and sys.argv[3] == 'tls'
SCHEME = 'https' if USE_TLS else 'http'
results = []
def log(m):
    print(m, flush=True); results.append(m)

def frame(typ, flags, sid, payload=b''):
    return struct.pack('>I', len(payload))[1:] + bytes([typ, flags]) + struct.pack('>I', sid) + payload

def read_frames(s, timeout=2.0):
    out = []
    s.settimeout(timeout)
    buf = b''
    try:
        while True:
            try:
                chunk = s.recv(65535)
            except socket.timeout:
                break
            if not chunk:
                out.append('CONN-CLOSED-BY-PEER'); break
            buf += chunk
            while len(buf) >= 9:
                ln = int.from_bytes(buf[0:3], 'big'); typ = buf[3]; fl = buf[4]; sid = int.from_bytes(buf[5:9], 'big')
                if len(buf) < 9 + ln: break
                payload = buf[9:9+ln]; buf = buf[9+ln:]
                if typ == 4: out.append(f"SETTINGS len={ln} flags={fl} {payload.hex()}")
                elif typ == 1:
                    try: hdrs = dec.decode(payload)
                    except Exception as e: hdrs = f"HPACK-DECODE-ERR {e}"
                    out.append(f"HEADERS stream={sid} flags={fl} {hdrs}")
                elif typ == 0: out.append(f"DATA stream={sid} flags={fl} len={ln} bytes={payload!r}")
                elif typ == 3: out.append(f"RST_STREAM stream={sid} err={int.from_bytes(payload,'big')}")
                elif typ == 7: out.append(f"GOAWAY last_stream={int.from_bytes(payload[:4],'big')} err={int.from_bytes(payload[4:8],'big')}")
                elif typ == 6: out.append(f"PING flags={fl}")
                elif typ == 8: out.append(f"WINDOW_UPDATE stream={sid} incr={int.from_bytes(payload,'big')}")
                elif typ == 2: out.append(f"PRIORITY stream={sid}")
                else: out.append(f"FRAME type={typ} stream={sid} flags={fl} len={ln}")
    except Exception as e:
        out.append(f'READ-ERR {type(e).__name__}: {e}')
    return out

enc = None; dec = None
def connect():
    global enc, dec
    enc = Encoder(); dec = Decoder()
    # TLS mode (h2-via-yarp): YARP's 19080 cleartext endpoint refuses h2c
    # (GOAWAY HTTP_1_1_REQUIRED, run #6) — H2 only reaches YARP via its TLS
    # endpoint 19443 with ALPN h2.
    s = socket.create_connection((HOST, PORT), timeout=6)
    if USE_TLS:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(['h2'])
        s = ctx.wrap_socket(s, server_hostname='127.0.0.1')
    s.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0))
    time.sleep(0.3)
    init = read_frames(s, 1.0)
    return s, init

def hdrs(sid, pairs, end_stream=True):
    fl = 0x4 | (0x1 if end_stream else 0x0)
    return frame(1, fl, sid, enc.encode(pairs))

AUTH = f'127.0.0.1:{PORT}'
BASE = [(':method','GET'),(':path','/'),(':scheme',SCHEME),(':authority',AUTH)]
POSTBASE = [(':method','POST'),(':path','/echo'),(':scheme',SCHEME),(':authority',AUTH)]

def clean_get_raw(s, sid):
    try:
        s.sendall(hdrs(sid, BASE, True))
    except Exception as e:
        log(f"  clean-GET stream {sid}: SEND-ERR {type(e).__name__}: {e}")
        return False
    evs = read_frames(s, 2.0)
    ok = any('kestrel-ok' in e for e in evs)
    log(f"  clean-GET stream {sid}: {'OK-200' if ok else 'FAILED'} :: {evs}")
    return ok

def run(label, send_fn, clean_sid=3):
    log(f"\n=== {label} ===")
    s, init = connect()
    log(f"  init: {init}")
    try:
        send_fn(s)
    except Exception as e:
        log(f"  SEND-ERR {type(e).__name__}: {e}")
    evs = read_frames(s, 2.0)
    for e in evs: log(f"  {e}")
    alive = clean_get_raw(s, clean_sid)
    log(f"  ==> connection usable after probe: {alive}")
    try: s.close()
    except Exception: pass

def settings(payload, ack=False):
    return frame(4, 0x1 if ack else 0x0, 0, payload)
def sp(i, v):
    return struct.pack('>HI', i, v)

# --- SETTINGS ---
run("C1 SETTINGS unknown id 0x9999 (must be ignored)",
    lambda s: s.sendall(settings(sp(0x9999, 12345))))
run("C2 SETTINGS MAX_CONCURRENT_STREAMS=0 then open stream",
    lambda s: (s.sendall(settings(sp(3, 0))), time.sleep(0.2), s.sendall(hdrs(1, BASE, True))))
run("C3 SETTINGS frame length 5 (not multiple of 6 -> FRAME_SIZE_ERROR)",
    lambda s: s.sendall(settings(b'\x00\x03\x00\x00\x00')))
run("C19 two valid SETTINGS frames back-to-back",
    lambda s: (s.sendall(settings(sp(1, 100))), s.sendall(settings(sp(4, 1048576)))))

# --- WINDOW_UPDATE overflow ---
run("C4 WINDOW_UPDATE stream 0 increment 2^31-1 (max legal value, overflows 65535 base window)",
    lambda s: s.sendall(frame(8, 0, 0, struct.pack('>I', 2**31-1))))
run("C23 WINDOW_UPDATE stream 0 increment 0 (illegal)",
    lambda s: s.sendall(frame(8, 0, 0, struct.pack('>I', 0))))

# --- PRIORITY ---
run("C5 PRIORITY self-dependency (stream 1 depends on stream 1)",
    lambda s: s.sendall(frame(2, 0, 1, struct.pack('>IB', 1, 0))))
run("C6 PRIORITY length 4 (must be 5 -> FRAME_SIZE_ERROR)",
    lambda s: s.sendall(frame(2, 0, 1, b'\x00\x00\x00\x00')))

# --- header-block cancel / split / padding ---
def c7(s):
    s.sendall(frame(1, 0x0, 1, enc.encode(POSTBASE + [('content-length','5')])))  # no END_HEADERS
    s.sendall(frame(3, 0, 1, struct.pack('>I', 8)))  # RST_STREAM CANCEL
run("C7 HEADERS without END_HEADERS then RST_STREAM CANCEL", c7, clean_sid=3)
def c8(s):
    # DATA with padding: flags PADDED(0x8)|END_STREAM(0x1), first byte = pad len 3
    s.sendall(hdrs(1, POSTBASE + [('content-length','5')], False))
    s.sendall(frame(0, 0x9, 1, b'\x03' + b'12345' + b'\x00\x00\x00'))
run("C8 DATA with padding (pad len 3) body must be exactly [12345]", c8)
def c9(s):
    # HEADERS with padding: flags END_HEADERS(0x4)|END_STREAM(0x1)|PADDED(0x8)
    s.sendall(frame(1, 0x4|0x1|0x8, 1, b'\x02' + enc.encode(BASE) + b'\x00\x00'))
run("C9 HEADERS with padding (pad len 2)", c9)
def c25(s):
    # legal split: HEADERS (no END_HEADERS) + CONTINUATION (END_HEADERS)
    full = enc.encode(BASE)
    half = len(full)//2
    s.sendall(frame(1, 0x1, 1, full[:half]))
    s.sendall(frame(9, 0x4, 1, full[half:]))
run("C25 legal HEADERS + CONTINUATION split", c25)
def c24(s):
    s.sendall(frame(1, 0x4, 1, enc.encode(BASE)))
    s.sendall(frame(9, 0x4, 1, enc.encode([('x-a','1')])))  # CONTINUATION after END_HEADERS
run("C24 CONTINUATION after END_HEADERS (unexpected)", c24)

# --- pseudo-header validation ---
run("C10 regular header BEFORE pseudo-header",
    lambda s: s.sendall(hdrs(1, [('x-a','1'),(':method','GET'),(':path','/'),(':scheme','http'),(':authority',AUTH)], True)))
run("C11 :method 'get' lowercase",
    lambda s: s.sendall(hdrs(1, [(':method','get'),(':path','/'),(':scheme','http'),(':authority',AUTH)], True)))
run("C12 duplicate :method",
    lambda s: s.sendall(hdrs(1, [(':method','GET'),(':method','GET'),(':path','/'),(':scheme','http'),(':authority',AUTH)], True)))
run("C13 :status in request HEADERS",
    lambda s: s.sendall(hdrs(1, [(':method','GET'),(':path','/'),(':scheme','http'),(':authority',AUTH),(':status','200')], True)))
run("C16 HEADERS on even stream 2 (server-initiated id)",
    lambda s: s.sendall(hdrs(2, BASE, True)))
run("C20 :path absolute-form 'http://127.0.0.1:18083/'",
    lambda s: s.sendall(hdrs(1, [(':method','GET'),(':path','http://127.0.0.1:18083/'),(':scheme','http'),(':authority',AUTH)], True)))
run("C22 HEADERS with NO pseudo-headers (only regular header)",
    lambda s: s.sendall(hdrs(1, [('x-a','1')], True)))

# --- misc frames ---
run("C17 PING with ACK flag set (client must not send ACK)",
    lambda s: s.sendall(frame(6, 0x1, 0, b'12345678')))
run("C15 HPACK dynamic-table-size update to 0 then headers",
    lambda s: (s.sendall(frame(1, 0x5, 1, b'\x20' + enc.encode(BASE)))))  # 0x20 = dynamic table size update, size 0
run("C21 header value with raw obs-text byte 0x80",
    lambda s: s.sendall(hdrs(1, BASE + [('x-obs', b'\x80abc')], True)))
def c14(s):
    s.sendall(hdrs(1, POSTBASE + [('te','gzip'),('content-length','5')], False))
    s.sendall(frame(0, 0x1, 1, b'12345'))
run("C14 TE 'gzip' (not trailers/chunked) + CL=5", c14)
# NOTE (R56 correction of R55-O1): R55 A2 used setting id 3 = MAX_CONCURRENT_STREAMS,
# NOT id 4 = INITIAL_WINDOW_SIZE. So the real INITIAL_WINDOW_SIZE=2^31 case was
# never tested. RFC 7540 §6.9.2: >2^31-1 MUST be FLOW_CONTROL_ERROR.
run("C26 SETTINGS INITIAL_WINDOW_SIZE (id 4) = 2^31 (over max 2^31-1)",
    lambda s: s.sendall(settings(sp(4, 2**31))))
run("C27 SETTINGS INITIAL_WINDOW_SIZE (id 4) = 2^31-1 (max legal)",
    lambda s: s.sendall(settings(sp(4, 2**31-1))))

open(os.path.join(LOGDIR, 'h2adv2_results.txt'),'w').write('\n'.join(results))
log("\nDONE")
