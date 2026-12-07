#!/usr/bin/env python3
"""Read a pcap and report what a passive recorder learns from it.

  kex-sniff.py hello PCAP [--port N]      decode each connection's TLS hellos
  kex-sniff.py count PCAP TEXT [--port N] count packets carrying TEXT in the clear

Standard library only, so it runs on a stock node (Ubuntu, Amazon Linux 2023)
without tshark. Reads classic pcap as written by `tcpdump -w`, on Ethernet,
Linux cooked (SLL, SLL2), raw IP and loopback captures.

Each TCP direction is reassembled by sequence number before parsing, so a
ClientHello split across segments (ML-KEM-1024) decodes the same as one that
fits in a single segment. Riptides runs its metadata exchange (MDX) before the
TLS handshake, in the clear, on the same connection: frames that start with the
MDX magic are skipped so the parser lands on the first TLS record.

`hello` ends every connection with one machine-readable line:

  RESULT flow=<client>-><server> group=<name> pq=<0|1> hrr=<0|1> ch=<bytes,...>
         ch_segments=<n,...> mss=<n> mdx=<0|1> alert=<desc|->

ch lists the size of each ClientHello on the wire (record header included);
ch_segments is how many TCP segments that size needs at the receiver's MSS. The
segment count is computed, not counted, because segmentation offload on the
capture host merges segments into one larger frame.
"""

import argparse
import struct
import sys

GROUPS = {
    0x0017: "SECP256R1",
    0x0018: "SECP384R1",
    0x0019: "SECP521R1",
    0x001D: "X25519",
    0x001E: "X448",
    0x0100: "FFDHE2048",
    0x0101: "FFDHE3072",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SECP256R1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SECP384R1MLKEM1024",
    0x6399: "X25519KYBER768DRAFT00",
}
# The hybrids: a classical group and ML-KEM, both feeding the key schedule.
PQ_GROUPS = {0x11EB, 0x11EC, 0x11ED, 0x6399}

ALERTS = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
    40: "handshake_failure", 42: "bad_certificate", 47: "illegal_parameter",
    48: "unknown_ca", 50: "decode_error", 51: "decrypt_error",
    70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
    109: "missing_extension", 112: "unrecognized_name", 116: "certificate_required",
    120: "no_application_protocol",
}

# RFC 8446 4.1.3: a ServerHello with this random is a HelloRetryRequest.
HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

MDX_MAGIC = b"MD"       # 0x4d44
MDX_HEADER_LEN = 10     # magic(2) length(4) reserved(4), then the body


def gname(gid):
    return GROUPS.get(gid, "0x%04x" % gid)


# ── pcap ─────────────────────────────────────────────────────────────────────

def read_pcap(path):
    """Yield (frame_len, ip_packet_bytes) for every frame we can decode."""
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return
        magic = hdr[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        elif magic == b"\x0a\x0d\x0d\x0a":
            sys.exit("pcapng is not supported: capture with tcpdump -w, which writes pcap")
        else:
            sys.exit("%s: not a pcap file" % path)
        linktype = struct.unpack(endian + "I", hdr[20:24])[0] & 0x0FFFFFFF
        rec = struct.Struct(endian + "IIII")
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                return
            _, _, incl, orig = rec.unpack(rh)
            data = f.read(incl)
            if len(data) < incl:
                return
            ip = link_to_ip(linktype, data)
            if ip is not None:
                yield orig, ip


def link_to_ip(linktype, d):
    if linktype == 1:                       # Ethernet
        if len(d) < 14:
            return None
        et, off = struct.unpack("!H", d[12:14])[0], 14
        while et in (0x8100, 0x88A8) and len(d) >= off + 4:   # VLAN tags
            et, off = struct.unpack("!H", d[off + 2:off + 4])[0], off + 4
        return d[off:] if et in (0x0800, 0x86DD) else None
    if linktype == 113:                     # Linux cooked (SLL)
        if len(d) < 16:
            return None
        et = struct.unpack("!H", d[14:16])[0]
        return d[16:] if et in (0x0800, 0x86DD) else None
    if linktype == 276:                     # Linux cooked v2 (SLL2)
        if len(d) < 20:
            return None
        et = struct.unpack("!H", d[0:2])[0]
        return d[20:] if et in (0x0800, 0x86DD) else None
    if linktype in (101, 12, 14, 228, 229):  # raw IP
        return d
    if linktype in (0, 108):                # BSD loopback
        return d[4:]
    return None


def parse_tcp(ip):
    """(src, dst, sport, dport, seq, flags, tcp_options, payload) or None."""
    if not ip:
        return None
    ver = ip[0] >> 4
    if ver == 4:
        if len(ip) < 20:
            return None
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack("!H", ip[2:4])[0]
        if ip[9] != 6:
            return None
        src, dst = ".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20]))
        seg = ip[ihl:total] if total >= ihl else ip[ihl:]
    elif ver == 6:
        if len(ip) < 40 or ip[6] != 6:
            return None                      # no extension-header walking
        plen = struct.unpack("!H", ip[4:6])[0]
        src = fmt6(ip[8:24])
        dst = fmt6(ip[24:40])
        seg = ip[40:40 + plen]
    else:
        return None
    if len(seg) < 20:
        return None
    sport, dport, seq = struct.unpack("!HHI", seg[:8])
    doff = (seg[12] >> 4) * 4
    flags = seg[13]
    return src, dst, sport, dport, seq, flags, seg[20:doff], seg[doff:]


def fmt6(b):
    words = struct.unpack("!8H", b)
    return "[" + ":".join("%x" % w for w in words) + "]"


def tcp_mss_ts(opts):
    """MSS and whether timestamps are on, from a SYN's options."""
    mss, ts, i = None, False, 0
    while i < len(opts):
        kind = opts[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(opts):
            break
        ln = opts[i + 1]
        if ln < 2:
            break
        if kind == 2 and ln == 4:
            mss = struct.unpack("!H", opts[i + 2:i + 4])[0]
        if kind == 8:
            ts = True
        i += ln
    return mss, ts


# ── flows ────────────────────────────────────────────────────────────────────

class Direction:
    def __init__(self):
        self.isn = None          # sequence number of the first payload byte
        self.segs = []           # (seq, payload)
        self.mss = None
        self.ts = False

    def stream(self):
        """Contiguous bytes from the start, and the payload ranges captured."""
        if not self.segs:
            return b"", []
        base = self.isn if self.isn is not None else min(s for s, _ in self.segs)
        pieces = {}
        for seq, data in self.segs:
            off = (seq - base) & 0xFFFFFFFF
            if off > 0x7FFFFFFF:            # before base: a stray retransmit
                continue
            if off not in pieces or len(data) > len(pieces[off]):
                pieces[off] = data
        out, ranges = bytearray(), []
        for off in sorted(pieces):
            data = pieces[off]
            ranges.append((off, off + len(data)))
            if off > len(out):
                break                         # a gap: nothing past it is usable
            out += data[len(out) - off:]
        return bytes(out), ranges


class Flow:
    def __init__(self, client, server):
        self.client, self.server = client, server     # (ip, port)
        self.c2s, self.s2c = Direction(), Direction()
        self.saw_syn = False

    def label(self):
        return "%s:%d -> %s:%d" % (self.client + self.server)


def collect(path, port):
    flows, order = {}, []
    for _, ip in read_pcap(path):
        t = parse_tcp(ip)
        if t is None:
            continue
        src, dst, sport, dport, seq, flags, opts, payload = t
        if port and port not in (sport, dport):
            continue
        a, b = (src, sport), (dst, dport)
        key = tuple(sorted([a, b]))
        syn, ack = flags & 0x02, flags & 0x10
        fl = flows.get(key)
        if syn and not ack and fl is not None and (fl.c2s.segs or fl.s2c.segs):
            order.append(fl)                  # the 4-tuple reused after a close
            fl = None
        if fl is None:
            if syn and not ack:
                fl = Flow(a, b)
            elif syn and ack:
                fl = Flow(b, a)
            else:
                # Joined mid-stream: the ephemeral (higher) port is the client.
                fl = Flow(a, b) if sport > dport else Flow(b, a)
            flows[key] = fl
        d = fl.c2s if a == fl.client else fl.s2c
        if syn:
            fl.saw_syn = True
            d.isn = (seq + 1) & 0xFFFFFFFF
            d.mss, d.ts = tcp_mss_ts(opts)
        if payload:
            d.segs.append((seq, payload))
    order.extend(flows.values())
    return [f for f in order if f.c2s.segs or f.s2c.segs]


# ── TLS ──────────────────────────────────────────────────────────────────────

def skip_mdx(s):
    """Length of the metadata-exchange frames at the head of a stream."""
    pos = 0
    while s[pos:pos + 2] == MDX_MAGIC and len(s) >= pos + MDX_HEADER_LEN:
        ln = struct.unpack("!I", s[pos + 2:pos + 6])[0]
        if ln == 0 or ln > 65535:
            break
        pos += MDX_HEADER_LEN + ln
    return pos


def tls_messages(s, pos):
    """Plaintext handshake messages and alerts from offset pos.

    Returns ([(type, body, record_start, record_end)], alert|None). Stops at the
    first record that is not plaintext handshake, change_cipher_spec or alert:
    in TLS 1.3 everything after the ServerHello is encrypted.
    """
    msgs, alert, buf, buf_start, rec_end = [], None, b"", None, pos
    after_ccs = False
    while len(s) >= pos + 5:
        ct, ver, ln = s[pos], s[pos + 1:pos + 3], struct.unpack("!H", s[pos + 3:pos + 5])[0]
        if ct not in (20, 21, 22) or ver[0] != 3 or ln == 0 or ln > 18432:
            break
        if len(s) < pos + 5 + ln:
            break                                    # truncated capture
        frag = s[pos + 5:pos + 5 + ln]
        if ct == 20:
            after_ccs = True
        elif ct == 21:
            if ln == 2 and frag[0] in (1, 2):
                alert = (frag[0], frag[1])
            break
        else:
            # After a CCS only the hellos that follow a HelloRetryRequest are
            # still plaintext (TLS 1.3); anything else is an encrypted Finished.
            if after_ccs and not buf and not (frag[:1] in (b"\x01", b"\x02")
                                              and frag[4:6] == b"\x03\x03"):
                break
            if not buf:
                buf_start = pos
            buf += frag
            rec_end = pos + 5 + ln
            while len(buf) >= 4:
                mlen = struct.unpack("!I", b"\x00" + buf[1:4])[0]
                if len(buf) < 4 + mlen:
                    break
                msgs.append((buf[0], buf[4:4 + mlen], buf_start, rec_end))
                buf = buf[4 + mlen:]
                buf_start = rec_end if buf else None
        pos += 5 + ln
    return msgs, alert


def parse_exts(b):
    exts, i = {}, 0
    while len(b) >= i + 4:
        et, ln = struct.unpack("!HH", b[i:i + 4])
        exts[et] = b[i + 4:i + 4 + ln]
        i += 4 + ln
    return exts


def client_hello(body):
    i = 2 + 32
    i += 1 + body[i]
    i += 2 + struct.unpack("!H", body[i:i + 2])[0]
    i += 1 + body[i]
    exts = parse_exts(body[i + 2:]) if len(body) > i + 2 else {}
    ch = {"groups": [], "shares": [], "sni": None, "alpn": [], "versions": []}
    if 10 in exts:
        g = exts[10]
        ch["groups"] = [struct.unpack("!H", g[j:j + 2])[0] for j in range(2, len(g) - 1, 2)]
    if 51 in exts:
        k, j = exts[51], 2
        while len(k) >= j + 4:
            gid, ln = struct.unpack("!HH", k[j:j + 4])
            ch["shares"].append((gid, ln))
            j += 4 + ln
    if 0 in exts and len(exts[0]) > 5:
        n = struct.unpack("!H", exts[0][3:5])[0]
        ch["sni"] = exts[0][5:5 + n].decode("ascii", "replace")
    if 16 in exts:
        a, j = exts[16], 2
        while j < len(a):
            n = a[j]
            ch["alpn"].append(a[j + 1:j + 1 + n].decode("ascii", "replace"))
            j += 1 + n
    if 43 in exts:
        v = exts[43]
        ch["versions"] = [struct.unpack("!H", v[j:j + 2])[0] for j in range(1, len(v) - 1, 2)]
    return ch


def server_hello(body):
    rnd = body[2:34]
    i = 34
    i += 1 + body[i]
    cipher = struct.unpack("!H", body[i:i + 2])[0]
    i += 3
    exts = parse_exts(body[i + 2:]) if len(body) > i + 2 else {}
    sh = {"hrr": rnd == HRR_RANDOM, "cipher": cipher, "group": None,
          "share_len": None, "version": struct.unpack("!H", body[0:2])[0]}
    if 43 in exts and len(exts[43]) == 2:
        sh["version"] = struct.unpack("!H", exts[43])[0]
    k = exts.get(51)
    if k and len(k) >= 2:
        sh["group"] = struct.unpack("!H", k[0:2])[0]
        if not sh["hrr"] and len(k) >= 4:
            sh["share_len"] = struct.unpack("!H", k[2:4])[0]
    return sh


def vername(v):
    return {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1"}.get(v, "0x%04x" % v)


def frames_over(ranges, start, end):
    return sum(1 for a, b in ranges if a < end and b > start)


def hello(args):
    flows = collect(args.pcap, args.port)
    if not flows:
        print("no TCP payload in %s%s" % (args.pcap, " on port %d" % args.port if args.port else ""))
        return 2
    shown = 0
    for fl in flows:
        cs, cranges = fl.c2s.stream()
        ss, _ = fl.s2c.stream()
        cpos, spos = skip_mdx(cs), skip_mdx(ss)
        cmsgs, calert = tls_messages(cs, cpos)
        smsgs, salert = tls_messages(ss, spos)
        chs = [(b, a, z) for t, b, a, z in cmsgs if t == 1]
        shs = [b for t, b, _, _ in smsgs if t == 2]
        if not chs:
            continue                                 # not a TLS connection
        shown += 1
        # The client sends at the server's MSS; timestamps take 12 bytes of it.
        mss = fl.s2c.mss
        if mss and fl.c2s.ts and fl.s2c.ts:
            mss -= 12
        print("connection %s" % fl.label())
        if cpos or spos:
            print("  metadata exchange   in the clear before TLS: %d bytes out, %d bytes back"
                  % (cpos, spos))
        sh_list = [server_hello(b) for b in shs]
        hrr = 1 if any(sh["hrr"] for sh in sh_list) else 0
        sizes, segs = [], []
        for n, (body, rstart, rend) in enumerate(chs, 1):
            if n == 2:
                for sh in sh_list:
                    if sh["hrr"]:
                        print("  HelloRetryRequest   server asks for %s (0x%04x) instead"
                              % (gname(sh["group"]), sh["group"] or 0))
            ch = client_hello(body)
            wire = rend - rstart
            sizes.append(wire)
            nseg = -(-wire // mss) if mss else 0
            segs.append(nseg)
            frames = frames_over(cranges, rstart, rend)
            tag = "ClientHello" if len(chs) == 1 else "ClientHello #%d" % n
            seg_txt = ("%d TCP segment%s at MSS %d" % (nseg, "" if nseg == 1 else "s", mss)
                       if mss else "MSS unknown (no SYN captured)")
            print("  %-19s %d bytes on the wire -> %s (captured as %d frame%s)"
                  % (tag, wire, seg_txt, frames, "" if frames == 1 else "s"))
            if ch["sni"]:
                print("    server_name       %s" % ch["sni"])
            if ch["alpn"]:
                print("    alpn              %s" % ", ".join(ch["alpn"]))
            print("    supported_groups  %s" % ", ".join(
                "%s%s" % (gname(g), " (PQ)" if g in PQ_GROUPS else "") for g in ch["groups"]))
            for gid, ln in ch["shares"]:
                print("    key_share         %s (0x%04x), %d bytes%s"
                      % (gname(gid), gid, ln, "  <- ML-KEM public key inside" if gid in PQ_GROUPS else ""))
        final = None
        for sh in sh_list:
            if sh["hrr"] and len(chs) < 2:
                print("  HelloRetryRequest   server asks for %s (0x%04x) instead"
                      % (gname(sh["group"]), sh["group"] or 0))
            elif not sh["hrr"]:
                final = sh
                print("  ServerHello         %s, key_share %s (0x%04x), %s bytes"
                      % (vername(sh["version"]), gname(sh["group"]) if sh["group"] else "-",
                         sh["group"] or 0, sh["share_len"]))
        alert = salert or calert
        if alert:
            print("  alert               %s (%s)" % (ALERTS.get(alert[1], alert[1]),
                                                    "fatal" if alert[0] == 2 else "warning"))
        group = final["group"] if final else None
        if group is None:
            verdict = "no ServerHello: the handshake did not complete"
        elif group in PQ_GROUPS:
            verdict = "negotiated %s: hybrid post-quantum key exchange" % gname(group)
        else:
            verdict = "negotiated %s: classical key exchange" % gname(group)
        print("  => " + verdict)
        print("RESULT flow=%s:%d->%s:%d group=%s pq=%d hrr=%d ch=%s ch_segments=%s mss=%s mdx=%d alert=%s"
              % (fl.client[0], fl.client[1], fl.server[0], fl.server[1],
                 gname(group) if group else "-",
                 1 if group in PQ_GROUPS else 0, hrr,
                 ",".join(map(str, sizes)), ",".join(map(str, segs)), mss or 0,
                 1 if cpos else 0, ALERTS.get(alert[1], alert[1]) if alert else "-"))
        print()
    if not shown:
        print("no TLS ClientHello in %s: the traffic is not TLS" % args.pcap)
        return 3
    return 0


def printable(b):
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b)


def count(args):
    pat = args.text.encode()
    total = hits = 0
    sample = None
    for _, ip in read_pcap(args.pcap):
        t = parse_tcp(ip)
        if t is None:
            continue
        payload = t[7]
        if not payload or (args.port and args.port not in (t[2], t[3])):
            continue
        total += 1
        i = payload.find(pat)
        if i >= 0:
            hits += 1
            if sample is None:
                sample = printable(payload[max(0, i - 40):i + len(pat) + 40])
    print('packets with payload: %-4d carrying "%s": %d' % (total, args.text, hits))
    if sample:
        print("  | ..." + sample + "...")
    if total == 0:
        print("NO PACKETS SEEN: nothing was measured")
        return 2
    return 0


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd")
    h = sub.add_parser("hello", help="decode TLS ClientHello/ServerHello per connection")
    h.add_argument("pcap")
    h.add_argument("--port", type=int, default=0)
    c = sub.add_parser("count", help="count packets carrying TEXT")
    c.add_argument("pcap")
    c.add_argument("text")
    c.add_argument("--port", type=int, default=0)
    args = p.parse_args()
    if args.cmd == "hello":
        return hello(args)
    if args.cmd == "count":
        return count(args)
    p.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
