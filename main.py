import argparse
import ctypes
import datetime as dt
import ipaddress
import os
import re
import socket
import struct
import sys

SNAPLEN = 65535
PCAP_MAGIC = 0xA1B2C3D4


class PcapIf(ctypes.Structure):
    pass


PcapIf._fields_ = [
    ("next", ctypes.POINTER(PcapIf)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.c_void_p),
    ("flags", ctypes.c_uint32),
]


class PcapPkthdr(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_long),
        ("tv_usec", ctypes.c_long),
        ("caplen", ctypes.c_uint32),
        ("len", ctypes.c_uint32),
    ]


def get_args():
    p = argparse.ArgumentParser(prog="sniffer")
    p.add_argument("-i", dest="interfaces", action="append", required=True)
    p.add_argument("-w", dest="pcap_file")
    p.add_argument("-c", dest="count", type=int)
    p.add_argument("-v", dest="verbose", action="store_true")
    p.add_argument("-x", dest="hex_dump", action="store_true")
    p.add_argument("--proto", choices=("tcp", "udp"))
    p.add_argument("--host")
    p.add_argument("--port", type=int)
    p.add_argument("expression", nargs=argparse.REMAINDER)
    args = p.parse_args()

    if args.count is not None and args.count <= 0:
        p.error("-c должен быть > 0")
    if args.port is not None and not 1 <= args.port <= 65535:
        p.error("порт должен быть от 1 до 65535")
    if args.host:
        try:
            ipaddress.ip_address(args.host)
        except ValueError:
            p.error("некорректный IP в --host")
    return args


def load_dll():
    npcap_dir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap")
    try:
        if os.path.isdir(npcap_dir):
            os.add_dll_directory(npcap_dir)
            lib = ctypes.CDLL(os.path.join(npcap_dir, "wpcap.dll"))
        else:
            lib = ctypes.CDLL("wpcap.dll")
    except OSError as e:
        print(f"Не удалось загрузить wpcap.dll: {e}", file=sys.stderr)
        sys.exit(1)

    lib.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(PcapIf)), ctypes.c_char_p]
    lib.pcap_freealldevs.argtypes = [ctypes.POINTER(PcapIf)]
    lib.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
    lib.pcap_open_live.restype = ctypes.c_void_p
    lib.pcap_next_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(PcapPkthdr)),
        ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
    ]
    lib.pcap_close.argtypes = [ctypes.c_void_p]
    return lib


def pick_iface(wpcap, wanted):
    alldevs = ctypes.POINTER(PcapIf)()
    errbuf = ctypes.create_string_buffer(256)
    if wpcap.pcap_findalldevs(ctypes.byref(alldevs), errbuf) != 0:
        print(f"Ошибка поиска интерфейсов: {errbuf.value.decode(errors='replace')}", file=sys.stderr)
        sys.exit(1)

    found = None
    available = []
    try:
        cur = alldevs
        while cur:
            dev = cur.contents
            name = dev.name.decode(errors="replace")
            desc = dev.description.decode(errors="replace") if dev.description else ""
            available.append(f"  {desc} -> {name}")
            if wanted == name or wanted.lower() in desc.lower():
                found = dev.name
                break
            cur = dev.next
    finally:
        wpcap.pcap_freealldevs(alldevs)

    if not found:
        print(f"Интерфейс {wanted!r} не найден. Доступные:", file=sys.stderr)
        print("\n".join(available), file=sys.stderr)
        sys.exit(1)
    return found


def strip_port(endpoint):
    if endpoint.startswith("[") and "]" in endpoint:
        return endpoint[1:endpoint.index("]")]
    if endpoint.count(":") == 1:
        return endpoint.rsplit(":", 1)[0]
    return endpoint


def tokenize(text):
    tokens = []
    pos = 0
    rx = re.compile(r"\s*(\(|\)|[A-Za-z0-9_.:/-]+)")
    while pos < len(text):
        if not text[pos:].strip():
            break
        m = rx.match(text, pos)
        if not m:
            raise ValueError(f"непонятный символ рядом с {text[pos:pos + 12]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


def next_tok(tokens, pos):
    if pos >= len(tokens):
        raise ValueError("неожиданный конец фильтра")
    return tokens[pos], pos + 1


def parse_atom(tokens, pos):
    word, pos = next_tok(tokens, pos)
    word = word.lower()

    if word == "tcp":
        return (lambda pkt: pkt["ip_proto"] == 6), pos
    if word == "udp":
        return (lambda pkt: pkt["ip_proto"] == 17), pos
    if word == "ip":
        return (lambda pkt: pkt["ip_version"] == 4), pos
    if word == "ip6":
        return (lambda pkt: pkt["ip_version"] == 6), pos

    direction = None
    if word in ("src", "dst"):
        direction = word
        kind, pos = next_tok(tokens, pos)
        kind = kind.lower()
    else:
        kind = word

    if kind not in ("host", "net", "port"):
        raise ValueError(f"неизвестный ключ {kind!r}")

    val, pos = next_tok(tokens, pos)

    if kind == "port":
        if not val.isdigit() or not 1 <= int(val) <= 65535:
            raise ValueError(f"плохой порт {val!r}")
        port = int(val)
        if direction == "src":
            return (lambda pkt: pkt["sport"] == port), pos
        if direction == "dst":
            return (lambda pkt: pkt["dport"] == port), pos
        return (lambda pkt: pkt["sport"] == port or pkt["dport"] == port), pos

    try:
        target = ipaddress.ip_address(val) if kind == "host" else ipaddress.ip_network(val, strict=False)
    except ValueError:
        raise ValueError(f"некорректный адрес или подсеть: {val!r}")

    def check_addr(pkt):
        if direction == "src":
            candidates = [pkt["src"]]
        elif direction == "dst":
            candidates = [pkt["dst"]]
        else:
            candidates = [pkt["src"], pkt["dst"]]

        for item in candidates:
            try:
                ip = ipaddress.ip_address(strip_port(item))
            except ValueError:
                continue
            if kind == "host" and ip == target:
                return True
            if kind == "net" and ip in target:
                return True
        return False

    return check_addr, pos


def parse_primary(tokens, pos):
    if pos < len(tokens) and tokens[pos] == "(":
        fn, pos = parse_or(tokens, pos + 1)
        tok, pos = next_tok(tokens, pos)
        if tok != ")":
            raise ValueError("не закрыта скобка")
        return fn, pos
    return parse_atom(tokens, pos)


def parse_not(tokens, pos):
    if pos < len(tokens) and tokens[pos].lower() == "not":
        fn, pos = parse_not(tokens, pos + 1)
        return (lambda pkt, f=fn: not f(pkt)), pos
    return parse_primary(tokens, pos)


def parse_and(tokens, pos):
    left, pos = parse_not(tokens, pos)
    while pos < len(tokens) and tokens[pos].lower() == "and":
        right, pos = parse_not(tokens, pos + 1)
        left = (lambda pkt, a=left, b=right: a(pkt) and b(pkt))
    return left, pos


def parse_or(tokens, pos):
    left, pos = parse_and(tokens, pos)
    while pos < len(tokens) and tokens[pos].lower() == "or":
        right, pos = parse_and(tokens, pos + 1)
        left = (lambda pkt, a=left, b=right: a(pkt) or b(pkt))
    return left, pos


def build_filter(args):
    raw_expr = " ".join(args.expression).strip()
    expr_fn = None
    if raw_expr:
        try:
            tokens = tokenize(raw_expr)
            if tokens:
                expr_fn, pos = parse_or(tokens, 0)
                if pos < len(tokens):
                    raise ValueError(f"лишний токен {tokens[pos]!r}")
        except ValueError as e:
            print(f"Ошибка в фильтре: {e}", file=sys.stderr)
            sys.exit(1)

    wanted_ip = ipaddress.ip_address(args.host) if args.host else None

    def match(pkt):
        if args.proto:
            need = 6 if args.proto == "tcp" else 17
            if pkt["ip_proto"] != need:
                return False

        if wanted_ip:
            ok = False
            for ep in (strip_port(pkt["src"]), strip_port(pkt["dst"])):
                try:
                    if ipaddress.ip_address(ep) == wanted_ip:
                        ok = True
                        break
                except ValueError:
                    pass
            if not ok:
                return False

        if args.port is not None and args.port not in (pkt["sport"], pkt["dport"]):
            return False

        if expr_fn is not None:
            return expr_fn(pkt)
        return True

    return match

def fmt_endpoint(ip, port, ver):
    return f"{ip}:{port}" if ver == 4 else f"[{ip}]:{port}"


def read_tcp(pkt, frame, offset, end):
    pkt["proto"] = "TCP"
    if offset + 20 > end:
        return
    sport, dport, seq, ack, off_flags, win, cksum, _ = struct.unpack("!HHIIHHHH", frame[offset:offset + 20])
    flags = off_flags & 0x01FF

    flag_chars = ""
    for mask, ch in ((0x80, "C"), (0x40, "E"), (0x20, "U"), (0x02, "S"),
                     (0x01, "F"), (0x04, "R"), (0x08, "P"), (0x10, ".")):
        if flags & mask:
            flag_chars += ch

    pkt["sport"] = sport
    pkt["dport"] = dport
    pkt["tcp_flags"] = f"[{flag_chars or '.'}]"
    pkt["src"] = fmt_endpoint(pkt["src"], sport, pkt["ip_version"])
    pkt["dst"] = fmt_endpoint(pkt["dst"], dport, pkt["ip_version"])
    pkt["headers"].append(
        f"TCP: sport={sport} dport={dport} seq={seq} ack={ack} "
        f"flags={pkt['tcp_flags']} win={win} cksum=0x{cksum:04x}"
    )


def read_udp(pkt, frame, offset, end):
    pkt["proto"] = "UDP"
    if offset + 8 > end:
        return
    sport, dport, length, cksum = struct.unpack("!HHHH", frame[offset:offset + 8])
    if length < 8 or offset + length > end:
        return
    pkt["sport"] = sport
    pkt["dport"] = dport
    pkt["src"] = fmt_endpoint(pkt["src"], sport, pkt["ip_version"])
    pkt["dst"] = fmt_endpoint(pkt["dst"], dport, pkt["ip_version"])
    pkt["headers"].append(f"UDP: sport={sport} dport={dport} len={length} cksum=0x{cksum:04x}")


def read_ipv4(pkt, frame, offset):
    first, _, total_len, ident, flags_frag, ttl, proto, cksum, src_b, dst_b = struct.unpack(
        "!BBHHHBBH4s4s", frame[offset:offset + 20]
    )
    ver = first >> 4
    ihl = (first & 0x0F) * 4
    pkt["src"] = socket.inet_ntoa(src_b)
    pkt["dst"] = socket.inet_ntoa(dst_b)
    pkt["ip_proto"] = proto

    if ver != 4:
        pkt["proto"] = "ETH(type=0x0800)"
        pkt["headers"].append(f"IPv4: bad version={ver}")
        return

    pkt["ip_version"] = 4
    frag_off = (flags_frag & 0x1FFF) * 8
    flags = []
    if flags_frag & 0x4000:
        flags.append("DF")
    if flags_frag & 0x2000:
        flags.append("MF")

    pkt["headers"].append(
        f"IPv4: src={pkt['src']} dst={pkt['dst']} ttl={ttl} proto={proto} "
        f"len={total_len} id=0x{ident:04x} flags={','.join(flags) or '-'} "
        f"frag={frag_off} cksum=0x{cksum:04x}"
    )

    if ihl < 20 or offset + ihl > len(frame) or total_len < ihl:
        pkt["proto"] = f"IPv4(proto={proto})"
        return

    end = min(len(frame), offset + total_len)
    if proto == 6 and frag_off == 0:
        read_tcp(pkt, frame, offset + ihl, end)
    elif proto == 17 and frag_off == 0:
        read_udp(pkt, frame, offset + ihl, end)
    else:
        pkt["proto"] = f"IPv4(proto={proto})"


def read_ipv6(pkt, frame, offset):
    first_word, plen, nh, hlim = struct.unpack("!IHBB", frame[offset:offset + 8])
    ver = first_word >> 28
    if ver != 6:
        pkt["proto"] = "ETH(type=0x86dd)"
        pkt["headers"].append(f"IPv6: bad version={ver}")
        return

    pkt["ip_version"] = 6
    pkt["src"] = socket.inet_ntop(socket.AF_INET6, frame[offset + 8:offset + 24])
    pkt["dst"] = socket.inet_ntop(socket.AF_INET6, frame[offset + 24:offset + 40])
    pkt["ip_proto"] = nh
    pkt["headers"].append(
        f"IPv6: src={pkt['src']} dst={pkt['dst']} hlim={hlim} nh={nh} "
        f"plen={plen} flow=0x{first_word & 0x000FFFFF:05x}"
    )

    end = min(len(frame), offset + 40 + plen)
    if nh == 6:
        read_tcp(pkt, frame, offset + 40, end)
    elif nh == 17:
        read_udp(pkt, frame, offset + 40, end)
    else:
        pkt["proto"] = f"IPv6(nh={nh})"


def parse_pkt(frame, iface):
    pkt = {
        "frame": frame,
        "iface": iface,
        "proto": "ETH(type=0x0000)",
        "src": "-",
        "dst": "-",
        "ip_version": None,
        "ip_proto": None,
        "sport": None,
        "dport": None,
        "headers": [],
        "tcp_flags": "",
    }
    if len(frame) < 14:
        pkt["src"] = "?"
        pkt["dst"] = "?"
        pkt["headers"].append(f"Ethernet: truncated len={len(frame)}")
        return pkt

    dst_mac, src_mac, ethertype = struct.unpack("!6s6sH", frame[:14])
    pkt["src"] = ":".join(f"{b:02x}" for b in src_mac)
    pkt["dst"] = ":".join(f"{b:02x}" for b in dst_mac)
    pkt["headers"].append(f"Ethernet: src={pkt['src']} dst={pkt['dst']} type=0x{ethertype:04x}")

    if ethertype == 0x0800 and len(frame) >= 34:
        read_ipv4(pkt, frame, 14)
    elif ethertype == 0x86DD and len(frame) >= 54:
        read_ipv6(pkt, frame, 14)
    else:
        pkt["proto"] = f"ETH(type=0x{ethertype:04x})"
    return pkt


def dump_hex(frame):
    for off in range(0, len(frame), 16):
        chunk = frame[off:off + 16]
        hex_s = " ".join(f"{b:02x}" for b in chunk)
        ascii_s = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        print(f"{off:04x}  {hex_s:<47}  {ascii_s}")


def main():
    args = get_args()
    match_fn = build_filter(args)
    wpcap = load_dll()

    pcap_out = None
    if args.pcap_file:
        try:
            pcap_out = open(args.pcap_file, "wb")
            pcap_out.write(struct.pack("<IHHIIII", PCAP_MAGIC, 2, 4, 0, 0, SNAPLEN, 1))
        except OSError as e:
            print(f"Не удалось открыть {args.pcap_file}: {e}", file=sys.stderr)
            sys.exit(1)

    handles = []
    errbuf = ctypes.create_string_buffer(256)
    captured_count = 0

    try:
        for iface in args.interfaces:
            dev_name = pick_iface(wpcap, iface)
            handle = wpcap.pcap_open_live(dev_name, SNAPLEN, 1, 50, errbuf)
            if not handle:
                print(f"Не удалось открыть {iface}: {errbuf.value.decode(errors='replace')}", file=sys.stderr)
                sys.exit(1)
            handles.append((iface, handle))

        hdr = ctypes.POINTER(PcapPkthdr)()
        data = ctypes.POINTER(ctypes.c_ubyte)()

        while True:
            for iface, handle in handles:
                res = wpcap.pcap_next_ex(handle, ctypes.byref(hdr), ctypes.byref(data))
                if res == 0:
                    continue
                if res < 0:
                    print(f"Ошибка чтения с интерфейса {iface}", file=sys.stderr)
                    return

                sec = hdr.contents.tv_sec
                usec = hdr.contents.tv_usec
                caplen = hdr.contents.caplen
                orig_len = hdr.contents.len
                frame = ctypes.string_at(data, caplen)

                pkt = parse_pkt(frame, iface)
                if not match_fn(pkt):
                    continue

                stamp = f"{dt.datetime.fromtimestamp(sec):%H:%M:%S}.{usec:06d}"
                line = f"{stamp} {iface} {pkt['proto']} {pkt['src']} > {pkt['dst']} {orig_len}"
                if pkt["tcp_flags"]:
                    line += f" {pkt['tcp_flags']}"
                print(line, flush=True)

                if args.verbose:
                    for h in pkt["headers"]:
                        print(f"    {h}", flush=True)
                if args.hex_dump:
                    dump_hex(frame)
                if pcap_out:
                    raw = frame[:SNAPLEN]
                    pcap_out.write(struct.pack("<IIII", sec, usec, len(raw), orig_len))
                    pcap_out.write(raw)

                captured_count += 1
                if args.count is not None and captured_count >= args.count:
                    return
    except KeyboardInterrupt:
        pass
    finally:
        for _, h in handles:
            wpcap.pcap_close(h)
        if pcap_out:
            pcap_out.close()


if __name__ == "__main__":
    main()
