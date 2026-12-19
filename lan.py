"""Find this computer's address on the local network, and announce a name for it.

Names ending in .local are looked up by multicast DNS (RFC 6762): a phone asks the
whole network "who is qamar-s3.local?" and Responder answers. No router setup needed.
"""
import socket
import struct
import sys
import threading

GROUP, PORT = "224.0.0.251", 5353
A, NSEC, AAAA, ANY = 1, 47, 28, 255


def route_to(host: str) -> str | None:
    """Our own address when talking to host. Connecting UDP sends no packets."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect((host, 9))
            return s.getsockname()[0]
        except OSError:
            return None


def addresses() -> list[str]:
    """Our addresses, the likeliest home or office network first.

    The default route isn't enough: with a VPN on, it leads to the VPN's address,
    which no other device here can reach.
    """
    default = route_to("192.0.2.1")
    try:
        found = set(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        found = set()
    found = {ip for ip in found | {default} if ip and not ip.startswith(("127.", "169.254."))}
    # Addresses ending in .1 are usually this computer's side of a virtual machine network.
    return sorted(found, key=lambda ip: (ip.endswith(".1"), not ip.startswith("192.168."), ip != default, ip))


def lan_ip() -> str:
    return next(iter(addresses()), "127.0.0.1")


def encode_name(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def read_name(packet: bytes, at: int) -> tuple[str, int]:
    """Return (name, offset after it), following compression pointers."""
    parts, end = [], None
    for _ in range(128):
        n = packet[at]
        if n >= 0xC0:
            end = end or at + 2
            at = (n & 0x3F) << 8 | packet[at + 1]
        elif n == 0:
            return ".".join(parts), end or at + 1
        else:
            parts.append(packet[at + 1:at + 1 + n].decode("utf-8", "replace"))
            at += 1 + n
    raise ValueError("bad name")


def questions(packet: bytes) -> list[tuple[str, int, bool]]:
    """(name, type, wants a direct reply) for each question; none if it isn't a query."""
    _, flags, count = struct.unpack_from("!3H", packet)
    out, at = [], 12
    if flags & 0x8000:
        return out
    for _ in range(min(count, 64)):
        name, at = read_name(packet, at)
        kind, group = struct.unpack_from("!2H", packet, at)
        at += 4
        out.append((name.lower(), kind, bool(group & 0x8000)))
    return out


def answer(name: str, ip: str, query_id: int = 0, question: int | None = None) -> bytes:
    """Say that name is at ip and has no other addresses, so nobody waits for IPv6."""
    encoded = encode_name(name)
    head = struct.pack("!6H", query_id, 0x8400, int(question is not None), 1, 0, 1)
    if question is not None:
        head += encoded + struct.pack("!2H", question, 1)
    nsec = encoded + b"\0\1\x40"  # the only record type here is A
    return (head + encoded + struct.pack("!2HIH", A, 0x8001, 120, 4) + socket.inet_aton(ip)
            + encoded + struct.pack("!2HIH", NSEC, 0x8001, 120, len(nsec)) + nsec)


class Responder:
    def __init__(self, name: str):
        self.name, self.closed = name.lower(), False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # the system listens here too
            if sys.platform != "win32" and hasattr(socket, "SO_REUSEPORT"):
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            self.sock.bind(("", PORT))
            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            joined = 0
            for ip in addresses():
                try:
                    self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                         socket.inet_aton(GROUP) + socket.inet_aton(ip))
                    joined += 1
                except OSError:
                    pass  # an interface without multicast, such as some VPNs
            if not joined:
                raise OSError("no network to announce on")
        except OSError:
            self.sock.close()
            raise
        threading.Thread(target=self.run, daemon=True).start()
        self.shout(lan_ip())

    def shout(self, ip: str) -> None:
        try:
            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
            self.sock.sendto(answer(self.name, ip), (GROUP, PORT))
        except OSError:
            pass

    def run(self) -> None:
        while not self.closed:
            try:
                packet, sender = self.sock.recvfrom(9000)
            except OSError:
                if self.closed:
                    return
                continue  # Windows reports an earlier send's failure here
            try:
                asked = [(k, direct) for n, k, direct in questions(packet)
                         if n == self.name and k in (A, AAAA, ANY)]
            except (ValueError, IndexError, struct.error):
                continue
            # Give each device the address we have on its own network.
            ip = route_to(sender[0]) if asked else None
            if not ip:
                continue
            try:
                if sender[1] != PORT:  # a plain DNS client: echo its id and question
                    self.sock.sendto(answer(self.name, ip, int.from_bytes(packet[:2], "big"), asked[0][0]), sender)
                    continue
                if any(direct for _, direct in asked):
                    self.sock.sendto(answer(self.name, ip), sender)
            except OSError:
                pass
            self.shout(ip)

    def close(self) -> None:
        self.closed = True
        self.sock.close()
