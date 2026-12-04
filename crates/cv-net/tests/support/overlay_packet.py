"""Send a test datagram in the caller's isolated Linux network fixture."""

import fcntl
import os
import select
import socket
import struct
import subprocess
import sys


def tap(name):
    device = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(device, 0x400454CA, struct.pack("16sH", name.encode(), 0x1002))
    return device


def checksum(header):
    total = sum(struct.unpack("!10H", header))
    total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def packet(mac, ip, destination_ip="10.0.0.3", destination_mac=bytes.fromhex("020000000003")):
    ethernet = destination_mac + bytes.fromhex(f"0200000000{mac:02x}0800")
    payload = b"cloudverve-overlay-test"
    udp = struct.pack("!HHHH", 12345, 23456, len(payload) + 8, 0)
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, len(payload) + 28, 42, 0x4000, 64, 17, 0,
        socket.inet_aton(ip), socket.inet_aton(destination_ip),
    )
    return ethernet + header[:10] + struct.pack("!H", checksum(header)) + header[12:] + udp + payload


first, second, source, expect = sys.argv[1:]
if source == "host-ingress":
    host = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    host.bind(("10.0.0.254", 23456))
    mac = fcntl.ioctl(host, 0x8927, struct.pack("256s", b"cvb-00004d"))[18:24]
    os.write(tap(second), packet(3, "10.0.0.3", "10.0.0.254", mac))
    ready, _, _ = select.select([host], [], [], 0.5)
    assert not ready, "tenant packet reached the host's bridge-local input"
    sys.exit(0)

receiver = tap(second)
if source in ("local", "spoof-local"):
    sender = tap(first)
    address = "10.0.0.2" if source == "local" else "10.0.0.4"
    os.write(sender, packet(2, address))
else:
    endpoint, vni = ("192.0.2.11", 78) if source == "wrong-vni" else (source, 77)
    frame = struct.pack("!II", 0x08000000, vni << 8) + packet(4, "10.0.0.4")
    subprocess.run(
        ["/usr/sbin/ip", "netns", "exec", "peer", "/usr/bin/python3", "-c",
         "import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
         "s.bind((sys.argv[1],0)); s.sendto(bytes.fromhex(sys.argv[2]),('192.0.2.10',4789))",
         endpoint, frame.hex()],
        check=True,
    )
ready, _, _ = select.select([receiver], [], [], 0.5)
received = any(b"cloudverve-overlay-test" in os.read(fd, 4096) for fd in ready)
assert received == (expect == "pass"), (source, expect, received)
