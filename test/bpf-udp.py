"""Sends a UDP packet with any source address out of an interface (macOS):
bpf-udp.py <interface> <destination MAC> <source address> <destination address>
[source port] [destination port] [file with the payload]"""
import fcntl, os, socket, struct, sys

BIOCSETIF = 0x8020426C  # net/bpf.h: _IOW('B', 108, struct ifreq)
BIOCSHDRCMPLT = 0x80044275  # _IOW('B', 117, u_int): keep the header as given


def checksum(b):
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


ifname, mac, src, dst = sys.argv[1:5]
ports = [int(p) for p in sys.argv[5:7]] or [40000, 9]
data = open(sys.argv[7], "rb").read() if len(sys.argv) > 7 else b"test"
udp = struct.pack("!HHHH", *ports, 8 + len(data), 0) + data  # no UDP checksum
addrs = socket.inet_aton(src) + socket.inet_aton(dst)
head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0) + addrs
head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
frame = bytes(int(x, 16) for x in mac.split(":")) + b"\x02\x00\x00\x00\x00\x99" + b"\x08\x00" + head + udp
for n in range(256):
    try:
        fd = os.open("/dev/bpf%d" % n, os.O_RDWR)
        break
    except OSError:
        continue
else:
    sys.exit("no free bpf device")
fcntl.ioctl(fd, BIOCSETIF, struct.pack("16s16x", ifname.encode()))
fcntl.ioctl(fd, BIOCSHDRCMPLT, struct.pack("I", 1))
os.write(fd, frame)
