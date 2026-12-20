"""Embedded Linux helper, started only on request. Exit when the parent closes stdin."""
import ctypes
import json
import subprocess
import ipaddress
import time
import select
import socket
import sys
from bcc import BPF

# This filter belongs to a private socket. It only counts headers, and returns
# zero so no frames are delivered to userspace. Never attached to TC or XDP.
program = r"""
#include <uapi/linux/bpf.h>
#include <uapi/linux/if_ether.h>
#include <uapi/linux/if_packet.h>
#include <bcc/proto.h>
struct flow {
    unsigned char ip[16];
    u16 local;
    u16 peer;
    u8 family;
    u8 proto;
};
struct counts { u64 rx; u64 tx; };
BPF_HASH(totals, struct flow, struct counts, 16384);
int measure(struct __sk_buff *skb) {
    if (skb->ifindex == 1) return 0;
    int tx = skb->pkt_type == PACKET_OUTGOING;
    if (!tx && skb->pkt_type != PACKET_HOST) return 0;
    struct flow key = {};
    int type = load_half(skb, 12);
    int l4 = 0;
    if (type == ETH_P_IP) {
        key.family = 4;
        key.proto = load_byte(skb, 23);
        if (load_half(skb,20) & 0x1fff) return 0;
        l4 = 14 + (load_byte(skb,14) & 15) * 4;
        if (l4 < 34) return 0;
        if (bpf_skb_load_bytes(skb, tx ? 30 : 26, key.ip, 4)) return 0;
    } else if (type == ETH_P_IPV6) {
        key.family = 6;
        key.proto = load_byte(skb, 20);
        l4 = 54;
        if (bpf_skb_load_bytes(skb, tx ? 38 : 22, key.ip, 16)) return 0;
    } else return 0;
    if (key.proto != 6 && key.proto != 17) return 0;
    key.local = load_half(skb, l4 + (tx ? 0 : 2));
    key.peer = load_half(skb, l4 + (tx ? 2 : 0));
    struct counts zero = {};
    struct counts *c = totals.lookup_or_try_init(&key, &zero);
    if (!c) return 0;
    if (tx) __sync_fetch_and_add(&c->tx, (u64)skb->len);
    else __sync_fetch_and_add(&c->rx, (u64)skb->len);
    return 0;
}
"""

def resolved_cache():
    """Only numeric A/AAAA records already in the local resolver cache."""
    try:
        result = subprocess.run(
            ["/usr/bin/resolvectl", "show-cache", "--json=short"],
            capture_output=True, timeout=1, check=True,
        )
        records = json.loads(result.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return
    pending = [records]
    while pending:
        obj = pending.pop()
        if isinstance(obj, list):
            pending.extend(obj)
        elif isinstance(obj, dict):
            pending.extend(obj.values())
            key = obj.get("key")
            if not isinstance(key, dict) or not isinstance(obj.get("address"), list):
                continue
            name = key.get("name")
            if not isinstance(name, str) or not name.isascii() or not all(
                c.isalnum() or c in ".-_" for c in name
            ):
                continue
            try:
                address = ipaddress.ip_address(bytes(obj["address"]))
            except (TypeError, ValueError, OverflowError):
                continue
            print("DNS", address, name.rstrip(".").lower())


if select.select([sys.stdin], [], [], 0)[0]:
    sys.exit(0)
bpf = BPF(text=program)
fn = bpf.load_func("measure", BPF.SOCKET_FILTER)
totals = bpf["totals"]
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as sock:
    sock.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_ATTACH_BPF", 50), fn.fd)
    print("READY", flush=True)
    refresh = 0
    while not select.select([sys.stdin], [], [], 1)[0]:
        for key, counts in totals.items_lookup_and_delete_batch():
            ipv4 = key.family == 4
            addr = socket.inet_ntop(socket.AF_INET if ipv4 else socket.AF_INET6,
                                    ctypes.string_at(ctypes.addressof(key), 4 if ipv4 else 16))
            print(int(key.proto), int(key.local), addr, int(key.peer), counts.rx, counts.tx)
        if time.monotonic() >= refresh:
            resolved_cache()
            refresh = time.monotonic() + 30
        sys.stdout.flush()
