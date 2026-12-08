"""Measure initial TLS record and IPv4/TCP header lengths in authenticated captures."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import release_check, tlsparse


def measure(path, expected):
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            raise ValueError("Capture digest differs")
    connection, records, _ = release_check.capture_facts(path)
    if not records or not connection["client_hellos"] or connection.get("parse_error"):
        raise ValueError("No complete initial ClientHello")
    content_type, _, payload = records[0]
    if (content_type != 22 or len(payload) < 4 or payload[0] != 1
            or int.from_bytes(payload[1:4], "big") != len(payload) - 4):
        raise ValueError("Initial record must contain exactly one complete ClientHello")
    for _, link, frame in tlsparse.read_pcap(path):
        packet = tlsparse.l3_payload(link, frame)
        if not packet or packet[0] != 0x0800:
            continue
        ip = packet[1]
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        total = int.from_bytes(ip[2:4], "big")
        ihl = (ip[0] & 15) * 4
        if ihl < 20 or not ihl + 20 <= total <= len(ip) or int.from_bytes(ip[6:8], "big") & 0x3fff:
            raise ValueError("Truncated or fragmented IPv4/TCP packet")
        tcp = ip[ihl:total]
        length = (tcp[12] >> 4) * 4
        if not 20 <= length <= len(tcp):
            raise ValueError("Invalid TCP header")
        if struct.unpack_from("!H", tcp, 2)[0] == 443 and len(tcp) > length:
            return len(payload) + 5, ihl, length
    raise ValueError("No initial IPv4 client data segment")


def summary(directory):
    directory = directory.resolve()
    lengths, headers = {}, Counter()
    seen = set()
    with (directory / "handshakes.jsonl").open() as stream:
        for line in stream:
            row = json.loads(line)
            capture = (directory / row["pcap"]["file"]).resolve()
            digest = row["pcap"]["sha256"]
            if not capture.is_relative_to(directory) or digest in seen:
                raise ValueError("Capture outside run directory or duplicate digest")
            seen.add(digest)
            size, ip, tcp = measure(capture, digest)
            key = row["profile"], row["client"]["impl"]
            lengths.setdefault(key, []).append(size)
            headers[ip, tcp] += 1
    if not seen:
        raise ValueError("No captures")
    return {"captures": len(seen), "headers": [
        {"ipv4_bytes": ip, "tcp_bytes": tcp, "count": n} for (ip, tcp), n in sorted(headers.items())],
        "records": [{"profile": profile, "client": client, "minimum": min(sizes),
                     "maximum": max(sizes), "count": len(sizes)}
                    for (profile, client), sizes in sorted(lengths.items())]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_directory", type=Path)
    print(json.dumps(summary(parser.parse_args().run_directory), indent=2))
