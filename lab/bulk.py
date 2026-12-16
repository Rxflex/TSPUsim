#!/usr/bin/env python3
"""Measures bulk TCP speed through the box, second by second.

  bulk.py upload HOST [SECONDS]    send to the lab sink (port 9)
  bulk.py download HOST [SECONDS]  read from the lab source (port 19)

Prints KB/s for every second, so a rate rule that fires mid-transfer
shows as a step down.
"""
import socket
import sys
import time


def run(mode: str, host: str, seconds: float) -> None:
    port = 9 if mode == "upload" else 19
    sock = socket.create_connection((host, port), timeout=5)
    chunk = bytes(65536)
    start = time.monotonic()
    mark, moved, total = start, 0, 0
    try:
        while (now := time.monotonic()) - start < seconds:
            n = sock.send(chunk) if mode == "upload" else len(sock.recv(65536))
            moved += n
            total += n
            if now - mark >= 1:
                print(f"{now - start:5.1f}s {moved / (now - mark) / 1024:10.0f} KB/s", flush=True)
                mark, moved = now, 0
    except OSError as e:
        print(f"stalled: {e}")
    finally:
        sock.close()
    print(f"total {total / 1024 / 1024:.1f} MB in {time.monotonic() - start:.1f}s")


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in ("upload", "download"):
        sys.exit(__doc__)
    run(sys.argv[1], sys.argv[2], float(sys.argv[3]) if len(sys.argv) > 3 else 20)
