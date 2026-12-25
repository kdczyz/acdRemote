#!/usr/bin/env python3
"""Minimal zero-dependency AF_VSOCK -> 127.0.0.1 TCP bridge running inside the Linux MicroVM.

Listens on Virtio-vsock (VMADDR_CID_ANY, port) and forwards every connection
full-duplex to the local BotScreen FastAPI/WebSocket gateway at 127.0.0.1:<port>.
"""
from __future__ import annotations

import os
import signal
import socket
import sys
import threading

VMADDR_CID_ANY = 0xFFFFFFFF
BUF_SIZE = 65536


def _pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(BUF_SIZE)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _handle(vsock_conn: socket.socket, target_host: str, target_port: int) -> None:
    tcp_conn = None
    try:
        tcp_conn = socket.create_connection((target_host, target_port), timeout=5.0)
        tcp_conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        tcp_conn.settimeout(None)
        vsock_conn.settimeout(None)

        t1 = threading.Thread(target=_pump, args=(vsock_conn, tcp_conn), daemon=True)
        t2 = threading.Thread(target=_pump, args=(tcp_conn, vsock_conn), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
    except OSError:
        pass
    finally:
        for sock in (tcp_conn, vsock_conn):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("BOTSCREEN_PORT", "6200"))
    target_host = os.environ.get("BOTSCREEN_HOST", "127.0.0.1")

    if not hasattr(socket, "AF_VSOCK"):
        sys.stderr.write("vsock-bridge: Python socket.AF_VSOCK unavailable on this kernel\n")
        sys.exit(1)

    srv = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((VMADDR_CID_ANY, port))
    srv.listen(128)

    stop = threading.Event()

    def _on_sig(_signum, _frame):
        stop.set()
        try:
            srv.close()
        except OSError:
            pass

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)

    sys.stderr.write(f"vsock-bridge: listening on AF_VSOCK:{port} -> {target_host}:{port}\n")
    sys.stderr.flush()

    while not stop.is_set():
        try:
            conn, _addr = srv.accept()
        except OSError:
            break
        threading.Thread(
            target=_handle,
            args=(conn, target_host, port),
            daemon=True,
        ).start()


if __name__ == "__main__":
    main()
