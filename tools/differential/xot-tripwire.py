#!/usr/bin/env python3
"""A listener that fails a transfer which is not TLS, for `run.sh --xot`.

It listens on 127.0.0.1:PORT over TCP and over UDP, and writes what it saw to a file as JSON after
each event: how many TCP connections came, the first octet of each, and how many UDP datagrams
came. A TLS handshake begins with 0x16, so a client that sends a DNS message first, or a datagram
at all, shows in the file. `run.sh --xot` reads the file and fails where an octet is not 0x16 or a
datagram came. The script never answers: a TCP connection is read for its first octet and closed.

    xot-tripwire.py --port 5304 --out FILE [--tcp-only | --udp-only]

It writes the file once it listens, and runs until it is killed.
"""

import argparse
import json
import os
import socket
import threading

lock = threading.Lock()
seen = {"connections": 0, "first_octets": [], "datagrams": 0}


def save(path):
    with lock:
        with open(path + ".new", "w") as handle:
            json.dump(seen, handle)
        # A rename, so a reader never reads half of the file.
        os.replace(path + ".new", path)


def listener_tcp(port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(16)
    return server


def serve_tcp(server, path):
    while True:
        client, _ = server.accept()
        client.settimeout(3)
        try:
            first = client.recv(1)
        except OSError:
            first = b""
        with lock:
            seen["connections"] += 1
            seen["first_octets"].append(first[0] if first else None)
        save(path)
        client.close()


def listener_udp(port):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", port))
    return server


def serve_udp(server, path):
    while True:
        server.recvfrom(4096)
        with lock:
            seen["datagrams"] += 1
        save(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--tcp-only", action="store_true")
    parser.add_argument("--udp-only", action="store_true")
    arguments = parser.parse_args()
    threads = []
    if not arguments.udp_only:
        threads.append(threading.Thread(target=serve_tcp,
                                        args=(listener_tcp(arguments.port), arguments.out)))
    if not arguments.tcp_only:
        threads.append(threading.Thread(target=serve_udp,
                                        args=(listener_udp(arguments.port), arguments.out)))
    # The file exists once both sockets listen, so a reader that waits for it never connects early.
    save(arguments.out)
    for thread in threads:
        thread.daemon = True
        thread.start()
    for thread in threads:
        thread.join()


if __name__ == "__main__":
    main()
