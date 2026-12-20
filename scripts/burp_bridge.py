#!/usr/bin/env python3
"""Puente TCP para el MCP de Burp.

Burp (en WSL) bindea su MCP como socket IPv6 en [::ffff:127.0.0.1]:9876, y el reenvío de localhost de
WSL2 no lo expone a Windows, así que el contenedor no lo alcanza. Este puente escucha en IPv4
127.0.0.1:9877 (SOLO loopback: nunca alcanzable desde la red, tampoco con WSL en modo mirrored) y
reenvía a 127.0.0.1:9876. El contenedor llega por host.docker.internal:9877 → loopback de Windows →
reenvío de localhost de WSL (modo NAT) o loopback compartido (modo mirrored). Soporta SSE (streaming)
porque es un relay TCP crudo bidireccional.
"""
import socket
import threading

LISTEN = ("127.0.0.1", 9877)   # solo loopback: no se expone a la red
TARGET = ("127.0.0.1", 9876)


def _pipe(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except Exception:
        pass
    finally:
        for s in (src, dst):
            try:
                s.close()
            except Exception:
                pass


def _handle(client: socket.socket) -> None:
    try:
        upstream = socket.create_connection(TARGET, timeout=10)
    except Exception:
        client.close()
        return
    threading.Thread(target=_pipe, args=(client, upstream), daemon=True).start()
    threading.Thread(target=_pipe, args=(upstream, client), daemon=True).start()


def main() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(LISTEN)
    srv.listen(128)
    print(f"[burp-bridge] {LISTEN[0]}:{LISTEN[1]} -> {TARGET[0]}:{TARGET[1]}", flush=True)
    while True:
        try:
            client, _ = srv.accept()
        except Exception:
            continue
        threading.Thread(target=_handle, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()
