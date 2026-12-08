"""Forward standard input and output to a fixed-build TLS endpoint."""
import os
import socket
import sys
import threading


def main():
    host, = sys.argv[1:]
    if host not in os.environ["LAB_HOSTS"].split():
        raise ValueError("Unknown fixed-build lab endpoint")
    with socket.create_connection((host, 443)) as tls:
        def send_input():
            try:
                while data := os.read(0, 65536):
                    tls.sendall(data)
                tls.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        threading.Thread(target=send_input, daemon=True).start()
        while data := tls.recv(65536):
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
