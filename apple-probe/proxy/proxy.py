import socket
import sys
import threading

mode, log_path = sys.argv[1], sys.argv[2]
log_lock = threading.Lock()


def log(line):
    with log_lock, open(log_path, "a") as log_file:
        log_file.write(line + "\n")


def pipe(source, destination):
    try:
        while chunk := source.recv(65536):
            destination.sendall(chunk)
    except OSError:
        pass
    finally:
        for end in (source, destination):
            try:
                end.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def read_head(connection):
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = connection.recv(65536)
        if not chunk:
            return None, b""
        head += chunk
    end = head.index(b"\r\n\r\n") + 4
    return head[:end], head[end:]


def handle(client):
    head, rest = read_head(client)
    if head is None:
        client.close()
        return
    request_line = head.split(b"\r\n", 1)[0].decode()
    log(request_line)
    method, target, version = request_line.split(" ")
    if mode == "refuse":
        client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        client.close()
        return
    if method == "CONNECT":
        port = int(target.rsplit(":", 1)[1])
        upstream = socket.create_connection(("127.0.0.1", port))
        client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    else:
        authority = target.split("/", 3)[2]
        port = int(authority.rsplit(":", 1)[1]) if ":" in authority else 80
        path = "/" + target.split("/", 3)[3] if target.count("/") >= 3 else "/"
        upstream = socket.create_connection(("127.0.0.1", port))
        upstream.sendall(head.replace(target.encode(), path.encode(), 1) + rest)
        rest = b""
    if rest:
        upstream.sendall(rest)
    threading.Thread(target=pipe, args=(upstream, client), daemon=True).start()
    pipe(client, upstream)


listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen()
print(listener.getsockname()[1], flush=True)
while True:
    connection, _ = listener.accept()
    threading.Thread(target=handle, args=(connection,), daemon=True).start()
