"""Local framed bytes only. Bound handshake and payload reads on both peers."""
import multiprocessing.connection as ipc
import select
import socket
import struct
import time


class Channel:
    def __init__(self, stream):
        self.stream = stream
        self.deadline: float | None = time.monotonic() + 4

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.stream.close()

    def poll(self, timeout: float = 0) -> bool:
        return bool(select.select([self.stream], [], [], timeout)[0])

    def send_bytes(self, payload):
        self.stream.settimeout(8)
        self.stream.sendall(struct.pack('!I', len(payload)) + payload)

    def read(self, size, deadline):
        data = bytearray()
        while len(data) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            self.stream.settimeout(remaining)
            chunk = self.stream.recv(min(size - len(data), 65536))
            if not chunk:
                raise EOFError
            data.extend(chunk)
        return bytes(data)

    def recv_bytes(self, maxlength):
        deadline = self.deadline or time.monotonic() + 12
        size, = struct.unpack('!I', self.read(4, deadline))
        if size > maxlength:
            raise ValueError('本地消息过大')
        return self.read(size, deadline)


def authenticate(stream, key, server):
    channel = Channel(stream)
    try:
        if server:
            ipc.deliver_challenge(channel, key)
            ipc.answer_challenge(channel, key)
        else:
            ipc.answer_challenge(channel, key)
            ipc.deliver_challenge(channel, key)
        channel.deadline = None
        return channel
    except BaseException:
        stream.close()
        raise


def connect(address, key):
    return authenticate(socket.create_connection(address, timeout=3), key, False)
