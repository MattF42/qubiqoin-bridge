"""Exercise wallet isolation over real Stratum connections to a local mock node."""
import json
import socket
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

A = 'qbq1qqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqsmc3j6z'
B = 'qbq1qqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqkwk402'
C = 'qbq1qqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsnu00eg'
SEED = '26470b26f829496075bcc4994246ea112ab7659e17b7422c1a50d77651c96ad4'


class Node(BaseHTTPRequestHandler):
    submitted = []
    requested = []
    mismatch_processed = threading.Event()

    def log_message(self, *args):
        pass

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if self.path == '/v1/mining/template':
            address = data['address']
            self.requested.append(address)
            job = {A: 1, B: 2, C: 3}[address]
            header = bytearray(300)
            header[4] = header[276] = 1
            # Intentionally return A's commitment for C.
            header[236:268] = bytes([2 if address == B else 1]) * 32
            if address == B and C in self.requested:
                self.mismatch_processed.set()
            response = dict(job_id=job, height=1, epoch=0, difficulty='1', share_difficulty='1',
                            seed=SEED, prev='00' * 32, header=header.hex())
        else:
            assert self.path == '/v1/mining/submit'
            self.submitted.append(data['job_id'])
            response = dict(accepted=True, kind='block')
        body = json.dumps(response).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def rpc(stream, method, *params):
    stream.write((json.dumps(dict(id=1, method='mining.' + method, params=params)) + '\n').encode())
    stream.flush()
    reply = json.loads(stream.readline())
    assert reply.get('id') == 1, reply
    return reply['result']


def authorize(stream, login):
    assert rpc(stream, 'authorize', login, 'x') is True
    assert json.loads(stream.readline())['method'] == 'mining.set_target'
    msg = json.loads(stream.readline())
    assert msg['method'] == 'mining.notify'
    return tuple(msg['params'][:2])


def test_wallets():
    with ExitStack() as stack:
        node = stack.enter_context(ThreadingHTTPServer(('127.0.0.1', 0), Node))
        threading.Thread(target=node.serve_forever, daemon=True).start()
        stack.callback(node.shutdown)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            addr = sock.getsockname()
        config = Path(stack.enter_context(tempfile.TemporaryDirectory())) / 'settings.yaml'
        config.write_text(f'address: {C}\nnode: 127.0.0.1:{node.server_port}\nlisten: 127.0.0.1:{addr[1]}\npoll_ms: 60000\n')
        proc = stack.enter_context(subprocess.Popen(['./qubiqoin-bridge', '--config', str(config), '--no-tui']))
        stack.callback(proc.terminate)

        def connect():
            deadline = time.monotonic() + 3
            while True:
                try:
                    sock = stack.enter_context(socket.create_connection(addr, 10))
                    break
                except ConnectionRefusedError:
                    if proc.poll() is not None or time.monotonic() > deadline:
                        raise
                    time.sleep(.02)
            stream = stack.enter_context(sock.makefile('rwb'))
            assert rpc(stream, 'subscribe', 'test')
            return stream

        a, b, other = connect(), connect(), connect()
        assert not rpc(a, 'authorize', 'rig-only', 'x')
        assert not rpc(a, 'submit', 'rig-only', '1', '000000000001')
        assert not Node.requested
        ja, ha = authorize(a, A + '.rig.1')
        jb, hb = authorize(b, B + '.rig.1')
        assert ja != jb and ha != hb
        assert authorize(other, A) == (ja, ha)
        assert C not in Node.requested
        assert not rpc(b, 'submit', A, ja, '000000000001')
        assert rpc(a, 'submit', A, ja, '000000000002')
        assert rpc(b, 'submit', B, jb, '000000000003')
        assert authorize(a, B + '.switched') == (jb, hb)
        assert not rpc(a, 'submit', A, ja, '000000000004')
        assert not rpc(a, 'authorize', 'invalid', 'x')
        assert not rpc(a, 'submit', B, jb, '000000000005')
        assert Node.submitted == [1, 2]
        assert rpc(a, 'authorize', C, 'x')
        assert Node.mismatch_processed.wait(3)
        # A mismatched template must never appear before this response.
        assert rpc(a, 'authorize', 'invalid', 'x') is False


if __name__ == '__main__':
    test_wallets()
    print('Wallet isolation passed')
