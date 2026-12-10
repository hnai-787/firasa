"""QA probe: does a non-origin-form request-target let a foreign Host pass the loopback Host guard?
Raw HTTP over loopback only; read-only GET requests."""
import socket, sys
port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
def raw(target, host):
    s = socket.create_connection(('127.0.0.1', port), timeout=5)
    s.sendall(f'GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode())
    data = b''
    while chunk := s.recv(65536): data += chunk
    s.close(); head, _, body = data.partition(b'\r\n\r\n')
    return head.split(b'\r\n')[0].decode(), body[:100]
for target, host in [('/api/runs', 'evil.example'), ('@127.0.0.1/api/runs', 'evil.example'),
                     ('@localhost/api/inventory', 'evil.example:8765'), ('/healthz', '127.0.0.1:8765')]:
    print(f'{target!r:32} Host={host!r:22} -> {raw(target, host)}')
