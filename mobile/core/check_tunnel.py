"""Run the real embedded core against a local socket pair, never a system TUN."""
import json, socket, struct, sys, subprocess, tempfile, array
from pathlib import Path

def packet():
    request = struct.pack('!6H',123,256,1,0,0,0) + b'\x05check\x04test\0\0\1\0\1'
    udp = struct.pack('!4H',53001,53,8+len(request),0) + request
    ip = struct.pack('!BBHHHBBH4s4s',69,0,len(udp)+20,0,0,64,17,0,socket.inet_aton('198.18.0.1'),socket.inet_aton('198.18.0.2'))
    total = sum(struct.unpack('!10H',ip))
    while total>65535:
        total = (total&65535)+(total>>16)
    return ip[:10]+struct.pack('!H',65535-total)+ip[12:]+udp

with tempfile.TemporaryDirectory() as folder:
    root=Path(folder)
    path=root/'candidate.yaml'
    path.write_text('proxies: [{name: local, type: socks5, server: 127.0.0.1, port: 19000}]')
    binary=Path(sys.argv[1]).resolve()
    assert json.loads(subprocess.check_output([binary,'list'],cwd=root))==['local']
    path.rename(root/'profile.yaml')
    (root/'rules.txt').write_text('REJECT ads.example.test')
    a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM)
    with a,b,socket.socket(socket.AF_UNIX) as ipc,subprocess.Popen([binary,'0'],cwd=root,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as proc:
        try:
            assert proc.stdout.readline().strip()==b'waiting'
            ipc.connect(str(root/'tun.sock'))
            ipc.sendmsg([b'a'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[b.fileno()]))])
            out=proc.stdout.readline()
            assert out.strip()==b'ready',out
            a.settimeout(4)
            header=struct.pack('!I',socket.AF_INET) if sys.platform=='darwin' else b''
            a.send(header+packet())
            answer=a.recv(4096)[len(header):]
            assert answer[28:30]==b'\0{' and answer[30]&128 and answer[-4:-2]==bytes([198,18]),answer
            print('Socket transfer + DNS fake IP passed',socket.inet_ntoa(answer[-4:]))
            proc.stdin.close()
            assert proc.wait(timeout=5)==0
        finally:
            proc.kill()
