import socket as so,sys,time
b=b'B'*167463
s=so.socket()
s.settimeout(4)
if sys.argv[1]=='server':
 s.setsockopt(so.SOL_SOCKET,so.SO_REUSEADDR,1)
 s.bind(('203.0.113.1',8844))
 s.listen()
 c,peer=s.accept()
 c.settimeout(5)
 data=c.recv(1024)
 assert data==b'A'*470
 c.sendall(b)
 c.shutdown(so.SHUT_WR)
 try:c.recv(8)
 except Exception:pass
else:
 t=time.monotonic()
 s.connect(('203.0.113.1',8844))
 s.sendall(b'A'*470)
 data=b''
 while len(data)<len(b) and time.monotonic()-t<4:
  try:x=s.recv(65536)
  except TimeoutError:break
  if not x:break
  data+=x
 print("bytes",len(data),"match",data==b,"time",round(time.monotonic()-t,4),flush=True)
 assert data==b
