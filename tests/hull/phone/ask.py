# One line to a fuzznet node's socket, and its one-line answer.
#
#     python3 -I ask.py SOCKET LINE
#
# HOW IT STOPS: one connection, a five-second timeout on each read.
import socket
import sys

conn = socket.socket(socket.AF_UNIX)
conn.settimeout(5)
conn.connect(sys.argv[1])
conn.sendall((sys.argv[2] + "\n").encode())
answer = b""
while not answer.endswith(b"\n"):
	part = conn.recv(4096)
	if not part:
		break
	answer += part
print(answer.decode(errors="replace").strip())
