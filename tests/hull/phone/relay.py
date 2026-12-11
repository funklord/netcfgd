# Datagrams between 127.0.0.1:PORT here, which the emulator's phone reaches
# as 10.0.2.2, and 127.0.0.1:PORT in the network namespace of PID, where
# host.sh's node listens. One socket is made before entering the namespace
# and one after, so a single process holds both.
#
#     python3 -I relay.py PID PORT SECONDS
#
# HOW IT STOPS: after SECONDS, or as soon as PID is gone.
import os
import select
import socket
import sys
import time

pid, port, seconds = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
outer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
outer.bind(("127.0.0.1", port))
os.setns(os.open(f"/proc/{pid}/ns/user", os.O_RDONLY), os.CLONE_NEWUSER)
os.setns(os.open(f"/proc/{pid}/ns/net", os.O_RDONLY), os.CLONE_NEWNET)
inner = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
inner.connect(("127.0.0.1", port))
phone = None
end = time.time() + seconds
while time.time() < end and os.path.exists(f"/proc/{pid}"):
	ready, _, _ = select.select([outer, inner], [], [], 1.0)
	for side in ready:
		data, sender = side.recvfrom(65536)
		if side is outer:
			phone = sender
			inner.send(data)
		elif phone:
			outer.sendto(data, phone)
