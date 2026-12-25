# Datagrams between 127.0.0.1:PORT here, which the emulator's phone reaches
# as 10.0.2.2, and 127.0.0.1:PORT in the network namespace of PID, where
# host.sh's node listens. The outer socket is made before entering the
# namespace, and the inner ones after, so a single process holds both.
#
#     python3 -I relay.py PID PORT SECONDS
#
# **One inner socket for each sender on the phone's side**, as a NAT keeps one
# mapping for each: the host answers the port a datagram came from, and the
# answer goes back to the sender that port stands for. The phone's node calls
# another host from a socket of its own for each call (fuzznet sec 2020); with
# one inner socket for all of them every answer went to whichever had sent
# last, and the window's reads waited out the host's 3 s and said "the host did
# not answer" (project.md 10.1122).
#
# HOW IT STOPS: after SECONDS, or as soon as PID is gone. At most MAPPINGS
# senders are kept; past that the one idle longest is let go.
import os
import select
import socket
import sys
import time

MAPPINGS = 256

pid, port, seconds = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
outer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
outer.bind(("127.0.0.1", port))
os.setns(os.open(f"/proc/{pid}/ns/user", os.O_RDONLY), os.CLONE_NEWUSER)
os.setns(os.open(f"/proc/{pid}/ns/net", os.O_RDONLY), os.CLONE_NEWNET)
# The phone's sender for each inner socket, and the inner socket for each sender,
# with when it was last used.
sender_of = {}
inner_of = {}
used = {}
end = time.time() + seconds
while time.time() < end and os.path.exists(f"/proc/{pid}"):
	ready, _, _ = select.select([outer] + list(sender_of), [], [], 1.0)
	for side in ready:
		# One let go above in this same turn, or refused by the host's port
		# while its node restarts: nothing to carry.
		try:
			data, sender = side.recvfrom(65536)
		except OSError:
			continue
		if side is outer:
			inner = inner_of.get(sender)
			if inner is None:
				if len(inner_of) >= MAPPINGS:
					idle = min(inner_of, key=lambda s: used[inner_of[s]])
					gone = inner_of.pop(idle)
					del sender_of[gone], used[gone]
					gone.close()
					print(f"relay: {idle[0]}:{idle[1]} let go, idle longest of {MAPPINGS}", flush=True)
				inner = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
				inner.connect(("127.0.0.1", port))
				inner_of[sender] = inner
				sender_of[inner] = sender
				print(f"relay: {sender[0]}:{sender[1]} is {inner.getsockname()[1]} inside", flush=True)
			used[inner] = time.monotonic()
			inner.send(data)
		elif side in sender_of:
			used[side] = time.monotonic()
			outer.sendto(data, sender_of[side])
