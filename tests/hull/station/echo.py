# One datagram there and back, encrypted both ways where the radio is.
#
#     python3 echo.py serve ADDRESS          answers until it is killed, an hour at most
#     python3 echo.py ask ADDRESS            0 where one of ten came back, within 5 s
import socket
import sys

what, address = sys.argv[1:]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if what == "serve":
	s.bind((address, 7777))
	s.settimeout(3600)
	while True:
		data, sender = s.recvfrom(64)
		s.sendto(data, sender)
s.settimeout(0.5)
for turn in range(10):
	try:
		s.sendto(b"there and back", (address, 7777))
		if s.recvfrom(64)[0] == b"there and back":
			sys.exit(0)
	except OSError:
		pass
sys.exit(1)
