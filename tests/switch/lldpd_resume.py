#!/usr/bin/python3 -I
"""Stands in for lldpcli where rig.sh starts lldpd (`lldpd -L` names it).

lldpd starts paused and runs lldpcli to read its configuration and resume
it. Debian's lldpcli is setuid _lldpd and executable by group adm only, so a
rig run by anybody else cannot use it, and lldpd stays paused: it then sends
nothing and hears nothing. This does the three things the rig needs over
lldpd's own control library, liblldpctl.so.4, which is readable by all:

	- the system name, from LLDP_RIG_NAME, so the rig's names are not the
	  host's;
	- a transmit interval of 1 s, so a neighbour is heard within seconds;
	- resume.

lldpd runs it as `PROGRAM -s -u SOCKET -C CONFIG... resume`; only -u is read.
The key numbers are lldpctl_key_t's in lldpd 1.0.18's src/lib/lldpctl.h:
lldpctl_k_config_tx_interval 0, lldpctl_k_config_hostname 7,
lldpctl_k_config_paused 10, lldpctl_k_config_lldp_portid_type 4009.
With `portidsubtype` as the last argument and LLDP_RIG_PORTID_TYPE (lldp-const.h's
LLDP_PORTID_SUBTYPE_*, 3 for the MAC address) in the environment it does that
one thing instead, to a running lldpd: the check run in `make
switch-lldpd-check` sets a port ID subtype Debian's lldpcli would. It exits 1 when any step is refused, saying
which, into lldpd's log.

HOW IT STOPS: three requests over lldpd's socket (one, for `portidsubtype`), each answered or refused by
liblldpctl, then exit.
"""

import ctypes
import os
import sys

TX_INTERVAL = 0
HOSTNAME = 7
PAUSED = 10
PORTID_TYPE = 4009


def main():
	if "-u" not in sys.argv[:-1]:
		print("lldpd_resume: no -u SOCKET in %r" % sys.argv, file=sys.stderr)
		return 2
	socket = sys.argv[sys.argv.index("-u") + 1]
	library = ctypes.CDLL("liblldpctl.so.4")
	library.lldpctl_new_name.restype = ctypes.c_void_p
	library.lldpctl_new_name.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p,
	                                     ctypes.c_void_p]
	library.lldpctl_get_configuration.restype = ctypes.c_void_p
	library.lldpctl_get_configuration.argtypes = [ctypes.c_void_p]
	library.lldpctl_atom_set_int.restype = ctypes.c_void_p
	library.lldpctl_atom_set_int.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long]
	library.lldpctl_atom_set_str.restype = ctypes.c_void_p
	library.lldpctl_atom_set_str.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p]
	library.lldpctl_last_error.restype = ctypes.c_int
	library.lldpctl_last_error.argtypes = [ctypes.c_void_p]
	library.lldpctl_strerror.restype = ctypes.c_char_p
	library.lldpctl_strerror.argtypes = [ctypes.c_int]

	connection = library.lldpctl_new_name(socket.encode(), None, None, None)
	if not connection:
		print("lldpd_resume: no connection to %s" % socket, file=sys.stderr)
		return 1

	def refused(what):
		error = library.lldpctl_last_error(connection)
		print("lldpd_resume: %s refused by lldpd on %s: %s"
		      % (what, socket, library.lldpctl_strerror(error).decode(errors="replace")),
		      file=sys.stderr)
		return 1

	configuration = library.lldpctl_get_configuration(connection)
	if not configuration:
		return refused("reading the configuration")
	if sys.argv[-1] == "portidsubtype":
		subtype = int(os.environ["LLDP_RIG_PORTID_TYPE"])
		if not library.lldpctl_atom_set_int(configuration, PORTID_TYPE, subtype):
			return refused("a port ID subtype of %d" % subtype)
		print("lldpd_resume: lldpd on %s sends port ID subtype %d" % (socket, subtype), file=sys.stderr)
		return 0
	name = os.environ.get("LLDP_RIG_NAME")
	if name and not library.lldpctl_atom_set_str(configuration, HOSTNAME, name.encode()):
		return refused("the system name %r" % name)
	if not library.lldpctl_atom_set_int(configuration, TX_INTERVAL, 1):
		return refused("a transmit interval of 1 s")
	if not library.lldpctl_atom_set_int(configuration, PAUSED, 0):
		return refused("resume")
	print("lldpd_resume: lldpd on %s resumed, named %r, sending every 1 s" % (socket, name),
	      file=sys.stderr)
	return 0


if __name__ == "__main__":
	sys.exit(main())
