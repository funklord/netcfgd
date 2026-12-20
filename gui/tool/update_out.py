#!/usr/bin/env python3
"""What the holder's web server offers a netcfgd that updates itself.

    update_out.py APK AAPT2 OUT_DIR PRIVATE_KEY_PEM PUBLIC_KEY_PEM

Copies the APK to OUT_DIR, named by its version code, and writes latest.txt
beside it, signed by the publishing key (project.md #phone-updates): ECDSA
P-256 with SHA-256 over every byte before the last line. openssl asks for
the key's passphrase on the terminal. Nothing is changed where the key
cannot sign, or its signature does not verify by the half the app carries.

The package, its version code and version are read from the APK, not from
what make believes of it. Refused: an APK of another app, one that can be
debugged (Android lets such an app be put back to an older version), and a
version code not above the one offered. Copy OUT_DIR up with latest.txt last.
"""

import base64
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "se.vibes.netcfgd"


def offered(out):
	try:
		with open(os.path.join(out, "latest.txt")) as f:
			return int(re.search(r"^versionCode (\d+)$", f.read(), re.M).group(1))
	except FileNotFoundError:
		return 0


def main():
	if len(sys.argv) != 6:
		sys.exit(__doc__)
	apk, aapt2, out, private, public = sys.argv[1:]
	said = subprocess.run([aapt2, "dump", "badging", apk], check=True, capture_output=True, text=True).stdout
	named = re.search(r"^package: name='([^']+)' versionCode='(\d+)' versionName='([^']+)'", said, re.M)
	abi = re.search(r"^native-code: '([^']+)'$", said, re.M)
	if not named or not abi:
		sys.exit("update_out: cannot read the name, version or one ABI of " + apk)
	package, code, version = named.group(1), int(named.group(2)), named.group(3)
	if package != PACKAGE:
		sys.exit("update_out: %s is %s, not %s" % (apk, package, PACKAGE))
	if re.search(r"^application-debuggable", said, re.M):
		sys.exit("update_out: %s can be debugged; an updating build must not be" % apk)
	if code <= offered(out):
		sys.exit("update_out: version code %d is not above %d, which %s offers; raise VERSION" % (code, offered(out), out))
	if not os.path.isfile(private):
		sys.exit("update_out: cannot sign: there is no %s.\n"
		         "update_out:   The holder makes it, once: make -C gui android-publish-key" % private)
	name = "netcfgd-%d-%s.apk" % (code, abi.group(1))
	with open(apk, "rb") as f:
		body = f.read()
	text = ("netcfgd-update 1\npackage %s\nversionCode %d\nversion %s\napk %s\nsize %d\nsha256 %s\n"
	        % (package, code, version, name, len(body), hashlib.sha256(body).hexdigest())).encode()
	with tempfile.TemporaryDirectory() as work:
		plain, signed = os.path.join(work, "plain"), os.path.join(work, "signed")
		with open(plain, "wb") as f:
			f.write(text)
		if subprocess.run(["openssl", "dgst", "-sha256", "-sign", private, "-out", signed, plain]).returncode:
			sys.exit("update_out: cannot sign with %s: no passphrase, or a wrong one. Nothing is offered.\n"
			         "update_out:   The holder runs, in a terminal: make -C gui android-update-sign" % private)
		if subprocess.run(["openssl", "dgst", "-sha256", "-verify", public, "-signature", signed, plain], stdout=subprocess.DEVNULL).returncode:
			sys.exit("update_out: %s is not the other half of %s, which the app carries. Nothing is offered." % (public, private))
		with open(signed, "rb") as f:
			text += b"signature " + base64.b64encode(f.read()) + b"\n"
	os.makedirs(out, exist_ok=True)
	shutil.copyfile(apk, os.path.join(out, name))
	part = os.path.join(out, "latest.txt.part")
	with open(part, "wb") as f:
		f.write(text)
	os.replace(part, os.path.join(out, "latest.txt"))
	print("update_out: %s offers netcfgd %s; copy %s up first, and latest.txt last" % (out, version, name))


if __name__ == "__main__":
	main()
