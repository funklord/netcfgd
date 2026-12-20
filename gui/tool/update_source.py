#!/usr/bin/env python3
"""The Android package source of a build that updates itself.

    update_source.py ANDROID_DIR UPDATE_DIR OUT_DIR URL PUBLIC_KEY_PEM

android/ copied to OUT_DIR with the updater added: its classes, and in the
manifest its provider, its two permissions and, for an http: address,
cleartext to that one host (project.md #phone-updates). Added to a copy, so
that no other build has any of it. Each addition has one place in the
manifest, and its absence fails: the build would otherwise never update.
"""

import pathlib
import re
import shutil
import subprocess
import sys
import urllib.parse


def main():
	if len(sys.argv) != 6:
		sys.exit(__doc__)
	android, update, out, url, pem = sys.argv[1:]
	at = urllib.parse.urlsplit(url)
	if at.scheme not in ("http", "https") or not at.hostname or not url.endswith("/") or re.search(r'["<>&\s]', url):
		sys.exit("update_source: not an http(s) folder ending in a slash: " + url)
	key = subprocess.run(["openssl", "pkey", "-pubin", "-in", pem, "-noout", "-text"], capture_output=True, text=True)
	if key.returncode or "prime256v1" not in key.stdout:
		sys.exit("update_source: %s is not the public half of a P-256 key: %s" % (pem, key.stderr.strip()))
	public = "".join(line for line in pathlib.Path(pem).read_text().split("\n") if "-----" not in line)
	out = pathlib.Path(out)
	if out.name != "package-source" or ".." in out.parts or out.is_absolute():
		sys.exit("update_source: unsafe place to write: %s" % out)
	if out.exists():
		shutil.rmtree(out)
	shutil.copytree(android, out)
	shutil.copytree(pathlib.Path(update) / "src", out / "src", dirs_exist_ok=True)
	manifest = out / "AndroidManifest.xml"
	text = manifest.read_text()

	def put(before, what):
		nonlocal text
		if text.count(before) != 1:
			sys.exit("update_source: %s has %r %d times, not once" % (manifest, before, text.count(before)))
		text = text.replace(before, what + before)

	put("<!-- %%INSERT_FEATURES -->",
	    '<uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />\n'
	    '    <uses-permission android:name="android.permission.POST_NOTIFICATIONS" />\n    ')
	put("</application>",
	    '    <meta-data android:name="se.vibes.netcfgd.update_url" android:value="%s" />\n'
	    '        <meta-data android:name="se.vibes.netcfgd.update_key" android:value="%s" />\n'
	    '        <provider android:name="se.vibes.netcfgd.netcfgd_update" android:authorities="se.vibes.netcfgd.update"\n'
	    '            android:exported="false" android:grantUriPermissions="true" />\n    ' % (url, public))
	if at.scheme == "http":
		put("android:allowBackup=", 'android:networkSecurityConfig="@xml/update_network"\n        ')
		(out / "res/xml").mkdir(parents=True, exist_ok=True)
		(out / "res/xml/update_network.xml").write_text(
			'<?xml version="1.0" encoding="utf-8"?>\n<network-security-config>\n'
			'    <domain-config cleartextTrafficPermitted="true">\n'
			'        <domain includeSubdomains="false">%s</domain>\n'
			'    </domain-config>\n</network-security-config>\n' % at.hostname)
	manifest.write_text(text)
	print("update_source: %s looks for updates at %s" % (out, url))


if __name__ == "__main__":
	main()
