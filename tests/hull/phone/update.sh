#!/bin/sh
# The app that updates itself, offered what it must refuse and what it must not
# (project.md #phone-updates). Run from the repository's root:
#
#     sh tests/hull/phone/update.sh HULL
#
# It builds the updating app for the emulator with keys made for this run, so the
# real ones are neither needed nor touched, and serves offers from 127.0.0.1, which
# the phone reaches as 10.0.2.2. The packages offered are a manifest and nothing
# else, signed or numbered as each case wants. With PHONE_APK_UPDATING=APK and
# PHONE_KEYS=DIR, an app and keys of an earlier run (PHONE_KEEP=DIR) are taken.
#
# HOW IT STOPS: the build is under `timeout`, common.sh's bounds hold the rest,
# every wait is a count of looks, and the server is killed in the trap.
set -u
rig=update.sh
[ -f gui/tool/update_out.py ] || { echo "$rig: run this from the repository's root"; exit 1; }
port_http=34911
sdk=${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}
tools=$(ls -d "$sdk"/build-tools/* | tail -n 1)
platform=$(ls -d "$sdk"/platforms/android-* | tail -n 1)/android.jar
package=se.vibes.netcfgd
made=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-update.XXXXXX") || exit 1
trap 'rm -rf "${made:?}"' EXIT INT TERM

key() { # $1 a name: a release keystore, its password beside it
	echo password > "$made/$1.pass"
	keytool -genkeypair -storetype PKCS12 -keystore "$made/$1.jks" -alias netcfgd -keyalg RSA \
		-keysize 2048 -validity 30 -dname "CN=$1" -storepass:file "$made/$1.pass" > "$made/key.log" 2>&1 ||
		{ echo "$rig: no keystore"; cat "$made/key.log"; exit 1; }
}
pem() { # $1 a name: a publishing key with no passphrase, and its public half
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$made/$1.pem" 2>/dev/null &&
		openssl pkey -in "$made/$1.pem" -pubout -out "$made/$1.pub" || exit 1
}
if [ -n "${PHONE_KEYS:-}" ]; then
	cp "$PHONE_KEYS"/* "$made/" || exit 1
	apk=${PHONE_APK_UPDATING:?}
else
	key ours; key theirs; pem publish; pem other
	apk=gui/build-android-x86_64-update/netcfgd-gui-$(cat VERSION)-x86_64.apk
	timeout -k 30 2400 make -C gui android ANDROID_ABI=x86_64 \
		ANDROID_UPDATE_URL="http://10.0.2.2:$port_http/" ANDROID_KEYSTORE="$made/ours.jks" \
		ANDROID_PUBLISH_PUBLIC="$made/publish.pub" > "$made/build.log" 2>&1 ||
		{ echo "$rig: the updating app did not build"; grep -E "error|\\*\\*\\*" "$made/build.log" | cut -c1-200 | tail -n 20; exit 1; }
fi
if [ -n "${PHONE_KEEP:-}" ]; then
	mkdir -p "$PHONE_KEEP" && cp "$made"/*.jks "$made"/*.pass "$made"/*.pem "$made"/*.pub "$apk" "$PHONE_KEEP/"
fi
installed=$("$tools/aapt2" dump badging "$apk" | sed -n "s/^package:.* versionCode='\([0-9]*\)'.*/\1/p")
[ -n "$installed" ] || { echo "$rig: no version code in $apk"; exit 1; }
newer=$((installed + 1))

# A package NAME CODE KEYSTORE of nothing but its manifest, and a library so
# that it says which ABI it is for, into $made/NAME-CODE-KEYSTORE.apk.
small() {
	out=$made/$1-$2-$3.apk
	cat > "$made/AndroidManifest.xml" <<-XML
	<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="$1"
	    android:versionCode="$2" android:versionName="9.99">
	<uses-sdk android:minSdkVersion="28" android:targetSdkVersion="36"/>
	<application android:hasCode="false"/></manifest>
	XML
	mkdir -p "$made/lib/x86_64"
	echo nothing > "$made/lib/x86_64/libnothing.so"
	"$tools/aapt2" link -o "$out" --manifest "$made/AndroidManifest.xml" -I "$platform" &&
		(cd "$made" && python3 -I -m zipfile -l "$out" > /dev/null &&
			python3 -I -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1], "a").write("lib/x86_64/libnothing.so")' "$out") &&
		"$tools/apksigner" sign --ks "$made/$3.jks" --ks-key-alias netcfgd \
			--ks-pass "file:$made/$3.pass" --v4-signing-enabled false "$out" ||
		{ echo "$rig: no small package $1 $2"; exit 1; }
}
small "$package" "$newer" ours
small "$package" "$newer" theirs
small "$package" $((installed + 5)) ours
small se.vibes.another "$newer" ours

set -- "$1" "$apk"
. tests/hull/phone/common.sh
served=$work/served
mkdir "$served"
python3 -I -m http.server --bind 127.0.0.1 --directory "$served" "$port_http" > "$work/http.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null; cleanup; rm -rf "${made:?}"' EXIT INT TERM
on_phone pm grant "$app" android.permission.POST_NOTIFICATIONS
failed=0

# offer PACKAGE CODE FILE KEY [FILE'S NAME]: latest.txt for FILE, signed by KEY, or
# by nobody where KEY is `-`.
offer() {
	name=${5:-offered.apk}
	cp "$3" "$served/offered.apk"
	printf 'netcfgd-update 1\npackage %s\nversionCode %s\nversion 9.99\napk %s\nsize %s\nsha256 %s\n' \
		"$1" "$2" "$name" "$(stat -c %s "$3")" "$(sha256sum < "$3" | cut -d' ' -f1)" > "$work/plain"
	cp "$work/plain" "$served/latest.txt"
	[ "$4" = - ] || printf 'signature %s\n' \
		"$(openssl dgst -sha256 -sign "$made/$4.pem" "$work/plain" | base64 -w 0)" >> "$served/latest.txt"
}
# The app started afresh, and what its updater says, which comes after a minute.
says() { # $1 what it must say, $2 the case
	on_phone am force-stop "$app"
	on_phone logcat -c
	on_phone am start -n "$activity" > /dev/null 2>&1
	looks=0
	heard=
	while [ -z "$heard" ] && [ "$looks" -lt 60 ]; do
		sleep 3
		looks=$((looks + 1))
		heard=$(on_phone logcat -d -s netcfgd.update:V | grep 'netcfgd.update' | grep -v 'beginning of')
	done
	case $heard in
	*"$1"*) echo "ok   $2" ;;
	*) echo "FAIL $2"; echo "     said: ${heard:-nothing}"; failed=1 ;;
	esac
}
told() { on_phone dumpsys notification --noredact | grep -q 'netcfgd 9.99 is ready'; }

good=$made/$package-$newer-ours.apk
offer "$package" "$newer" "$good" -
says "latest.txt is not signed" "an offer nobody signed is refused"
offer "$package" "$newer" "$good" other
says "not signed by the publishing key" "one signed by another key is refused"
offer "$package" "$newer" "$good" publish
sed -i 's/^version 9.99/version 9.98/' "$served/latest.txt"
says "not signed by the publishing key" "one altered after it was signed is refused"
offer se.vibes.another "$newer" "$good" publish
says "is for se.vibes.another, another app" "one for another app is refused"
offer "$package" "$newer" "$good" publish ../offered.apk
says "says it wrongly" "one whose file is elsewhere is refused"
offer "$package" "$newer" "$good" publish
dd if=/dev/zero of="$served/offered.apk" bs=1 count=64 seek=500 conv=notrunc 2>/dev/null
says "is not the file latest.txt describes" "a package altered on the way is refused"
offer "$package" "$newer" "$made/se.vibes.another-$newer-ours.apk" publish
says "it is se.vibes.another, another app" "a package of another app is refused"
offer "$package" "$newer" "$made/$package-$newer-theirs.apk" publish
says "signed with another key" "a package another key signed is refused"
offer "$package" "$newer" "$made/$package-$((installed + 5))-ours.apk" publish
says "it is version code $((installed + 5))" "a package of another version than said is refused"
offer "$package" "$installed" "$good" publish
says "nothing newer" "the version installed is not offered again"
if told; then echo "FAIL nothing was told of until now"; failed=1; else echo "ok   nothing was told of until now"; fi

# The one a person's `make android-update` makes, by the same program.
if python3 -I gui/tool/update_out.py "$good" "$tools/aapt2" "$work/out" "$made/publish.pem" \
		"$made/publish.pub" > "$work/out.log" 2>&1 && cp "$work/out"/* "$served/"; then
	says "version 9.99 is here and checked" "what android-update-sign writes is fetched"
	sleep 2
	if told; then echo "ok   and told of in a notice"; else echo "FAIL and told of in a notice"; failed=1; fi
else
	echo "FAIL update_out.py made no offer"; cat "$work/out.log"; failed=1
fi
if python3 -I gui/tool/update_out.py "$good" "$tools/aapt2" "$work/out" "$made/publish.pem" \
		"$made/publish.pub" > "$work/out.log" 2>&1; then
	echo "FAIL a second offer of one version is refused"; failed=1
else
	echo "ok   a second offer of one version is refused"
fi
exit "$failed"
