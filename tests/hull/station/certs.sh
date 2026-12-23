#!/bin/sh
# The throwaway certificates of `make hull-station`'s 802.1X cases (10.1105), made on the
# host because the regdom image has no openssl: a CA, the RADIUS server's certificate
# under it with the name radius.example.test, a client's for EAP-TLS, and a second CA with
# a server certificate of the same name, which the station must not believe.
#
#     sh tests/hull/station/certs.sh DIR    ; DIR is made, and every file named below replaced
#
# HOW IT STOPS: a fixed list of openssl calls, each of which ends; nothing loops.
set -eu
dir=$1
[ -n "$dir" ] || { echo "certs.sh: DIR" >&2; exit 2; }
mkdir -p "$dir"
cd "$dir"
rm -f ca.key ca.pem ca.srl server.key server.csr server.pem client.key client.csr client.pem \
	other-ca.key other-ca.pem other-ca.srl other.key other.csr other.pem san.ext client.ext
printf 'subjectAltName=DNS:radius.example.test\nextendedKeyUsage=serverAuth\n' > san.ext
printf 'extendedKeyUsage=clientAuth\n' > client.ext
# $1 the CA's name, $2 its subject
ca() {
	openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$2" -keyout "$1.key" -out "$1.pem" \
		> /dev/null 2>&1
}
# $1 the name, $2 the subject, $3 its CA, $4 its extensions
leaf() {
	openssl req -newkey rsa:2048 -nodes -subj "/CN=$2" -keyout "$1.key" -out "$1.csr" > /dev/null 2>&1
	openssl x509 -req -days 2 -in "$1.csr" -CA "$3.pem" -CAkey "$3.key" -CAcreateserial -extfile "$4" \
		-out "$1.pem" > /dev/null 2>&1
}
ca ca rig-ca
leaf server radius.example.test ca san.ext
leaf client carol ca client.ext
ca other-ca another-ca
leaf other radius.example.test other-ca san.ext
chmod 644 ./*.pem ./*.key
echo "certs.sh: made in $dir"
