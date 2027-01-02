# 802.1X (10.1105): WPA2-Enterprise against hostapd's own EAP server, sourced by
# payload.sh, whose serve, silence, crosses, flush, leave, ok and say it uses. The
# certificates are the host's, made by certs.sh into /verdict/eap before the vm starts.
#
# wpa_supplicant joins the same network once first, so that a fault of the rig is not
# taken for one of the station's. Each refusal is held to its own reason, so that a
# station refusing everything -- as one with no TLS does -- passes none of them.
#
# HOW IT STOPS: as payload.sh -- every case's station ends by its own alarm, every wait
# is a count, and wpa_supplicant is killed by its pid after a counted wait.
certs=/verdict/eap
say "802.1X: $(hostapd -v 2>&1 | grep -m1 hostapd)"
if [ ! -s "$certs/ca.pem" ] || [ ! -s "$certs/server.pem" ] || [ ! -s "$certs/client.pem" ]; then
	say "FAIL 802.1X: no certificates in $certs; certs.sh makes them, which make hull-station runs"
	failed=1
	return 0 2>/dev/null || exit 0
fi
cat > "$work/eap_users" <<'USERS'
* PEAP,TTLS,TLS
"alice" TTLS-PAP "wonderland" [2]
"bob" MSCHAPV2 "builder" [2]
USERS
# $1 a name, $2 the server's certificate's name in $certs, the rest further lines
serve_eap() {
	name=$1
	server=$2
	shift 2
	serve "$name" wpa_key_mgmt=WPA-EAP ieee8021x=1 eap_server=1 "eap_user_file=$work/eap_users" \
		"ca_cert=$certs/ca.pem" "server_cert=$certs/$server.pem" "private_key=$certs/$server.key" "$@"
}
# The station by 802.1X: $1 the method, $2 the identity, $3 the anonymous one or -, $4 the
# server name to match or -, $5 the password, $6 seconds. EAP-TLS's certificate and key
# are the rig's client's.
joine() {
	TRY_EAP_METHOD=$1
	TRY_EAP_IDENTITY=$2
	TRY_EAP_ANONYMOUS=$3
	TRY_EAP_DOMAIN=$4
	[ "$3" = - ] && TRY_EAP_ANONYMOUS=
	[ "$4" = - ] && TRY_EAP_DOMAIN=
	TRY_EAP_CA=$certs/ca.pem
	TRY_EAP_CERT=$certs/client.pem
	TRY_EAP_KEY=$certs/client.key
	export TRY_EAP_METHOD TRY_EAP_IDENTITY TRY_EAP_ANONYMOUS TRY_EAP_DOMAIN TRY_EAP_CA TRY_EAP_CERT TRY_EAP_KEY
	NCFG_LOG=debug "$try" wlan1 ours "$5" "$6" eap > "$work/said" 2> "$work/station.log" &
	joined=$!
	n=0
	until grep -q . "$work/said" || [ "$n" -ge 400 ]; do sleep 0.1; n=$((n + 1)); done
}
# The station got as far as EAP: it answered hostapd's request for its identity.
asked() { grep -q 'EAP: identity sent' "$work/station.log"; }
# It was refused for its own reason, not for want of TLS.
refused() { # $1 an extended regular expression the reason must match
	grep -q '^end no-keys: 802.1X' "$work/said" && grep -Eqi "$1" "$work/said" && ! grep -q 'stub' "$work/said"
}

# ---- the control: wpa_supplicant, TTLS and PAP, against the same access point
flush
serve_eap eap server
cat > "$work/wpas.conf" <<CONF
ctrl_interface=$work/wpas-ctrl
network={
	ssid="ours"
	key_mgmt=WPA-EAP
	eap=TTLS
	identity="alice"
	anonymous_identity="anonymous@example.test"
	password="wonderland"
	ca_cert="$certs/ca.pem"
	domain_suffix_match="radius.example.test"
	phase2="auth=PAP"
}
CONF
wpa_supplicant -i wlan1 -D nl80211 -c "$work/wpas.conf" > "$work/wpas.log" 2>&1 &
supplicant=$!
n=0
until wpa_cli -p "$work/wpas-ctrl" -i wlan1 status 2>/dev/null | grep -q '^wpa_state=COMPLETED' ||
	[ "$n" -ge 200 ]; do sleep 0.1; n=$((n + 1)); done
wpa_cli -p "$work/wpas-ctrl" -i wlan1 status > "$work/wpas-status" 2>&1
grep -q '^wpa_state=COMPLETED' "$work/wpas-status" && grep -q '^EAP state=SUCCESS' "$work/wpas-status"
ok "802.1X: wpa_supplicant joins the rig's network by TTLS and PAP, so the rig is sound" $?
kill "$supplicant" 2>/dev/null; wait "$supplicant" 2>/dev/null
say "     $(grep -E '^(wpa_state|key_mgmt|EAP state|selectedMethod)=' "$work/wpas-status" | tr '\n' ' ')"
silence
flush

# ---- netcfgd's station: the three methods
serve_eap eap server
joine ttls alice anonymous@example.test radius.example.test wonderland 60
asked; ok "802.1X: the station answers hostapd's request for its identity" $?
grep -q '^up ' "$work/said"; ok "  and joins by TTLS and PAP, the server's name checked" $?
crosses; ok "  and a packet crosses" $?
inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
grep -q 'AKMSuiteSelector=00-0f-ac-1' "$work/sta" && grep -q '\[AUTHORIZED\]' "$work/sta"
ok "  hostapd has it by AKM 1, let in" $?
leave
serve_eap eap server
joine peap bob - radius.example.test builder 60
grep -q '^up ' "$work/said"; ok "  by PEAP and MSCHAPv2, the outer identity the inner" $?
crosses; ok "  and a packet crosses" $?
leave
serve_eap eap server
joine tls carol - radius.example.test - 60
grep -q '^up ' "$work/said"; ok "  by EAP-TLS, its own certificate shown" $?
crosses; ok "  and a packet crosses" $?
leave

# ---- what it must not join
serve_eap eap server
joine ttls alice anonymous@example.test radius.example.test looking-glass 60
wait "$joined"
asked && refused 'authenticator refused'; ok "802.1X: another password is refused by the server, and said" $?
crosses; ok "  and nothing crosses" "$((! $?))"
leave
serve_eap eap other
joine ttls alice anonymous@example.test radius.example.test wonderland 60
wait "$joined"
asked && refused 'certif|issuer|trust|verif'; ok "  a server certificate of another CA is not believed" $?
leave
serve_eap eap server
joine ttls alice anonymous@example.test elsewhere.test wonderland 60
wait "$joined"
asked && refused 'name|match|elsewhere'; ok "  nor one whose name is not the one asked for" $?
leave

# ---- AKM 5: 802.1X-SHA256, protected management frames required
serve_eap eap-sha256 server wpa_key_mgmt=WPA-EAP-SHA256 ieee80211w=2 wpa_group_rekey=5
joine ttls alice anonymous@example.test radius.example.test wonderland 60
grep -q '^up ' "$work/said"; ok "802.1X-SHA256: joined by AKM 5" $?
crosses; ok "  and a packet crosses" $?
inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
grep -q 'AKMSuiteSelector=00-0f-ac-5' "$work/sta" && grep -q '\[MFP\]' "$work/sta"
ok "  hostapd has it by AKM 5, its management frames protected" $?
sleep 12
crosses; ok "  and a packet crosses after the group key, and its management one, changed" $?
leave
serve_eap eap-both server "wpa_key_mgmt=WPA-EAP WPA-EAP-SHA256" ieee80211w=1
joine ttls alice anonymous@example.test radius.example.test wonderland 60
inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
grep -q '^up ' "$work/said" && grep -q 'AKMSuiteSelector=00-0f-ac-5' "$work/sta"
ok "  a network offering AKM 1 and 5 is joined by 5" $?
leave

# ---- asked to log in again while held (10.1213): hostapd does it every hour unless told
# otherwise, here every 6 s. Held through two, by the same association.
again() { # $1 what, $2 the AKM's number, $3 1 where management frames are protected
	grep -q '^up ' "$work/said"; ok "$1" $?
	sleep 16
	inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
	n=$(grep -c '802.1X succeeded' "$work/station.log")
	[ "$n" -ge 3 ]; ok "  logged in again each time it is asked ($((n - 1)))" $?
	# The association is counted in the station's log: hostapd's connected_time begins again
	# with each login.
	n=$(grep -c 'associated; 802.1X by' "$work/station.log")
	! grep -q '^end' "$work/said" && [ "$n" -eq 1 ]; ok "  on the one association ($n), by AKM $2" $?
	grep -q "AKMSuiteSelector=00-0f-ac-$2" "$work/sta" && grep -q '\[AUTHORIZED\]' "$work/sta"
	ok "    as hostapd has it" $?
	[ "$3" = 0 ] || { grep -q '\[MFP\]' "$work/sta"; ok "    its management frames protected" $?; }
	crosses; ok "  and a packet crosses" $?
}
serve_eap eap-again server eap_reauth_period=6
joine ttls alice anonymous@example.test radius.example.test wonderland 60
again "802.1X: joined at an access point that asks again" 1 0
leave
serve_eap eap-again-5 server wpa_key_mgmt=WPA-EAP-SHA256 ieee80211w=2 eap_reauth_period=6
joine peap bob - radius.example.test builder 60
again "  and by 802.1X-SHA256" 5 1
leave

# ---- by 802.11r (10.1212): the login's keys by fast transition's hierarchy, protected
# where the access point can, as AKM 5 beside it would be.
serve_eap eap-ft server "wpa_key_mgmt=WPA-EAP WPA-EAP-SHA256 FT-EAP" ieee80211w=1 mobility_domain=a1b2 \
	nas_identifier=ap.netcfgd.test eap_reauth_period=6
joine ttls alice anonymous@example.test radius.example.test wonderland 60
again "802.11r: a network of logins offering FT-EAP is joined by it" 3 1
leave
serve_eap eap-ft-bare server wpa_key_mgmt=FT-EAP mobility_domain=a1b2 nas_identifier=ap.netcfgd.test
joine tls carol - radius.example.test - 60
grep -q '^up ' "$work/said"; ok "  and one of FT-EAP alone, with no protected management frames" $?
crosses; ok "  and a packet crosses" $?
leave
unset TRY_EAP_METHOD TRY_EAP_IDENTITY TRY_EAP_ANONYMOUS TRY_EAP_DOMAIN TRY_EAP_CA TRY_EAP_CERT TRY_EAP_KEY
