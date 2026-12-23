/*
 * MS-CHAPv2's cryptography (`ncfg/mschapv2.h`) against the RFCs' own answers --
 * RFC 1320's MD4 suite, RFC 2759 9.2's hash example and 9.3's DES keys -- and
 * PEAPv0's inner exchange (`ncfg/peap.h`) driven by hand-built server packets,
 * the server's side computed here from the same answers.
 */
#include "ncfg/mschapv2.h"
#include "ncfg/peap.h"

#include "vendor/md4.h"

#include <stdio.h>
#include <string.h>

static int failures;

static int check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
	return condition;
}

static void unhex(const char *hex, uint8_t *out)
{
	for (size_t i = 0; hex[2u * i]; i++) {
		unsigned byte = 0;

		(void)sscanf(hex + 2u * i, "%2x", &byte);
		out[i] = (uint8_t)byte;
	}
}

static int same_hex(const uint8_t *bytes, const char *hex)
{
	uint8_t want[64];
	size_t  length = strlen(hex) / 2u;

	unhex(hex, want);
	return memcmp(bytes, want, length) == 0;
}

static void md4_suite(void)
{
	static const struct {
		const char *text;
		const char *digest;
	} vectors[] = {
		{ "", "31d6cfe0d16ae931b73c59d7e0c089c0" },
		{ "a", "bde52cb31de33e46245e05fbdbd6fb24" },
		{ "abc", "a448017aaf21d8525fc10ae87aa6729d" },
		{ "message digest", "d9130a8164549fe818874806e1c7014b" },
		{ "abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9" },
		{ "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
		  "043f8582f241db351ce627e153e7f0e4" },
		{ "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
		  "e33b4ddc9c38f2199c3e7b164fcc0536" },
	};
	int all = 1;

	for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
		uint8_t digest[16];

		all &= mbedtls_md4_ret((const unsigned char *)vectors[i].text, strlen(vectors[i].text),
		    digest) == 0 && same_hex(digest, vectors[i].digest);
	}
	check(all, "MD4: RFC 1320's seven test strings");
}

/* RFC 2759 9.2. */
static const char *const user = "User";
static const char *const password = "clientPass";
static const char *const authenticator_hex = "5B5D7C7D7B3F2F3E3C2C602132262628";
static const char *const peer_hex = "21402324255E262A28295F2B3A337C7E";
static const char *const nt_response_hex = "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF";
static const char *const success_message = "S=407A5589115FD0D6209F510FE9C04566932CDA56";

static void rfc2759_example(void)
{
	uint8_t authenticator[16], peer[16], hash[16], challenge[8], nt_response[24];
	uint8_t expected[20];
	uint8_t key[8];
	uint8_t hash_mypw[16];

	unhex(authenticator_hex, authenticator);
	unhex(peer_hex, peer);
	check(ncfg_mschapv2_password_hash(password, strlen(password), hash) &&
	    same_hex(hash, "44EBBA8D5312B8D611474411F56989AE"), "RFC 2759 9.2: PasswordHash");
	check(ncfg_mschapv2_challenge_hash(peer, authenticator, user, strlen(user), challenge) &&
	    same_hex(challenge, "D02E4386BCE91226"), "RFC 2759 9.2: Challenge");
	check(ncfg_mschapv2_nt_response(hash, authenticator, peer, user, strlen(user), nt_response) &&
	    same_hex(nt_response, nt_response_hex), "RFC 2759 9.2: NT-Response");
	check(ncfg_mschapv2_authenticator_response(hash, nt_response, peer, authenticator, user,
	    strlen(user), expected) && same_hex(expected, success_message + 2),
	    "RFC 2759 9.2: AuthenticatorResponse");
	check(ncfg_mschapv2_check_authenticator(expected, (const uint8_t *)success_message,
	    strlen(success_message)), "the RFC's \"S=\" message is believed");
	{
		const char *with_text = "S=407a5589115fd0d6209f510fe9c04566932cda56 M=Welcome";
		const char *wrong = "S=407A5589115FD0D6209F510FE9C04566932CDA57";
		const char *short_one = "S=407A5589115FD0D6209F510FE9C04566932CDA5";
		const char *glued = "S=407A5589115FD0D6209F510FE9C04566932CDA56M=x";

		check(ncfg_mschapv2_check_authenticator(expected, (const uint8_t *)with_text,
		    strlen(with_text)), "in small letters, with an M= after it, too");
		check(!ncfg_mschapv2_check_authenticator(expected, (const uint8_t *)wrong, strlen(wrong)),
		    "one bit wrong is refused");
		check(!ncfg_mschapv2_check_authenticator(expected, (const uint8_t *)short_one,
		    strlen(short_one)), "a digit short is refused");
		check(!ncfg_mschapv2_check_authenticator(expected, (const uint8_t *)glued, strlen(glued)),
		    "something but a space after the hex is refused");
	}
	/* 9.3: "MyPw" and its two DES keys. */
	check(ncfg_mschapv2_password_hash("MyPw", 4u, hash_mypw) &&
	    same_hex(hash_mypw, "FC156AF7EDCD6C0EDDE3337D427F4EAC"), "RFC 2759 9.3: PasswordHash of MyPw");
	ncfg_mschapv2_des_key(hash_mypw, key);
	check(same_hex(key, "FD0B5B5E7F6E34D9"), "RFC 2759 9.3: the first DES key, with parity");
	ncfg_mschapv2_des_key(hash_mypw + 7, key);
	check(same_hex(key, "0E6E796737EA08FE"), "RFC 2759 9.3: the second DES key, with parity");
}

static void passwords(void)
{
	uint8_t hash[16], again[16];
	char    long_one[300];

	/* U+00E9 as UTF-8 is C3 A9, UTF-16LE E9 00: the hash of "\xe9\0" by MD4 directly. */
	{
		const uint8_t unicode[2] = { 0xe9, 0x00 };

		check(ncfg_mschapv2_password_hash("\xc3\xa9", 2u, hash) &&
		    mbedtls_md4_ret(unicode, 2u, again) == 0 && memcmp(hash, again, 16) == 0,
		    "UTF-8 is hashed as UTF-16LE");
	}
	/* U+1F600 is a surrogate pair, D83D DE00. */
	{
		const uint8_t unicode[4] = { 0x3d, 0xd8, 0x00, 0xde };

		check(ncfg_mschapv2_password_hash("\xf0\x9f\x98\x80", 4u, hash) &&
		    mbedtls_md4_ret(unicode, 4u, again) == 0 && memcmp(hash, again, 16) == 0,
		    "past U+FFFF, as a surrogate pair");
	}
	check(!ncfg_mschapv2_password_hash("\xc0\xaf", 2u, hash), "an overlong form is refused");
	check(!ncfg_mschapv2_password_hash("\xed\xa0\x80", 3u, hash), "a surrogate in UTF-8 is refused");
	check(!ncfg_mschapv2_password_hash("\xf4\x90\x80\x80", 4u, hash), "past U+10FFFF is refused");
	check(!ncfg_mschapv2_password_hash("ab\xe2\x82", 4u, hash), "a character cut short is refused");
	check(!ncfg_mschapv2_password_hash("\x80", 1u, hash), "a lone continuation byte is refused");
	memset(long_one, 'x', sizeof(long_one));
	check(ncfg_mschapv2_password_hash(long_one, 256u, hash), "256 characters are taken");
	check(!ncfg_mschapv2_password_hash(long_one, 257u, hash), "257 are refused");
}

/* The peer challenge the RFC's example uses, so the server's side is the RFC's. */
static int rfc_random(void *context, uint8_t *out, size_t length)
{
	(void)context;
	if (length != 16u) {
		return 0;
	}
	unhex(peer_hex, out);
	return 1;
}

static ncfg_eap_tunnel_step_t give(ncfg_peap_inner_t *inner, const uint8_t *in, size_t length,
    uint8_t *out, size_t *out_length)
{
	return ncfg_peap_inner_receive(inner, in, length, out, 1500u, out_length);
}

static size_t challenge_packet(uint8_t *packet)
{
	static const char server[] = "hostapd";
	size_t            length = 0;

	packet[length++] = NCFG_EAP_TYPE_MSCHAPV2;
	packet[length++] = 1;   /* Challenge */
	packet[length++] = 0x2a; /* MS-CHAPv2-ID */
	packet[length++] = 0;
	packet[length++] = (uint8_t)(4u + 1u + 16u + sizeof(server) - 1u);
	packet[length++] = 16;
	unhex(authenticator_hex, packet + length);
	length += 16u;
	memcpy(packet + length, server, sizeof(server) - 1u);
	return length + sizeof(server) - 1u;
}

static size_t success_packet(uint8_t *packet, const char *message)
{
	const size_t text = strlen(message);

	packet[0] = NCFG_EAP_TYPE_MSCHAPV2;
	packet[1] = 3; /* Success */
	packet[2] = 0x2a;
	packet[3] = (uint8_t)((4u + text) >> 8);
	packet[4] = (uint8_t)(4u + text);
	memcpy(packet + 5, message, text);
	return 5u + text;
}

/* An Extensions Request, header and all, with a Result of STATUS and, where BIND,
 * a Crypto-Binding TLV as hostapd sends it beside the Result. */
static size_t result_packet(uint8_t *packet, uint8_t id, unsigned status, int bind)
{
	size_t length = 5u;

	packet[0] = 1;
	packet[1] = id;
	packet[4] = NCFG_EAP_TYPE_EXTENSIONS;
	packet[length++] = 0x80;
	packet[length++] = 3;
	packet[length++] = 0;
	packet[length++] = 2;
	packet[length++] = 0;
	packet[length++] = (uint8_t)status;
	if (bind) {
		packet[length++] = 0;
		packet[length++] = 12;
		packet[length++] = 0;
		packet[length++] = 56;
		memset(packet + length, 0x11, 56u);
		length += 56u;
	}
	packet[2] = (uint8_t)(length >> 8);
	packet[3] = (uint8_t)length;
	return length;
}

static void init_rfc(ncfg_peap_inner_t *inner, const char *identity)
{
	if (!ncfg_peap_inner_init(inner, identity, password, strlen(password))) {
		check(0, "the inner method is made");
	}
	inner->random = rfc_random;
}

static void exchange(void)
{
	ncfg_peap_inner_t inner;
	uint8_t           packet[256];
	uint8_t           out[1500];
	size_t            out_length;
	size_t            length;
	uint8_t           nt_response[24];

	init_rfc(&inner, user);

	/* hostapd's Identity Request, compressed to its type alone. */
	packet[0] = NCFG_EAP_TYPE_IDENTITY;
	check(give(&inner, packet, 1u, out, &out_length) == NCFG_EAP_TUNNEL_MORE && out_length == 5u &&
	    out[0] == NCFG_EAP_TYPE_IDENTITY && memcmp(out + 1, "User", 4u) == 0,
	    "a compressed Identity is answered with the inner identity, compressed");

	length = challenge_packet(packet);
	unhex(nt_response_hex, nt_response);
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_MORE &&
	    out_length == 1u + 4u + 1u + 49u + 4u && out[0] == NCFG_EAP_TYPE_MSCHAPV2 && out[1] == 2u &&
	    out[2] == 0x2a && out[3] == 0 && out[4] == 4u + 1u + 49u + 4u && out[5] == 49u &&
	    same_hex(out + 6, peer_hex) && same_hex(out + 6 + 16 + 8, nt_response_hex) &&
	    out[6 + 48] == 0 && memcmp(out + 55, "User", 4u) == 0,
	    "the challenge is answered with the RFC's NT-Response, the ID echoed");

	length = success_packet(packet, "S=407A5589115FD0D6209F510FE9C04566932CDA56 M=Welcome");
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_MORE && out_length == 2u &&
	    out[0] == NCFG_EAP_TYPE_MSCHAPV2 && out[1] == 3u, "the server's proof is believed and answered");

	length = result_packet(packet, 0x37, 1u, 1);
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_DONE && out_length == 11u &&
	    out[0] == 2u && out[1] == 0x37 && out[3] == 11u && out[4] == 33u && out[5] == 0x80 &&
	    out[6] == 3u && out[8] == 2u && out[10] == 1u,
	    "the Result of Success, crypto binding offered, is answered with Success: DONE");
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_FAILED,
	    "anything after it is refused");
	ncfg_peap_inner_clear(&inner);
}

static void refusals(void)
{
	ncfg_peap_inner_t inner;
	uint8_t           packet[256];
	uint8_t           out[1500];
	size_t            out_length;
	size_t            length;

	/* A wrong authenticator response: the server does not know the password. */
	init_rfc(&inner, user);
	length = challenge_packet(packet);
	(void)give(&inner, packet, length, out, &out_length);
	length = success_packet(packet, "S=407A5589115FD0D6209F510FE9C04566932CDA57");
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_FAILED && out_length == 0u,
	    "a wrong \"S=\" is refused, and nothing answered");
	length = result_packet(packet, 1, 1u, 0);
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_FAILED,
	    "and a Result of Success after it does not undo that");

	/* A Result of Success with MSCHAPv2 skipped: answered with Failure. */
	init_rfc(&inner, user);
	length = result_packet(packet, 9, 1u, 0);
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_FAILED && out_length == 11u &&
	    out[1] == 9u && out[10] == 2u, "Success before the server proved itself: Failure, said back");

	/* Success before any challenge was answered. */
	init_rfc(&inner, user);
	length = success_packet(packet, success_message);
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_FAILED,
	    "an MSCHAPv2 Success with no challenge answered is refused");

	/* The server's Failure. */
	init_rfc(&inner, user);
	length = challenge_packet(packet);
	(void)give(&inner, packet, length, out, &out_length);
	length = success_packet(packet, "E=691 R=0 C=00000000000000000000000000000000 V=3 M=nope");
	packet[1] = 4;
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_FAILED &&
	    strstr(inner.why, "E=691") != NULL, "MSCHAPv2 Failure: FAILED, its text in the reason");

	/* A second challenge. */
	init_rfc(&inner, user);
	length = challenge_packet(packet);
	(void)give(&inner, packet, length, out, &out_length);
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_FAILED,
	    "a second challenge is refused");

	/* Another method. */
	init_rfc(&inner, user);
	packet[0] = 6; /* GTC */
	packet[1] = 'x';
	check(give(&inner, packet, 2u, out, &out_length) == NCFG_EAP_TUNNEL_FAILED &&
	    strstr(inner.why, "inner method 6") != NULL, "an inner method other than MSCHAPv2 is refused");

	/* A challenge whose Value-Size is not sixteen, and one cut short. */
	init_rfc(&inner, user);
	length = challenge_packet(packet);
	packet[5] = 8;
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_FAILED,
	    "a challenge of eight bytes is refused");
	init_rfc(&inner, user);
	length = challenge_packet(packet);
	check(give(&inner, packet, 1u + 4u + 1u + 15u, out, &out_length) == NCFG_EAP_TUNNEL_FAILED,
	    "a challenge cut short is refused");

	/* No room for the answer. */
	init_rfc(&inner, user);
	length = challenge_packet(packet);
	check(ncfg_peap_inner_receive(&inner, packet, length, out, 40u, &out_length) == NCFG_EAP_TUNNEL_FAILED &&
	    out_length == 0u, "an answer that would not fit is not written");

	/* A mandatory TLV not known, a TLV longer than the packet, a header lying. */
	init_rfc(&inner, user);
	length = result_packet(packet, 3, 1u, 0);
	packet[6] = 9;
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_FAILED && out_length == 11u &&
	    out[10] == 2u, "a mandatory TLV not known: Failure");
	init_rfc(&inner, user);
	length = result_packet(packet, 3, 1u, 0);
	packet[8] = 9;
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_FAILED,
	    "a TLV longer than what is left is refused");
	init_rfc(&inner, user);
	length = result_packet(packet, 3, 1u, 0);
	packet[3] = (uint8_t)(length + 1u);
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_FAILED,
	    "a header longer than what arrived is refused");

	/* FreeRADIUS's Identity Request, header and all. */
	init_rfc(&inner, user);
	{
		const uint8_t whole[5] = { 1, 7, 0, 5, 1 };

		check(give(&inner, whole, sizeof(whole), out, &out_length) == NCFG_EAP_TUNNEL_MORE &&
		    out_length == 5u && out[0] == 1u && memcmp(out + 1, "User", 4u) == 0,
		    "an Identity Request sent whole is answered compressed");
	}

	/* The domain is sent but not hashed: DOMAIN\User gives the RFC's answer. */
	init_rfc(&inner, "CORP\\User");
	length = challenge_packet(packet);
	check(give(&inner, packet, length, out, &out_length) == NCFG_EAP_TUNNEL_MORE &&
	    same_hex(out + 6 + 16 + 8, nt_response_hex) && out_length == 1u + 4u + 1u + 49u + 9u &&
	    memcmp(out + 55, "CORP\\User", 9u) == 0, "a domain is sent, and left out of the hash");

	check(!ncfg_peap_inner_init(&inner, "", password, strlen(password)), "an empty identity is refused");
	check(!ncfg_peap_inner_init(&inner, user, "\xff", 1u), "a password not UTF-8 is refused");
	ncfg_peap_inner_clear(&inner);
}

int main(void)
{
	md4_suite();
	rfc2759_example();
	passwords();
	exchange();
	refusals();
	if (failures) {
		printf("%d FAILED\n", failures);
		return 1;
	}
	printf("all passed\n");
	return 0;
}
