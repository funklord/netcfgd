# gui/fuzznet_tree.pri -- fuzznet's machine list, for the fleet tab
# (project.md 10.1120, fuzznet sec 1992).
#
# **`fzn_estate_tree`**, compiled here as qtkit's sources are, since fuzznet
# builds no archive of its widgets: what it calls of fuzznet is the typed
# client, `make client-lib`'s archive, which gui/Makefile builds into
# build-fuzznet-client/ (a phone's, beside its node). diskcfgd takes it the
# same way. Included by gui.pro and by every window test that builds the whole
# window; the phone's pairing view is fuzznet_pair.pri, on top of this.
FUZZNET_ROOT = $$PWD/../fuzznet
INCLUDEPATH += $$FUZZNET_ROOT
SOURCES += $$FUZZNET_ROOT/gui/estate_tree.cpp
HEADERS += $$FUZZNET_ROOT/gui/estate_tree.h
# Its widget that draws a code, and the encoder under it, for a network shared as
# one (wifi_code_dialog.h, project.md 10.1156).
SOURCES += $$FUZZNET_ROOT/gui/qr_view.cpp $$FUZZNET_ROOT/qr/qr.c
HEADERS += $$FUZZNET_ROOT/gui/qr_view.h $$FUZZNET_ROOT/qr/qr.h
# **And the client's binary call of another host** (project.md 10.1137): with
# fuzznet's typed client linked here, a status read `at HOST` is one call, wide,
# where in text it was a call a kilobyte. `client/ncfg_fuzznet.c` names it weakly,
# so a window test without this file asks in text as before.
SOURCES += $$PWD/../client/ncfg_fuzznet_call.c
# And a WireGuard key pair (10.1158), by the Monocypher in that same archive.
SOURCES += $$PWD/../client/ncfg_wgkey.c

# **The same bounds as the archive**, which sizes structures the two share:
# read from the one file c/, gui/Makefile and the phone's node take them from,
# so a test built by hand with qmake gets them too.
FUZZNET_BOUNDS_WORDS = $$cat($$PWD/../c/fuzznet-bounds.mk)
for(word, FUZZNET_BOUNDS_WORDS) {
	contains(word, ^-D.*): DEFINES += $$replace(word, ^-D, )
}

android {
	isEmpty(NETCFGD_FUZZNET_CLIENT_LIB): error("gui: fuzznet_tree.pri: NETCFGD_FUZZNET_CLIENT_LIB names no archive; build through gui/Makefile")
} else {
	isEmpty(NETCFGD_FUZZNET_CLIENT_LIB): NETCFGD_FUZZNET_CLIENT_LIB = $$PWD/build-fuzznet-client/libfuzznet-client.a
	# qmake will not build it, as with the client library: gui/Makefile does.
	PRE_TARGETDEPS += $$NETCFGD_FUZZNET_CLIENT_LIB
}
LIBS += $$NETCFGD_FUZZNET_CLIENT_LIB -lm
