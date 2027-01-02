# =============================================================================
# gui/gui.pro -- qmake project for netcfgd-gui, the Qt Widgets client.
#
# Per gui/project.md: this speaks netcfgd's own control socket through
# client/libncfg_client.a, the same bytes `ncfg` and the TUI speak -- not a
# bespoke shim, and not Qt's own socket classes, which would put the framing
# and the reader on this side of the seam where nothing else could reach them.
#
# No QtQuick and no QML, ever (gui/project.md sec 2, non-negotiable). Nothing
# below asks for either; this comment is the tripwire for the next person
# tempted to add `QT += quick`.
#
# Not wired into the repository's root Makefile yet -- deliberate, and the same
# call fuzzypickles/gui makes. Build standalone through gui/Makefile, which
# wraps this.
# =============================================================================

TEMPLATE = app
TARGET = netcfgd-gui

QT += widgets
CONFIG += c++17

# qtkit's theme: a dark palette on a dark desktop, which Qt alone does not
# give a TDE or LXQt session. A submodule at the tree's root, as fuzznet and
# qtty are, which `make` fetches (project.md 10.883). Without QtDBus, so the
# portal is not asked: the desktop's own files and Qt's colour scheme are.
include(../qtkit/qtkit.pri)
# fuzznet's machine list, under the fleet tab (fuzznet_tree.pri, 10.1120).
include(fuzznet_tree.pri)
CONFIG -= app_bundle

# -Os, because build-and-commit.md asks for it and says that in a Qt project
# file it means saying so rather than accepting the qmake default -- which is
# -O2, and was what this built at until somebody looked. Load-bearing: remove
# these two lines and qmake silently puts -O2 back.
QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

# Each function and datum in a section of its own, and the ones nothing reaches
# dropped at link: the size rule, and c/Makefile says what it bought there.
QMAKE_CFLAGS += -ffunction-sections -fdata-sections
QMAKE_CXXFLAGS += -ffunction-sections -fdata-sections
QMAKE_LFLAGS += -Wl,--gc-sections

CLIENT_DIR = $$PWD/../client
CLIENT_LIB = $$CLIENT_DIR/libncfg_client.a

INCLUDEPATH += $$CLIENT_DIR

# The one place the version is stated, for `--version` and About: in a header,
# since a define on the command line compiles nothing again when VERSION moves,
# and a window of 0.10 went on saying 0.1. The last line has make look again.
INCLUDEPATH += $$OUT_PWD
NETCFGD_VERSION_IS = $$cat($$PWD/../VERSION, singleline)
NETCFGD_VERSION_LINE = "$${LITERAL_HASH}define NETCFGD_VERSION_TEXT \"$$NETCFGD_VERSION_IS\""
NETCFGD_VERSION_OLD = $$cat($$OUT_PWD/version_stamp.h, lines)
!equals(NETCFGD_VERSION_OLD, $$NETCFGD_VERSION_LINE): write_file($$OUT_PWD/version_stamp.h, NETCFGD_VERSION_LINE)
QMAKE_INTERNAL_INCLUDED_FILES += $$PWD/../VERSION

android {
	# The same three sources, compiled by the kit rather than linked from an
	# archive: `libncfg_client.a` is this machine's architecture, and a second
	# archive per ABI would be a build for qmake to do anyway (10.714).
	QMAKE_CFLAGS += -std=c11 -D_DEFAULT_SOURCE
	SOURCES += $$CLIENT_DIR/ncfg_json.c $$CLIENT_DIR/ncfg_radio.c $$CLIENT_DIR/ncfg_client.c $$CLIENT_DIR/ncfg_fuzznet.c $$CLIENT_DIR/ncfg_wgquick.c $$CLIENT_DIR/ncfg_snapshot.c $$CLIENT_DIR/ncfg_wifi_code.c $$CLIENT_DIR/ncfg_ovpn.c $$CLIENT_DIR/ncfg_wgadd.c $$CLIENT_DIR/ncfg_eap_config.c
	ANDROID_VERSION_NAME = $$NETCFGD_VERSION
	ANDROID_VERSION_CODE = $$NETCFGD_VERSION_CODE
	# Its own manifest, or the app is Qt's org.qtproject.example and collides
	# with every other project that left the default.
	ANDROID_PACKAGE_SOURCE_DIR = $$PWD/android
	# An updating build's is a copy with the updater in it (Makefile).
	!isEmpty(NETCFGD_PACKAGE_SOURCE): ANDROID_PACKAGE_SOURCE_DIR = $$NETCFGD_PACKAGE_SOURCE
	# fuzznet's floor: it builds at 28, which is the node riding in the app.
	ANDROID_MIN_SDK_VERSION = 28
	# The first screen (10.720), only here: a desktop has no use for a camera.
	# fuzznet's pairing view under netcfgd's page (10.1122), its camera by Qt
	# Multimedia.
	QT += multimedia
	DEFINES += FZN_CAMERA_ON
	include(fuzznet_pair.pri)
	include(wifi_scan.pri)
	INCLUDEPATH += $$PWD/src/phone
	SOURCES += src/phone/phone_host.cpp src/phone/pair_page.cpp
	HEADERS += src/phone/phone_host.h src/phone/pair_page.h
	# The estate's alarms, told by the phone while the app is shut (10.1169).
	SOURCES += src/phone/alarm_book.cpp src/phone/alarm_watch.cpp
	HEADERS += src/phone/alarm_book.h src/phone/alarm_watch.h
	# The node, as gui/Makefile builds it. A `lib*.so` because that is what
	# Android extracts and marks executable; it is a program.
	ANDROID_EXTRA_LIBS += $$NETCFGD_HOST_LIB
	ANDROID_TARGET_SDK_VERSION = 36
} else {
	LIBS += $$CLIENT_LIB

	# qmake will not build it -- PRE_TARGETDEPS only requires it to exist, and
	# gui/Makefile is what builds it first.
	PRE_TARGETDEPS += $$CLIENT_LIB
}

# =============================================================================
# qtty -- the same widgets, rendered on a character-cell terminal.
#
# qtty's premise is that an unmodified Qt Widgets application runs on a
# terminal: one QWidget codebase, no parallel view layer. So netcfgd's TUI is
# not a second program with a second idea of what a device list looks like --
# it is these files, and a `--tui` flag. That is the whole reason to use it,
# and the reason the sources below are not duplicated.
#
# **Optional, and detected rather than required.** qtty is pre-alpha and says
# so ("expect API movement"), and `gui/` has to keep building on a machine
# that has never heard of it. Absent, this file is exactly what it was and
# `--tui` is not offered; present, one binary does both. Same shape as `deny`
# and `gui` skipping in `make check` when their tool is missing -- a gate that
# demands a tool nobody has is a gate people delete.
#
# **Vendored as a submodule at the repository root**, which is
# harmonization.md's soft default and what every sibling here does --
# monocypher and flog in fuzzypickles, vterm in beerssh, ossacli in raidcfgd.
# netcfgd's first submodule. What it buys against a live sibling checkout is
# that a build is reproducible: the pin says which qtty this was built
# against, and qtty is pre-alpha, so "whatever is next door" is a moving
# target rather than a stable one. What it costs is a bump each time qtty
# moves, which is the ordinary price and is paid deliberately.
#
# A sibling checkout can still be used
# by passing QTTY_ROOT=, which is what a qtty developer testing a change
# against netcfgd wants -- but the default is the pinned one, so an ordinary
# build is reproducible rather than dependent on whatever is next door.
isEmpty(QTTY_ROOT): QTTY_ROOT = $$PWD/../qtty
android {
	# A phone has no terminal to draw on, and libqtty.a is this machine's.
} else:exists($$QTTY_ROOT/qtty.pri) {
	isEmpty(QTTY_LIB_DIR): QTTY_LIB_DIR = $$QTTY_ROOT/build/lib
	exists($$QTTY_LIB_DIR/libqtty.a) {
		include($$QTTY_ROOT/qtty.pri)
		DEFINES += NETCFGD_QTTY
		LIBS += -L$$QTTY_LIB_DIR -lqtty
		PRE_TARGETDEPS += $$QTTY_LIB_DIR/libqtty.a
		message("gui: qtty found, --tui is available")
	} else {
		message("gui: qtty checkout has no built libqtty.a; --tui unavailable")
	}
} else {
	# **The silent case, and it was silent.** A clone without
	# `--recurse-submodules` leaves `../qtty` empty, this `exists()` is false,
	# and until now nothing said anything -- so a package built that way
	# shipped the `netcfgd-tui` symlink, no `--tui` option, and no clue.
	# Reported from an install: "netcfgd-tui is the same as netcfgd-gui, and
	# there is no --tui argument". The binary refuses that invocation now; this
	# is the other end, where whoever built it can still do something about it.
	message("gui: no qtty at $$QTTY_ROOT -- building the window only, with no --tui.")
	message("gui:   git submodule update --init, then build again, for the terminal frontend")
}

SOURCES += \
	src/access_view.cpp \
	src/vpn_sign_in.cpp \
	src/another_host_dialog.cpp \
	src/dns_view.cpp \
	src/dns_security.cpp \
	src/network_dialog.cpp \
	src/address_editors.cpp \
	src/linkset_dialog.cpp \
	src/hook_dialog.cpp \
	src/interface_dialog.cpp \
	src/probe_dialog.cpp \
	src/add_network_dialog.cpp \
	src/station_fit.cpp \
	src/apply_dialog.cpp \
	src/links_view.cpp \
	src/devices_view.cpp \
	src/device_dialog.cpp \
	src/access_point_dialog.cpp \
	src/rule_dialog.cpp \
	src/firewall_dialog.cpp \
	src/firewall_import_dialog.cpp \
	src/firewall_view.cpp \
	src/host_list_dialog.cpp \
	src/host_lists_view.cpp \
	src/zone_dialog.cpp \
	src/zones_view.cpp \
	src/switches_view.cpp \
	src/switch_dialog.cpp \
	src/unifi_view.cpp \
	src/unifi_dialog.cpp \
	src/block_list_dialog.cpp \
	src/block_lists_view.cpp \
	src/dns_record_dialog.cpp \
	src/dns_records_view.cpp \
	src/mesh_dialog.cpp \
	src/meshes_view.cpp \
	src/config_view.cpp \
	src/explain_dialog.cpp \
	src/log_dialog.cpp \
	src/global_view.cpp \
	src/modems_view.cpp \
	src/stations_view.cpp \
	src/fleet_view.cpp \
	src/layout.cpp \
	src/word_checks.cpp \
	src/together_dialog.cpp \
	src/draft_dialog.cpp \
	src/history_dialog.cpp \
	src/choice_edit.cpp \
	src/compact.cpp \
	src/in_window.cpp \
	src/join_network.cpp \
	src/slow_dialog.cpp \
	src/let_in_dialog.cpp \
	src/pair_code.cpp \
	src/lease_dialog.cpp \
	src/share_dialog.cpp \
	src/button_dialog.cpp \
	src/leases_view.cpp \
	src/traffic_dialog.cpp \
	src/table_view.cpp \
	src/secrets_view.cpp \
	src/logins_view.cpp \
	src/profiles_view.cpp \
	src/rules_view.cpp \
	src/bluetooth_dialog.cpp \
	src/bluetooth_view.cpp \
	src/hooks_view.cpp \
	src/events_view.cpp \
	src/main.cpp \
	src/internet_strip.cpp \
	src/main_window.cpp \
	src/monitor_stream.cpp \
	src/ncfg_connection.cpp \
	src/plan_view.cpp \
	src/tray.cpp \
	src/visit_login.cpp \
	src/tunnel_device_dialog.cpp \
	src/wifi_code_dialog.cpp \
	src/wifi_import_dialog.cpp \
	src/campus_dialog.cpp \
	src/wifi_view.cpp

HEADERS += \
	src/access_view.h \
	src/vpn_sign_in.h \
	src/another_host_dialog.h \
	src/dns_view.h \
	src/dns_security.h \
	src/network_dialog.h \
	src/address_editors.h \
	src/linkset_dialog.h \
	src/hook_dialog.h \
	src/interface_dialog.h \
	src/probe_dialog.h \
	src/add_network_dialog.h \
	src/station_fit.h \
	src/apply_dialog.h \
	src/links_view.h \
	src/devices_view.h \
	src/device_dialog.h \
	src/access_point_dialog.h \
	src/rule_dialog.h \
	src/firewall_dialog.h \
	src/firewall_import_dialog.h \
	src/firewall_view.h \
	src/host_list_dialog.h \
	src/host_lists_view.h \
	src/zone_dialog.h \
	src/zones_view.h \
	src/switches_view.h \
	src/switch_dialog.h \
	src/switch_vlans.h \
	src/drop_ins.h \
	src/unifi_view.h \
	src/unifi_dialog.h \
	src/block_list_dialog.h \
	src/block_lists_view.h \
	src/dns_record_dialog.h \
	src/dns_records_view.h \
	src/mesh_dialog.h \
	src/meshes_view.h \
	src/config_view.h \
	src/explain_dialog.h \
	src/log_dialog.h \
	src/global_view.h \
	src/modems_view.h \
	src/stations_view.h \
	src/fleet_view.h \
	src/layout.h \
	src/word_checks.h \
	src/together_dialog.h \
	src/draft_dialog.h \
	src/history_dialog.h \
	src/choice_edit.h \
	src/compact.h \
	src/in_window.h \
	src/join_network.h \
	src/slow_dialog.h \
	src/let_in_dialog.h \
	src/pair_code.h \
	src/lease_dialog.h \
	src/share_dialog.h \
	src/button_dialog.h \
	src/leases_view.h \
	src/traffic_dialog.h \
	src/table_view.h \
	src/secrets_view.h \
	src/logins_view.h \
	src/profiles_view.h \
	src/rules_view.h \
	src/bluetooth_dialog.h \
	src/bluetooth_view.h \
	src/hooks_view.h \
	src/events_view.h \
	src/internet_strip.h \
	src/main_window.h \
	src/portal_words.h \
	src/monitor_stream.h \
	src/ncfg_connection.h \
	src/pane_read.h \
	src/visit_login.h \
	src/plan_view.h \
	src/tray.h \
	src/tunnel_device_dialog.h \
	src/wifi_code_dialog.h \
	src/wifi_import_dialog.h \
	src/campus_dialog.h \
	src/wifi_view.h

# What an object is rebuilt for has to be the header it was built from. qmake
# looks for each in an INCLUDEPATH entry one level too high first, and where a
# checkout of qtkit sits beside this tree it recorded that one's, so moving the
# vendored copy's pin rebuilt nothing that includes it. Last, after every
# INCLUDEPATH.
CONFIG -= depend_includepath
DEPENDPATH += $$INCLUDEPATH
