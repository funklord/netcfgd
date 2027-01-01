# gui/tests/live_wifi.pro -- the wifi view against a real daemon.
#
# In `gui/tests/live/` rather than beside the other probes, and the directory
# is the whole reason: `make -C gui test` globs `tests/*.pro` and runs whatever
# it finds, so a probe left there was picked up and run with no daemon -- which
# fails at "the view can reach netcfgd" and says nothing about the view. A
# subdirectory is the smallest thing that tells the glob apart from the live
# suite, which builds and runs this itself through `tests/live/gui_wifi.sh`.

TEMPLATE = app
TARGET = live_wifi
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../../src
LIBS += $$CLIENT_DIR/libncfg_client.a
# Relink when the client changes. Without it `make` here considers the probe
# up to date after the library is rebuilt, so the test runs against the old C
# client and passes or fails for reasons that are no longer in the tree --
# which cost one debugging round on the day this was written.
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

# `network_dialog` is here because `wifi_view` opens it: the saved-networks
# table's view/change button and the add-by-hand one both construct it, so the
# tab does not link without it. `access_point_dialog` joined the list for the
# same reason when the tab grew the third table -- and the failure is a
# link-time "undefined reference to vtable", which reads like a build problem
# rather than a missing source until you know.
SOURCES += live_wifi.cpp ../../src/ncfg_connection.cpp ../../src/wifi_view.cpp \
	../../src/add_network_dialog.cpp ../../src/station_fit.cpp ../../src/network_dialog.cpp ../../src/dns_security.cpp \
	../../src/access_point_dialog.cpp ../../src/layout.cpp
HEADERS += ../../src/ncfg_connection.h ../../src/wifi_view.h \
	../../src/add_network_dialog.h ../../src/network_dialog.h \
	../../src/access_point_dialog.h

# The addressing list and route table both dialogs share (10.615).
SOURCES += ../../src/address_editors.cpp
HEADERS += ../../src/address_editors.h

# The network dialog carries hooks with the shared editor (10.616).
SOURCES += ../../src/hook_dialog.cpp
HEADERS += ../../src/hook_dialog.h

# The flow layout the views put their rows in (10.990).
include(../../../qtkit/qtkit.pri)

# The chooser the dialogs offer names in (choice_edit.h).
SOURCES += ../../src/choice_edit.cpp
HEADERS += ../../src/choice_edit.h
SOURCES += ../../src/in_window.cpp ../../src/join_network.cpp

# "share the internet..." beside the access points (10.1163).
SOURCES += ../../src/share_dialog.cpp
HEADERS += ../../src/share_dialog.h
# And a device let in by its button (10.1183).
SOURCES += ../../src/button_dialog.cpp
HEADERS += ../../src/button_dialog.h
# What shows a network as a code, and fuzznet's widget that draws it (10.1156).
SOURCES += ../../src/wifi_code_dialog.cpp ../../src/wifi_import_dialog.cpp ../../src/campus_dialog.cpp ../../src/word_checks.cpp
HEADERS += ../../src/wifi_code_dialog.h ../../src/wifi_import_dialog.h ../../src/campus_dialog.h ../../src/word_checks.h
include(../../fuzznet_tree.pri)
