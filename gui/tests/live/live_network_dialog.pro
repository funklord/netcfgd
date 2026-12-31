# gui/tests/live/live_network_dialog.pro -- the network editor against a real daemon.
#
# In `gui/tests/live/` rather than beside the other probes, and the directory
# is the whole reason: `make -C gui test` globs `tests/*.pro` and runs whatever
# it finds, so a probe left there was picked up and run with no daemon -- which
# fails at "the view can reach netcfgd" and says nothing about the view. A
# subdirectory is the smallest thing that tells the glob apart from the live
# suite, which builds and runs this itself through `tests/live/gui_wifi.sh`.

TEMPLATE = app
TARGET = live_network_dialog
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

SOURCES += live_network_dialog.cpp ../../src/ncfg_connection.cpp \
	../../src/network_dialog.cpp ../../src/dns_security.cpp ../../src/station_fit.cpp
HEADERS += ../../src/ncfg_connection.h ../../src/network_dialog.h

# The addressing list and route table both dialogs share (10.615).
SOURCES += ../../src/address_editors.cpp
HEADERS += ../../src/address_editors.h

# The network dialog carries hooks with the shared editor (10.616).
SOURCES += ../../src/hook_dialog.cpp
HEADERS += ../../src/hook_dialog.h

# The flow layout the views put their rows in (10.990).
include(../../../qtkit/qtkit.pri)

# ncfg_labelled and ncfg_wide_enough (10.990).
SOURCES += ../../src/layout.cpp

# The chooser the dialogs offer names in (choice_edit.h).
SOURCES += ../../src/choice_edit.cpp
HEADERS += ../../src/choice_edit.h
SOURCES += ../../src/in_window.cpp
