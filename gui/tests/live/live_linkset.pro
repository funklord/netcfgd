# gui/tests/live/live_linkset.pro -- the group editor against a real daemon.
#
# In `gui/tests/live/` rather than beside the headless probes, for the reason
# live_network_dialog.pro gives: `make -C gui test` globs `tests/*.pro` and
# would run this with no daemon to talk to.

TEMPLATE = app
TARGET = live_linkset
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../../src
LIBS += $$CLIENT_DIR/libncfg_client.a
# Relink when the client changes, for the reason the network dialog's project
# records: without it the probe runs against the old C client.
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

SOURCES += live_linkset.cpp ../../src/ncfg_connection.cpp ../../src/linkset_dialog.cpp
HEADERS += ../../src/ncfg_connection.h ../../src/linkset_dialog.h

# The flow layout the views put their rows in (10.990).
include(../../../qtkit/qtkit.pri)
SOURCES += ../../src/in_window.cpp
