# gui/tests/lease_load.pro -- acting on a device from the leases tab (10.1162).
#
# Its own project rather than a case inside netcfgd-gui, for the reason
# access_frame.pro gives: a plain `make` in gui/ must not compile a test.

TEMPLATE = app
TARGET = lease_load
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

# Matching gui.pro, so the probe compiles the view the way it ships.
QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../src
LIBS += $$CLIENT_DIR/libncfg_client.a
# Relink when the client changes, or the test runs against the old one.
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

# The dialog writes through the three dialogs that own what it changes.
include(lease_sources.pri)
SOURCES += lease_load.cpp

# The daemon this drives, by absolute path: what is written has to compile.
DEFINES += NETCFGD_BINARY=\\\"$$PWD/../../c/netcfgd\\\"
include(../../qtkit/qtkit.pri)
