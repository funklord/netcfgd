# gui/tests/tray_choices.pro -- what the tray's `Connect to` submenu offers.
#
# Its own project, as access_frame.pro is, and for the same reason: a plain
# `make` in gui/ must not build a test.

TEMPLATE = app
TARGET = tray_choices
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

# Matching gui.pro, so the probe compiles the code the way it ships.
QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../src
LIBS += $$CLIENT_DIR/libncfg_client.a
# Relink when the client changes. Without it `make` here considers the probe up
# to date after the library is rebuilt, so the test runs against the old C
# client and passes or fails for reasons that are no longer in the tree -- which
# the live probes' projects already record, and which cost a debugging round
# here too.
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

SOURCES += tray_choices.cpp ../src/tray.cpp ../src/add_network_dialog.cpp ../src/station_fit.cpp ../src/ncfg_connection.cpp
HEADERS += ../src/tray.h ../src/add_network_dialog.h ../src/ncfg_connection.h

# The chooser the dialogs offer names in (choice_edit.h).
SOURCES += ../src/choice_edit.cpp
SOURCES += ../src/in_window.cpp ../src/join_network.cpp ../src/vpn_sign_in.cpp
HEADERS += ../src/vpn_sign_in.h
include(../../qtkit/qtkit.pri)
