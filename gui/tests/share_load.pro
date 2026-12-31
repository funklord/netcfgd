# gui/tests/share_load.pro -- the internet shared over wifi from the window
# (project.md 10.1163).
#
# Its own project rather than a case inside netcfgd-gui, for the reason
# access_frame.pro gives: a plain `make` in gui/ must not compile a test.

TEMPLATE = app
TARGET = share_load
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

# Matching gui.pro, so the probe compiles the dialog the way it ships.
QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../src
LIBS += $$CLIENT_DIR/libncfg_client.a
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

SOURCES += share_load.cpp $$PWD/../src/share_dialog.cpp $$PWD/../src/ncfg_connection.cpp
HEADERS += $$PWD/../src/share_dialog.h $$PWD/../src/ncfg_connection.h
include(../../qtkit/qtkit.pri)
