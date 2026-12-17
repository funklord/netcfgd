# gui/tests/visit/let_in.pro -- the window letting somebody in (project.md 10.1077). In a directory of its own since `make -C gui test` runs every probe in
# `tests/` and this one needs the machine `tests/live/gui_visit.sh` makes for it.


TEMPLATE = app
TARGET = let_in
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../../src
LIBS += $$CLIENT_DIR/libncfg_client.a
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

SOURCES += let_in.cpp ../../src/let_in_dialog.cpp ../../src/ncfg_connection.cpp
HEADERS += ../../src/let_in_dialog.h ../../src/ncfg_connection.h

# The flow layout the views put their rows in (10.990).
include(../../../qtkit/qtkit.pri)
