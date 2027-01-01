# gui/tests/visit/live_visit.pro -- the window visiting a real netcfgd (project.md
# 10.1049). In a directory of its own since `make -C gui test` runs every probe in
# `tests/` and this one needs the machine `tests/live/gui_visit.sh` makes for it.


TEMPLATE = app
TARGET = live_visit
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../../src
LIBS += $$CLIENT_DIR/libncfg_client.a
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

WINDOW_SOURCES = $$files($$PWD/../../src/*.cpp)
WINDOW_SOURCES -= $$PWD/../../src/main.cpp
SOURCES += live_visit.cpp $$WINDOW_SOURCES
HEADERS += $$files($$PWD/../../src/*.h)

# The flow layout the views put their rows in (10.990).
include(../../../qtkit/qtkit.pri)

# fuzznet's machine list, which the fleet tab is (10.1120).
include(../../fuzznet_tree.pri)
