# gui/tests/finger_sheet.pro -- a finger's tap in a sheet acts once: a field's
# menu pastes once, the machine box chooses once (project.md 10.1140). The whole
# window, as about_menu.pro builds it.

TEMPLATE = app
TARGET = finger_sheet
QT += widgets testlib
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../src
LIBS += $$CLIENT_DIR/libncfg_client.a
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

WINDOW_SOURCES = $$files($$PWD/../src/*.cpp)
WINDOW_SOURCES -= $$PWD/../src/main.cpp
SOURCES += finger_sheet.cpp $$WINDOW_SOURCES
HEADERS += $$files($$PWD/../src/*.h)

include(../../qtkit/qtkit.pri)
include(../fuzznet_tree.pri)
