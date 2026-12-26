# gui/tests/phone_height.pro -- no page makes the window taller than a phone's
# screen (project.md 10.1136). The whole window, as about_menu.pro builds it.

TEMPLATE = app
TARGET = phone_height
QT += widgets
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
SOURCES += phone_height.cpp $$WINDOW_SOURCES
HEADERS += $$files($$PWD/../src/*.h)

# The flow layout the views put their rows in (10.990).
include(../../qtkit/qtkit.pri)
# fuzznet's machine list, which the fleet tab is (10.1120).
include(../fuzznet_tree.pri)
