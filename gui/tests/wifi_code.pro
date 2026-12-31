# gui/tests/wifi_code.pro -- a network shared as a code, and one taken from a
# code (project.md 10.1156).
#
# Its own project rather than a case inside netcfgd-gui, for the reason
# access_frame.pro gives: a plain `make` in gui/ must not compile a test.

TEMPLATE = app
TARGET = wifi_code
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
SOURCES += wifi_code.cpp $$WINDOW_SOURCES
HEADERS += $$files($$PWD/../src/*.h)

# The C daemon that ships (0266): who may be shown a passphrase is its answer.
DEFINES += NETCFGD_BINARY=\\\"$$PWD/../../c/netcfgd\\\"

include(../../qtkit/qtkit.pri)
include(../fuzznet_tree.pri)
# The phone's half: fuzznet's recogniser, without a camera here, and the dialog
# that reads a network's code with it.
include(../fuzznet_pair.pri)
include(../wifi_scan.pri)
