# gui/tests/pane_wait.pro -- a pane's read does not stop the window (10.1110).
#
# Its own project rather than a case inside netcfgd-gui, because
# build-and-commit.md wants tests built by the test target and only by it.

TEMPLATE = app
TARGET = pane_wait
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../src
LIBS += $$CLIENT_DIR/libncfg_client.a
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

SOURCES += pane_wait.cpp ../src/leases_view.cpp ../src/table_view.cpp ../src/ncfg_connection.cpp
HEADERS += ../src/leases_view.h ../src/table_view.h ../src/ncfg_connection.h ../src/pane_read.h

include(../../qtkit/qtkit.pri)
