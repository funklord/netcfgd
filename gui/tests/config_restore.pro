# gui/tests/config_restore.pro -- a past configuration and a backup, from the window (10.1165).
#
# Its own project rather than a case inside netcfgd-gui, for the reason
# access_frame.pro gives: a plain `make` in gui/ must not compile a test.

TEMPLATE = app
TARGET = config_restore
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../src
LIBS += $$CLIENT_DIR/libncfg_client.a
# Relink when the client changes, as firewall_load.pro says why.
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

SOURCES += config_restore.cpp ../src/config_view.cpp ../src/history_dialog.cpp ../src/draft_dialog.cpp \
           ../src/access_view.cpp ../src/let_in_dialog.cpp ../src/table_view.cpp ../src/ncfg_connection.cpp \
           ../src/layout.cpp
HEADERS += ../src/config_view.h ../src/history_dialog.h ../src/draft_dialog.h ../src/access_view.h \
           ../src/let_in_dialog.h ../src/table_view.h ../src/ncfg_connection.h

# The C daemon, which is the one that ships (0266), as firewall_load.pro has it.
DEFINES += NETCFGD_BINARY=\\\"$$PWD/../../c/netcfgd\\\"

# The flow layout the views put their rows in (10.990).
include(../../qtkit/qtkit.pri)
SOURCES += ../src/in_window.cpp
