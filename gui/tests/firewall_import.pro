# gui/tests/firewall_import.pro -- iptables taken over from the firewall tab (10.1057).
#
# Its own project rather than a case inside netcfgd-gui, for the reason
# access_frame.pro gives: a plain `make` in gui/ must not compile a test.

TEMPLATE = app
TARGET = firewall_import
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

SOURCES += firewall_import.cpp ../src/firewall_view.cpp ../src/firewall_import_dialog.cpp ../src/firewall_dialog.cpp ../src/word_checks.cpp ../src/choice_edit.cpp \
           ../src/table_view.cpp ../src/ncfg_connection.cpp ../src/layout.cpp
HEADERS += ../src/firewall_view.h ../src/firewall_import_dialog.h ../src/firewall_dialog.h ../src/table_view.h \
           ../src/ncfg_connection.h

# The C daemon, which is the one that ships (0266), as firewall_load.pro has it.
DEFINES += NETCFGD_BINARY=\\\"$$PWD/../../c/netcfgd\\\"

# The flow layout the views put their rows in (10.990).
include(../../qtkit/qtkit.pri)
SOURCES += ../src/in_window.cpp
