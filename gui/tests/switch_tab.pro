# gui/tests/switch_tab.pro -- the switches and unifi tabs and their dialogs
# (project.md 10.1123), against a daemon double and the C daemon.
#
# Its own project rather than a case inside netcfgd-gui, for the reason
# access_frame.pro gives: a plain `make` in gui/ must not compile a test.

TEMPLATE = app
TARGET = switch_tab
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../src
LIBS += $$CLIENT_DIR/libncfg_client.a
# Relink when the client changes, as zone_load.pro says why.
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

SOURCES += switch_tab.cpp ../src/switches_view.cpp ../src/switch_dialog.cpp \
	../src/unifi_view.cpp ../src/unifi_dialog.cpp ../src/table_view.cpp \
	../src/word_checks.cpp ../src/ncfg_connection.cpp ../src/in_window.cpp ../src/layout.cpp
HEADERS += ../src/switches_view.h ../src/switch_dialog.h ../src/switch_vlans.h ../src/drop_ins.h ../src/hand_written.h \
	../src/unifi_view.h ../src/unifi_dialog.h ../src/table_view.h ../src/word_checks.h \
	../src/ncfg_connection.h ../src/pane_read.h

# The C daemon, which is the one that ships (0266).
DEFINES += NETCFGD_BINARY=\\\"$$PWD/../../c/netcfgd\\\"

include(../../qtkit/qtkit.pri)
