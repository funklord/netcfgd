# gui/tests/reconnect.pro -- a client whose daemon was restarted underneath it.
#
# Its own project, as the other probes here are, so a plain `make` in gui/ does
# not build a test.

TEMPLATE = app
TARGET = reconnect
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../src
LIBS += $$CLIENT_DIR/libncfg_client.a
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

SOURCES += reconnect.cpp ../src/ncfg_connection.cpp ../src/events_view.cpp ../src/monitor_stream.cpp
HEADERS += ../src/ncfg_connection.h ../src/events_view.h ../src/monitor_stream.h

# The daemon this drives, by absolute path: it has to be restarted for the
# property under test to exist at all.
# **The C daemon, which is the one that ships** (0266). This named the Rust
# one under `target/debug`, which `make check`'s cargo step happened to
# build, so these probes tested the GUI against a daemon nothing installs --
# and one that has never heard of `dhcp_server` (doc/journal.md 10.606).
DEFINES += NETCFGD_BINARY=\\\"$$PWD/../../c/netcfgd\\\"

# What the events tab opens: the daemon's log, a table in a dialog (10.1167).
SOURCES += ../src/log_dialog.cpp ../src/table_view.cpp ../src/in_window.cpp ../src/layout.cpp
HEADERS += ../src/log_dialog.h ../src/table_view.h
include(../../qtkit/qtkit.pri)
