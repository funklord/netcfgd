# gui/tests/live/live_rule.pro -- the rule editor against a real daemon.
#
# In `gui/tests/live/` rather than beside the headless probes, for the reason
# live_network_dialog.pro gives: `make -C gui test` globs `tests/*.pro` and
# would run this with no daemon to talk to.

TEMPLATE = app
TARGET = live_rule
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../../src
LIBS += $$CLIENT_DIR/libncfg_client.a
# Relink when the client changes, for the reason the network dialog's project
# records: without it the probe runs against the old C client.
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

SOURCES += live_rule.cpp ../../src/ncfg_connection.cpp ../../src/rule_dialog.cpp
HEADERS += ../../src/ncfg_connection.h ../../src/rule_dialog.h

# The chooser the dialogs offer names in (choice_edit.h).
SOURCES += ../../src/choice_edit.cpp
HEADERS += ../../src/choice_edit.h
SOURCES += ../../src/in_window.cpp
include(../../../qtkit/qtkit.pri)
