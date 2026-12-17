# gui/tests/compact_window.pro -- the heights a mouse and a finger get (10.1067).
#
# Its own project, as access_frame.pro is, and for the same reason: a plain
# `make` in gui/ must not build a test.

TEMPLATE = app
TARGET = compact_window
QT += widgets testlib
CONFIG += c++17 console
CONFIG -= app_bundle

# Matching gui.pro, so the probe compiles the code the way it ships.
QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

INCLUDEPATH += $$PWD/../src

SOURCES += compact_window.cpp ../src/compact.cpp
HEADERS += ../src/compact.h

