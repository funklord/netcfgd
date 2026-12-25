# gui/tests/finger_list.pro -- a long table scrolled by a finger chooses no
# row on the way, and a tap chooses one as the finger lifts (project.md 10.1135).
#
# Its own project, as table_selection.pro is: a plain `make` in gui/ must not
# build a test.

TEMPLATE = app
TARGET = finger_list
QT += widgets testlib
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

INCLUDEPATH += $$PWD/../src

SOURCES += finger_list.cpp ../src/table_view.cpp
HEADERS += ../src/table_view.h

include(../../qtkit/qtkit.pri)
