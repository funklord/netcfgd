# gui/tests/copy_out.pro -- the probe for copying out of a table or a list.
#
# Its own project, as the other probes are: a plain `make` in gui/ must not
# build a test.

TEMPLATE = app
TARGET = copy_out
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

INCLUDEPATH += $$PWD/../src

SOURCES += copy_out.cpp
SOURCES += ../src/in_window.cpp
include(../../qtkit/qtkit.pri)
