# gui/tests/phone_back.pro -- a phone's Back, sent twice, is one Back (10.964).
#
# Its own project rather than a case inside netcfgd-gui, for the reason
# access_frame.pro gives: a plain `make` in gui/ must not compile a test.

TEMPLATE = app
TARGET = phone_back
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

INCLUDEPATH += $$PWD/../src

SOURCES += phone_back.cpp ../src/phone/one_back.cpp
HEADERS += ../src/phone/one_back.h
SOURCES += ../src/in_window.cpp
include(../../qtkit/qtkit.pri)
