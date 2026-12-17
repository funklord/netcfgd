# gui/tests/choice_typed.pro -- what is typed in a box that also offers names.
TEMPLATE = app
TARGET = choice_typed
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

INCLUDEPATH += $$PWD/../src

SOURCES = choice_typed.cpp ../src/choice_edit.cpp
HEADERS = ../src/choice_edit.h
include(../../qtkit/qtkit.pri)
