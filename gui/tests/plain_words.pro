# gui/tests/plain_words.pro -- names shown as they are written (plain_words.cpp).
TEMPLATE = app
TARGET = plain_words
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

INCLUDEPATH += $$PWD/../src

SOURCES = plain_words.cpp ../src/in_window.cpp
HEADERS = ../src/in_window.h
include(../../qtkit/qtkit.pri)
