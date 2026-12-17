# gui/tests/window_pages.pro -- dialogs as pages of the window (in_window.h).
QT += core gui widgets
CONFIG += c++17 console
CONFIG -= app_bundle
TEMPLATE = app
TARGET = window_pages
INCLUDEPATH += $$PWD/../src $$PWD/../src/phone
SOURCES = window_pages.cpp ../src/in_window.cpp ../src/item_copy.cpp ../src/phone/one_back.cpp
HEADERS = ../src/in_window.h ../src/item_copy.h ../src/phone/one_back.h
include(../../qtkit/qtkit.pri)
