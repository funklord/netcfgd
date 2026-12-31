# gui/tests/phone_alarms.pro -- what a phone says of the estate's alarms, and how often.
#
# Its own project, as tray_choices.pro is: a plain `make` in gui/ builds no test.

TEMPLATE = app
TARGET = phone_alarms
QT += widgets network
CONFIG += c++17 console
CONFIG -= app_bundle
QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../src/phone
LIBS += $$CLIENT_DIR/libncfg_client.a
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

SOURCES += phone_alarms.cpp ../src/phone/alarm_book.cpp ../src/phone/alarm_watch.cpp \
	../src/phone/phone_host.cpp
HEADERS += ../src/phone/alarm_book.h ../src/phone/alarm_watch.h ../src/phone/phone_host.h
include(../../qtkit/qtkit.pri)
