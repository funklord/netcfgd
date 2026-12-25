# gui/tests/phone_pair.pro -- the phone's first screen (doc/journal.md 10.720,
# 10.1122).
#
# Its sources are named, since `gui/src/phone/` is Android's and no other probe
# takes it. qr.c is fuzznet's encoder, so what is read back is what a host draws;
# the reader is fuzznet's, as the page's view holds it (fuzznet_pair.pri).

TEMPLATE = app
TARGET = phone_pair
QT += widgets
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../src/phone
LIBS += $$CLIENT_DIR/libncfg_client.a -lm
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

SOURCES += phone_pair.cpp ../src/pair_code.cpp \
	../src/phone/phone_host.cpp ../src/phone/pair_page.cpp ../src/layout.cpp \
	../src/another_host_dialog.cpp ../src/visit_login.cpp
HEADERS += ../src/phone/phone_host.h ../src/phone/pair_page.h ../src/layout.h \
	../src/another_host_dialog.h ../src/visit_login.h

# The flow layout the views put their rows in (10.990).
include(../../qtkit/qtkit.pri)
SOURCES += ../src/in_window.cpp
# fuzznet's client and its bounds, then its pairing view with the recogniser.
include(../fuzznet_tree.pri)
include(../fuzznet_pair.pri)
SOURCES += $$FUZZNET_ROOT/qr/qr.c
