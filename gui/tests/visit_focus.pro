# gui/tests/visit_focus.pro -- the login a phone's first screen opens has the
# focus in its name field (project.md 10.1128).

TEMPLATE = app
TARGET = visit_focus
QT += widgets testlib
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../src/phone
LIBS += $$CLIENT_DIR/libncfg_client.a -lm
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

SOURCES += visit_focus.cpp ../src/pair_code.cpp \
	../src/phone/phone_host.cpp ../src/phone/pair_page.cpp ../src/layout.cpp \
	../src/another_host_dialog.cpp ../src/visit_login.cpp ../src/in_window.cpp
HEADERS += ../src/phone/phone_host.h ../src/phone/pair_page.h ../src/layout.h \
	../src/another_host_dialog.h ../src/visit_login.h

include(../../qtkit/qtkit.pri)
# The first screen is fuzznet's pairing view under netcfgd's page (10.1122).
include(../fuzznet_tree.pri)
include(../fuzznet_pair.pri)
