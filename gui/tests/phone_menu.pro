# gui/tests/phone_menu.pro -- the menu bar's menus, reached on a phone by its
# overflow button and the Menu key (project.md 10.1143). The whole window, as
# finger_sheet.pro builds it, and its version stamped as gui.pro stamps it.

TEMPLATE = app
TARGET = phone_menu
QT += widgets testlib
CONFIG += c++17 console
CONFIG -= app_bundle

QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os

CLIENT_DIR = $$PWD/../../client
INCLUDEPATH += $$CLIENT_DIR $$PWD/../src
LIBS += $$CLIENT_DIR/libncfg_client.a
PRE_TARGETDEPS += $$CLIENT_DIR/libncfg_client.a

# About says the version: the window's sources read it from version_stamp.h,
# written here as gui.pro writes it, and the test reads VERSION to compare.
INCLUDEPATH += $$OUT_PWD
NETCFGD_VERSION_IS = $$cat($$PWD/../../VERSION, singleline)
NETCFGD_VERSION_LINE = "$${LITERAL_HASH}define NETCFGD_VERSION_TEXT \"$$NETCFGD_VERSION_IS\""
NETCFGD_VERSION_OLD = $$cat($$OUT_PWD/version_stamp.h, lines)
!equals(NETCFGD_VERSION_OLD, $$NETCFGD_VERSION_LINE): write_file($$OUT_PWD/version_stamp.h, NETCFGD_VERSION_LINE)
QMAKE_INTERNAL_INCLUDED_FILES += $$PWD/../../VERSION
DEFINES += NETCFGD_VERSION_FILE=\\\"$$PWD/../../VERSION\\\"

WINDOW_SOURCES = $$files($$PWD/../src/*.cpp)
WINDOW_SOURCES -= $$PWD/../src/main.cpp
SOURCES += phone_menu.cpp $$WINDOW_SOURCES
HEADERS += $$files($$PWD/../src/*.h)

include(../../qtkit/qtkit.pri)
include(../fuzznet_tree.pri)
