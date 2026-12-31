# gui/wifi_scan.pri -- a network's code read by the camera (project.md 10.1156).
#
# The phone's, and the test's: a desktop has no use for a camera (gui.pro). On
# top of fuzznet_pair.pri, whose camera and recogniser it reads with.
# NCFG_WIFI_SCAN is what gives the wifi tab its *scan a code...*.
DEFINES += NCFG_WIFI_SCAN
INCLUDEPATH += $$PWD/src/phone
SOURCES += $$PWD/src/phone/scan_dialog.cpp
HEADERS += $$PWD/src/phone/scan_dialog.h
