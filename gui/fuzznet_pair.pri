# gui/fuzznet_pair.pri -- fuzznet's pairing view, for the phone's first screen
# (project.md 10.1122, fuzznet sec 2004).
#
# **`fzn_pair_view` and what it holds**: the view, its camera feed, and the
# recogniser that reads a code from a picture, compiled here from fuzznet's
# source as the machine list is (fuzznet_tree.pri, which has to be included
# first: it gives the include path, the bounds and the client archive these
# call). The phone's page and phone_pair include it.
#
# **The root's quirc, not fuzznet's nested copy** (10.923), with regions past
# 254, as fuzznet builds it (its sec 977): the define reaches quirc's own units
# too, so the recogniser and quirc agree on it. FZN_QR_DECODE_ON is what lets
# the view read a code from a picture; FZN_CAMERA_ON, set by the includer where
# Qt Multimedia is, what gives it a camera. Without the second the view links a
# feed with no camera, and its button says so.
QUIRC = $$PWD/../quirc/lib
INCLUDEPATH += $$QUIRC
DEFINES += FZN_QR_DECODE_ON QUIRC_MAX_REGIONS=65534
# fuzznet's qr/decode.c through a file of netcfgd's, as quirc has a decode.c
# too and qmake names an object by its source's base name alone.
SOURCES += $$FUZZNET_ROOT/gui/pair_view.cpp $$FUZZNET_ROOT/gui/camera_feed.cpp \
	$$PWD/src/phone/fuzznet_qr_decode.c \
	$$QUIRC/quirc.c $$QUIRC/decode.c $$QUIRC/identify.c $$QUIRC/version_db.c
HEADERS += $$FUZZNET_ROOT/gui/pair_view.h $$FUZZNET_ROOT/gui/camera_feed.h \
	$$FUZZNET_ROOT/gui/qr_frame.h $$FUZZNET_ROOT/qr/decode.h
