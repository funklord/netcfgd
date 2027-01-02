# =============================================================================
# gui/Makefile
#
# PURPOSE
#   Builds netcfgd-gui, the Qt Widgets client. Self-contained: `cd gui && make`
#   builds client/libncfg_client.a first if it is not there, then hands the
#   actual compilation to qmake6 in an out-of-source build/ directory.
#
#   The delegation is the same one fuzzypickles/gui makes, for the same reason:
#   Qt's moc step does not fit a plain pattern rule the way the C sub-projects
#   here do, and qmake already solves it correctly. This file is the outer
#   wrapper that the C directories get from their own Makefiles.
#
# TARGETS
#   make            -- build build/netcfgd-gui
#   make run        -- build and run it
#   make clean      -- the build directory and the client library's objects
#   make android    -- the same client as an APK, with the rest of
#                      tool/android.mk's vocabulary. Needs a Qt-for-Android
#                      kit and an NDK; ANDROID_ABI=x86_64 for an emulator.
#
# BUILD FLAGS
#   DEBUG and SANITIZE are threaded into the client library, which is where the
#   code this project owns mostly lives. qmake's own debug/release split does
#   not map onto them one for one, so the handling is best-effort on this side
#   and exact on the other -- the same compromise the sibling documents.
# =============================================================================

QMAKE ?= qmake6
CC ?= gcc

CLIENT_DIR = ../client
CLIENT_LIB = $(CLIENT_DIR)/libncfg_client.a
BUILD_DIR ?= build
TARGET = $(BUILD_DIR)/netcfgd-gui

.PHONY: all run test clean $(CLIENT_LIB) FORCE

all: $(TARGET)

# Always asked, never assumed: the client library is a sibling under active
# development, and a stale .a is a debugging session nobody enjoys.
$(CLIENT_LIB):
	$(MAKE) -C $(CLIENT_DIR) DEBUG=$(DEBUG) SANITIZE=$(SANITIZE)

# fuzznet's typed client, which the fleet tab's machine list calls (fuzznet_tree.pri,
# 10.1120): fuzznet's own `make client-lib`, in a directory of this tree's, with
# the root's copies of its dependencies and the bounds c/ builds fuzznet with.
# Asked every time, as the client library is; fuzznet's make writes nothing when
# nothing moved.
FUZZNET_CLIENT_DIR = $(abspath build-fuzznet-client)
FUZZNET_CLIENT_LIB = $(FUZZNET_CLIENT_DIR)/libfuzznet-client.a
.PHONY: fuzznet-client
fuzznet-client: vendored
	CFLAGS='-Os -ffunction-sections -fdata-sections $(FUZZNET_BOUNDS)' \
	$(MAKE) -s -C ../fuzznet BUILD_DIR=$(FUZZNET_CLIENT_DIR) \
	MONOCYPHER_DIR=$(abspath ../monocypher) FLOG_DIR=$(abspath ../flog) \
	QUIRC_DIR=$(abspath ../quirc) QTTY_DIR=$(abspath ../qtty) client-lib

# qtty, vendored as a submodule at the repository root, which is where every
# sibling here puts one -- monocypher and flog in fuzzypickles, vterm in
# beerssh, ossacli in raidcfgd.
#
# **Built if the submodule is checked out, skipped if it is not.** A clone
# without `--recurse-submodules` leaves an empty directory, and `gui/` has to
# keep building there: the TUI is what goes missing, not the GUI. Asked on
# every build for the same reason the client library is -- a stale libqtty.a
# against moved headers is the same debugging session, and qtty is pre-alpha.
QTTY_DIR = ../qtty
QTKIT_DIR = ../qtkit
QTTY_LIB = $(QTTY_DIR)/build/lib/libqtty.a

# The root's copies of fuzznet's dependencies that this directory compiles
# (10.923): quirc, for the phone build and its pairing test, and monocypher and
# flog, for the phone's node. Fetched as qtkit is, at the commits the gitlinks
# name. Before 10.923 they arrived inside fuzznet's recursive fetch; with that
# fetch no longer recursive, a fresh clone had none, and `make -C gui test`
# stopped at `quirc.h`.
VENDORED = ../quirc/lib/quirc.h ../monocypher/src/monocypher.c ../flog/flog.h
.PHONY: vendored
vendored:
	@missing=; for f in $(VENDORED); do [ -f "$$f" ] || missing="$$missing $$f"; done; \
	if [ -z "$$missing" ]; then \
		:; \
	elif ! command -v git >/dev/null 2>&1 || ! git -C .. rev-parse --git-dir >/dev/null 2>&1; then \
		echo "gui:$$missing missing, and there is no git checkout to fetch them from."; \
		exit 1; \
	else \
		echo "gui: fetching quirc, monocypher and flog at the commits this tree pins"; \
		GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/bin/true \
		timeout 600 git -C .. submodule update --init -- quirc monocypher flog || { \
			echo "gui:   could not fetch them: no network, or the remote refused."; \
			exit 1; }; \
	fi

# qtkit, the theme the window follows a dark desktop with. Unlike qtty it is
# not optional, so where it cannot be had the build stops and says which of
# three reasons it is (0273's spelling) rather than building a window that
# ignores the desktop. Fetched at the commit the gitlink names and no other.
.PHONY: qtkit
qtkit:
	@if [ -f $(QTKIT_DIR)/qtkit.pri ]; then \
		:; \
	elif ! command -v git >/dev/null 2>&1; then \
		echo "gui: $(QTKIT_DIR) is empty and git is not installed, so qtkit cannot"; \
		echo "gui:   be fetched. Install git, or build from a release that carries it."; \
		exit 1; \
	elif ! git -C .. rev-parse --git-dir >/dev/null 2>&1; then \
		echo "gui: $(QTKIT_DIR) is empty and this is not a git checkout, so there is"; \
		echo "gui:   no submodule to fetch."; \
		exit 1; \
	else \
		echo "gui: $(QTKIT_DIR) is empty; fetching the qtkit submodule"; \
		GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/bin/true \
		timeout 600 git -C .. submodule update --init -- qtkit || { \
			echo "gui:   could not fetch it: no network, or the remote refused."; \
			exit 1; }; \
		[ -f $(QTKIT_DIR)/qtkit.pri ] || { \
			echo "gui:   fetched, and $(QTKIT_DIR)/qtkit.pri is still not there."; \
			exit 1; }; \
	fi

# **Fetched, not asked for.** This printed `run 'git submodule update --init'`
# and built the window without a terminal frontend -- so a clone made the
# ordinary way produced a package whose `netcfgd-tui` opened a window, and the
# only sign was a line in a build log nobody re-reads. Telling somebody to type
# a command the build could type itself is the failure, not the message.
#
# **Only when it has never been checked out.** The condition is the absence of
# `qtty.pro`, not "is it up to date": `git submodule update` moves HEAD, and a
# qtty developer with the submodule on their own branch would find the build
# had moved it under them. An empty directory belongs to nobody.
#
# **And it stays non-fatal, and it must not hang.** A machine with no network
# (or, while the URL was ssh, no key) cannot fetch it -- and the GUI is meant
# to build there. Measured while writing this: pointed at a remote that
# does not exist, `git submodule update` did not fail, it **waited** -- for
# credentials it was never going to be given -- and the build sat there until
# an outer timeout killed it. A fetch that asks a question in the middle of
# `make` is worse than one that fails.
#
# So it is told not to ask: `GIT_TERMINAL_PROMPT=0` for http, `BatchMode=yes`
# for ssh, and `GIT_ASKPASS` pointed at something that answers nothing. The
# `timeout` is a backstop against something no environment variable reaches,
# not the mechanism -- and it is generous, because a first fetch of qtty over
# ssh measured 177s here and a build that killed a working clone at two
# minutes would be the fault this rule exists to remove. The `||` keeps a failure a fallback rather
# than an error, so both ends land on the same message they always did -- now
# a report of something attempted rather than an instruction.
.PHONY: qtty
# **Three reasons it can be absent, and they are three messages (0273).**
# `build-and-commit.md` asks that git's absence be reported as its own
# condition rather than as a repository that is not one -- and the earlier
# version collapsed "no git installed", "not a checkout" and "the fetch
# failed" into one sentence that guessed between them in parentheses. The
# remedy differs per case: install git, unpack a release that carries qtty,
# or look at the network. Presence of the program is established before git
# is asked anything, which is the spelling that decision asks for.
qtty:
	@if [ -f $(QTTY_DIR)/qtty.pro ]; then \
		:; \
	elif ! command -v git >/dev/null 2>&1; then \
		echo "gui: $(QTTY_DIR) is empty and git is not installed, so the terminal"; \
		echo "gui:   frontend cannot be fetched. Install git, or build from a release"; \
		echo "gui:   that carries qtty."; \
	elif ! git -C .. rev-parse --git-dir >/dev/null 2>&1; then \
		echo "gui: $(QTTY_DIR) is empty and this is not a git checkout, so there is"; \
		echo "gui:   no submodule to fetch."; \
	else \
		echo "gui: $(QTTY_DIR) is empty; fetching the submodule for the terminal frontend"; \
		GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/bin/true \
		GIT_SSH_COMMAND='ssh -oBatchMode=yes -oStrictHostKeyChecking=accept-new' \
		timeout 600 git -C .. submodule update --init -- qtty || \
			echo "gui:   could not fetch it: no network, or no key for the remote."; \
	fi; \
	if [ -f $(QTTY_DIR)/qtty.pro ]; then \
		$(MAKE) -C $(QTTY_DIR) BUILD_DIR=build; \
	else \
		echo "gui: no $(QTTY_DIR) -- building the window only, with no --tui."; \
		echo "gui:   netcfgd-tui will say so rather than opening a window (0173)."; \
	fi

# qmake only when its input moved, so a second `make` writes nothing: `qtty` is
# phony, and as a plain prerequisite it ran qmake every time. Order-only here, and
# its library is named, because gui.pro decides `--tui` by whether that exists.
# VERSION too: gui.pro writes version_stamp.h when qmake runs, and this rule
# was the only way in, so the 0.86 package's window still said 0.85.
$(BUILD_DIR)/Makefile: gui.pro ../VERSION $(wildcard $(QTTY_LIB)) $(BUILD_DIR)/flags.source | qtty qtkit
	@mkdir -p $(BUILD_DIR)
	cd $(BUILD_DIR) && $(QMAKE) ../gui.pro "QMAKE_CFLAGS+=$$GUI_HANDED_CFLAGS" \
		"QMAKE_CXXFLAGS+=$$GUI_HANDED_CXXFLAGS" "QMAKE_LFLAGS+=$$GUI_HANDED_LFLAGS"

# **What a build hands qmake from the environment, ADDED to what gui.pro
# says** (the debian-packaging rule). dh puts Debian's CPPFLAGS, CFLAGS,
# CXXFLAGS and LDFLAGS there, and qmake writes a Makefile that reads none of
# them, so the packaged window had no _FORTIFY_SOURCE. -O is filtered out,
# the level being gui.pro's. Kept in a record that cleans the objects when it
# changes -- rerunning qmake recompiles nothing -- and read from the
# environment in the recipe, so no quote in a flag can end the string. A
# package build has its own BUILD_DIR, so the record moves only when the
# flags really do. qtty is told BUILD_DIR=build above: QTTY_LIB names that,
# and BUILD_DIR from a package build's environment would move it.
$(BUILD_DIR)/flags.source $(BUILD_DIR)/Makefile: export GUI_HANDED_CFLAGS := $(filter-out -O%,$(CPPFLAGS) $(CFLAGS))
$(BUILD_DIR)/flags.source $(BUILD_DIR)/Makefile: export GUI_HANDED_CXXFLAGS := $(filter-out -O%,$(CPPFLAGS) $(CXXFLAGS))
$(BUILD_DIR)/flags.source $(BUILD_DIR)/Makefile: export GUI_HANDED_LFLAGS := $(LDFLAGS)
$(BUILD_DIR)/flags.source: FORCE
	@want="$$GUI_HANDED_CFLAGS|$$GUI_HANDED_CXXFLAGS|$$GUI_HANDED_LFLAGS"; \
	if [ -f '$@' ]; then have=$$(cat '$@'); else have='||'; fi; \
	[ "$$have" = "$$want" ] && [ -f '$@' ] && exit 0; \
	mkdir -p '$(BUILD_DIR)' || exit 1; \
	if [ "$$have" != "$$want" ] && [ -f '$(BUILD_DIR)/Makefile' ]; then \
		echo "gui: the flags handed to qmake changed; cleaning $(BUILD_DIR)"; \
		make -o Makefile -C '$(BUILD_DIR)' clean >/dev/null || exit 1; \
	fi; \
	printf '%s\n' "$$want" > '$@'

FORCE:

$(TARGET): $(CLIENT_LIB) fuzznet-client qtty qtkit $(BUILD_DIR)/Makefile $(wildcard src/*.cpp src/*.h)
	$(MAKE) -C $(BUILD_DIR)

run: $(TARGET)
	./$(TARGET)

# The headless render probe. Its own qmake project under tests/, so a plain
# `make` here does not build it -- build-and-commit.md wants tests built by the
# test target and only by it.
#
# Offscreen because the thing under test is *pixels*: 0118's frame is the whole
# argument for administrator mode, and a mode nobody can look at is the feature
# not existing. Qt's offscreen platform runs the real paint path, so this needs
# a graphical session no more than it needs a person.
# Found rather than listed, so a fourth probe needs no edit here. Each gets its
# own directory because two qmake projects in one directory overwrite each
# other's Makefile.
TEST_PROS = $(wildcard tests/*.pro)

# `ncfg` too, whose node `phone_pair` pairs: a test builds what it needs.
test: $(CLIENT_LIB) fuzznet-client vendored
	@$(MAKE) --no-print-directory -C ../c netcfgd ncfg
	@failed=0; \
	for pro in $(TEST_PROS); do \
		name=$$(basename $$pro .pro); \
		dir=tests/$(BUILD_DIR)/$$name; \
		mkdir -p $$dir; \
		( cd $$dir && $(QMAKE) ../../$$name.pro >/dev/null && \
			$(MAKE) --no-print-directory >/dev/null ) || \
			{ echo "gui test: $$name failed to build"; failed=1; continue; }; \
		QT_QPA_PLATFORM=offscreen $$dir/$$name || failed=1; \
	done; \
	if [ "$$failed" -ne 0 ]; then exit 1; fi; \
	if [ -z "$(TEST_PROS)" ]; then \
		echo "gui test: no probes found under tests/, which is not a pass"; \
		exit 1; \
	fi

clean:
	@# Verified before it is deleted, per build-and-commit.md: this is the
	@# wholesale-directory shape, which is allowed because the build created
	@# the directory -- but only once the variable is known to be non-empty
	@# and relative. An unset or absolute BUILD_DIR here is how a clean target
	@# eats something it should not.
	@case "$(BUILD_DIR)" in \
		"" ) echo "clean: BUILD_DIR is empty, refusing"; exit 1 ;; \
		/* ) echo "clean: BUILD_DIR $(BUILD_DIR) is absolute, refusing"; exit 1 ;; \
	esac
	rm -rf $(BUILD_DIR) tests/$(BUILD_DIR) tests/live/$(BUILD_DIR) tests/visit/$(BUILD_DIR)
	$(MAKE) -C $(CLIENT_DIR) clean

# ------------------------------------------------------------------- Android
#
# The same client as an APK (doc/journal.md 10.714). Here and not in the root
# Makefile, since this is where the window is built, and below `all` because an
# `include` is where make first sees a target: above it, a bare `make` would be
# the Android preflight.
VERSION := $(shell cat ../VERSION)
APP_ID = se.vibes.netcfgd
ANDROID_PROGRAM = netcfgd-gui
ANDROID_BUILD_DIR ?= build-android-$(ANDROID_ABI)$(if $(ANDROID_UPDATE_URL),-update)
ANDROID_ARTIFACT = $(ANDROID_BUILD_DIR)/$(ANDROID_PROGRAM)-$(VERSION)-$(ANDROID_ABI).apk
# fuzznet's floor, and so the app's: it builds at 28.
ANDROID_API = 28

include ../tool/android.mk

# The app's own key, outside every tree, its password in the file beside it.
# With it the package is a release one, which cannot be debugged; without it
# the account's debug key signs, and the package installs over no release.
ANDROID_KEYS ?= $(HOME)/.android-keys
ANDROID_KEYSTORE ?= $(wildcard $(ANDROID_KEYS)/netcfgd-release.jks)
ANDROID_KEYSTORE_PASS_FILE ?= $(basename $(ANDROID_KEYSTORE)).pass
ANDROID_KEY_ALIAS ?= netcfgd
ANDROID_TOOLS = $(lastword $(sort $(wildcard $(ANDROID_SDK_ROOT)/build-tools/*)))

# Updates from the holder's server (project.md #phone-updates): `make
# android-update` sets the address, and with it the build directory.
# latest.txt is signed by a key of its own, which only the holder can use;
# its public half, committed, goes into the app.
ANDROID_UPDATE_OUT ?= build-android-update
ANDROID_UPDATE_ADDRESS ?= http://vibes.se/netcfgd/update/
ANDROID_PUBLISH_KEY ?= $(ANDROID_KEYS)/netcfgd-publish.pem
ANDROID_PUBLISH_PUBLIC ?= update/publish.pub
# Has the APK say that the release key follows the debug one, so that it goes over a
# copy signed with that and keeps its data. Every update needs it, or the app deletes it.
ANDROID_CARRY_KEY ?= $(HOME)/.claude/tool/android-carry-key
ANDROID_PACKAGE_SOURCE = $(ANDROID_BUILD_DIR)/package-source

.PHONY: android android-build android-node android-update android-update-source \
	android-update-sign android-release-key android-publish-key

# The phone's node (10.720), from the pin, in a directory `android-fresh` does
# not empty: it takes minutes and depends on nothing of this tree. The service
# flags are c/Makefile's: a phone carries no stickers or notes either.
ANDROID_TRIPLE_arm64-v8a = aarch64-linux-android
ANDROID_TRIPLE_x86_64    = x86_64-linux-android
ANDROID_NDK_BIN = $(ANDROID_NDK_ROOT)/toolchains/llvm/prebuilt/linux-x86_64/bin
ANDROID_CC = $(ANDROID_NDK_BIN)/$(ANDROID_TRIPLE_$(ANDROID_ABI))$(ANDROID_API)-clang
ANDROID_NODE_DIR = $(abspath build-android-node-$(ANDROID_ABI))
ANDROID_NODE_LIB = $(ANDROID_NODE_DIR)/libncfghost.so

# fuzznet's own build makes the archive and says how to use it (its sec 907), and
# this product's main is linked against that: `daemon-lib` is every object of
# fuzznetd but its main, so nothing here reads fuzznet's variables. The flags go
# through a file so that the line naming $(MAKE), which a dry run executes, holds
# no compiler.
#
# **Position-independent**, -fPIC and not the NDK's -fPIE: the client archive
# from the same objects is linked into the app's shared library for the fleet
# tab (fuzznet_tree.pri, 10.1120), and lld refuses flog's `stack_depth` there,
# reached by PC32 as an executable may (10.1125).
include ../c/fuzznet-bounds.mk
ANDROID_NODE_FUZZNET = CFLAGS='-Os -fPIC -ffunction-sections -fdata-sections $(FUZZNET_BOUNDS)' \
	$(MAKE) -s -C ../fuzznet BUILD_DIR=$(ANDROID_NODE_DIR) CC=$(ANDROID_CC) \
	MONOCYPHER_DIR=$(abspath ../monocypher) FLOG_DIR=$(abspath ../flog) \
	QUIRC_DIR=$(abspath ../quirc) QTTY_DIR=$(abspath ../qtty) THORVG_DIR=$(abspath ../thorvg) \
	$(FUZZNET_SERVICES)
ANDROID_NODE_CFLAGS = -Os -ffunction-sections -fdata-sections $(FUZZNET_BOUNDS) \
	-I../c/include -I../client
ANDROID_NODE_SRCS = src/phone/host_main.c ../c/src/node/user_host.c
ANDROID_NODE_HDRS = ../c/include/ncfg/node.h ../client/ncfg_fuzznet.h

android-node: android-check vendored
	$(ANDROID_NODE_FUZZNET) daemon-lib client-lib
	@$(MAKE) --no-print-directory $(ANDROID_NODE_LIB)

$(ANDROID_NODE_DIR)/daemon.flags: ../fuzznet/Makefile Makefile
	$(ANDROID_NODE_FUZZNET) daemon-flags > $@

$(ANDROID_NODE_LIB): $(ANDROID_NODE_SRCS) $(ANDROID_NODE_HDRS) \
                     $(ANDROID_NODE_DIR)/daemon.flags $(ANDROID_NODE_DIR)/libfuzznetd.a
	cflags=$$(sed -n 's/^FZN_DAEMON_CFLAGS=//p' $(ANDROID_NODE_DIR)/daemon.flags); \
	libs=$$(sed -n 's/^FZN_DAEMON_LIBS=//p' $(ANDROID_NODE_DIR)/daemon.flags); \
	$(ANDROID_CC) $(ANDROID_NODE_CFLAGS) $$cflags $(ANDROID_NODE_SRCS) $$libs \
		-o $(ANDROID_NODE_DIR)/ncfgnode
	$(ANDROID_NDK_BIN)/llvm-strip -o $@ $(ANDROID_NODE_DIR)/ncfgnode

# The phone's C, read by the NDK's compiler and against its libc: an
# `explicit_bzero` Android does not have stopped the app building from 0.91 on,
# and nothing said so until somebody built one. Seconds; a whole APK is not.
PHONE_C = $(addprefix ../client/,ncfg_json.c ncfg_radio.c ncfg_client.c ncfg_fuzznet.c ncfg_wgquick.c ncfg_snapshot.c ncfg_wifi_code.c ncfg_ovpn.c ncfg_wgadd.c ncfg_wgkey.c \
	ncfg_fuzznet_call.c) \
	$(ANDROID_NODE_SRCS)
.PHONY: phone-c
phone-c:
	@cc=$$(ls $(ANDROID_SDK_ROOT)/ndk/*/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android$(ANDROID_API)-clang 2>/dev/null | tail -1); \
	if [ -z "$$cc" ]; then \
		echo "phone-c: no NDK under $(ANDROID_SDK_ROOT), so the phone's C is UNCHECKED here"; exit 0; \
	fi; \
	$$cc -std=c11 -D_DEFAULT_SOURCE -Wall -Werror -fsyntax-only $(FUZZNET_BOUNDS) -I../c/include -I../client -I../fuzznet -I../fuzznet/wire/generated $(PHONE_C) && \
	echo "phone-c: $(words $(PHONE_C)) file(s) compile against Android's libc"

# The sed is the one way to say this from qmake: the node has to exist as a
# file to be run, so the libraries are extracted at install, which AGP calls
# legacy packaging and refuses from the manifest. fuzzypickles' Makefile has the
# long form of how that was found.
$(ANDROID_BUILD_DIR)/Makefile: android-check android-node gui.pro | vendored
	mkdir -p $(ANDROID_BUILD_DIR)
	cd $(ANDROID_BUILD_DIR) && $(QT_ANDROID_ROOT)/bin/qmake ../gui.pro \
	        NETCFGD_VERSION=$(VERSION) NETCFGD_VERSION_CODE=$(ANDROID_VERSION_CODE) \
	        NETCFGD_HOST_LIB=$(ANDROID_NODE_LIB) \
	        NETCFGD_FUZZNET_CLIENT_LIB=$(ANDROID_NODE_DIR)/libfuzznet-client.a \
	        $(if $(ANDROID_UPDATE_URL),NETCFGD_PACKAGE_SOURCE=$(abspath $(ANDROID_PACKAGE_SOURCE))) && \
	sed -i '1a\   "android-legacy-packaging": true,' android-*-deployment-settings.json

# The updater's parts, into a copy of android/.
android-update-source: android-fresh
	@test -r "$(ANDROID_PUBLISH_PUBLIC)" || { \
		echo "android: an updating build carries $(ANDROID_PUBLISH_PUBLIC), and there is none." >&2; \
		echo "android:   The key is made once: make -C gui android-publish-key" >&2; exit 1; }
	@test -n "$(ANDROID_KEYSTORE)" || { \
		echo "android: an updating build is signed with netcfgd's own key, and there is no" >&2; \
		echo "android:   $(ANDROID_KEYS)/netcfgd-release.jks. Once: make -C gui android-release-key" >&2; exit 1; }
	@mkdir -p $(ANDROID_BUILD_DIR)
	python3 tool/update_source.py android update $(ANDROID_PACKAGE_SOURCE) "$(ANDROID_UPDATE_URL)" $(ANDROID_PUBLISH_PUBLIC)

# Signed by apksigner and not by androiddeployqt, whose --storepass would put
# the password on a command line.
android android-build: android-fresh $(if $(ANDROID_UPDATE_URL),android-update-source) $(ANDROID_BUILD_DIR)/Makefile
	$(MAKE) -C $(ANDROID_BUILD_DIR) $(if $(ANDROID_KEYSTORE),apk_install_target,apk)
	$(if $(ANDROID_KEYSTORE),$(ANDROID_DEPLOY_QT) \
	        --input $(ANDROID_BUILD_DIR)/android-$(ANDROID_PROGRAM)-deployment-settings.json \
	        --output $(ANDROID_BUILD_DIR)/android-build --android-platform $(ANDROID_PLATFORM) \
	        --apk $(ANDROID_BUILD_DIR)/android-build/$(ANDROID_PROGRAM).apk && \
	        cd $(ANDROID_BUILD_DIR)/android-build && ./gradlew assembleRelease)
	@src=$$(find $(ANDROID_BUILD_DIR)/android-build/build/outputs/apk/$(if $(ANDROID_KEYSTORE),release,debug) -name '*.apk' -print -quit); \
	if [ -z "$$src" ]; then echo "android: no .apk was produced" >&2; exit 1; fi; \
	if [ -z "$(ANDROID_KEYSTORE)" ]; then \
		echo "android: no $(ANDROID_KEYS)/netcfgd-release.jks: signed with the debug key" >&2; \
		cp "$$src" $(ANDROID_ARTIFACT) || exit 1; \
	else \
		$(ANDROID_TOOLS)/zipalign -f -P 16 4 "$$src" $(ANDROID_BUILD_DIR)/aligned.apk && \
		$(ANDROID_TOOLS)/apksigner sign --ks $(ANDROID_KEYSTORE) --ks-key-alias $(ANDROID_KEY_ALIAS) \
			--ks-pass file:$(ANDROID_KEYSTORE_PASS_FILE) --v4-signing-enabled false \
			--out $(ANDROID_ARTIFACT) $(ANDROID_BUILD_DIR)/aligned.apk || exit 1; \
	fi; \
	echo "android: $(ANDROID_ARTIFACT)  ($$(du -h $(ANDROID_ARTIFACT) | cut -f1))"
	@abis=$$(unzip -Z1 $(ANDROID_ARTIFACT) 'lib/*' | cut -d/ -f2 | sort -u | tr '\n' ' ' | sed 's/ *$$//'); \
	if [ "$$abis" != "$(ANDROID_ABI)" ]; then \
		echo "android: named $(ANDROID_ABI), carries $$abis" >&2; exit 1; \
	fi; \
	echo "android: carries $$abis, which is what the name says"
	$(call android_verify_signature,$(ANDROID_ARTIFACT))

# The app that updates itself, and what the server offers it, in
# ANDROID_UPDATE_OUT, signed by the publishing key. For a release and not each
# build: start one on an emulator first, as nobody looks between here and the
# phone, then: ~/.claude/tool/android-publish netcfgd build-android-update update/publish.pub
android-update:
	$(MAKE) --no-print-directory android ANDROID_UPDATE_URL=$(ANDROID_UPDATE_ADDRESS)
	$(ANDROID_CARRY_KEY) netcfgd build-android-$(ANDROID_ABI)-update/$(ANDROID_PROGRAM)-$(VERSION)-$(ANDROID_ABI).apk
	$(MAKE) --no-print-directory android-update-sign

android-update-sign:
	python3 tool/update_out.py build-android-$(ANDROID_ABI)-update/$(ANDROID_PROGRAM)-$(VERSION)-$(ANDROID_ABI).apk \
	        $(ANDROID_TOOLS)/aapt2 $(ANDROID_UPDATE_OUT) $(ANDROID_PUBLISH_KEY) $(ANDROID_PUBLISH_PUBLIC)

# Each once, and neither replaces a key that is there. The release key signs
# the app for as long as it lives; its password is made up, and kept beside it.
android-release-key:
	@test ! -e "$(ANDROID_KEYS)/netcfgd-release.jks" || { echo "android: netcfgd's release key is there already, and is not replaced" >&2; exit 1; }
	@umask 077; key="$(ANDROID_KEYS)/netcfgd-release"; mkdir -p "$(ANDROID_KEYS)" && openssl rand -hex 16 > "$$key.pass" && \
	keytool -genkeypair -storetype PKCS12 -keystore "$$key.jks" -alias $(ANDROID_KEY_ALIAS) -keyalg RSA -keysize 4096 \
	        -validity 10000 -dname "CN=netcfgd, O=vibes.se" -storepass:file "$$key.pass" && echo "android: $$key.jks; losing it ends updates"

# Without a passphrase, so that a release needs nobody at a terminal. It guards
# against the server and the network, and neither has it.
android-publish-key:
	@test ! -e "$(ANDROID_PUBLISH_KEY)" || { echo "android: $(ANDROID_PUBLISH_KEY) is there already, and is not replaced" >&2; exit 1; }
	@umask 077; mkdir -p $(dir $(ANDROID_PUBLISH_KEY)) && \
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $(ANDROID_PUBLISH_KEY)
	@openssl pkey -in $(ANDROID_PUBLISH_KEY) -pubout -out $(ANDROID_PUBLISH_PUBLIC)
	@chmod 644 $(ANDROID_PUBLISH_PUBLIC); echo "android: gui/$(ANDROID_PUBLISH_PUBLIC) goes into the tree: commit it"
