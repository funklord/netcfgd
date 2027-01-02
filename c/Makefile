# =============================================================================
# c/Makefile
#
# PURPOSE
#   The C port of netcfgd, module by module, while the Rust it replaces is
#   still the thing that runs. Nothing here is installed yet: `make -C c` is a
#   build and a test suite, and the packaging keeps shipping the Rust until a
#   module here is the better of the two.
#
# TARGETS
#   make            -- the library, the program, and the program's second name
#   make test       -- link the program and run every check under tests/
#   make DEBUG=1    -- unoptimized and symbol-rich (-Og -g)
#   make SANITIZE=1 -- ASan and UBSan, independent of DEBUG; combine freely
#   make NOLOG=1    -- every log entry compiled out, to measure what logging costs
#   make clean      -- objects and binaries
#
#   DEBUG and SANITIZE are checked for being SET and given no default, which is
#   `client/Makefile`'s convention and the sibling projects': a default would
#   make them permanently on and impossible to turn off.
#
# WHY THE SOURCES ARE A WILDCARD AND THE CLEAN IS NOT
#   `client/Makefile` lists its two files by name, which is right for a library
#   that is finished. This one grows a module at a time, often in more than one
#   working tree at once, and a listed source is a merge conflict per module
#   for no benefit -- the directory *is* the list. `clean` removes what this
#   build produced, by the same wildcard, and nothing else: see the target.
#
#   `src/main/` is the one directory held out of that list, and the reason is
#   0263 rather than convenience: a library never exits, and a `main` inside
#   `libncfg.a` would be a program in the archive that rule is enforced by.
#   It is built into the program instead, and `main_test` links the parts of it
#   that are not the entry point.
#
# WHY ONE PROGRAM CARRIES TWO NAMES
#   `netcfgd` and `ncfg` share the model, the compiler, the planner, the
#   executor and the netlink layer -- nearly everything either of them is.
#   Built as two binaries the Rust measured 775 KB duplicated between them
#   against a 2.89 MB install, and merging them is most of what took the
#   install to 1.75 MB (0024). So the program is `netcfgd` and `ncfg` is a
#   symlink to it, made here rather than only on install: a test or a person
#   running `./ncfg` out of this directory would otherwise be running the
#   daemon under a client's arguments. The Rust makes the same link, in the
#   top-level Makefile's `ncfg-link`, for the same reason.
#
#   Nothing here is installed. 0263 is explicit that the packaging keeps
#   shipping the Rust, so this program exists to be linked, measured and
#   tested -- which is the first thing a port of a multi-call binary cannot do
#   until it has a `main`.
# =============================================================================

CC ?= gcc
AR ?= ar

LIB = libncfg.a

# Every module under src/, and the JSON reader the client already has. That
# file is not copied: two readers of one format is how the GUI and the CLI
# came to disagree about an access point's name, and this port is not starting
# a second copy of anything it can share.
# `src/*/*/*.c` is the backends: one directory per daemon under `src/backend/`,
# because four of them share a shape and a flat `src/backend/` would put
# `render.c` there four times. The wildcard is two deep for the same reason it
# is one deep -- the directory is the list.
# `src/main/` is filtered out for the reason the header gives: what is under it
# decides an exit status, and a library may not.
SRCS = $(filter-out src/main/%,$(wildcard src/*/*.c)) $(wildcard src/*/*/*.c)

# The shared reader, compiled **here** rather than where it lives.
#
# `%.o: %.c` next to the source would put the object at
# `../client/ncfg_json.o` -- which is the exact path `client/Makefile` builds
# and archives, with different flags and outside the `.build-flags` stamp that
# exists to stop precisely this. `make SANITIZE=1` in this directory therefore
# left a sanitized object in `client/`, `client`'s own archive picked it up,
# and the link of `client/tests/client_test` failed with forty lines about
# `__asan_report_store1` -- the failure that stamp's comment describes, arriving
# by the one route it cannot see. A clean here made it worse rather than better:
# `clean` removed `$(OBJS)`, so this directory was reaching across and deleting
# another component's object as well as writing it.
#
# One source, two builds, two objects. The file is still shared; only the
# output is ours.
SHARED_SRCS = ../client/ncfg_json.c ../client/ncfg_radio.c ../client/ncfg_fuzznet.c ../client/ncfg_wgquick.c \
	      ../client/ncfg_snapshot.c ../client/ncfg_wifi_code.c ../client/ncfg_ovpn.c ../client/ncfg_wgadd.c ../client/ncfg_wgkey.c ../client/ncfg_eap_config.c \
	      ../client/ncfg_fuzznet_call.c
SHARED_OBJS = $(notdir $(SHARED_SRCS:.c=.o))

# **And kept OUT of the archive**, which is the other half of sharing it.
#
# `client/libncfg_client.a` necessarily carries the same reader -- its own
# `ncfg_client.o` calls it and an archive has to be self-sufficient for the
# GUI, its tests and the CMake project that link it. So with this object
# archived too, both libraries exported the same fourteen `ncfg_json_*`
# symbols, and anything linking the pair got a duplicate-symbol error rather
# than one copy. `code-style.md` calls that a landmine that only detonates
# when one link pulls both sides, and fmake building the whole tree as one
# target set is that link arriving (doc/journal.md 10.421).
#
# Nothing outside this directory links `libncfg.a`, so the fix is here and is
# cheap: the archive holds what this directory compiled, and the shared object
# goes on the link line beside it. Named explicitly at each site rather than
# reached through `$^`, which would put a header on a compile line -- the rule
# `build-and-commit.md` states.
LIB_OBJS = $(patsubst %.c,%.o,$(SRCS))
OBJS = $(LIB_OBJS) $(SHARED_OBJS)

# The program, its second name, and the entry points that make it one.
PROGRAM       = netcfgd
PROGRAM_LINK  = ncfg netrescue
PROGRAM_SRCS  = $(wildcard src/main/*.c)
PROGRAM_OBJS  = $(patsubst %.c,%.o,$(PROGRAM_SRCS))
# What a test may link: the three programs' bodies without the one symbol it
# cannot have twice. A test has its own `main`.
PROGRAM_PARTS = $(filter-out src/main/main.o,$(PROGRAM_OBJS))

TEST_SRCS = $(wildcard tests/*_test.c)
TESTS = $(patsubst %.c,%,$(TEST_SRCS))

# The client's floor, name for name. The three after -Wall -Wextra are not
# decoration: this code turns bytes into indices and every one of them has
# caught something in code shaped like this.
WARNINGS = -Wall -Wextra -Wshadow -Wconversion -Wsign-conversion -Wvla \
	   -Wpointer-arith -Wwrite-strings -Wstrict-prototypes
# **The standard is not a default, because a packaging environment replaces
# `CFLAGS` whole.** `?=` is skipped when one arrives from the environment --
# abuild exports its own hardening set -- and `-std=c11` went with it, so
# Alpine compiled this with gcc's `gnu17` and `linux/if_tunnel.h` failed for
# want of `IFNAMSIZ`. The optimisation level is a packager's to choose and the
# language this code is written in is not, so one is a default and the other is
# appended.
# **What the environment hands over, before this file adds to it.** A
# package build's CFLAGS and LDFLAGS (dpkg's hardening) arrive from the
# environment, and the `+=` below modifies them in place -- and a variable
# that came from the environment is exported to every sub-make with its
# modified value, so a recursion would add this file's flags to a sibling's
# a second time and its `.build-flags` would differ by caller.
ENV_CFLAGS  := $(if $(filter environment%,$(origin CFLAGS)),$(CFLAGS))
ENV_LDFLAGS := $(if $(filter environment%,$(origin LDFLAGS)),$(LDFLAGS))
CFLAGS  ?= -Os
CFLAGS  += -std=c11 $(WARNINGS) -D_DEFAULT_SOURCE -Iinclude -I../client -MMD -MP
# A 32-bit glibc's `off_t` and `time_t` otherwise stay 32 bits: `readdir` can fail
# on ext4's offsets, and a lease stops making sense in 2038. Nothing on a 64-bit
# machine or on musl, where they are 64 bits already (doc/journal.md 10.741). In
# `FUZZNET_CFLAGS` too, since the two share structures holding them.
LARGE_TYPES = -D_FILE_OFFSET_BITS=64 -D_TIME_BITS=64
CFLAGS  += $(LARGE_TYPES)

# **Each function and datum in a section of its own, and the ones nothing
# reaches dropped at link** (fuzznet sec 860, doc/journal.md 10.702). fuzznet links
# its daemons this way, and asked that a program linking its loop do the same
# to get the same effect: most of what the node module pulls in serves verbs
# netcfgd never calls. Appended rather than defaulted, as `-std=c11` is: it is
# how this tree is linked, not an optimisation a packager chooses.
CFLAGS  += -ffunction-sections -fdata-sections
LDFLAGS += -Wl,--gc-sections

# **No tables for unwinding the stack**, which are for C++'s exceptions and for a
# thread cancelled: gcc writes them for x86-64 and aarch64 unasked, 808 kB of a
# 6.5 MB netcfgd (project.md 10.1171), and nothing here or in fuzznet throws,
# cancels or takes a backtrace. A debugger reads `.debug_frame` instead, which
# `-g` writes, so a package's -dbgsym has it. Not left out of a debug or a
# sanitized build. fuzznet's and Mbed TLS's objects are built with it as well.
NO_UNWIND = $(if $(DEBUG)$(SANITIZE),,-fno-asynchronous-unwind-tables -fno-unwind-tables)
CFLAGS  += $(NO_UNWIND)

# **The assembler's own labels left out of the symbol table**, as GNU ld does
# unasked. mold, which fmake links with outside a package build, keeps them:
# about 16,000 `.L` symbols, 520 KB of an unstripped netcfgd, so that `make
# size` failed by 389,374 bytes for a build whose code was 3 KB larger
# (2026-12-22, 0.95 measured both ways). Nothing reads them; ld's output is
# the same with the flag as without.
LDFLAGS += -Wl,--discard-locals

# HEADER DEPENDENCIES, AND WHAT THEIR ABSENCE COST
#
# **This build had none until 2026-09-29.** No `-MMD`, no `.d` files, nothing
# `-include`d -- so editing a header rebuilt nothing that included it, and a
# `make` after a header change reported a clean build having compiled none of
# the files the change affected.
#
# `build-and-commit.md` names this failure class first and describes the
# symptom exactly: "a struct that gains a field ends up with one layout in the
# library and another in the test binary linked against it. That surfaces as a
# pile of nonsense assertion failures, not as a build error." What it cost
# here was an enum whose members were reordered in a header: the library held
# the old numbering, a freshly compiled test held the new one, and three
# assertions failed in a way that read as a defect in the code under test. The
# walker was correct throughout.
#
# `-MP` adds a phony target per header, so deleting or renaming one is a
# rebuild rather than "No rule to make target". The list below covers every
# object AND every test binary -- a test compiled straight from its `.c` gets
# a `.d` too, and leaving those out is the half of this rule that the
# guideline calls out by name.
DEPS = $(OBJS:.o=.d) $(PROGRAM_OBJS:.o=.d) $(SHARED_OBJS:.o=.d) \
       $(addsuffix .d,$(TESTS)) $(addsuffix .d,$(EXAMPLES))

ifdef DEBUG
CFLAGS := $(filter-out -Os,$(CFLAGS)) -Og -g
endif

# Every log entry compiled out (`ncfg/log.h`), to measure what logging costs.
# The shell tests are told, and skip -- saying so -- a check whose only
# witness is netcfgd's log.
ifdef NOLOG
CFLAGS  += -DNCFG_LOG_COMPILED_OUT
export NCFG_TEST_NOLOG = 1
endif

ifdef SANITIZE
SANITIZE_FLAGS = -fsanitize=address,undefined -fno-omit-frame-pointer
CFLAGS  += $(SANITIZE_FLAGS)
LDFLAGS += -fsanitize=address,undefined
endif

.PHONY: all test examples clean fuzz fuzz-list fuzz-replay FORCE netcfgd-static node-serve-test node-fleet-test

# **The default goal is pinned, and it is not decoration.** A target added
# above `all` becomes what a bare `make` here does -- which is how `syntax`,
# added for the root `clang` gate on 2026-10-23, silently became this
# directory's whole build: `make nm` printed a clean syntax check, exited 0 and
# produced no program, and the live suite reported the shim "not built" an hour
# later. `make default-goal` at the root asks make itself, for all four builds.
.DEFAULT_GOAL := all

all: $(LIB) $(PROGRAM) $(PROGRAM_LINK)

# Probes a live test drives, which are programs rather than tests: they take a
# reading off a running machine and print it, and something else decides whether
# the reading is right. Not in `all`, because they are only useful with a daemon
# running and root to read the supplicant's socket -- and not in `test`, because
# nothing here can assert against a machine this suite does not own.
#
# `tests/live/association.sh` looks for `$(EXAMPLES)` by that exact path, the
# Rust example of the same name being what it looks for in the other build.
EXAMPLES = examples/live_association examples/live_firewall examples/live_supplicant

examples: $(EXAMPLES)

examples/%: examples/%.c $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@

# **Made afresh, never updated in place.** `ar rcs` adds and replaces members
# and never removes one, so an object whose source was deleted stays in the
# archive for good: when `fuzznet_line.c` and `status_page.c` moved to
# `client/ncfg_fuzznet.c` (10.690), the archive went on defining their symbols
# beside the shared object on the same link line. A fresh clone never sees
# it, which is how it outlives everybody who would notice.
$(LIB): $(LIB_OBJS)
	rm -f $@
	$(AR) rcs $@ $(LIB_OBJS)

# FUZZNET, LINKED IN (0308)
#
# netcfgd is a fuzznet node, so fuzznet's objects are part of what this links:
# the submodule at its pinned commit, built into a directory of this build's
# own and archived. **An archive, so the linker takes what is referenced** and
# the program grows by the node it actually uses rather than by all of
# fuzznet; a test that never opens a node pulls in nothing of it.
#
# Fetched here when absent, and the build FAILS when it cannot be: the reasons
# are `bridge/Makefile`'s, which fetches the same submodule for the same
# argument -- an empty directory a guard reads as "not available" is a build
# that succeeds having built less than it was asked for. `--recursive`
# because fuzznet's crypto is Monocypher, its own submodule, and fuzznet's
# build skips the bindings with a notice rather than failing without it.
#
# **Its own build directory**, not `../fuzznet/build`, which the bridge builds
# into: two builds of one tree into one directory, from a top-level `make -j`,
# is two writers of the same objects.
FUZZNET       = ../fuzznet
FUZZNET_BUILD = fuzznet-build
# **One copy of each dependency, at this tree's root** (harmonization.md, "The
# leaf decides"; project.md 10.923): fuzznet keeps its own submodules for its
# own clone, and takes each directory from its consumer (its sec 1427). So it
# compiles the root's monocypher and flog here, never its nested copies, which
# this tree does not fetch. THORVG_DIR names a directory this tree does not
# have: netcfgd draws no stickers, and an empty one turns ThorVG off rather
# than reaching into fuzznet's.
VENDOR_ROOT   = $(abspath ..)
FUZZNET_VENDOR = MONOCYPHER_DIR=$(VENDOR_ROOT)/monocypher FLOG_DIR=$(VENDOR_ROOT)/flog \
		QUIRC_DIR=$(VENDOR_ROOT)/quirc QTTY_DIR=$(VENDOR_ROOT)/qtty \
		THORVG_DIR=$(VENDOR_ROOT)/thorvg
FUZZNET_LIB   = fuzznet.a
# fuzznet's feature flags, as `bridge/Makefile` names them: a header compiled
# under different flags from the object it calls is the quietest kind of
# wrong.
FUZZNET_DEFS  = -DFZN_PERSIST_FILE_ON -DFZN_CLI_ON -DFZN_RECORD_STORE_FILE_ON \
		-DFZN_CLAIM_FILE_ON -DFZN_SPOOL_FILE_ON
# **The consumer services off: `FZN_STICKERS`, `FZN_CATALOG`, `FZN_NOTES`, `FZN_SEARCH`,
# `FZN_GROUPS` all 0** (fuzznet secs 856, 860; doc/journal.md 10.702), as
# FUZZNET_SERVICES in fuzznet-bounds.mk, which the phone's build reads too. netcfgd uses
# none of them, and 0311 took the reduction when it came. Each removes that
# service's verbs and the node's own use of its data, while the estate's data
# stays carried and relayed, so a fuzzypickles host in the same estate loses
# nothing through this node. The flags reach fuzznet's `.c` files only and no
# header, so `src/node/` compiled with this tree's flags still agrees with it.
#
# **`FZN_LOG_PACK=0`: no zstd** (doc/journal.md 10.684). fuzznet packs its closed
# log segments with libzstd wherever its probe finds it, and with the node loop
# always linked (0311) that made netcfgd link `libzstd.so.1` -- a mandatory
# library constraint 3 does not allow, found by `make linkage`. Packing logs is
# fuzznet's convenience, not something the network daemon needs, so it is left
# out here; netcfgd's own node module was already compiled without it.
#
# **Without `-g`, unless this build is a debug one.** fuzznet's own default is
# `-Os -g`, and its debug sections rode into the daemon: the first link of the
# node grew the installed program by 366 KB, of which about 21 KB was code
# (doc/journal.md 10.669). Given through the environment because fuzznet sets
# `CFLAGS ?=` and then appends its warnings and `-std=c11`, which a
# command-line `CFLAGS` would discard.
#
# And the tables bounded, in the fragment the phone's build reads too.
include fuzznet-bounds.mk
FUZZNET_CFLAGS = $(if $(DEBUG),-Og -g,-Os) -ffunction-sections -fdata-sections $(NO_UNWIND) \
		$(FUZZNET_BOUNDS) $(LARGE_TYPES) $(filter-out -O%,$(ENV_CFLAGS))
# The system libraries the objects decided they need, asked of the archive
# with `nm` for the reason `bridge/Makefile` gives (fuzznet probes for zstd,
# so naming it here would be a claim about another tree's configuration) --
# and **as-needed**, because the archive holds objects the link may not take,
# and a NEEDED entry for a library nothing calls is what `make linkage` reads.
FUZZNET_SYSLIBS = $(shell nm $(FUZZNET_LIB) 2>/dev/null | grep -q ' U ZSTD_' && \
		  echo -Wl,--as-needed -lzstd -Wl,--no-as-needed)

# Only the node module includes fuzznet, so only it is given fuzznet's paths:
# nothing else in this tree may reach a fuzznet header (`ncfg/node.h` names no
# fuzznet type), and the flags stay out of every other object. **And the
# client's binary call of another host**, `ncfg_fuzznet_call.c`, which is
# fuzznet's typed client and nothing else (project.md 10.1137).
NODE_CFLAGS = -I$(FUZZNET) -I$(FUZZNET)/wire/generated $(FUZZNET_DEFS) $(FUZZNET_BOUNDS)
ncfg_fuzznet_call.o: CFLAGS += $(NODE_CFLAGS)
ncfg_fuzznet_call.o: | $(FUZZNET_LIB)
# **fuzznet's node loop is always linked** (decision 0311, doc/journal.md 10.684):
# fuzznet is netcfgd's store and its protocols, not an option. It was a build
# option, `NODE_SERVE=1`, while what it cost was open: the installed program
# grows by about 980 KB, most of it the consumer services `fzn_daemon_main`
# calls -- notes, files, stickers, groups -- which fuzznet may yet make
# optional (its sec 842). The memory it cost was mostly huge pages (10.679).
NODE_SRCS   = $(filter src/node/%,$(SRCS))
src/node/%.o: CFLAGS += $(NODE_CFLAGS)
src/node/node.o src/node/user_host.o src/node/visit.o: | $(FUZZNET_LIB)

# Re-archived only when an object is newer than the archive, so a build with
# nothing to do relinks nothing: make compares the archive's time after this
# runs, and an untouched one leaves the program alone. The objects that define
# `main` are left out, asked of the objects with `nm` rather than guessed from
# their names -- `bridge/Makefile` says what the guess cost.
$(FUZZNET_LIB): FORCE
	@if [ ! -e $(FUZZNET)/Makefile ] || [ ! -e ../monocypher/src/monocypher.c ] || \
	    [ ! -e ../flog/flog.h ]; then \
		if ! command -v git >/dev/null 2>&1; then \
			echo "c: fuzznet is absent and git is not installed to fetch it." >&2; \
			exit 1; \
		fi; \
		if ! git -C .. rev-parse --git-common-dir >/dev/null 2>&1; then \
			echo "c: fuzznet is absent and this is not a git checkout," >&2; \
			echo "c:   so there is no gitlink saying which commit to fetch." >&2; \
			exit 1; \
		fi; \
		echo "c: fetching fuzznet, monocypher and flog at the commits this tree pins"; \
		git -C .. submodule update --init -- fuzznet monocypher flog || { \
			echo "c: could not fetch the fuzznet, monocypher or flog submodule." >&2; \
			exit 1; \
		}; \
	fi
	@# **What these objects were built with, kept beside them** (10.715).
	@# `.build-flags` covers this directory's objects and not fuzznet's, whose
	@# Makefile does not rebuild for a changed compiler. So `make clang`, whose
	@# `syntax` needs this archive, left clang objects in a fresh tree, and
	@# every later gate linked them: `size` was measuring 64 KB nobody ships.
	@# The objects go rather than the directory: `find` here reaches only what
	@# fuzznet's build wrote.
	@#
	@# And the fuzznet commit, so that a pin moving past a renamed file does not
	@# leave the old file's object in the archive beside the new one: an
	@# archive takes the first member defining a symbol, so the stale copy
	@# could be the one linked, silently (project.md 10.894).
	@#
	@# And SANITIZE, which reaches fuzznet's own Makefile through MAKEFLAGS and
	@# turns its sanitizers on there, not through FUZZNET_CFLAGS: a plain build
	@# after `make SANITIZE=1` kept fuzznet's sanitized objects, and every link
	@# of them failed on `__asan_report_load1` (10.1132).
	@#
	@# And the services left out (FUZZNET_SERVICES), or a tree built before one
	@# joined the list keeps its objects.
	@want='$(CC) $(FUZZNET_CFLAGS) $(FUZZNET_SERVICES) SANITIZE=$(SANITIZE)'; \
	want="$$want $$(git -C $(FUZZNET) rev-parse HEAD 2>/dev/null)"; \
	if [ -d $(FUZZNET_BUILD) ] && [ "$$(cat $(FUZZNET_BUILD)/.built-with 2>/dev/null)" != "$$want" ]; then \
		echo "c: fuzznet was built otherwise; building it with $$want"; \
		find $(FUZZNET_BUILD) -name '*.o' -exec rm -f {} +; \
	fi; \
	mkdir -p $(FUZZNET_BUILD); \
	[ "$$(cat $(FUZZNET_BUILD)/.built-with 2>/dev/null)" = "$$want" ] || \
		printf '%s\n' "$$want" > $(FUZZNET_BUILD)/.built-with
	@CFLAGS='$(FUZZNET_CFLAGS)' $(MAKE) --no-print-directory -s -C $(FUZZNET) \
		BUILD_DIR=$(CURDIR)/$(FUZZNET_BUILD) $(FUZZNET_VENDOR) \
		$(FUZZNET_SERVICES) all
	@if [ ! -e $@ ] || [ -n "$$(find $(FUZZNET_BUILD) -name '*.o' -newer $@ | head -1)" ]; then \
		objects=$$(find $(FUZZNET_BUILD) -name '*.o' | sort | while read -r o; do \
			nm "$$o" 2>/dev/null | grep -qE ' [TtWw] main$$' || echo "$$o"; \
		done); \
		[ -n "$$objects" ] || { echo "c: fuzznet built no objects" >&2; exit 1; }; \
		rm -f $@; \
		echo "  AR $@"; \
		$(AR) rcs $@ $$objects; \
	fi

# MBED TLS, THE STATION'S CRYPTOGRAPHY (0348, project.md 10.1090)
#
# The submodule at this tree's root, at the release it pins, and of it only what
# `src/backend/station/mbedtls_config.h` turns on: HMAC-SHA1, PBKDF2 and AES key
# unwrapping for WPA2, and P-256, SHA-256 and HKDF for SAE (10.1099). Compiled with the library's own standard and none of
# this tree's warnings, which are this tree's, into an archive of its own, so a
# program takes what it calls. Only `crypto.c`, `sae_crypto.c`, `eap_tls.c`, `mschapv2.c` and SNMP's `snmp_crypto.c` see its headers. Fetched when
# absent, and the build fails where it cannot be, as fuzznet's does.
MBEDTLS        = ../mbedtls
MBEDTLS_BUILD  = mbedtls-build
MBEDTLS_LIB    = mbedtls.a
MBEDTLS_CONFIG = $(abspath src/backend/station/mbedtls_config.h)
MBEDTLS_PARTS  = aes cipher cipher_wrap constant_time md nist_kw pkcs5 platform_util sha1 \
		 bignum bignum_core ecp ecp_curves hkdf sha256 cmac \
		 ssl_tls ssl_msg ssl_client ssl_tls12_client ssl_ciphersuites ssl_debug_helpers_generated \
		 x509 x509_crt pk pk_wrap pk_ecc pkparse rsa rsa_alt_helpers asn1parse asn1write oid \
		 pem base64 ecdh ecdsa gcm sha512 platform des
# MD4, for MSCHAPv2's password hash (`mschapv2.c`): Mbed TLS 3 dropped it, so the
# file is its 2.28 release's own, vendored beside the station and compiled as the
# library's parts are, into the same archive.
MBEDTLS_VENDOR = src/backend/station/vendor
MBEDTLS_OBJS   = $(patsubst %,$(MBEDTLS_BUILD)/%.o,$(MBEDTLS_PARTS)) $(MBEDTLS_BUILD)/md4.o
MBEDTLS_DEFS   = -DMBEDTLS_CONFIG_FILE='"$(MBEDTLS_CONFIG)"'
MBEDTLS_FLAGS  = -std=c99 $(if $(DEBUG),-Og -g,-Os) -ffunction-sections -fdata-sections $(NO_UNWIND) \
		 $(filter-out -O% -std=%,$(ENV_CFLAGS)) $(SANITIZE_FLAGS)
# The sources that see its headers, the UniFi controller's HTTPS (10.1114)
# among them. One list, which `syntax` reads too, so the second compiler is
# given the same paths as the first.
MBEDTLS_SRCS   = src/backend/station/crypto.c src/backend/station/sae_crypto.c \
		 src/backend/station/eap_tls.c src/backend/station/mschapv2.c \
		 src/backend/snmp/snmp_crypto.c src/backend/unifi/tls.c
$(MBEDTLS_SRCS:.c=.o): CFLAGS += -I$(MBEDTLS)/include $(MBEDTLS_DEFS)
$(MBEDTLS_SRCS:.c=.o): | $(MBEDTLS)/library/nist_kw.c

# **Fetched once, and every source of it named.** As a pattern each absent file
# ran a fetch of its own, which under -j met one another's lock and failed; and a
# file only a pattern makes is an intermediate, which the next make deleted --
# six of mbedtls's own sources, out of its checkout.
MBEDTLS_FIRST  = $(MBEDTLS)/library/nist_kw.c
$(filter-out $(MBEDTLS_FIRST),$(patsubst %,$(MBEDTLS)/library/%.c,$(MBEDTLS_PARTS))): | $(MBEDTLS_FIRST)
	@test -e $@ || { echo "c: $@ is missing from the mbedtls checkout" >&2; exit 1; }

$(MBEDTLS_FIRST):
	@if ! git -C .. rev-parse --git-common-dir >/dev/null 2>&1; then \
		echo "c: mbedtls is absent and this is not a git checkout, so nothing says which" >&2; \
		echo "c:   release to fetch" >&2; \
		exit 1; \
	fi
	@echo "c: fetching mbedtls at the release this tree pins"
	@git -C .. submodule update --init --depth 1 -- mbedtls || { \
		echo "c: could not fetch the mbedtls submodule." >&2; exit 1; }

$(MBEDTLS_BUILD)/%.o: $(MBEDTLS)/library/%.c $(MBEDTLS_CONFIG) .build-flags
	@mkdir -p $(MBEDTLS_BUILD)
	$(CC) $(MBEDTLS_FLAGS) -I$(MBEDTLS)/include -I$(MBEDTLS)/library $(MBEDTLS_DEFS) -c $< -o $@

$(MBEDTLS_BUILD)/md4.o: $(MBEDTLS_VENDOR)/md4.c $(MBEDTLS_VENDOR)/md4.h $(MBEDTLS_CONFIG) .build-flags | \
	$(MBEDTLS)/library/nist_kw.c
	@mkdir -p $(MBEDTLS_BUILD)
	$(CC) $(MBEDTLS_FLAGS) -I$(MBEDTLS)/include -I$(MBEDTLS)/library $(MBEDTLS_DEFS) -c $< -o $@

$(MBEDTLS_LIB): $(MBEDTLS_OBJS)
	rm -f $@
	$(AR) rcs $@ $(MBEDTLS_OBJS)

# The library last on the line, because it is an archive: the objects that need
# it are listed before it or the linker has already walked past what it wanted.
$(PROGRAM): $(PROGRAM_OBJS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB)
	$(CC) $(CFLAGS) $(CPPFLAGS) $(PROGRAM_OBJS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@

# The program linked statically, for a system whose libc is not this one --
# OpenWrt's is musl (`make hull-openwrt`, doc/journal.md 10.672). Not in `all`: it
# is a test artifact until a package wants it. glibc warns that the account
# and address lookups need its NSS modules at run time; without them they
# answer nothing, which every caller here already takes as "none".
netcfgd-static: $(PROGRAM_OBJS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB)
	$(CC) $(CFLAGS) $(CPPFLAGS) $(PROGRAM_OBJS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) -static $(LDFLAGS) \
		$(FUZZNET_SYSLIBS) -o $@ 2>&1 | grep -v 'statically linked applications requires' || true
	@test -x $@

# The second name, made rather than installed -- see the header.
$(PROGRAM_LINK): $(PROGRAM)
	ln -sf $(PROGRAM) $@

# The flags this was last built with, as a file every object depends on.
#
# `client/Makefile` has carried this since the GUI's first build and this
# directory did not, so `make SANITIZE=1 test` followed by a plain `make test`
# relinked yesterday's sanitized objects against no sanitizer runtime and said
# `__asan_report_store1` forty times. Objects do not record what built them,
# and a timestamp cannot tell an optimized `.o` from an instrumented one.
#
# `cmp` rather than a plain write: an unchanged stamp keeps its timestamp and
# nothing rebuilds.
.build-flags: FORCE
	@echo '$(CC) $(CFLAGS) $(CPPFLAGS) $(CPPFLAGS) $(LDFLAGS)' > $@.candidate
	@cmp -s $@.candidate $@ || mv $@.candidate $@
	@rm -f $@.candidate

%.o: %.c .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

# Named, because the pattern rule above would write it into `client/`. A
# static pattern, so each object is compiled from its own source: with a
# second shared source, `$<` of the one rule they shared was the first source
# for both, and `ncfg_fuzznet.o` would have been a second `ncfg_json.o`.
$(SHARED_OBJS): %.o: ../client/%.c .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

# Each test is its own binary, and each is run. A suite that stops at the
# first failure hides how much is broken, so every one runs and the target
# fails at the end if any did.
# The program is a prerequisite, not a separate target somebody remembers.
# `test` used to depend on the binaries under `tests/` alone, so `make check`
# -- which reaches this through the top-level `c-test` -- would have stayed
# green through a program that no longer links. Every object it needs is in
# the library the tests already build, so the only thing this catches is the
# link itself, which is exactly the thing nothing else looks at.
test: $(TESTS) tests/threads_at $(PROGRAM) $(PROGRAM_LINK) fuzz-replay
	@fail=; \
	for one in $(TESTS); do \
		echo "== $$one"; \
		./$$one || fail="$$fail $$one"; \
	done; \
	echo "== tests/node_serve.sh"; \
	sh tests/node_serve.sh || fail="$$fail tests/node_serve.sh"; \
	echo "== tests/node_store_trouble.sh"; \
	sh tests/node_store_trouble.sh || fail="$$fail tests/node_store_trouble.sh"; \
	echo "== tests/node_ram_host.sh"; \
	sh tests/node_ram_host.sh || fail="$$fail tests/node_ram_host.sh"; \
	echo "== tests/node_fleet.sh"; \
	timeout 400 sh tests/node_fleet.sh || fail="$$fail tests/node_fleet.sh"; \
	echo "== tests/host_user.sh"; \
	timeout 120 sh tests/host_user.sh || fail="$$fail tests/host_user.sh"; \
	echo "== tests/node_wide.sh"; \
	timeout 270 sh tests/node_wide.sh || fail="$$fail tests/node_wide.sh"; \
	echo "== tests/node_names.sh"; \
	timeout 310 sh tests/node_names.sh || fail="$$fail tests/node_names.sh"; \
	echo "== tests/hostup.sh"; \
	timeout 140 sh tests/hostup.sh || fail="$$fail tests/hostup.sh"; \
	echo "== tests/node_at_root.sh"; \
	timeout 220 sh tests/node_at_root.sh || fail="$$fail tests/node_at_root.sh"; \
	echo "== tests/ncfg_waits.sh"; \
	timeout 90 sh tests/ncfg_waits.sh || fail="$$fail tests/ncfg_waits.sh"; \
	echo "== tests/node_remote.sh"; \
	timeout 120 sh tests/node_remote.sh || fail="$$fail tests/node_remote.sh"; \
	echo "== tests/node_visit.sh"; \
	timeout 170 sh tests/node_visit.sh || fail="$$fail tests/node_visit.sh"; \
	echo "== tests/node_second_user.sh"; \
	timeout 80 sh tests/node_second_user.sh || fail="$$fail tests/node_second_user.sh"; \
	echo "== tests/login.sh"; \
	timeout 180 sh tests/login.sh || fail="$$fail tests/login.sh"; \
	echo "== tests/login_relay.sh"; \
	timeout 600 sh tests/login_relay.sh || fail="$$fail tests/login_relay.sh"; \
	echo "== tests/node_together.sh"; \
	timeout 900 sh tests/node_together.sh || fail="$$fail tests/node_together.sh"; \
	echo "== tests/node_join.sh"; \
	timeout 200 sh tests/node_join.sh || fail="$$fail tests/node_join.sh"; \
	echo "== tests/socket_policy.sh"; \
	timeout 200 sh tests/socket_policy.sh || fail="$$fail tests/socket_policy.sh"; \
	echo "== tests/wifi_code.sh"; \
	timeout 90 sh tests/wifi_code.sh || fail="$$fail tests/wifi_code.sh"; \
	echo "== tests/tunnel_file.sh"; \
	timeout 210 sh tests/tunnel_file.sh || fail="$$fail tests/tunnel_file.sh"; \
	[ -z "$$fail" ] || { echo "c: failed:$$fail"; exit 1; }
	@echo "c: every check passed"

# netcfgd in fuzznet's loop (doc/journal.md 10.676 to 10.684), against the program
# this build made: `tests/node_serve.sh`, run by `test` as well. Its own target
# too, for running it alone.
node-serve-test: $(PROGRAM) $(PROGRAM_LINK)
	sh tests/node_serve.sh

# An operator of the estate asking a netcfgd node, through a fuzznetd of
# their own (0311, 10.691): two hosts on localhost, B joined to A's estate.
# `timeout` from outside as well as the script's own bounds, since it starts
# two daemons.
node-fleet-test: $(PROGRAM) $(PROGRAM_LINK) $(FUZZNET_LIB)
	timeout 400 sh tests/node_fleet.sh

tests/%_test: tests/%_test.c $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@

# The SNMP engine as a command, for `tests/live/snmp_interop.sh` (10.1116), which
# puts it to net-snmp's agent. Not a `_test`: run with no agent it would have
# nothing to say, so `test` does not run it; the root's `live` builds it.
tests/snmp_probe: tests/snmp_probe.c $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@

# Another host read from several threads at once, with no lock (10.1142,
# fuzznet sec 2090), for tests/node_wide.sh; not a `_test`, for snmp_probe's
# reason. `test` builds it, as that script runs it.
tests/threads_at: tests/threads_at.c $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@

# **The same reads under ThreadSanitizer** (10.1142): fuzznet's typed client
# built with its SANITIZE=thread into a directory of this build's own, and
# threads_at with the client's two files beside it, every one instrumented;
# node_wide.sh then runs that binary in place of tests/threads_at. Neither
# side takes fuzznet-bounds.mk, so the two agree. Not part of `test`: a second
# build of fuzznet's client, for when whose room a call writes is in question.
TSAN_DIR = tsan-build
.PHONY: tsan-threads
tsan-threads: $(PROGRAM) $(PROGRAM_LINK)
	@case "$(TSAN_DIR)" in ""|/*|*..*) \
		echo "tsan-threads: TSAN_DIR must be a directory under this one" >&2; exit 1;; esac
	$(MAKE) -s -C ../fuzznet BUILD_DIR=$(abspath $(TSAN_DIR))/fuzznet SANITIZE=thread \
	    MONOCYPHER_DIR=$(abspath ../monocypher) FLOG_DIR=$(abspath ../flog) \
	    QUIRC_DIR=$(abspath ../quirc) QTTY_DIR=$(abspath ../qtty) client-lib
	$(CC) -std=c11 -D_DEFAULT_SOURCE -Og -g -fsanitize=thread -fno-omit-frame-pointer \
	    -Iinclude -I../client -I../fuzznet -I../fuzznet/wire/generated tests/threads_at.c \
	    ../client/ncfg_fuzznet.c ../client/ncfg_fuzznet_call.c \
	    $(TSAN_DIR)/fuzznet/libfuzznet-client.a -lm -o $(TSAN_DIR)/threads_at
	NCFG_THREADS_AT=$(abspath $(TSAN_DIR))/threads_at timeout 270 sh tests/node_wide.sh

# A managed switch read or set by managed_switch.c alone (10.1117), for
# tests/switch/rig.sh; not a `_test`, for snmp_probe's reason.
tests/switch_probe: tests/switch_probe.c $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@

# RFC 1320's suite is put to the vendored MD4 itself, so this test sees its header.
# Named once, for `syntax-tests` to give the second compiler the same paths.
MBEDTLS_TEST_SRCS  = tests/mschapv2_test.c
MBEDTLS_TEST_FLAGS = -I$(MBEDTLS)/include $(MBEDTLS_DEFS) -Isrc/backend/station
$(MBEDTLS_TEST_SRCS:.c=): CFLAGS += $(MBEDTLS_TEST_FLAGS)

# The two tests that link more than the library, because what they check is not
# in the library: the entry points and the descriptor loop are under
# `src/main/`, which `SRCS` holds out. An explicit rule beats the pattern above
# it whatever the order.
#
# `main_test` is the command line and the multi-call dispatch; `loop_test` is
# the loop over the descriptors a daemon owns, which is that directory's work
# for the reason 0263 gives -- a library never exits and never owns a `poll`
# that decides when a process stops. `world_test` and `answer_test` are the
# other two halves of the same sentence.
tests/node_answer_test: tests/node_answer_test.c $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@
tests/alarms_test: tests/alarms_test.c $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@
tests/holds_test: tests/holds_test.c $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@
tests/ask_test: tests/ask_test.c $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@
tests/main_test: tests/main_test.c $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@

tests/loop_test: tests/loop_test.c $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@

# The same two, for the same reason: the four seams a reconcile pass reaches
# the machine through and the request dispatcher are `src/main/`'s work --
# owning the apply lock, the netlink socket and the connections an event is
# written to is what that directory is for.
tests/world_test: tests/world_test.c $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@

tests/answer_test: tests/answer_test.c $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@

tests/snapshot_test: tests/snapshot_test.c $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(PROGRAM_PARTS) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@

# A parse and a check of every source, writing nothing.
#
# **This exists so that a second compiler can be run over the tree without
# building with it.** `make syntax CC=clang` is the root `clang` gate: clang
# reads what gcc reads, with the same flags, and reports what it alone sees --
# 0183's `-Wsign-conversion` findings in `src/plan/` were gcc-invisible and
# printed only on a `make fuzz`, which is not part of `check`.
#
# Two things it must not do, and both are the reason it is a target here rather
# than a loop in the root Makefile. It must not write objects: a clang `.o` in
# the same path as gcc's is the mixing `.build-flags` exists to prevent, and
# `-fsyntax-only` writes nothing at all. And its flags must not be a second
# copy: they are `$(CFLAGS)`, so a warning added to `WARNINGS` reaches this
# without anybody remembering, which is the whole value of a second compiler.
#
# `-MMD -MP` are filtered out because they write dependency files even under
# `-fsyntax-only`, and a `.d` written by a compiler that did not build the
# object is a prerequisite list for something that does not exist.
#
# **`-Werror`, because a warning does not fail a compiler.** The first version
# of this had `-fsyntax-only` and nothing else, and clang exits 0 having
# printed every finding -- so the gate passed with the warnings it exists to
# catch on screen above it. All four controls failed to fail, which is the only
# reason it was noticed.
SYNTAX_CFLAGS = $(filter-out -MMD -MP,$(CFLAGS))

#
# **Two invocations, because the node module is compiled with fuzznet's paths
# and flags and nothing else is** (`NODE_CFLAGS` above). One command over every
# source could not find fuzznet's headers, which is how the first run of this
# gate after fuzznet was linked failed; giving every source the paths would
# let anything include fuzznet unnoticed. The fuzznet archive is a
# prerequisite only so that a fresh clone has the submodule to read.
#
# **And a third for mbedtls's**, for the same reason: since the station took
# it (10.1099) the gate stopped at its headers, which no other source sees.
syntax: | $(FUZZNET_LIB) $(MBEDTLS)/library/nist_kw.c
	@$(CC) $(SYNTAX_CFLAGS) -Werror -fsyntax-only \
		$(filter-out $(NODE_SRCS) $(MBEDTLS_SRCS),$(SRCS)) $(PROGRAM_SRCS) \
		$(filter-out ../client/ncfg_fuzznet_call.c,$(SHARED_SRCS))
	@$(CC) $(SYNTAX_CFLAGS) $(NODE_CFLAGS) -Werror -fsyntax-only $(NODE_SRCS) \
		../client/ncfg_fuzznet_call.c
	@$(CC) $(SYNTAX_CFLAGS) -I$(MBEDTLS)/include $(MBEDTLS_DEFS) -Werror -fsyntax-only \
		$(MBEDTLS_SRCS)
	@printf 'syntax: %s read %s source(s) with no warning\n' "$(CC)" \
		"$(words $(SRCS) $(PROGRAM_SRCS) $(SHARED_SRCS))"

# The test sources, which are NOT in the gate and are counted here so that the
# gap is a number rather than a silence: clang reports 40 over them
# (2026-10-23) -- 36 signedness conversions, 4 string concatenations -- and
# fixing them is its own piece of work. Run as `make syntax-tests CC=clang`.
#
# It was 41, and the one that went was not stylistic: `scope_test.c` used a
# `ncfg_block_t` that an `&&` could leave unwritten, since `_from_name` leaves
# `*out` untouched when it refuses. gcc reports nothing there. One real defect
# in the first look at a corner nothing was watching is the argument for the
# gate beside it.
syntax-tests: | $(MBEDTLS)/library/nist_kw.c
	@$(CC) $(SYNTAX_CFLAGS) -Itests -Werror -fsyntax-only $(filter-out $(MBEDTLS_TEST_SRCS),$(TEST_SRCS))
	@$(CC) $(SYNTAX_CFLAGS) $(MBEDTLS_TEST_FLAGS) -Itests -Werror -fsyntax-only $(MBEDTLS_TEST_SRCS)
	@printf 'syntax-tests: %s read %s test source(s) with no warning\n' "$(CC)" \
		"$(words $(TEST_SRCS))"

# ---------------------------------------------------------------- fuzzing
#
# WHAT IS HERE AND WHY IT IS TWO THINGS
#   `fuzz/` holds one target per parser, each a plain `ncfg_fuzz_one()`, and
#   two drivers over them (`fuzz/fuzz.h` argues the indirection). This file
#   builds both:
#
#     fuzz/<target>_replay   the ordinary compiler, over the committed corpus.
#                            Deterministic, needs no clang, and runs as part
#                            of `test` -- which is what makes a crash stay
#                            fixed rather than stay findable.
#     fuzz/<target>_fuzz     clang's libFuzzer, coverage-guided, exploring.
#                            `make fuzz` at the top level drives these.
#
#   Design section 12 asked for "continuous fuzzing of every parser as part of
#   CI, not an occasional exercise", had it for the Rust through cargo-fuzz,
#   and lost it when the Rust stopped being what runs. The replay half is the
#   part that answers the second clause.
#
# WHY A SEPARATE OBJECT TREE
#   An instrumented object and an `-Os` one cannot share a name, and the
#   library is where every parser lives -- linking the plain archive would
#   give libFuzzer no coverage to steer by, which is a fuzzer in name only.
#   So the library sources are compiled again, with `-fsanitize=fuzzer-no-link`
#   and the sanitizers, into `$(FUZZ_BUILD_DIR)`. Settable, for the reason
#   `build-and-commit.md` gives about keeping a sanitized build from
#   clobbering a plain one; `BUILD_DIR` is not reused because this is not the
#   same build with a different destination.
FUZZ_TARGETS   = config_parse document_json netlink_wire backend_ipc socket_message \
		 observed_json kernel_bytes values block_list seen_listing status_page \
		 ask_args events_list interface_report mdns_query igmp_report nd_message clat_packet \
		 eapol_key sae_frame \
		 eap_packet peap_inner ft_element snmp_message lldp_id http_response \
		 shared_rule advice_frame unifi_body unifi_private snapshot_tar
FUZZ_REPLAYS   = $(addprefix fuzz/,$(addsuffix _replay,$(FUZZ_TARGETS)))
FUZZ_PROGRAMS  = $(addprefix fuzz/,$(addsuffix _fuzz,$(FUZZ_TARGETS)))
FUZZ_BUILD_DIR ?= fuzz/build
FUZZ_CC        ?= clang
# `-O1 -g`, not `-Os`: a fuzzer's output is a stack trace somebody has to read,
# and the instrumentation is most of the cost anyway.
FUZZ_CFLAGS    ?= -std=c11 -O1 -g
FUZZ_CFLAGS    += $(WARNINGS) -D_DEFAULT_SOURCE -Iinclude -I../client -Ifuzz \
		  -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer
FUZZ_SHARED    = $(patsubst ../client/%.c,$(FUZZ_BUILD_DIR)/client/%.o,$(SHARED_SRCS))
FUZZ_OBJS      = $(patsubst %.c,$(FUZZ_BUILD_DIR)/%.o,$(SRCS)) $(FUZZ_SHARED)
FUZZ_LIB       = $(FUZZ_BUILD_DIR)/libncfg_fuzz.a

# The deterministic half, and the reason `test` depends on it.
#
# An empty corpus is refused rather than skipped. A replay over no files is a
# pass that inspected nothing, which is the failure this tree keeps finding --
# and a corpus directory is exactly the thing somebody deletes while tidying.
fuzz-replay: $(FUZZ_REPLAYS)
	@fail=0; \
	for one in $(FUZZ_TARGETS); do \
		files=$$(find fuzz/corpus/$$one -type f 2>/dev/null | sort); \
		if [ -z "$$files" ]; then \
			echo "fuzz-replay: fuzz/corpus/$$one holds no inputs, so this"; \
			echo "fuzz-replay:   target would report success having read none"; \
			fail=1; \
			continue; \
		fi; \
		./fuzz/$${one}_replay $$files || fail=1; \
	done; \
	[ $$fail -eq 0 ] || { echo "fuzz-replay: some inputs failed"; exit 1; }

# One call, so `$(filter %.c,$^)` rather than `$^`: the archive and the stamp
# are prerequisites that must not reach the compiler, which is the hazard
# `build-and-commit.md` names about a compile-and-link rule.
fuzz/%_replay: fuzz/%.c fuzz/fuzz_replay.c fuzz/fuzz_text.c $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) .build-flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -Ifuzz $(filter %.c,$^) $(SHARED_OBJS) $(LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) $(LDFLAGS) $(FUZZNET_SYSLIBS) -o $@

# The exploring half. Not reached by `all` or `test`: it needs clang, and a
# fuzzer in a gate is a gate whose verdict depends on where its seed took it.
fuzz: $(FUZZ_PROGRAMS)

# The names, for the top-level target's loop. One list, rather than the same
# five words written out in two Makefiles -- which is how the second one comes
# to be missing a target somebody added.
fuzz-list:
	@echo $(FUZZ_TARGETS)

# `-MMD -MP` here and not in `FUZZ_CFLAGS`, which the link line below shares,
# because these objects are what goes stale. **They tracked no headers until
# 2026-10-28**: `globals.regdom` widened `ncfg_document_t`, `lower.o` kept the
# old layout beside a `document.o` that had the new one, and config_parse
# crashed in `realloc` on a `devices` pointer read from the wrong offset -- a
# fault in the build reported by the fuzzer as a fault in the parser.
$(FUZZ_BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -MMD -MP -c $< -o $@

$(FUZZ_BUILD_DIR)/client/%.o: ../client/%.c
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -MMD -MP -c $< -o $@

# The node module includes fuzznet, here as in the plain build (10.669), and
# the programs link fuzznet's archive as the replays do. **Neither was here
# until 2026-11-03**: fuzznet was linked into the plain build on 11-02 and
# `make fuzz` then failed on `node.c` for every target, leaving the
# `*_fuzz` programs in this directory a build older than the code they named
# (10.681). The replays kept passing throughout, because they link the plain
# archive; only the exploring half was broken, which is the half no gate runs.
$(FUZZ_BUILD_DIR)/src/node/%.o: FUZZ_CFLAGS += $(NODE_CFLAGS)
$(FUZZ_BUILD_DIR)/src/node/node.o $(FUZZ_BUILD_DIR)/src/node/user_host.o $(FUZZ_BUILD_DIR)/src/node/visit.o: | $(FUZZNET_LIB)

# The two files that see Mbed TLS (10.1090, 10.1099) see it here too, and the
# programs link its archive, built as the plain build has it. **Neither was here
# from 10.1090 until 2026-12-23**: `make fuzz` failed on `crypto.c` for every
# target and nothing said so, the replays linking the plain archive.
$(FUZZ_BUILD_DIR)/src/backend/station/crypto.o $(FUZZ_BUILD_DIR)/src/backend/station/sae_crypto.o \
	$(FUZZ_BUILD_DIR)/src/backend/station/eap_tls.o $(FUZZ_BUILD_DIR)/src/backend/station/mschapv2.o \
	$(FUZZ_BUILD_DIR)/src/backend/snmp/snmp_crypto.o: \
	FUZZ_CFLAGS += -I$(MBEDTLS)/include $(MBEDTLS_DEFS)
$(FUZZ_BUILD_DIR)/src/backend/station/crypto.o $(FUZZ_BUILD_DIR)/src/backend/station/sae_crypto.o \
	$(FUZZ_BUILD_DIR)/src/backend/station/eap_tls.o $(FUZZ_BUILD_DIR)/src/backend/station/mschapv2.o \
	$(FUZZ_BUILD_DIR)/src/backend/snmp/snmp_crypto.o: | \
	$(MBEDTLS)/library/nist_kw.c
$(FUZZ_BUILD_DIR)/src/backend/unifi/tls.o: FUZZ_CFLAGS += -I$(MBEDTLS)/include $(MBEDTLS_DEFS)
$(FUZZ_BUILD_DIR)/src/backend/unifi/tls.o: | $(MBEDTLS)/library/nist_kw.c

$(FUZZ_LIB): $(FUZZ_OBJS)
	rm -f $@
	$(AR) rcs $@ $(FUZZ_OBJS)

# `ask` and `askpart` are the program's, in `src/main/daemon_ask.c`, which no
# archive holds: their target names that one source as well, and both rules
# compile `$(filter %.c,$^)`, so it reaches the compiler for this target alone
# (10.701).
fuzz/ask_args_replay fuzz/ask_args_fuzz: src/main/daemon_ask.c

fuzz/%_fuzz: fuzz/%.c fuzz/fuzz_libfuzzer.c fuzz/fuzz_text.c $(FUZZ_LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -fsanitize=fuzzer $(filter %.c,$^) $(FUZZ_LIB) $(MBEDTLS_LIB) $(FUZZNET_LIB) \
	    $(FUZZNET_SYSLIBS) -o $@

# What this build made, by the same wildcard that made it -- and nothing by
# pattern that this directory does not own. The program and its second name are
# two literal names rather than a wildcard, because this directory is not one
# whose contents a build produced.
clean:
	rm -f $(OBJS) $(PROGRAM_OBJS) $(LIB) $(PROGRAM) $(PROGRAM_LINK) $(TESTS) $(EXAMPLES) \
	    $(DEPS) $(FUZZ_REPLAYS) $(addsuffix .d,$(FUZZ_REPLAYS)) $(FUZZ_PROGRAMS) \
	    .build-flags $(FUZZNET_LIB) $(MBEDTLS_LIB) $(MBEDTLS_OBJS) netcfgd-static tests/snmp_probe tests/threads_at
	@# Three directories cleared wholesale, and only because this build made
	@# it: every object under it is one of ours, and the guard is the one
	@# `build-and-commit.md` asks for -- non-empty, relative, and not a path
	@# that could resolve to a source tree.
	@case "$(TSAN_DIR)" in ""|/*|*..*) \
		echo "clean: TSAN_DIR is not a directory under this one, refusing"; exit 1;; \
	esac; rm -rf "$(TSAN_DIR)"
	@case "$(FUZZ_BUILD_DIR)" in \
	"") echo "clean: FUZZ_BUILD_DIR is empty, refusing to remove anything"; exit 1 ;; \
	/*) echo "clean: FUZZ_BUILD_DIR is absolute ($(FUZZ_BUILD_DIR)), refusing"; exit 1 ;; \
	*..*) echo "clean: FUZZ_BUILD_DIR escapes the tree, refusing"; exit 1 ;; \
	esac; \
	if [ -d "$(FUZZ_BUILD_DIR)" ]; then \
		echo "clean: removing $(FUZZ_BUILD_DIR)"; \
		rm -rf "$(FUZZ_BUILD_DIR)"; \
	fi
	@case "$(FUZZNET_BUILD)" in \
	"") echo "clean: FUZZNET_BUILD is empty, refusing to remove anything"; exit 1 ;; \
	/*) echo "clean: FUZZNET_BUILD is absolute ($(FUZZNET_BUILD)), refusing"; exit 1 ;; \
	*..*) echo "clean: FUZZNET_BUILD escapes the tree, refusing"; exit 1 ;; \
	esac; \
	if [ -d "$(FUZZNET_BUILD)" ]; then \
		echo "clean: removing $(FUZZNET_BUILD)"; \
		rm -rf "$(FUZZNET_BUILD)"; \
	fi

# Read back what the compiler wrote. A `.d` that is generated and never
# included is the whole mechanism switched off with the flags still on, which
# looks exactly like this build did before it had either.
#
# **Last in the file, and that is load-bearing rather than tidy.** Make's
# default goal is the first target of the first rule it READS, and an included
# `.d` is a rule -- so with this line above `all:` the default goal became
# `src/apply/apply.o`, the first object in the first dependency file. A plain
# `make` then compiled one object, printed one line and exited 0, with the
# daemon unbuilt. It looked exactly like a build with nothing to do, which is
# `build-and-commit.md`'s rule about a target that quietly does nothing,
# arriving through the fix for the rule above it.
-include $(DEPS) $(FUZZ_OBJS:.o=.d)
