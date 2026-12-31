#!/usr/bin/env python3
"""Shell completion for `ncfg`, made from its own help.

    tool/completion.py            hold what is committed to the help (a gate)
    tool/completion.py --write    write packaging/completion/ again

**The help is the table.** `c/src/cli/options.c` prints one text, and
`cli_test` holds every verb in it to the dispatcher, so a completion made from
that text cannot offer a word `ncfg` does not know. This gate holds the other
direction, which nothing did: a verb the dispatcher takes, or an option the
parser takes, that the help does not have is named here -- `wifi radios`,
`--interface` and `--in` were three.

The scripts are committed rather than made by the build, so that neither
`make` nor a package needs python for them.

**Nothing they run asks netcfgd anything.** A prompt that waits on a daemon is
worse than one with no completion, so the words that are this machine's --
interfaces, networks, profiles -- are read from /sys and from the configuration
files. The estate's hosts are the exception: only a node knows them, so they
are asked of this user's own where one is running, for a second at most, and
none is started for it.
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OPTIONS = os.path.join(ROOT, "c/src/cli/options.c")
DISPATCH = os.path.join(ROOT, "c/src/cli/run.c")
OUT = os.path.join(ROOT, "packaging/completion")

# Taken by the parser and not in the help, each with why.
UNSAID_OPTIONS = {
	"--observe": "what `--view` was called before 0327",
	"--wifi": "what `--laptop` was called before 0327",
	"--root": "the tier's own name for `--admin`",
	"--priority": "refused, by a sentence naming `--metric`",
	"--sys-class-net": "a test's fixture, not a person's",
}

# What a name in capitals stands for, after which words. The first that fits,
# a verb of "" fitting any; one named nowhere completes to nothing.
KINDS = (
	("wifi", "IFACE", "radio"),
	("", "IFACE", "interface"),
	("", "DEV", "interface"),
	("", "HOST", "host"),
	("", "FILE", "file"),
	("", "DIR", "file"),
	("", "PATH", "file"),
	("", "METHOD", "eap"),
	("", "P", "principal"),
	("list", "TEXT", "file"),
	("list", "BINARY", "file"),
	("wifi", "ID", "network"),
	("wifi code", "NAME", "network"),
	("control user", "TIER", "tier"),
	("config", "NAME", "drop_in"),
	("profile", "NAME", "profile"),
	("secret", "NAME", "secret"),
	("tunnel remove", "NAME", "interface"),
	("explain interface", "NAME", "interface"),
	("switch", "NAME", "managed_switch"),
	("unifi", "NAME", "unifi"),
)

# The shell each kind is. One word a line; `file` is the shell's own.
SOURCES = {
	"interface": "_ncfg_interfaces",
	"radio": "_ncfg_radios",
	"tier": "printf '%s\\n' none view laptop admin default",
	"network": "_ncfg_blocks network",
	"managed_switch": "_ncfg_blocks managed_switch",
	"unifi": "_ncfg_blocks unifi",
	"drop_in": "ls \"$_ncfg_dir/conf.d\" 2>/dev/null | sed -n 's/\\.conf$//p'",
	"profile": "ls \"$_ncfg_dir/profile\" /usr/share/netcfgd/profile 2>/dev/null | "
	           "grep -v -e ':$' -e '^$' | sort -u",
	"secret": "_ncfg_files | grep -o '@secret:[A-Za-z0-9._-]*' | sed 's/^@secret://' | sort -u",
	"host": "_ncfg_hosts",
	"principal": "printf '%s\\n' root any",
	"file": "echo '<file>'",
}


# A line under "SUBCOMMAND is one of": the word, and the names it takes.
LISTED = re.compile(r" {29}([a-z][a-z-]*)(?= |$)"
                    r"(?: +((?:\[\S+\]|[A-Z][A-Z-]*)(?: (?:\[\S+\]|[A-Z][A-Z-]*))*)(?=  |$))?")


def usage(source):
	"""The text `ncfg --help` prints, out of the C that holds it."""
	body = source.split("static const char usage_text[] =", 1)[1].split(";\n\nconst char", 1)[0]
	parts = re.findall(r'"((?:[^"\\]|\\.)*)"', body)
	return "".join(parts).encode().decode("unicode_escape")


def alternatives(token):
	"""The literal words a token of a synopsis offers, and its capital name."""
	token = token.strip("[]")
	words, name = [], None
	for part in token.split("|"):
		if re.fullmatch(r"[a-z][a-z-]*", part):
			words.append(part)
		elif re.fullmatch(r"[A-Z][A-Z-]*(\.\.\.)?", part):
			name = part.rstrip(".")
	return words, name


def tokens(synopsis):
	return re.sub(r'"[^"]*"', "", synopsis).split()


def kind_of(before, name):
	for verb, capital, kind in KINDS:
		if capital == name and (" ".join(before) + " ").startswith(verb + " " if verb else ""):
			return kind
	return None


class Table:
	def __init__(self, text):
		self.words = {}      # (words before, "*" for any) -> what may follow
		self.kinds = {}      # the same -> what sort of name may
		self.options = {}    # option -> the capital name of its value, or None
		self.only = {}       # section of options -> those in it
		head, tail = text.split("\noptions:\n", 1)
		self.verbs(head)
		self.sections("options:\n" + tail)

	def take(self, synopsis):
		"""One command's line: every word that may stand at each place."""
		paths = [()]
		for token in tokens(synopsis):
			if token.startswith("--") or "=" in token or token in ("[options]", "[OPTIONS]"):
				continue
			words, name = alternatives(token)
			after = []
			for path in paths:
				self.words.setdefault(path, set()).update(words)
				after += [path + (word,) for word in words]
				if name:
					kind = kind_of(path, name)
					if kind:
						self.kinds.setdefault(path, set()).add(kind)
					after.append(path + ("*",))
			paths = after

	def verbs(self, text):
		verb, listing = None, False
		for line in text.split("\n"):
			found = re.match(r"  ncfg (\S.*)", line)
			if found:
				synopsis = re.split(r"\s{2,}", found.group(1))[0]
				first = tokens(synopsis)[0]
				listing = "SUBCOMMAND" in synopsis or "SUBJECT" in synopsis
				if first.startswith("-"):
					continue
				verb = first
				self.take(verb if listing else synopsis)
			elif listing:
				found = LISTED.match(line)
				if found:
					self.take(" ".join((verb, found.group(1), found.group(2) or "")))

	def sections(self, text):
		where = None
		for line in text.split("\n"):
			if line.startswith("options"):
				where = "wifi add" if "wifi add" in line else ""
				continue
			if line.startswith("exit codes"):
				return
			found = re.match(r"  (-[^\s,]+)(?:, (--\S+))?(?: ([A-Z]+))?(?: |$)", line)
			if found and where is not None:
				for name in found.groups()[:2]:
					if name:
						self.options[name] = found.group(3)
						self.only.setdefault(where, []).append(name)


def quoted(words):
	return " ".join(words)


def core(table, methods):
	"""The part both shells read: what may follow the words before the cursor."""
	out = []
	add = out.append
	tier = ["--view", "--laptop", "--admin"]
	takes = [name for name, value in table.options.items() if value] + tier
	add("_ncfg_files() {")
	add("\tfind \"$_ncfg_dir\" -maxdepth 4 -name '*.conf' -exec cat {} + 2>/dev/null")
	add("}")
	add("_ncfg_blocks() {")
	add("\t_ncfg_files | sed -n -e \"s/^[[:space:]]*$1[[:space:]]*\\\"\\([^\\\"]*\\)\\\".*/\\1/p\" \\")
	add("\t\t-e \"s/^[[:space:]]*$1[[:space:]][[:space:]]*\\([^\\\"{[:space:]]*\\)[[:space:]]*{.*/\\1/p\" |"
	    " sort -u")
	add("}")
	add("# With the devices configured and not made, as a VPN that is down is not.")
	add("_ncfg_interfaces() {")
	add("\t{ ls /sys/class/net; _ncfg_blocks device; } 2>/dev/null | grep -v '^bonding_masters$' |"
	    " sort -u")
	add("}")
	add("_ncfg_radios() {")
	add("\tlocal one=")
	add("\tls /sys/class/net 2>/dev/null | while IFS= read -r one; do")
	add("\t\t[ -e \"/sys/class/net/$one/phy80211\" ] && printf '%s\\n' \"$one\"")
	add("\tdone")
	add("}")
	add("# Of this user's own node, and only where it is running: the kernel lists the")
	add("# socket while something holds it.")
	add("_ncfg_hosts() {")
	add("\tlocal at=\"/tmp/fuzznet-$(id -u)/fuzznetd.sock\"")
	add("\t[ -n \"$XDG_RUNTIME_DIR\" ] && at=\"$XDG_RUNTIME_DIR/fuzznet/fuzznetd.sock\"")
	add("\tgrep -qF \" $at\" /proc/net/unix 2>/dev/null || return 0")
	add("\ttimeout 1 ncfg hosts </dev/null 2>/dev/null")
	add("}")
	add("_ncfg_words() {")
	add("\tlocal _ncfg_dir=\"${NCFG_CONFIG_DIR:-/etc/netcfgd}\" said= count=0 value= word=")
	add("\tfor word in \"$@\"; do")
	add("\t\tif [ -n \"$value\" ]; then")
	add("\t\t\t[ \"$value\" = --config-dir ] && _ncfg_dir=$word")
	add("\t\t\tvalue=")
	add("\t\t\tcontinue")
	add("\t\tfi")
	add("\t\tcase \"$word\" in")
	add("\t\t%s) value=$word ;;" % "|".join(sorted(takes)))
	add("\t\t-?*) ;;")
	add("\t\t*) said=\"$said$word \"; count=$((count + 1)) ;;")
	add("\t\tesac")
	add("\tdone")
	add("\tcase \"$value\" in")
	add("\t'') ;;")
	by = {}
	for name in takes:
		capital = "P" if name in tier else table.options[name]
		kind = kind_of(["", ""], capital)
		if kind:
			by.setdefault(kind, []).append(name)
	for kind in sorted(by):
		command = "printf '%%s\\n' %s" % quoted(methods) if kind == "eap" else SOURCES[kind]
		add("\t%s) %s; return ;;" % ("|".join(sorted(by[kind])), command))
	add("\t*) return ;;")
	add("\tesac")
	add("\tcase \"$count:$said\" in")
	every = set(table.words) | set(table.kinds)
	for path in sorted(every, key=lambda p: (len(p), p.count("*"), p)):
		words = sorted(table.words.get(path, ()))
		# A name wins over the wildcard's arm, so it has the wildcard's words too.
		for other in every:
			if other != path and len(other) == len(path) and "*" in other and "*" not in path and \
			   all(theirs in ("*", ours) for ours, theirs in zip(path, other)):
				words = sorted(set(words) | table.words.get(other, set()))
		pattern = "".join("*\" \"" if part == "*" else part + " " for part in path)
		does = []
		if not path:
			words = sorted(set(words) | {"help", "version"})
		if words:
			does.append("printf '%%s\\n' %s" % quoted(words))
		does += [SOURCES[kind] for kind in sorted(table.kinds.get(path, ()))]
		if does:
			body = "; ".join(does)
			add("\t%d:\"%s\") %s ;;" % (len(path), pattern.replace("*\" \"", "\"*\" "), body))
	add("\tesac")
	add("}")
	add("_ncfg_options() {")
	add("\tprintf '%%s\\n' %s" % quoted(sorted(table.only[""])))
	add("\tcase \" $* \" in")
	add("\t*' wifi add '*) printf '%%s\\n' %s ;;" % quoted(sorted(table.only["wifi add"])))
	add("\t*' control set '*) printf '%%s\\n' %s ;;" % quoted(tier))
	add("\tesac")
	add("}")
	return "\n".join(out) + "\n"


HEAD = """# Made by tool/completion.py from `ncfg --help`: change that text, then run
# `tool/completion.py --write`. Nothing here asks netcfgd anything, so a prompt
# never waits on it; see the tool for where each word comes from.
"""

BASH = """
_ncfg() {
	local current="${COMP_WORDS[COMP_CWORD]}" line quote= word
	COMPREPLY=()
	case "$current" in
	-*) line=$(_ncfg_options "${COMP_WORDS[@]:1:COMP_CWORD-1}") ;;
	*) line=$(_ncfg_words "${COMP_WORDS[@]:1:COMP_CWORD-1}") ;;
	esac
	# A name may have a space in it, and may be typed in quotes.
	case "$current" in
	[\\"\\']*) quote=1; current=${current#?} ;;
	esac
	while IFS= read -r word; do
		if [ "$word" = '<file>' ]; then
			compopt -o filenames 2>/dev/null
			while IFS= read -r word; do
				COMPREPLY+=("$word")
			done < <(compgen -f -- "$current")
			return
		fi
		if [ -n "$word" ] && [ "${word:0:${#current}}" = "$current" ]; then
			[ -n "$quote" ] || printf -v word %q "$word"
			COMPREPLY+=("$word")
		fi
	done <<< "$line"
}
complete -F _ncfg ncfg
"""

ZSH = """
_ncfg() {
	local -a offered
	local -a before
	before=("${(@)words[2,CURRENT-1]}")
	if [[ $PREFIX == -* ]]; then
		offered=("${(@f)$(_ncfg_options "${(@)before}")}")
	else
		offered=("${(@f)$(_ncfg_words "${(@)before}")}")
	fi
	if [[ ${offered[1]} == '<file>' ]]; then
		_files
		return
	fi
	offered=(${offered:#})
	(( ${#offered} )) && compadd -- "${(@)offered}"
}
_ncfg "$@"
"""


def main():
	with open(OPTIONS, encoding="utf-8") as handle:
		source = handle.read()
	with open(DISPATCH, encoding="utf-8") as handle:
		dispatch = handle.read()
	text = usage(source)
	table = Table(text)
	wrong = []

	taken = set(re.findall(r'strcmp\(argument, "(--?[a-z0-9-]+)"\) == 0', source))
	said = set(table.options) | set(re.findall(r"--(?:view|laptop|admin)\b", text))
	if len(taken) < 20 or len(table.words[()]) < 30:
		wrong.append("options.c or the help was not read as it is written: %d options, %d verbs"
		             % (len(taken), len(table.words[()])))
	for name in sorted(taken - said - set(UNSAID_OPTIONS)):
		wrong.append("`%s` is taken by the parser and is not in the help" % name)
	for name in sorted(set(UNSAID_OPTIONS) - taken):
		wrong.append("`%s` is excused here and the parser does not take it" % name)
	for name in sorted(set(table.options) - taken - {"-h", "--help"}):
		wrong.append("`%s` is in the help and the parser does not take it" % name)
	body = dispatch.split("static int dispatch(const char *command", 1)[1].split("\n}\n", 1)[0]
	verbs = set(re.findall(r'strcmp\(command, "([a-z-]+)"\) [!=]= 0', body))
	for name in sorted(verbs ^ table.words[()]):
		wrong.append("`ncfg %s` is %s" % (name, "dispatched and is not in the help" if name in verbs
		                                  else "in the help and is not dispatched"))
	methods = re.search(r"methods\[\] = \{([^}]*)\}", source)
	shared = core(table, re.findall(r'"([a-z]+)"', methods.group(1)))
	made = {
		"ncfg": "# bash completion for ncfg.\n" + HEAD + shared + BASH,
		"_ncfg": "#compdef ncfg\n" + HEAD + shared + ZSH,
	}
	for name, wanted in made.items():
		path = os.path.join(OUT, name)
		if "--write" in sys.argv[1:]:
			with open(path, "w", encoding="utf-8") as handle:
				handle.write(wanted)
			continue
		try:
			with open(path, encoding="utf-8") as handle:
				there = handle.read()
		except OSError:
			there = None
		if there != wanted:
			wrong.append("packaging/completion/%s is not what the help makes: run "
			             "tool/completion.py --write" % name)
	for line in wrong:
		print("completion: " + line)
	if wrong:
		return 1
	print("completion: ok -- %d verbs, %d options" % (len(verbs), len(table.options)))
	return 0


if __name__ == "__main__":
	sys.exit(main())
