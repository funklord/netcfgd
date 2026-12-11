# 0344: s-expressions as a second syntax for netcfgd.conf, evaluated

Status: open -- the holder's. Evaluated only, as asked; nothing is built.
Date: 2026-12-11

## Context

Asked by the holder through the hull session (2026-12-11): whether
`netcfgd.conf` could also be written as s-expressions, hull's own notation, and
what it would cost, **evaluated only, the holder to be asked before more**. The
points to weigh were named: one tree from both parsers; the syntax chosen by
file name; `conf.d`, `override` and duplicates across the two; what netcfgd's
own writers write; real configurations in both, each broken; and what a second
parser costs.

[0001](0001-native-config-syntax.md) already rejected "both dialects
first-class and native": two grammars kept in step for ever, every example
written twice, and a standing argument about which one a feature lands in
first. That was against netifrc's shell variables, which fail 0001's first
reason outright. S-expressions do not: they are nested, have no shell in them
and can carry spans. So this is a fair question that 0001 does not already
answer, and the costs below are what is left of 0001's argument once its
strongest reason no longer applies.

## The findings

**1. One tree from both parsers: yes, and cheaply.** The parser's output is a
tree of blocks (a head, an optional label, children), assignments (a key and a
value), lists and hook bodies (`c/src/compile/ast.c`, 157 lines). Each maps to
one form:

    interface eth0 {                     (interface eth0
        config = "dhcp"                    (config "dhcp")
        routes = ["10.0.0.0/8"]            (routes ["10.0.0.0/8"]))
    }
    override interface eth0 { ... }      (override interface eth0 ...)

The one ambiguity is `(peer office)` -- a block with a label and no body, or
an assignment of `office`? The language has no bare-word values except `true`
and `false`, so a rule settles it: a two-element form whose second element is
a string, a number, `true`, `false` or a list is an assignment, and anything
else is a block. That is a rule a reader has to learn, where the native
dialect says `=` or `{`.

**2. Syntax by file name: workable, at the edges.** `netcfgd.conf` and
`conf.d/*.conf` are read by exact name today, and the shipped example says so
in its first lines. A second extension (`conf.d/*.sx`) would be read in the
same lexical order as the first, the order deciding precedence whatever the
dialect. The main file needs a second name, or a rule for both existing.

**3. `conf.d`, `override` and duplicates carry over unchanged.** All three are
decided after parsing, on the common tree (`c/src/compile/merge.c`), so a
native drop-in can `override` an s-expression block and the reverse. The
duplicate refusal below comes from the merge, not the parser, and would read
the same.

**4. What netcfgd writes would stay native, in the same directory.** Every
writer writes a file of its own and never edits one the operator wrote:
`ncfg config put` and the window's editors (`host/config_write.c`), `ncfg wifi
add`, `ncfg tunnel up|down` (`conf.d/tunnel-NAME.conf`), the NetworkManager
shim (`conf.d/nm-*.conf`), a saved profile and a drafted first configuration.
So an operator writing s-expressions would find netcfgd's own drop-ins beside
theirs in the other syntax -- unless each writer gained a second renderer, which
is the "every example written twice" of 0001 in the code rather than the docs.

**5. Hooks are the strongest argument against.** A hook body is raw shell, and
the native dialect takes it raw, ended by the first line holding only `}`
(§3). That rule has a hazard the example file documents -- a shell function
whose `}` sits on a line of its own ends the hook early -- and s-expressions
would remove it. They would put a worse one in its place: the body becomes a
string, and every `"` and `\` in the shell is escaped:

    post_up {                                  (post_up "logger -t netcfgd \"eth0 is up with $NCFG_ADDRESSES\"")
        logger -t netcfgd "eth0 is up with $NCFG_ADDRESSES"
    }

Shell quotes constantly, so that is most hooks. The way out is a raw-string
form (a here-string with its own terminator), which is no longer s-expressions
and brings back a terminator rule of the same kind as the one it replaced.

**6. Diagnostics: a missing close is found at the end of the file.** Five
configurations from `doc/netcfgd.conf.example`, broken, through today's
compiler (`ncfg show`, 2026-12-11), beside what an s-expression reader would
be able to say:

| Broken | Native, measured | S-expressions, expected |
|---|---|---|
| wired DHCP, an unterminated string | `2:11: unterminated string` | the same, at the same place |
| a hook whose shell function closes on its own line | `7:7: expected '=' or '{' after 'greet'` -- the hazard of finding 5 | none: the body is a string |
| WireGuard, a list missing its `]` | `8:4: expected ',' or ']' in list, found 'keepalive'` | at end of file: `(keepalive 25)` is a valid list element, so the list swallows the rest of the block |
| wifi, one `}` too many | `8:1: expected a statement, found '}'` | the same, at the stray `)` |
| `interface eth0` in the main file and a drop-in | `already defined ... write 'override interface eth0'` | the same: the merge's, finding 3 |

The third row is the known weakness of the notation: an unclosed form is
syntactically valid for as long as the file goes on, so the reader can only
say "one `(` unclosed" at the end and point at where it opened. Editors that
match parentheses hide it; a serial console at a machine with no network,
which §*Who this is for* names as the first group's case, does not.

**7. What a second parser costs.** The native front end is 2,504 lines
(`lex.c` 720, `parse.c` 1,027, `ast.c` 157, `merge.c` 600, the last shared). A
reader into the same tree would be some 400 to 600 lines, plus what §6
requires of every parser: a fuzz target and corpus, its own tests, spans for
`ncfg explain`, and the compiled examples in `netcfgd.conf.example` -- every
one of them written and compiled twice, or a second example file.

## What is the holder's to decide

Whether netcfgd should read a second notation at all, which reverses 0001's
rejection of two first-class dialects. If the want is **a program writing
netcfgd's configuration** -- hull generating a rig's network, say -- nothing
here is needed: a program can already send a drop-in over the control socket
(`ncfg config put`), which netcfgd compiles before keeping it, so a writer
learns at once when its text is wrong; the typed requests (`ncfg wifi add`,
`ncfg tunnel`) take fields rather than text; and the compiled document comes
back as JSON (`ncfg show`). A generator of native blocks is a template, and
the notation it emits is the program's business, not the reader's. If the want is
**people writing it**, the costs are findings 4 to 7, and finding 5 is the one
no amount of code removes.

The options, for the record:

- **No second syntax** (0001 stands). Costs nothing; hull writes native text or
  uses the socket.
- **S-expressions read only, from files of their own extension**, netcfgd's
  writers staying native. Findings 1 to 3 make it cheap to read; 4, 5 and 6
  are what it costs to use.
- **Both read and written**: the above plus a second renderer for every
  writer.
