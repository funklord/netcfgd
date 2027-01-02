/*
 * main.c -- the one place in the C port that decides an exit status.
 *
 * **A `main` is not a library, and this is the file that says so.** 0263's
 * third convention -- a library never exits, never asserts and never prints --
 * is what every file under `c/src/` is written to, and it only works because
 * something above them all turns a returned sentence into a line and a
 * returned 0 into a status. That something is this function, and it is
 * deliberately the smallest file in the directory: it chooses a program and
 * hands over. Nothing is decided here that a test could not otherwise reach,
 * because a test cannot have two `main`s.
 *
 * `src/main/` is kept out of `libncfg.a` for the same reason. An archive that
 * enforces "a library never exits" would otherwise have a `main` inside it.
 */
#include "loop_internal.h"
#include "main_internal.h"

#include "ncfg/clat.h"
#include "ncfg/log.h"
#include "ncfg/cli.h"
#include "ncfg/iptv.h"
#include "ncfg/ipv6_relay.h"
#include "ncfg/mdns.h"
#include "ncfg/openconnect.h"
#include "ncfg/node.h"
#include "ncfg/station.h"

#include <string.h>


int main(int argc, char **argv)
{
	/*
	 * `argv[0]` may be absent entirely -- `execve` takes an empty vector, and
	 * a caller that wants to see what this does with one is exactly the caller
	 * that must not be guessed at. It arrives as no name, which is the arm
	 * that refuses.
	 */
	const char *called_as = argc > 0 ? argv[0] : "";

	/*
	 * **No transparent huge pages, before anything else touches memory.** A
	 * kernel set to `always` backs any 2 MB-aligned stretch of anonymous
	 * memory with a huge page on its first write, so a large static that is
	 * mostly never touched -- fuzznet's node keeps about 32 MB of it -- is
	 * resident 2 MB at a time. Measured with the serve build (project.md
	 * 10.679): 16,760 kB resident, 6,848 kB once `fzn_daemon_main` refused
	 * them itself, and fuzznet's own measurement says the page faulted before
	 * that call is most of the rest. Here it is first. Ignored where the
	 * kernel has no such setting: the process runs as it would have.
	 *
	 * **Through fuzznet's own call** (its sec 862), which a `prctl` here was
	 * not: refusing stops new huge pages, and one the loader already faulted
	 * in the bss stays resident, so fuzznet runs the program again once when
	 * it finds one. `ncfg` takes it too, being the same program.
	 */
	ncfg_node_refuse_huge_pages(argv);
	/* Before any thread: the client's one log setting (fuzznet sec 2090). */
	ncfg_node_client_log();

	switch (ncfg_main_program_for(called_as)) {
	case NCFG_MAIN_PROGRAM_CLIENT:
		/*
		 * **With a way to reach the machine, which only this program gives
		 * it.** `ncfg apply` is the one verb that changes anything, and
		 * `cli.h` keeps the library half unable to: a test drives the same
		 * command through a recorder, and an embedder that installs nothing
		 * gets a refusal rather than an apply. Which directories this run means
		 * is the command line's answer and arrives with the call, not this
		 * one's: a second parse of `argv` here is a second answer.
		 */
		/*
		 * **`NCFG_LOG` obeyed, and the level left where the log module puts
		 * it.** The client never read `NCFG_LOG` at all -- only the daemon
		 * did -- so `NCFG_LOG=debug ncfg status` turned nothing up, which is
		 * the first thing anybody would try. That half is this line.
		 *
		 * **The other half was a `WARNING` floor, and it is gone.** It was
		 * put here because `ncfg apply` printed every action twice, once as
		 * its own report and once as the apply engine's `INFO` line beside
		 * it -- and a floor silences a duplicate by silencing the whole
		 * level, which is two steps stricter than the Rust, whose default is
		 * `Info`. Everything the backends say at `INFO` went with it: the
		 * dhcp adoption notice is one, and `tests/live/dhcpcd_orphan.sh`
		 * reads it to tell adoption from a blind re-run because the client
		 * count cannot -- a second `dhcpcd -b` against a running one is a
		 * silent no-op, so the count is 1 either way.
		 *
		 * `ncfg_apply_silently` is the duplicate's actual fix: the engine
		 * withholds its own narration for the one caller that renders the
		 * journal, and nobody else's lines are taken. So the floor has no
		 * remaining reason and the levels agree across the two builds.
		 *
		 * Here and not in `ncfg_cli_main_on`, because reading the
		 * environment is a policy of the PROGRAM: a test driving the same
		 * entry point, or an embedder with its own logging, inherits
		 * nothing from it.
		 */
		ncfg_log_accept_from_env();
		/* Before the parser, whose options are not fuzznet's. */
		if (argc > 1 && strcmp(argv[1], "host") == 0) {
			return ncfg_host_user_main(argc, argv, 1);
		}
		return ncfg_cli_main_on(argc, argv, ncfg_main_cli_machine());
	case NCFG_MAIN_PROGRAM_DAEMON:
		return ncfg_main_netcfgd(argc, argv);
	case NCFG_MAIN_PROGRAM_PROBE:
		return ncfg_main_probe(argc, argv);
	case NCFG_MAIN_PROGRAM_STATION:
		return ncfg_station_main(argc, argv);
	case NCFG_MAIN_PROGRAM_MDNS:
		return ncfg_mdns_main(argc, argv);
	case NCFG_MAIN_PROGRAM_IPTV:
		return ncfg_iptv_main(argc, argv);
	case NCFG_MAIN_PROGRAM_IPV6_RELAY:
		return ncfg_ipv6_relay_main(argc, argv);
	case NCFG_MAIN_PROGRAM_CLAT:
		return ncfg_clat_main(argc, argv);
	case NCFG_MAIN_PROGRAM_OPENCONNECT:
		return ncfg_openconnect_main(argc, argv);
	case NCFG_MAIN_PROGRAM_RESCUE:
		ncfg_log_accept_from_env();
		return ncfg_main_rescue(argc, argv);
	case NCFG_MAIN_PROGRAM_NONE:
	default:
		return ncfg_main_miscalled(called_as);
	}
}
