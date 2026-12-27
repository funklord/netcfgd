/*
 * threads_at -- another host read from several threads at once, as the window
 * reads its panes on a pool (project.md 10.1142, fuzznet sec 2090).
 *
 *     threads_at SOCKET HOST THREADS CALLS
 *
 * THREADS threads, each making CALLS reads of HOST through the node at SOCKET,
 * all at once and with no lock: by turns `ncfg_fuzznet_status_at`, the status
 * read wide in one binary call (10.1137), and `ncfg_fuzznet_ask_at` with a
 * `hello`, whose answer is of another shape. Every status must be the whole
 * JSON object its pages' digest vouches for, with the daemon's `links` in it,
 * and every hello a hello: an answer read into room another thread was
 * writing comes back cut, crossed or the other kind. Prints a line a fault
 * and one at the end; exits 0 only where none failed and none crossed.
 *
 * Not a `_test`: with no host to ask it has nothing to say. node_wide.sh runs
 * it, and `make tsan-threads` builds it under ThreadSanitizer.
 */
#include "ncfg_fuzznet.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define THREADS_MAX 16

typedef struct {
	const char   *socket;
	const char   *host;
	int           index;
	int           calls;
	int           failed;
	int           crossed;
	unsigned long status_bytes;
} worker_t;

/* A status as the daemon writes it: one JSON object with its links. */
static int is_status(const char *text, size_t length)
{
	return length > 2u && text[0] == '{' && text[length - 1u] == '}' &&
	    strstr(text, "\"links\"") != NULL && strstr(text, "\"hello\"") == NULL;
}

/* A hello answer: the daemon's protocol greeting, no status in it. */
static int is_hello(const char *text)
{
	return strstr(text, "\"hello\"") != NULL && strstr(text, "\"links\"") == NULL;
}

static void *work(void *argument)
{
	worker_t *worker = argument;
	int       call;

	for (call = 0; call < worker->calls; call++) {
		char   err[512] = "";
		char  *out = NULL;
		size_t length = 0;
		int    status = (worker->index + call) % 2 == 0;
		int    read_it;

		read_it = status
		    ? ncfg_fuzznet_status_at(worker->socket, worker->host, &out, &length, err,
		          sizeof(err))
		    : ncfg_fuzznet_ask_at(worker->socket, worker->host, "{\"request\":\"hello\"}", &out,
		          &length, err, sizeof(err));
		if (!read_it) {
			worker->failed++;
			fprintf(stderr, "threads_at: thread %d, call %d (%s) failed: %s\n", worker->index,
			    call, status ? "status" : "hello", err);
		} else if (status ? !is_status(out, length) : !is_hello(out)) {
			worker->crossed++;
			fprintf(stderr, "threads_at: thread %d, call %d asked %s and was answered "
			    "%zu bytes of something else: %.80s\n", worker->index, call,
			    status ? "status" : "hello", length, out);
		} else if (status) {
			worker->status_bytes = (unsigned long)length;
		}
		free(out);
	}
	return NULL;
}

int main(int argc, char **argv)
{
	pthread_t threads[THREADS_MAX];
	worker_t  workers[THREADS_MAX];
	int       count;
	int       calls;
	int       at;
	int       failed = 0;
	int       crossed = 0;
	int       started = 0;

	if (argc != 5 || (count = atoi(argv[3])) < 1 || count > THREADS_MAX ||
	    (calls = atoi(argv[4])) < 1 || calls > 10000) {
		fprintf(stderr, "usage: threads_at SOCKET HOST THREADS(1-%d) CALLS(1-10000)\n",
		    THREADS_MAX);
		return 2;
	}
	for (at = 0; at < count; at++) {
		memset(&workers[at], 0, sizeof(workers[at]));
		workers[at].socket = argv[1];
		workers[at].host = argv[2];
		workers[at].index = at;
		workers[at].calls = calls;
		if (pthread_create(&threads[at], NULL, work, &workers[at]) != 0) {
			fprintf(stderr, "threads_at: thread %d could not be started\n", at);
			break;
		}
		started++;
	}
	for (at = 0; at < started; at++) {
		(void)pthread_join(threads[at], NULL);
		failed += workers[at].failed;
		crossed += workers[at].crossed;
	}
	printf("%d threads, %d calls each: %d failed, %d crossed; a status of %lu bytes\n",
	    started, calls, failed, crossed, started ? workers[0].status_bytes : 0ul);
	return started == count && failed == 0 && crossed == 0 ? 0 : 1;
}
