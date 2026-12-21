/**
 * Generates the small test traces tests/traces/sort_*.cap used by
 * tests/regressions/capmerge_sort.sh. The generated files are committed;
 * this program is only needed to recreate or change them.
 *
 * Build and run (from the source tree, against an installed libcap_utils):
 *   cc -std=gnu99 -Wall $(pkg-config libcap_utils-0.7 --cflags) \
 *      tests/gen_sort_traces.c $(pkg-config libcap_utils-0.7 --libs) -o gen_sort_traces
 *   ./gen_sort_traces tests/traces
 *
 * Every packet gets a unique id, stored in the len field as 1000+id (seen as
 * LINK(..) in `capshow -1`), increasing in file order. Each packet carries
 * only a 14 byte Ethernet header (ethertype 0x88B5, local experimental), as
 * the library rejects caplen == 0. The mampid identifies the file.
 *
 * Timestamps are given as (seconds, picoseconds).
 *
 *  sort_mp1.cap      One MP, two CIs delivered in bursts: d00 gives t=1..k,
 *                    then d01 gives t slightly earlier (t-0.1 .. k-0.2), and
 *                    so on. Out of order within the file, by up to ~1 s.
 *
 *  sort_mp2.cap      Another MP with a very different time base: bursts that
 *                    jump back by an hour, packets 1 ps apart, and a burst
 *                    crossing a second boundary (x.999999999999 / x+1.0).
 *                    Overlaps in time with sort_mp1.cap.
 *
 *  sort_reverse.cap  A file in strictly descending time order (worst case
 *                    for anything that assumes "almost sorted").
 *
 *  sort_ties.cap     Packets with timestamps identical to packets in the
 *                    other files, plus runs of identical timestamps within
 *                    the file itself (their order must be kept).
 */

#include <caputils/caputils.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PS_PER_SEC 1000000000000ULL
#define MS(x) ((uint64_t)(x) * 1000000000ULL)  /* milliseconds in picoseconds */

static stream_t st;
static unsigned int next_id = 0;
static const char* cur_mp = NULL;

static void open_file(const char* dir, const char* name, const char* mp){
	char path[1024];
	snprintf(path, sizeof(path), "%s/%s", dir, name);

	stream_addr_t addr = STREAM_ADDR_INITIALIZER;
	stream_addr_str(&addr, path, 0);

	int ret;
	if ( (ret=stream_create(&st, &addr, NULL, mp, "capmerge sort test trace")) != 0 ){
		fprintf(stderr, "stream_create(%s): %s\n", path, caputils_error_string(ret));
		exit(1);
	}
	cur_mp = mp;
}

static void close_file(void){
	stream_close(st);
}

#define PAYLOAD_LEN 14

static void pkt(const char* nic, uint32_t sec, uint64_t psec){
	char buf[sizeof(struct cap_header) + PAYLOAD_LEN];
	struct cap_header* h = (struct cap_header*)buf;
	memset(buf, 0, sizeof(buf));
	strncpy(h->nic, nic, sizeof(h->nic) - 1);
	strncpy(h->mampid, cur_mp, sizeof(h->mampid) - 1);
	h->ts.tv_sec = sec;
	h->ts.tv_psec = psec;
	h->len = 1000 + next_id++;
	h->caplen = PAYLOAD_LEN;

	/* ethernet header: dst/src zero, ethertype 0x88B5 (local experimental) */
	unsigned char* eth = (unsigned char*)h->payload;
	eth[12] = 0x88;
	eth[13] = 0xB5;

	int ret;
	if ( (ret=stream_write(st, buf, sizeof(buf))) != 0 ){
		fprintf(stderr, "stream_write: %s\n", caputils_error_string(ret));
		exit(1);
	}
}

/* n packets on nic, starting at (sec, ms) with step_ms between them */
static void burst(const char* nic, uint32_t sec, unsigned int ms, unsigned int step_ms, int n){
	uint64_t t = (uint64_t)sec * 1000 + ms;  /* in ms */
	for ( int i = 0; i < n; i++, t += step_ms ){
		pkt(nic, (uint32_t)(t / 1000), MS(t % 1000));
	}
}

int main(int argc, char* argv[]){
	const char* dir = argc > 1 ? argv[1] : ".";
	const uint32_t T = 1700000000; /* base time */

	/* --- sort_mp1.cap: interleaved bursts from two CIs --- */
	open_file(dir, "sort_mp1.cap", "mp1");
	for ( int b = 0; b < 4; b++ ){
		burst("d00", T + b, 0,   100, 10);   /* t = b.0 .. b.9 */
		burst("d01", T + b - 1, 900, 100, 10); /* t = (b-1).9 .. b.8 */
	}
	close_file();

	/* --- sort_mp2.cap: big jumps, ps resolution, second boundary --- */
	open_file(dir, "sort_mp2.cap", "mp2");
	burst("d10", T + 3600, 0, 250, 4);       /* an hour ahead */
	burst("d10", T + 1, 500, 100, 5);        /* back an hour, overlaps mp1 */
	pkt("d11", T + 2, 3);                    /* 1 ps steps, written backwards */
	pkt("d11", T + 2, 2);
	pkt("d11", T + 2, 1);
	pkt("d11", T + 2, 0);
	pkt("d11", T + 2, PS_PER_SEC - 1);       /* x.999999999999 ... */
	pkt("d11", T + 3, 0);                    /* ... then x+1.0, in order */
	pkt("d11", T + 2, PS_PER_SEC - 2);       /* and one just before, late */
	burst("d10", T - 7200, 0, 1, 3);         /* two hours before everything */
	close_file();

	/* --- sort_reverse.cap: strictly descending --- */
	open_file(dir, "sort_reverse.cap", "rev");
	for ( int i = 40; i > 0; i-- ){
		pkt("d20", T + i / 10, MS((i % 10) * 100 + 50));
	}
	close_file();

	/* --- sort_ties.cap: identical timestamps --- */
	open_file(dir, "sort_ties.cap", "tie");
	pkt("d30", T + 1, MS(500));              /* same as packets in mp1 and mp2 */
	pkt("d30", T + 1, MS(500));
	pkt("d30", T + 1, MS(500));
	pkt("d31", T + 2, 0);                    /* same as mp1 and mp2 (1 ps grid) */
	pkt("d31", T + 2, 0);
	pkt("d30", T + 0, MS(900));              /* same as mp1 d00/d01, going back */
	pkt("d30", T + 0, MS(900));
	close_file();

	printf("wrote %u packets to %s/sort_*.cap\n", next_id, dir);
	return 0;
}
