/**
 * libcap_utils - DPMI capture utilities
 * Copyright (C) 2003-2013 (see AUTHORS)
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "caputils/caputils.h"
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <getopt.h>
#include <unistd.h>
#include <stdlib.h>

static const char* program_name;
static FILE* sort = NULL;
static int quiet = 0;

static const char* shortopts = "o:c:sqh";
static struct option longopts[] = {
	{"output",     required_argument, 0, 'o'},
	{"comment",    required_argument, 0, 'c'},
	{"sort",       no_argument,       0, 's'},
	{"quiet",      no_argument,       0, 'q'},
	{"help",       no_argument,       0, 'h'},
	{0,0,0,0},
};

static void show_usage(){
	printf("capmerge-%s\n", caputils_version(NULL));
	printf("usage: %s [OPTIONS..] -o OUTPUT FILES..\n"
	       "\n"
	       "  -o, --output=FILE    Write merged file to FILE.\n"
	       "  -c, --comment=STRING Set stream comment.\n"
	       "  -s, --sort           Sort out-of-order packets based on timestamp.\n"
	       "  -q, --quiet          Quiet output (no progressbar)\n"
	       "  -h, --help           This text.\n",
	       program_name);
}

static size_t min(size_t a, size_t b){
	return (a<b)?a:b;
}

/* One index entry per packet, used by --sort. The timestamp is copied into
 * the index so the comparisons in qsort() do not have to touch the (large)
 * packet buffer. */
struct sort_entry {
	timepico ts;
	const struct cap_header* pkt;
};

static int sort_entry_cmp(const void* a, const void* b){
	const struct sort_entry* x = (const struct sort_entry*)a;
	const struct sort_entry* y = (const struct sort_entry*)b;

	int r = timecmp(&x->ts, &y->ts);
	if ( r != 0 ) return r;

	/* equal timestamps: keep buffer order (makes the sort stable) */
	if ( x->pkt < y->pkt ) return -1;
	if ( x->pkt > y->pkt ) return 1;
	return 0;
}

/**
 * Sort all packets in [begin, end) on timestamp and write them to dst.
 *
 * Builds an index (timestamp + pointer) of all packets and qsort()s it:
 * O(n log n), with no assumption on how far out of order a packet may be.
 * (Previously a selection sort over the buffer, O(n^2).)
 *
 * Packets with len == 0 are skipped. Packets with equal timestamps keep the
 * order they have in the buffer.
 *
 * Returns 0 on success, otherwise an errno-style code.
 */
static int sort_packets(stream_t dst, const char* begin, const char* end, unsigned long packets){
	/* count packets */
	size_t count = 0;
	for ( const char* ptr = begin; ptr < end; ){
		const struct cap_header* cp = (const struct cap_header*)ptr;
		if ( cp->len > 0 ) count++;
		ptr += sizeof(struct cap_header) + cp->caplen;
	}

	if ( count == 0 ){
		return 0;
	}

	/* build index */
	struct sort_entry* index = malloc(count * sizeof(struct sort_entry));
	if ( !index ){
		fprintf(stderr, "%s: cannot allocate sort index for %zu packets (%zu bytes)\n",
		        program_name, count, count * sizeof(struct sort_entry));
		return ENOMEM;
	}

	size_t n = 0;
	for ( const char* ptr = begin; ptr < end && n < count; ){
		const struct cap_header* cp = (const struct cap_header*)ptr;
		if ( cp->len > 0 ){
			index[n].ts = cp->ts;
			index[n].pkt = cp;
			n++;
		}
		ptr += sizeof(struct cap_header) + cp->caplen;
	}

	if ( !quiet ){
		fprintf(stderr, "%s: sorting %zu packets\n", program_name, count);
	}

	qsort(index, count, sizeof(struct sort_entry), sort_entry_cmp);

	/* write in sorted order */
	int ret = 0;
	for ( size_t i = 0; i < count; i++ ){
		if ( (ret=stream_copy(dst, index[i].pkt)) != 0 ){
			fprintf(stderr, "%s: stream_copy(..) returned %d: %s\n", program_name, ret, caputils_error_string(ret));
			break;
		}

		if ( !quiet && ((i+1) % 10000 == 0) ){
			fprintf(stderr, "\r%zu / %lu", i+1, packets);
			fflush(stderr);
		}
	}

	if ( !quiet && ret == 0 ){
		fprintf(stderr, "\r%zu / %lu\n", count, packets);
		fflush(stderr);
	}

	free(index);
	return ret;
}

/* Remove a partially written output file (not stdout). */
static void remove_output(const stream_addr_t* output){
	if ( stream_addr_type(output) != STREAM_ADDR_CAPFILE ) return;
	if ( strcmp("/dev/stdout", output->local_filename) == 0 ) return;
	unlink(output->local_filename);
}

int main(int argc, char* argv[]){
	const char* comment = "capmerge-" VERSION " stream";
	char* sort_buffer = NULL;
	size_t sort_size = 0;
	stream_addr_t output = STREAM_ADDR_INITIALIZER;
	stream_addr_str(&output, "/dev/stdout", 0);

	/* extract program name from path. e.g. /path/to/MArCd -> MArCd */
	const char* separator = strrchr(argv[0], '/');
	if ( separator ){
		program_name = separator + 1;
	} else {
		program_name = argv[0];
	}

	int op, option_index = -1;
	while ( (op = getopt_long(argc, argv, shortopts, longopts, &option_index)) != -1 ){
		switch (op){
		case 0:   /* long opt */
		case '?': /* unknown opt */
			break;

		case 'o': /* --output */
			stream_addr_str(&output, optarg, 0);
			break;

		case 'c': /* --comment */
			comment = optarg;
			break;

		case 's': /* --sort */
			if ( !sort ){
				sort = open_memstream(&sort_buffer, &sort_size);
				if ( !sort ){
					fprintf(stderr, "%s: open_memstream() failed: %s\n", program_name, strerror(errno));
					return 1;
				}
			}
			break;

		case 'q': /* --quiet */
			quiet = 1;
			break;

		case 'h': /* --help */
			show_usage();
			exit(0);

		default:
			fprintf(stderr, "%s: argument '-%c' declared but not handled.\n", program_name, op);
			abort();
		}
	}

	int ret;

	/* cannot output to stdout if it is a terminal */
	if ( stream_addr_type(&output) == STREAM_ADDR_CAPFILE &&
	     strcmp("/dev/stdout", output.local_filename) == 0 &&
	     isatty(STDOUT_FILENO) ){
		fprintf(stderr, "%s: Cannot output to stdout when it is connected to a terminal.\n", program_name);
		fprintf(stderr, "%s: Either specify another destination with --output, use redirection or pipe to another process.\n", program_name);
		return 1;
	}

	/* open output stream */
	stream_t dst;
	stream_addr_t real_addr = output;
	if ( sort ) stream_addr_fp(&real_addr, sort, STREAM_ADDR_FCLOSE);
	if ( (ret=stream_create(&dst, &real_addr, NULL, "CONV", comment)) != 0 ){
		fprintf(stderr, "stream_create() failed with code 0x%08X: %s\n", ret, caputils_error_string(ret));
		return 1;
	}

	/* open input streams */
	const size_t files = argc - optind;
	stream_t st[files];
	for ( int i = optind, n = 0; i < argc; i++, n++ ){
		stream_addr_t addr = STREAM_ADDR_INITIALIZER;
		stream_addr_str(&addr, argv[i], 0);

		int ret;
		if ( (ret=stream_open(&st[n], &addr, NULL, 0)) != 0 ){
			fprintf(stderr, "%s: when opening `%s':\n", program_name, argv[i]);
			fprintf(stderr, "%s:   stream_open(..) returned %d: %s\n", program_name, ret, caputils_error_string(ret));
			exit(1);
		}
	}

	/* read packets */
	unsigned int streams = files;
	unsigned long packets = 0;
	while ( streams > 0 ){
		struct cap_header* pkt[streams];

		/* take a peek at all open streams */
		for ( unsigned int i = 0; i < streams; i++ ){
			int ret;
			switch ( (ret=stream_peek(st[i], &pkt[i], NULL)) ){
			case 0:
				break;

			case EAGAIN:
				pkt[i] = NULL;
				break;

			default:
				pkt[i] = NULL;
				stream_close(st[i]);
				st[i] = st[streams-1];
				streams--;
				if ( ret != -1 ){
					fprintf(stderr, "%s: stream_peek(..) returned %d: %s\n", program_name, ret, caputils_error_string(ret));
				}
			}
		}

		/* find newest packet */
		int oldest = -1;
		timepico cur = {-1, -1};
		for ( unsigned int i = 0; i < streams; i++ ){
			if ( pkt[i] && timecmp(&pkt[i]->ts, &cur) < 0 ){
				oldest = i;
				cur = pkt[i]->ts;
			}
		}

		/* no packet was found */
		if ( oldest < 0 ){
			continue;
		}

		struct cap_header* cp;
		stream_read(st[oldest], &cp, NULL, NULL);

		packets++;
		cp->caplen = min(cp->caplen, cp->len); /* truncate when caplen > len */
		if ( (ret=stream_write(dst, cp, sizeof(struct cap_header) + cp->caplen)) != 0 ){
			fprintf(stderr, "%s: stream_write(..) returned %d: %s\n", program_name, ret, caputils_error_string(ret));
			stream_close(dst);
			exit(1);
		}
	}

	for ( unsigned int i = 0; i < streams; i++ ){
		stream_close(st[i]);
	}
	stream_close(dst);

	
	if ( sort ){
		if ( !quiet ){
			fprintf(stderr, "%s starting sort of %zd bytes\n", program_name, sort_size);
		}

		if ( (ret=stream_create(&dst, &output, NULL, "CONV", comment)) != 0 ){
			fprintf(stderr, "stream_create() failed with code 0x%08X: %s\n", ret, caputils_error_string(ret));
			free(sort_buffer);
			return 1;
		}

		const struct file_header_t* fh = (const struct file_header_t*)sort_buffer;
		const char* begin = sort_buffer + fh->header_offset + fh->comment_size;
		const char* end = sort_buffer + sort_size;

		ret = sort_packets(dst, begin, end, packets);
		stream_close(dst);
		free(sort_buffer);

		if ( ret != 0 ){
			remove_output(&output);
			return 1;
		}
	}

	return 0;
}
