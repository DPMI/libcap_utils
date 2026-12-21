#!/bin/bash
#
# capmerge --sort on traces with awkward timing (see tests/gen_sort_traces.c):
# interleaved bursts, jumps of hours, 1 ps differences, second boundaries,
# reversed files and identical timestamps.
#
# Checks for every run:
#   - no packet is lost or duplicated (same set of packet ids as the inputs)
#   - output timestamps are non-decreasing
#   - packets with identical timestamps from the same file keep file order
#   - the result does not depend on the order the files are given in

source tests/init.sh

tmp=$(mktemp -d)
trap "rm -rf $tmp" EXIT

mp1=$traces/sort_mp1.cap
mp2=$traces/sort_mp2.cap
rev=$traces/sort_reverse.cap
ties=$traces/sort_ties.cap
empty=$testdir/empty.cap

# print "sec psec mampid id" for every packet in a trace
function dump(){
	./capshow -1 -a "$1" 2> /dev/null | awk -F: '/^\[/{
		split($4, t, ".");
		id = $5; gsub(/[^0-9]/, "", id);
		print t[1], t[2], $3, id
	}'
}

function fail(){
	echo "FAIL: $*"
	exit 1
}

# run capmerge --sort on the given files and check the result
function check(){
	local name=$1
	shift
	local out=$tmp/$name.cap

	if ! ./capmerge -q -s -o $out "$@" > $tmp/err 2>&1; then
		cat $tmp/err
		fail "$name: capmerge exited with error"
	fi

	# same packets as the inputs
	for f in "$@"; do dump $f; done | awk '{print $4}' | sort > $tmp/in.ids
	dump $out > $tmp/out.txt
	awk '{print $4}' $tmp/out.txt | sort > $tmp/out.ids
	if ! cmp -s $tmp/in.ids $tmp/out.ids; then
		diff $tmp/in.ids $tmp/out.ids | head
		fail "$name: packets lost or duplicated"
	fi

	# non-decreasing timestamps; equal timestamps from same file in file order
	awk -v name=$name '
		NR > 1 {
			if ( $1 < s || ($1 == s && $2 < p) ){
				printf "%s: out of order at packet %d: %s.%s after %s.%s\n", name, NR, $1, $2, s, p
				bad = 1
			}
			if ( $1 == s && $2 == p ){
				key = $3
				if ( (key in last) && last[key] > $4 ){
					printf "%s: tie order broken at packet %d (%s id %s after %s)\n", name, NR, key, $4, last[key]
					bad = 1
				}
			} else {
				delete last
			}
		}
		{ s = $1; p = $2; last[$3] = $4 }
		END { exit bad }
	' $tmp/out.txt || fail "$name: not sorted"

	awk '{print $1, $2}' $tmp/out.txt > $tmp/$name.ts
}

# each file on its own
check mp1     $mp1
check mp2     $mp2
check rev     $rev
check ties    $ties

# all files, in two different orders, plus an empty file
check all     $mp1 $mp2 $rev $ties $empty
check all_rev $empty $ties $rev $mp2 $mp1
cmp -s $tmp/all.ts $tmp/all_rev.ts || fail "result depends on input file order"

# sanity: the inputs really are out of order (otherwise the test proves nothing)
dump $mp1 | awk 'NR > 1 && ($1 < s || ($1 == s && $2 < p)) { n++ } { s = $1; p = $2 } END { exit !(n > 0) }' \
	|| fail "sort_mp1.cap is already sorted, test traces are wrong"

# without --sort nothing may be lost either
./capmerge -q -o $tmp/nosort.cap $mp1 $mp2 $rev $ties $empty 2> /dev/null || fail "capmerge without --sort failed"
[ "$(dump $tmp/nosort.cap | wc -l)" = "$(dump $tmp/all.cap | wc -l)" ] \
	|| fail "capmerge without --sort lost packets"

echo "capmerge --sort: all checks passed"
exit 0
