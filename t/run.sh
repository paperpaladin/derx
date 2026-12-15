#!/bin/sh
# The oracle. /usr/bin/openssl decides whether derx read the bytes correctly;
# there is no expected output anywhere in this file that was written by hand.
#
# Two kinds of assertion, and the difference matters:
#
#   agree NAME FILE     `derx parse FILE` is byte-identical to
#                       `openssl asn1parse -i -in FILE -inform DER`, and both
#                       accepted the input. This is the main oracle.
#   stricter NAME FILE  openssl accepts the input and derx rejects it. openssl
#                       reads BER; derx reads DER, which is a subset. Each of
#                       these is a deliberate divergence, and asserting
#                       openssl's acceptance is what keeps it a measured fact
#                       rather than a claim in the README.
#
# Plus `reject`, where both refuse, and two sweeps that assert only that derx
# never crashes -- which is the half of the contract openssl cannot help with.
set -u

# awk's printf "%c" is used to build the deep-nesting fixtures, and in a UTF-8
# locale gawk turns byte 255 into the two bytes of U+00FF. The fixtures are
# bytes, not text.
LC_ALL=C
export LC_ALL

ROOT=$(cd "$(dirname "$0")/.." && pwd)
D=${1:-$ROOT/derx}
T=$ROOT/t/tmp

# Every refusal derx printed during this run, appended. The coverage check
# in section 12 compares these against the format strings in derx.c, so an
# error path that is compiled and never executed is a name on a list rather
# than a gap in a ratio.
#
# REALD is the program under test. The guard assertions at the end run the
# harness against stubs, one of which prints a line beginning "derx: " that
# no format in derx.c can produce, and logging it would make the coverage
# check unable to insist that every line it reads is one derx can emit.
REALD=$D
ERRLOG=$T/all.err
# t/fuzz.py appends to its own file rather than this one: it buffers its
# writes, so sharing a file with the cat below would eventually tear a line
# in half and the check would read a refusal derx cannot print.
DERX_ERRLOG=$T/fuzz.err
export DERX_ERRLOG
keep() { [ "$D" = "$REALD" ] && cat "$1" >> "$ERRLOG"; :; }

pass=0; fail=0; skip=0; elements=0
# The trust store's share of $elements, kept apart so the fixtures' share can
# be asserted on its own: 9,484 of the 12,891 come from /etc/ssl/certs and
# move with whatever is installed there, where the rest are built here.
celem=0

# Every ok line is written to $T/out.lines as well as to stdout, so the
# README check in section 12c can ask whether a line the README quotes is
# a line this run printed. A run cannot otherwise see its own output.
ok()    { pass=$((pass + 1)); printf 'ok    %s\n' "$1"
          printf 'ok    %s\n' "$1" >> "$T/out.lines"; }
bad()   { fail=$((fail + 1)); printf 'FAIL  %s\n' "$1"
          shift; [ $# -eq 0 ] || printf '%s\n' "$@" | sed 's/^/      | /'; }
skipt() { skip=$((skip + 1)); printf 'skip  %s  (%s)\n' "$1" "$2"; }

[ -x "$D" ] || { echo "run 'make' first" >&2; exit 2; }

# openssl is not a convenience here, it is the entire judge. Without it this
# file can only check derx against itself, which proves nothing, so a missing
# oracle is "cannot run" (exit 2) rather than a pass with everything skipped.
command -v openssl >/dev/null 2>&1 || {
	echo "openssl not found on PATH. It is the only oracle this suite has:" >&2
	echo "every expected value below comes from asn1parse or x509, so with" >&2
	echo "no openssl there is nothing to compare against and the suite" >&2
	echo "would be checking derx against derx. Refusing to report a pass." >&2
	exit 2
}
echo "oracle: $(openssl version)"
echo "under test: $D"
echo

rm -rf "$T"
mkdir -p "$T/corpus" || exit 2
: > "$ERRLOG"

# der FILE HEXBYTE...   write raw bytes. /bin/sh here is dash, whose printf
# has no \xNN, so the hex is converted to octal escapes first. Hand-built DER
# is spelled in hex because that is how the spec spells it.
der() {
	_f=$1; shift
	_o=''
	for _b in "$@"; do _o="$_o\\$(printf '%03o' "0x$_b")"; done
	printf '%b' "$_o" > "$_f"
}

# ---------------------------------------------------------------------------
# agree NAME FILE -- the main assertion: identical output, both accepting.
#
# The two status checks are not boilerplate. Without them a file that both
# programs reject would compare "no output" against "no output" and pass, so
# the vacuous case has to be an explicit failure.
# ---------------------------------------------------------------------------
agree() {
	_n=$1; _f=$2
	"$D" parse "$_f" > "$T/a.out" 2> "$T/a.err"; _ds=$?; keep "$T/a.err"
	openssl asn1parse -i -in "$_f" -inform DER > "$T/b.out" 2>/dev/null; _os=$?
	if [ "$_ds" -ne 0 ]; then
		bad "$_n" "derx rejected it (exit $_ds)" "$(cat "$T/a.err")"; return
	fi
	if [ "$_os" -ne 0 ]; then
		bad "$_n" "openssl rejected it (exit $_os), so there is nothing to agree with"
		return
	fi
	_lines=$(wc -l < "$T/b.out")
	if [ "$_lines" -lt 1 ]; then
		bad "$_n" "oracle printed nothing: this comparison would be vacuous"
		return
	fi
	elements=$((elements + _lines))
	if cmp -s "$T/a.out" "$T/b.out"; then ok "$_n"
	else bad "$_n" "$(diff "$T/b.out" "$T/a.out" | head -14)"; fi
}

# reject NAME FILE [openssl_status] -- derx must exit 1 and say why. The third
# argument is what openssl does with the same bytes, asserted so the suite
# records whether this is a shared judgement or ours alone.
reject() {
	_n=$1; _f=$2; _want=${3:-1}
	"$D" parse "$_f" > "$T/a.out" 2> "$T/a.err"; _ds=$?; keep "$T/a.err"
	openssl asn1parse -i -in "$_f" -inform DER >/dev/null 2>&1; _os=$?
	if [ "$_ds" -ne 1 ]; then
		bad "$_n" "want derx exit 1, got $_ds" "$(cat "$T/a.err")"; return
	fi
	if ! grep -q '^derx: ' "$T/a.err"; then
		bad "$_n" "exit 1 but no 'derx: ' diagnostic on stderr"; return
	fi
	if [ "$_os" -ne "$_want" ]; then
		bad "$_n" "openssl exit $_os, expected $_want: the oracle changed its mind"
		return
	fi
	ok "$_n"
}

# stricter NAME FILE -- openssl accepts (exit 0), derx refuses. DER is a
# subset of BER and these are the places it is a strict subset.
stricter() { reject "$1" "$2" 0; }

# ===========================================================================
# 1. the universal tag names, 0 through 30, against ASN1_tag2str
# ===========================================================================
# openssl's spelling is not the standard's: tag 20 is TeletexString in X.680
# and "T61STRING" here, tag 26 is VisibleString and "VISIBLESTRING" here, and
# tags 11, 13, 14, 15 and 29 have no name at all and print as "<ASN1 n>".
# There is no way to derive that list; it has to be compared entry by entry.
i=0
while [ "$i" -le 30 ]; do
	case $i in
	# A BOOLEAN of three bytes is not DER, so this one tag needs content
	# that is; the content is irrelevant to what is being asserted.
	1)       der "$T/tag.der" 01 01 ff ;;
	# EXTERNAL, SEQUENCE and SET are SEQUENCE types and may only be
	# constructed, so the identifier octet gets 0x20 and the content is
	# empty rather than the letters "abc".
	8|16|17) der "$T/tag.der" "$(printf '%02x' $((i + 32)))" 00 ;;
	*)       der "$T/tag.der" "$(printf '%02x' "$i")" 03 61 62 63 ;;
	esac
	agree "tag $i: the name openssl prints" "$T/tag.der"
	i=$((i + 1))
done

# ===========================================================================
# 1b. the primitive-only and constructed-only rules, one assertion per tag
# ===========================================================================
# derx.c classifies 25 of the 31 universal tags: 22 may only be primitive,
# since BER's constructed string form is a second encoding of one value, and
# 3 are SEQUENCE types that may only be constructed. The suite drove exactly
# one of those 25 bits before this block, the constructed OCTET STRING in
# section 8, so 24 of them were a mask in the source that nothing read: a
# table enumerated rather than exercised, which is the shape `vtparse` found
# in its own published state table.
#
# Measured per bit, by compiling 25 copies of derx with one term removed from
# the mask: dropping bit N makes derx accept the wrong form of tag N and
# nothing else, so each of the 25 assertions below kills exactly one of them.
#
# openssl read every wrong-form element it was shown, all 31 tags in both
# forms, exit 0 every time, so all 25 are places derx is stricter, and
# `stricter` asserts openssl's acceptance beside derx's refusal. The six tags
# openssl has no name for are classified neither way on purpose: both forms
# of those agree instead, which turns "the oracle has no opinion" into
# something the suite would notice losing.
for t in 1 2 3 4 5 6 7 9 10 12 18 19 20 21 22 23 24 25 26 27 28 30; do
	der "$T/f.der" "$(printf '%02x' $((t + 32)))" 02 05 00
	stricter "universal tag $t may not be constructed" "$T/f.der"
done
for t in 8 16 17; do
	der "$T/f.der" "$(printf '%02x' "$t")" 03 61 62 63
	stricter "universal tag $t may not be primitive" "$T/f.der"
done
for t in 0 11 13 14 15 29; do
	der "$T/f.der" "$(printf '%02x' $((t + 32)))" 02 05 00
	agree "universal tag $t is classified neither way" "$T/f.der"
done

# ===========================================================================
# 2. the other three tag classes, and the high-tag-number form
# ===========================================================================
der "$T/x.der" 40 01 41;             agree 'application class, primitive'   "$T/x.der"
der "$T/x.der" 60 02 05 00;          agree 'application class, constructed' "$T/x.der"
der "$T/x.der" 82 03 61 62 63;       agree 'context class, primitive'       "$T/x.der"
der "$T/x.der" a2 05 04 03 61 62 63; agree 'context class, constructed'     "$T/x.der"
der "$T/x.der" e0 02 05 00;          agree 'private class, constructed'     "$T/x.der"
# Tag numbers above 30 travel as base-128 continuation bytes. 0x1f 0x81 0x01
# is universal tag 129; 0x9f 0x24 is context tag 36.
der "$T/x.der" 1f 81 01 00;          agree 'high tag number, universal 129' "$T/x.der"
der "$T/x.der" 9f 24 01 41;          agree 'high tag number, context 36'    "$T/x.der"
der "$T/x.der" 30 06 9f 24 01 41 05 00
                                     agree 'high tag number nested'         "$T/x.der"

# ===========================================================================
# 3. values, at the boundaries that are easy to get wrong
# ===========================================================================
der "$T/x.der" 02 01 00;             agree 'INTEGER 0'                 "$T/x.der"
der "$T/x.der" 02 01 7f;             agree 'INTEGER 127'               "$T/x.der"
der "$T/x.der" 02 02 00 80;          agree 'INTEGER 128, sign padded'  "$T/x.der"
der "$T/x.der" 02 01 ff;             agree 'INTEGER -1'                "$T/x.der"
der "$T/x.der" 02 01 80;             agree 'INTEGER -128'              "$T/x.der"
der "$T/x.der" 02 02 80 00;          agree 'INTEGER -32768'            "$T/x.der"
# -512 is FE 00: openssl keeps the low zero byte of the magnitude and prints
# -0200, where FF 00 01 negates to 00 FF FF and it drops the high one.
der "$T/x.der" 02 02 fe 00;          agree 'INTEGER -512, kept zero byte' "$T/x.der"
der "$T/x.der" 02 03 ff 00 01;       agree 'INTEGER -65535, dropped zero byte' "$T/x.der"
der "$T/x.der" 02 09 00 ff ff ff ff ff ff ff ff
                                     agree 'INTEGER 2^64-1'            "$T/x.der"
der "$T/x.der" 0a 01 ff;             agree 'ENUMERATED -1'             "$T/x.der"
der "$T/x.der" 01 01 ff;             agree 'BOOLEAN true prints 255'   "$T/x.der"
der "$T/x.der" 01 01 00;             agree 'BOOLEAN false'             "$T/x.der"
der "$T/x.der" 04 00;                agree 'OCTET STRING empty, no colon' "$T/x.der"
der "$T/x.der" 04 05 68 65 6c 6c 6f; agree 'OCTET STRING printable as text' "$T/x.der"
der "$T/x.der" 04 02 61 7f;          agree 'OCTET STRING 0x7f is not printable' "$T/x.der"
der "$T/x.der" 04 03 61 09 62;       agree 'OCTET STRING tab is printable' "$T/x.der"
der "$T/x.der" 04 03 61 01 62;       agree 'OCTET STRING 0x01 forces hex dump' "$T/x.der"
der "$T/x.der" 13 00;                agree 'PRINTABLESTRING empty prints colon' "$T/x.der"
der "$T/x.der" 03 04 00 de ad be;    agree 'BIT STRING prints no value'  "$T/x.der"
der "$T/x.der" 1e 04 00 61 00 62;    agree 'BMPSTRING prints no value'   "$T/x.der"
der "$T/x.der" 05 00;               agree 'NULL'                       "$T/x.der"

# OIDs. The 40*X+Y unpacking caps X at 2, so every first-arc value from 80 up
# belongs to X=2 and Y runs past 39 -- 2.999 encodes as the single arc 1079.
der "$T/x.der" 06 01 00;             agree 'OID 0.0'                   "$T/x.der"
der "$T/x.der" 06 01 27;             agree 'OID 0.39'                  "$T/x.der"
der "$T/x.der" 06 01 28;             agree 'OID 1.0'                   "$T/x.der"
der "$T/x.der" 06 01 50;             agree 'OID 2.0'                   "$T/x.der"
der "$T/x.der" 06 02 88 37;          agree 'OID 2.999, not 26.39'      "$T/x.der"
der "$T/x.der" 06 03 55 04 03;       agree 'OID named: commonName'     "$T/x.der"
der "$T/x.der" 06 09 2a 86 48 86 f7 0d 01 01 0b
                                     agree 'OID named: sha256WithRSAEncryption' "$T/x.der"
der "$T/x.der" 06 0b 2b 06 01 04 01 82 37 15 01 00 01
                                     agree 'OID unnamed prints dotted' "$T/x.der"
der "$T/x.der" 06 0a 2a 90 80 80 80 80 80 80 80 00
                                     agree 'OID arc 2^60'              "$T/x.der"
# The one that a uint64 accumulator gets wrong rather than refusing: openssl
# uses a BIGNUM here, and this arc is 2^71.
der "$T/x.der" 06 0c 2a 82 80 80 80 80 80 80 80 80 80 00
                                     agree 'OID arc wider than 64 bits' "$T/x.der"
# The three OID bounds, each of which the coverage check found had no input
# aimed at it. All three are openssl reaching for a BIGNUM where derx has a
# uint64, a 128-digit decimal array and a 512-byte text buffer, so all three
# are places derx is narrower and `stricter` asserts openssl printing the
# value beside derx refusing it.
#
# The first arc goes through a uint64 because unpacking 40*X+Y needs
# arithmetic: ten septets of ones is 70 bits and the accumulator refuses
# before it shifts. openssl prints 2.1180591620717411303343.
der "$T/x.der" 06 0a ff ff ff ff ff ff ff ff ff 7f
stricter 'first OID arc wider than 64 bits' "$T/x.der"
# A later arc is decimal long multiplication into 128 digits. 61 septets of
# ones is 427 bits, which is 129 digits, and openssl prints all of them.
arcff=''
i=0
while [ "$i" -lt 60 ]; do arcff="$arcff ff"; i=$((i + 1)); done
# shellcheck disable=SC2086
der "$T/x.der" 06 3e 2a $arcff 7f
stricter 'OID arc wider than 128 decimal digits' "$T/x.der"
# And the whole dotted text. 200 arcs of 127 is 803 characters, where derx
# stops at 512.
arcs=''
i=0
while [ "$i" -lt 200 ]; do arcs="$arcs 7f"; i=$((i + 1)); done
# shellcheck disable=SC2086
der "$T/x.der" 06 81 c9 2a $arcs
stricter 'OID dotted text longer than 512 characters' "$T/x.der"

# ===========================================================================
# 3b. every row of the OID name table
# ===========================================================================
# The comment above oidtab[] in derx.c said every row of it was verified by
# diff. That was true of 55 rows. A row is checked only when some input
# carries the OID, and 14 of the 69 are carried by nothing in /etc/ssl/certs,
# nothing openssl's generator emits and no hand-built fixture: rsassaPss,
# ecdsa-with-SHA1, ED448, seven extension names from Subject Directory
# Attributes to Inhibit Any Policy, and four of the seven extended key usage
# purposes. Those were typed and never read back, which is the shape a table
# in a repository has when it is enumerated rather than exercised.
#
# So each row supplies its own input. openssl encodes the dotted form with
# `asn1parse -genstr`, openssl names it back, and derx has to print the same
# line. A misspelled name fails; so does a wrong dotted value, because the
# name comes from the OID that was actually encoded, not from the one that
# was meant.
#
# The rows are read out of derx.c rather than copied here, because the table
# is the thing being exercised and a copy would be a second table to keep in
# step. Two counts guard the reading, deliberately by different patterns: the
# rows the sed understood must equal the lines in the block that hold a
# quoted string, so a row written in another shape cannot be skipped in
# silence, and 20 is a floor, so an extraction that matched nothing cannot
# report a pass. The floor was 70 while this table also held the long names;
# those are generated now and the 24 attribute types are what is left.
oidrows=$(awk '/^static const struct .* oidtab\[\] = \{/,/^\};/' "$ROOT/derx.c" |
          sed -n 's/^	{ *"\([^"]*\)".*/\1/p')
oidn=$(printf '%s\n' "$oidrows" | sed '/^$/d' | wc -l)
oidq=$(awk '/^static const struct .* oidtab\[\] = \{/,/^\};/' "$ROOT/derx.c" |
       grep -c '"')
if [ "$oidn" -ne "$oidq" ] || [ "$oidn" -lt 20 ]; then
	bad 'OID table rows read out of derx.c' \
	    "$oidn dotted values parsed out of $oidq rows in the block, floor 20" \
	    'a row the sed cannot read is a row this group does not exercise'
else
	ok "OID table: $oidn rows read out of derx.c"
	for dot in $oidrows; do
		if openssl asn1parse -genstr "OID:$dot" -out "$T/oid.der" \
		     -noout 2>/dev/null; then
			agree "OID table row $dot" "$T/oid.der"
		else
			# Not a skip: a dotted value openssl will not encode
			# is not an OID, whatever the table says.
			bad "OID table row $dot" \
			    'openssl asn1parse -genstr refused to encode it'
		fi
	done
fi

# ---------------------------------------------------------------------------
# And every row of the generated table beside it. `oidnames.h` holds the long
# names openssl prints for the OIDs its own header names, 1,336 of them
# against the 80 typed by hand, and the same per-row diff applies: openssl
# encodes the dotted value, openssl names it back, derx has to print the same
# line. A name copied wrongly out of the header fails here, and so does a
# dotted value whose arc chain was expanded wrongly.
#
# The reading is guarded the same two ways, by a count and a floor, because
# the generated file is where a broken sed would be least visible.
oidlnrows=$(sed -n 's/^	{ "\([^"]*\)", "[^"]*", "[^"]*" },$/\1/p' "$ROOT/oidnames.h")
oidlnn=$(printf '%s\n' "$oidlnrows" | sed '/^$/d' | wc -l)
oidlnq=$(grep -c '^	{ "' "$ROOT/oidnames.h")
if [ "$oidlnn" -ne "$oidlnq" ] || [ "$oidlnn" -lt 1000 ]; then
	bad 'generated OID table rows read out of oidnames.h' \
	    "$oidlnn dotted values parsed out of $oidlnq rows, floor 1000" \
	    'a row the sed cannot read is a row this group does not exercise'
else
	ok "generated OID table: $oidlnn rows read out of oidnames.h"
	for dot in $oidlnrows; do
		if openssl asn1parse -genstr "OID:$dot" -out "$T/oid.der" \
		     -noout 2>/dev/null; then
			agree "generated OID row $dot" "$T/oid.der"
		else
			bad "generated OID row $dot" \
			    'openssl asn1parse -genstr refused to encode it'
		fi
	done
fi

# Both tables read from the other side. The diffs above say openssl names
# 2.5.4.3 `commonName`; they do not say that these rows are all of openssl's
# names. `/usr/include/openssl/obj_mac.h` ships with libssl-dev and holds
# 1,380 OBJ_ definitions, and `oidnames.h` is generated from it by
# t/oidgen.py, so the first check here is where an openssl that has learned a
# new OID shows up: regenerating the file is the fix, and leaving it stale is
# the wrong answer this group exists to prevent.
#
# The second is the other column. derx.c holds 24 short names by hand, and
# `-nameopt RFC2253` below is the oracle for those; this is what would notice
# one drifting from the header, and it prints the gap, since openssl has a
# short name for 1,336 OIDs and derx has 24 of them. An attribute type openssl
# names and derx prints in dotted form inside a DN is the wrong answer the
# long-name column used to have, and no fixture here carries one.
#
# Neither is a hard requirement: a clone without libssl-dev has the header
# missing and openssl's own naming above is unaffected, so these are skips
# where the per-row diffs are not.
OBJMAC=${OBJMAC:-/usr/include/openssl/obj_mac.h}
if [ ! -r "$OBJMAC" ]; then
	skipt 'oidnames.h is what t/oidgen.py produces' \
	      "$OBJMAC is not readable; libssl-dev is the package holding it"
	skipt 'OID short names in derx.c against obj_mac.h' \
	      "$OBJMAC is not readable; libssl-dev is the package holding it"
elif ! python3 "$ROOT/t/oidgen.py" "$OBJMAC" > "$T/oidnames.h" 2> "$T/g.err" ||
     ! python3 "$ROOT/t/oidgen.py" --short "$OBJMAC" > "$T/oidshort" 2>> "$T/g.err"; then
	bad 'oidnames.h is what t/oidgen.py produces' \
	    't/oidgen.py could not expand the header' "$(cat "$T/g.err")"
	bad 'OID short names in derx.c against obj_mac.h' \
	    't/oidgen.py could not expand the header' "$(cat "$T/g.err")"
else
	if cmp -s "$T/oidnames.h" "$ROOT/oidnames.h"; then
		ok "oidnames.h is what t/oidgen.py produces from $OBJMAC"
	else
		bad 'oidnames.h is what t/oidgen.py produces' \
		    'the committed file and a fresh run of the generator differ:' \
		    "$(diff "$ROOT/oidnames.h" "$T/oidnames.h" | head -8)"
	fi
	sort "$T/oidshort" > "$T/oidgen.pairs"
	awk '/^static const struct .* oidtab\[\] = \{/,/^\};/' "$ROOT/derx.c" |
		sed -n 's/^	{ *"\([^"]*\)", *"\([^"]*\)".*/\1 \2/p' |
		sort > "$T/oidtab.pairs"
	gn=$(wc -l < "$T/oidgen.pairs")
	tn=$(wc -l < "$T/oidtab.pairs")
	comm -23 "$T/oidtab.pairs" "$T/oidgen.pairs" > "$T/oid.wrong"
	wrong=$(wc -l < "$T/oid.wrong")
	if [ "$tn" -ne "$oidn" ]; then
		bad 'OID short names in derx.c against obj_mac.h' \
		    "$tn name pairs read out of derx.c against $oidn dotted values" \
		    'a row whose name this sed cannot read is a row not compared'
	elif [ "$gn" -lt 1000 ]; then
		bad 'OID short names in derx.c against obj_mac.h' \
		    "t/oidgen.py produced $gn rows, floor 1000" \
		    'an expansion that matched almost nothing cannot report a pass'
	elif [ "$wrong" -ne 0 ]; then
		bad 'OID short names in derx.c against obj_mac.h' \
		    "$wrong of $tn rows in derx.c are not the name openssl's header gives:" \
		    "$(head -8 "$T/oid.wrong")"
	else
		ok "OID short names: $tn rows in derx.c, all of them openssl's own, out of $gn in obj_mac.h"
	fi
fi

# And the complement, which is the hole every table check has. A per-row diff
# can only check the rows that are there; a row that should exist and does
# not is invisible to it, and that is exactly the state the 80-row table was
# in for as long as nobody asked. So: every dotted value obj_mac.h defines,
# less the ones the committed oidnames.h holds, and openssl has to print each
# of those in dotted form too.
#
# The subtraction is against the committed file rather than against the
# generator's own exclusions, and that distinction was measured. Computed
# inside t/oidgen.py it compared the generator with itself: deleting
# secp192k1 from oidnames.h by hand left this check green, because the row
# was still in the list it subtracted. Done this way the same deletion fails
# it.
#
# 1.3.6.1.5.5.7.1.4 is why the complement is not simply the nameless macros.
# OBJ_ac_auditEntity has no name, OBJ_ac_auditIdentity has the same arcs and
# does, and openssl prints `X509v3 Audit Identity` for it. 27 values are left
# on this openssl and none of them is named.
#
# One assertion with its own loop rather than one `agree` each, because the
# list comes from the machine's header rather than from the committed file,
# and the assertion total at the bottom of this file is a literal. The two
# status checks and the line count are agree()'s, inline, for the same
# reason agree() has them.
if [ -r "$OBJMAC" ] &&
   python3 "$ROOT/t/oidgen.py" --dotted "$OBJMAC" | sort > "$T/oidall"; then
	sed -n 's/^	{ "\([^"]*\)", "[^"]*", "[^"]*" },$/\1/p' "$ROOT/oidnames.h" |
		sort > "$T/oidhave"
	comm -23 "$T/oidall" "$T/oidhave" > "$T/oidex"
	exn=$(wc -l < "$T/oidex")
	exbad=''
	exn_ok=0
	while read -r dot; do
		openssl asn1parse -genstr "OID:$dot" -out "$T/oid.der" \
			-noout 2>/dev/null || { exbad="openssl will not encode $dot"; break; }
		"$D" parse "$T/oid.der" > "$T/a.out" 2> "$T/a.err"; _ds=$?
		keep "$T/a.err"
		openssl asn1parse -i -in "$T/oid.der" -inform DER > "$T/b.out" 2>/dev/null
		_os=$?
		if [ "$_ds" -ne 0 ] || [ "$_os" -ne 0 ]; then
			exbad="$dot: derx exit $_ds, openssl exit $_os"; break
		elif [ "$(wc -l < "$T/b.out")" -ne 1 ]; then
			exbad="$dot: openssl printed $(wc -l < "$T/b.out") lines, not 1"; break
		elif ! cmp -s "$T/a.out" "$T/b.out"; then
			exbad="$dot: $(diff "$T/b.out" "$T/a.out" | tr '\n' ' ')"; break
		fi
		exn_ok=$((exn_ok + 1))
	done < "$T/oidex"
	if [ -n "$exbad" ]; then
		bad 'no OID openssl names is left out of oidnames.h' "$exbad" \
		    'a row missing from a table is invisible to a per-row diff'
	elif [ "$exn_ok" -lt 10 ]; then
		bad 'no OID openssl names is left out of oidnames.h' \
		    "$exn_ok of $exn values in the complement compared, floor 10" \
		    'a list this short means the subtraction matched nothing'
	else
		ok "no OID openssl names is left out of oidnames.h ($exn_ok excluded values, every one dotted under openssl too)"
	fi
else
	skipt 'no OID openssl names is left out of oidnames.h' \
	      "$OBJMAC is not readable; libssl-dev is the package holding it"
fi

# ===========================================================================
# 4. generated certificates and keys: real DER from the oracle's own encoder
# ===========================================================================
gen() { # gen NAME ARGS...  produce $T/NAME.der from openssl req -x509
	_name=$1; shift
	if openssl req -x509 -nodes -keyout "$T/$_name.key" \
	     -outform DER -out "$T/$_name.der" "$@" >/dev/null 2>&1; then
		agree "cert: $_name" "$T/$_name.der"
	else
		skipt "cert: $_name" "openssl req refused these arguments"
	fi
}

gen rsa2048-sha256 -newkey rsa:2048 -sha256 -days 365 -subj '/CN=derx test/O=Example Org/C=US'
gen rsa1024-sha1   -newkey rsa:1024 -sha1   -days 30  -subj '/CN=old'
gen rsa3072-sha512 -newkey rsa:3072 -sha512 -days 365 -subj '/CN=big'
gen ec256-sha256   -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -days 365 -subj '/CN=p256'
gen ec384-sha384   -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -days 365 -subj '/CN=p384'
gen ec521-sha512   -newkey ec -pkeyopt ec_paramgen_curve:P-521 -sha512 -days 365 -subj '/CN=p521'
gen ed25519        -newkey ed25519 -days 365 -subj '/CN=ed25519'
# notAfter past 2049 forces GeneralizedTime instead of UTCTime (RFC 5280
# 4.1.2.5): two different time encodings in one certificate is a case no
# hand-written fixture would think to build.
gen longvalidity   -newkey rsa:2048 -sha256 -days 20000 -subj '/CN=year 2081'
gen manyattrs      -newkey rsa:2048 -sha256 -days 365 \
	-subj '/CN=a/O=b/OU=c/C=US/L=d/ST=e/street=f/postalCode=g/title=h/SN=i/GN=j/initials=k/businessCategory=l/serialNumber=m/emailAddress=n@o/DC=p/UID=q/dnQualifier=r/pseudonym=s/organizationIdentifier=t/description=u/name=v/generationQualifier=w/x500UniqueIdentifier=y'
# manyattrs covers the 24 attribute types derx.c names by hand. These cover
# every attribute type openssl names, which is every OID in oidnames.h, and
# they are the oracle for that column: RFC2253 prints the SHORT name, and
# openssl writes `2.5.4.16=#0C0161` rather than `postalAddress=a` only for an
# attribute type whose NID is undefined. While derx answered out of 24 rows it
# was wrong twice over on the other 1,312, in the name and in the value form,
# and nothing here could see it because no fixture carried one.
#
# Six certificates rather than one because derx refuses a name of more than
# 256 attributes and openssl does not, which is a refusal and not a wrong
# answer. Six is fixed and the chunk size follows from it, so the assertion
# total below does not move when openssl learns a few more OIDs; past about
# 1,536 rows the chunks would cross derx's limit and these would go red
# saying so.
#
# openssl refuses a value of `v` for an attribute type whose syntax forbids
# it, countryName wanting exactly two characters and four Russian registry
# numbers wanting a fixed count of digits. Those are dropped one at a time
# out of the subject, by name, from openssl's own error text, and counted:
# the ok line says how many of the 1,336 the six certificates carry, so a
# day when openssl refuses half of them cannot read as a pass.
dnbuild() { # dnbuild NAME SUBJ -> $T/NAME.der, dropping what openssl refuses
	_dn=$1; _ds=$2; _drop=0
	while [ "$_drop" -lt 300 ]; do
		_e=$(openssl req -x509 -key "$T/manyattrs.key" -sha256 \
		       -days 365 -subj "$_ds" -outform DER \
		       -out "$T/$_dn.der" 2>&1 >/dev/null) && return 0
		_d=$(printf '%s' "$_e" | sed -n \
		     's/.*Error adding subject name attribute "\/\([^=]*\)=.*/\1/p' |
		     head -1)
		[ -n "$_d" ] || return 1
		printf '%s\n' "$_d" >> "$T/dn.dropped"
		_q=$(printf '%s' "$_d" | sed 's/\./\\./g')
		_ds=$(printf '%s' "$_ds" | sed "s@/$_q=v@@")
		_drop=$((_drop + 1))
	done
	return 1
}
: > "$T/dn.dropped"
dnper=$(( (oidlnn + 5) / 6 ))
dni=0; dnn=0; dnsub=''
for dot in $oidlnrows; do
	dnsub="$dnsub/$dot=v"
	dni=$((dni + 1))
	if [ "$dni" -ge "$dnper" ]; then
		dnn=$((dnn + 1))
		dnbuild "dnall$dnn" "$dnsub" || rm -f "$T/dnall$dnn.der"
		dni=0; dnsub=''
	fi
done
if [ -n "$dnsub" ]; then
	dnn=$((dnn + 1))
	dnbuild "dnall$dnn" "$dnsub" || rm -f "$T/dnall$dnn.der"
fi
dndropped=$(sort -u "$T/dn.dropped" | wc -l)
gen dn-comma       -newkey rsa:2048 -sha256 -days 365 -subj '/CN=a,b/O=Example, Inc./C=US'
gen dn-spaces      -newkey rsa:2048 -sha256 -days 365 -subj '/CN=  padded  /O=x'
gen dn-utf8        -newkey rsa:2048 -sha256 -days 365 -subj '/CN=hello/O=non ascii'
gen dn-multivalue  -newkey rsa:2048 -sha256 -days 365 -multivalue-rdn -subj '/CN=a+O=b'
gen ext-san        -newkey rsa:2048 -sha256 -days 365 -subj '/CN=san' \
	-addext 'subjectAltName=DNS:a.example,DNS:b.example,IP:10.0.0.1,email:x@y.z,URI:https://q.example/p'
gen ext-ku         -newkey rsa:2048 -sha256 -days 365 -subj '/CN=ku' \
	-addext 'keyUsage=critical,digitalSignature,keyEncipherment,keyAgreement' \
	-addext 'extendedKeyUsage=serverAuth,clientAuth,codeSigning' \
	-addext 'basicConstraints=critical,CA:TRUE,pathlen:3'
gen ext-leaf       -newkey rsa:2048 -sha256 -days 365 -subj '/CN=leaf' \
	-addext 'basicConstraints=CA:FALSE' -addext 'keyUsage=digitalSignature'
# inhibitAnyPolicy, the shortest of the extensions that were names only: the
# whole value is one INTEGER and openssl prints the number on a line of its
# own under the name, so the one-line ext= format holds it and oracle_ext
# reads it like the other six. Nothing in /etc/ssl/certs carries one, which
# is why this fixture is the whole of its coverage.
gen ext-inhibit    -newkey rsa:2048 -sha256 -days 365 -subj '/CN=inhibit' \
	-addext 'inhibitAnyPolicy=2'
# policyConstraints, the other one openssl keeps on a single line. Two
# optional IMPLICIT SkipCerts, so three shapes and a fixture for each: a
# missing optional field is exactly where a decoder reads the next element as
# the one it expected. openssl writes both on one line with a comma between
# them, which is measured here rather than guessed, and none of the 148
# certificates in the trust store carries this extension either.
gen ext-pc-req     -newkey rsa:2048 -sha256 -days 365 -subj '/CN=pcreq' \
	-addext 'policyConstraints=requireExplicitPolicy:3'
gen ext-pc-inh     -newkey rsa:2048 -sha256 -days 365 -subj '/CN=pcinh' \
	-addext 'policyConstraints=inhibitPolicyMapping:2'
gen ext-pc-both    -newkey rsa:2048 -sha256 -days 365 -subj '/CN=pcboth' \
	-addext 'policyConstraints=requireExplicitPolicy:3,inhibitPolicyMapping:1'
# certificatePolicies. 7 of the 148 certificates here carry one and between
# them they reach the policy OID, the CPS qualifier and a userNotice with an
# explicitText. Three shapes they do not reach come from fixtures: two policies
# in one extension and two CPS qualifiers in one policy, which is what
# established that openssl puts no blank line between either (it does between
# CRL distribution points); and a noticeRef, whose organization and notice
# numbers openssl labels `Number:` for one and `Numbers:` for several.
cat > "$T/cp.cnf" <<'CNF'
[req]
distinguished_name = dn
[dn]
[ext]
basicConstraints = CA:TRUE
subjectKeyIdentifier = hash
certificatePolicies = 2.5.29.32.0, @polA, @polB
[polA]
policyIdentifier = 1.3.6.1.4.1.99999.2
CPS.1 = http://cps1.example/a
CPS.2 = http://cps2.example/a
userNotice.1 = @noticeA
[noticeA]
explicitText = "Plain explicit text"
[polB]
policyIdentifier = 1.3.6.1.4.1.99999.3
userNotice.1 = @noticeB
[noticeB]
explicitText = "Second notice"
CNF
gen ext-cp        -newkey rsa:2048 -sha256 -days 365 -subj '/CN=cp' \
	-config "$T/cp.cnf" -extensions ext
cat > "$T/cpref.cnf" <<'CNF'
[req]
distinguished_name = dn
[dn]
[ext]
basicConstraints = CA:TRUE
subjectKeyIdentifier = hash
certificatePolicies = ia5org, @polC, @polD
[polC]
policyIdentifier = 1.3.6.1.4.1.99999.4
userNotice.1 = @noticeC
[noticeC]
explicitText = "Text and a ref"
organization = "Org Name"
noticeNumbers = 1, 2, 7
[polD]
policyIdentifier = 1.3.6.1.4.1.99999.5
userNotice.1 = @noticeD
[noticeD]
organization = "One Number Only"
noticeNumbers = 42
CNF
gen ext-cpref     -newkey rsa:2048 -sha256 -days 365 -subj '/CN=cpref' \
	-config "$T/cpref.cnf" -extensions ext
# nameConstraints, which none of the 148 certificates here carries. Three
# fixtures. The first has permitted and excluded subtrees over four
# GeneralName kinds, which is what established that openssl prints Permitted
# before Excluded whatever order the config asked for, and that a subtree's
# iPAddress is eight octets printed as "IP:address/mask" rather than a
# subjectAltName's four printed as "IP Address:address". The second is the
# same for IPv6, thirty-two octets. The third is raw DER, a subtree carrying a
# minimum of 1, because openssl's config has no syntax for one: openssl prints
# the base and nothing else for it, measured, so derx reads the field and
# prints nothing for it too.
cat > "$T/nc.cnf" <<'CNF'
[req]
distinguished_name = dn
[dn]
[ext]
basicConstraints = CA:TRUE
subjectKeyIdentifier = hash
nameConstraints = permitted;DNS:.example.com,permitted;email:.example.org,excluded;DNS:bad.example.com,permitted;URI:.uri.example,permitted;IP:10.0.0.0/255.0.0.0
CNF
gen ext-nc        -newkey rsa:2048 -sha256 -days 365 -subj '/CN=nc' \
	-config "$T/nc.cnf" -extensions ext
cat > "$T/nc6.cnf" <<'CNF'
[req]
distinguished_name = dn
[dn]
[ext]
basicConstraints = CA:TRUE
subjectKeyIdentifier = hash
nameConstraints = permitted;IP:2001:db8::/ffff:ffff::,excluded;IP:192.0.2.0/255.255.255.0,permitted;DNS:.a.example
CNF
gen ext-nc6       -newkey rsa:2048 -sha256 -days 365 -subj '/CN=nc6' \
	-config "$T/nc6.cnf" -extensions ext
# 30 12 A0 10 30 0E [82 09 "a.example"] [80 01 01]: one permitted subtree
# whose base is a dNSName and which carries a minimum of 1.
gen ext-ncmin     -newkey rsa:2048 -sha256 -days 365 -subj '/CN=ncmin' \
	-addext '2.5.29.30=DER:30:12:A0:10:30:0E:82:09:61:2E:65:78:61:6D:70:6C:65:80:01:01'
# privateKeyUsagePeriod, three shapes, built as raw DER because the name form
# of -addext refuses the argument. The content octets are a SEQUENCE of two
# optional IMPLICIT GeneralizedTimes: 80 0F "20260101000000Z" is the notBefore
# and 81 0F "20270101000000Z" the notAfter. PLAN.md had this item blocked on
# there being no way to generate one; DER: is the way, and openssl x509 -ext
# names the extension, so the oracle is the ordinary one.
pkup() { # pkup NAME HEX
	gen "$1" -newkey rsa:2048 -sha256 -days 365 -subj "/CN=$1" \
		-addext "2.5.29.16=DER:$2"
}
pkup ext-pkup-both 30:22:80:0F:32:30:32:36:30:31:30:31:30:30:30:30:30:30:5A:81:0F:32:30:32:37:30:31:30:31:30:30:30:30:30:30:5A
pkup ext-pkup-nb   30:11:80:0F:32:30:32:36:30:31:30:31:30:30:30:30:30:30:5A
pkup ext-pkup-na   30:11:81:0F:32:30:32:37:30:31:30:31:30:30:30:30:30:30:5A

# ---------------------------------------------------------------------------
# subjectAltName fixtures carrying a directoryName, which is the GeneralName
# kind openssl renders with X509_NAME_oneline: /C=GB/O=Ex Ltd/CN=Ex CA, the
# slash-separated form, not the RFC 2253 form derx prints for an issuer or a
# subject. There is one DirName anywhere in /etc/ssl/certs, in Izenpe.com's
# subjectAltName, and it needs no escaping at all, so every rule below has a
# fixture and nothing else.
#
# Built as raw DER through -addext rather than through a config file. A
# dirName section can hold neither a multi-valued relative distinguished
# name nor a control octet, and both are rules of their own here.
#
# sandir builds the simple shape -- a Name of one-attribute commonName sets
# with a repeated value octet -- because the three budget fixtures below
# differ only in those counts, and 800 characters of 78:78:78 would hide
# what the difference is.
hexlen() { # hexlen N -- the DER length octets for a content length of N
	if   [ "$1" -lt 128 ]; then printf '%02X' "$1"
	elif [ "$1" -lt 256 ]; then printf '81:%02X' "$1"
	else printf '82:%02X:%02X' $(($1 / 256)) $(($1 % 256 ))
	fi
}
lenlen() { # lenlen N -- how many octets hexlen N is
	if   [ "$1" -lt 128 ]; then printf 1
	elif [ "$1" -lt 256 ]; then printf 2
	else printf 3
	fi
}
sandir() { # sandir NAME COUNT,BYTE... -- one UTF8String commonName per pair
	_name=$1; shift
	_sets=''; _slen=0
	for _a in "$@"; do
		_c=${_a%%,*}; _b=${_a#*,}
		_v=''; _i=$_c
		while [ "$_i" -gt 0 ]; do _v="$_v:$_b"; _i=$((_i - 1)); done
		_vl=$((1 + $(lenlen "$_c") + _c))
		_al=$((5 + _vl))
		_atv="30:$(hexlen $_al):06:03:55:04:03:0C:$(hexlen "$_c")${_v}"
		_ae=$((1 + $(lenlen $_al) + _al))
		_sets="$_sets:31:$(hexlen $_ae):$_atv"
		_slen=$((_slen + 1 + $(lenlen $_ae) + _ae))
	done
	_sets=${_sets#:}
	_nl=$((1 + $(lenlen $_slen) + _slen))
	_gl=$((1 + $(lenlen $_nl) + _nl))
	gen "$_name" -newkey rsa:2048 -sha256 -days 365 -subj "/CN=$_name" \
		-addext "2.5.29.17=DER:30:$(hexlen $_gl):A4:$(hexlen $_nl):30:$(hexlen $_slen):$_sets"
}
# The escapes, the two separators, the attribute order and the join with
# another GeneralName, in one name. Five sets: C=GB as a PrintableString,
# then `Ex, Ltd. #1 ` with a trailing space, then a two-attribute set whose
# second attribute type openssl has no name for, then every character RFC 2253
# escapes and this form does not, then a tab and a DEL. openssl prints
#   DirName:/C=GB/O=Ex, Ltd. #1 /CN=a\+b\/c+1.2.3.4=z/CN=a<b>c;d=e\f"g/CN=x\x09y\x7F, DNS:x.example
# so the comma, the equals sign, the backslash, the quote, the angle
# brackets, the semicolon, the leading # and the trailing space all travel
# unescaped, and only / and + are escaped.
gen ext-san-dir -newkey rsa:2048 -sha256 -days 365 -subj '/CN=sandir' \
 -addext '2.5.29.17=DER:30:75:A4:68:30:66:31:0B:30:09:06:03:55:04:06:13:02:47:42:31:15:30:13:06:03:55:04:0A:0C:0C:45:78:2C:20:4C:74:64:2E:20:23:31:20:31:18:30:0C:06:03:55:04:03:0C:05:61:2B:62:2F:63:30:08:06:03:2A:03:04:0C:01:7A:31:16:30:14:06:03:55:04:03:0C:0D:61:3C:62:3E:63:3B:64:3D:65:5C:66:22:67:31:0E:30:0C:06:03:55:04:03:0C:05:78:09:79:7F:7A:82:09:78:2E:65:78:61:6D:70:6C:65'
# No character decoding at all: the content octets go out one at a time. A
# BMPString holds 00 before every ASCII character and openssl prints those
# NULs, which is the one rule that would be satisfied by reusing the RFC 2253
# renderer's string decoder and is therefore the one worth a fixture of its
# own. Three sets: BMPString, UniversalString, T61String.
gen ext-san-dir-raw -newkey rsa:2048 -sha256 -days 365 -subj '/CN=sandirraw' \
 -addext '2.5.29.17=DER:30:3A:A4:38:30:36:31:11:30:0F:06:03:55:04:03:1E:08:00:68:00:69:00:E9:00:6A:31:11:30:0F:06:03:55:04:0A:1C:08:00:00:00:68:00:00:00:E9:31:0E:30:0C:06:03:55:04:03:14:05:C1:61:C2:62:7B'
# The budget. openssl renders into a 256-byte buffer and stops before the
# first attribute that would not fit, so the three differ only in the last
# attribute's value. 1 for the separator, 2 for CN, 1 for the equals sign and
# the width the value takes after escaping: four 49-octet values are 212, so
# a fifth of 39 octets lands exactly on 255 and renders, and one of 40 lands
# on 256 and the whole attribute is dropped. One each side of the limit,
# because an off-by-one either way is otherwise invisible: a 43-octet fifth
# attribute is 259 and is dropped under both readings.
#
# The third pins the width rather than the octet count. Ten tab octets are
# forty characters, so it lands on the same 256 and is dropped, where a
# renderer counting octets would make it 226 and print it.
sandir ext-san-dir-fit  49,78 49,78 49,78 49,78 39,78
sandir ext-san-dir-cut  49,78 49,78 49,78 49,78 40,78
sandir ext-san-dir-wide 49,78 49,78 49,78 49,78 10,09

# ---------------------------------------------------------------------------
# The full authority key identifier: one line per field, `keyid:` and the
# octets, then one line per GeneralName of the authorityCertIssuer, then
# `serial:` and the serial's magnitude. 5 of the 148 certificates here carry
# one and derx used to print "?" for all five.
#
# Eight fixtures because the field combinations are where this decoder can be
# wrong without any one certificate noticing. The trust store supplies only
# the all-three shape, with one directoryName and a serial whose DER carries
# a leading 00.
#
#   full       all three fields
#   issuer     an issuer and nothing else, which openssl puts on one line, so
#              the one-line form holds it and oracle_ext reads it as a value
#   serial     a serial of 00 and nothing else: the one value whose leading
#              zero octet is the magnitude rather than DER padding
#   twonames   a directoryName and a dNSName in one issuer. openssl gives
#              each its own line here and joins the same two with ", " in a
#              subjectAltName, so this is the fixture that says which
#              X509V3_EXT_val_prn mode applies
#   kidserial  no issuer, which still labels the keyid
#   dnsonly    an issuer with no serial, which also labels the keyid, and
#              reaches the issuer with no directoryName in it
#   negserial  FE 00, a negative serial, which openssl prints as 02:00 --
#              the absolute value, no sign
#   padserial  00 FE DC, where openssl drops the DER padding and prints FE:DC
akid() { # akid NAME HEX
	gen "$1" -newkey rsa:2048 -sha256 -days 365 -subj "/CN=$1" \
		-addext "2.5.29.35=DER:$2"
}
akid ext-akid-full      30:4E:80:14:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:A1:32:A4:30:30:2E:31:0B:30:09:06:03:55:04:06:13:02:47:42:31:0F:30:0D:06:03:55:04:0A:0C:06:45:78:20:4C:74:64:31:0E:30:0C:06:03:55:04:03:0C:05:45:78:20:43:41:82:02:05:09
akid ext-akid-issuer    30:34:A1:32:A4:30:30:2E:31:0B:30:09:06:03:55:04:06:13:02:47:42:31:0F:30:0D:06:03:55:04:0A:0C:06:45:78:20:4C:74:64:31:0E:30:0C:06:03:55:04:03:0C:05:45:78:20:43:41
akid ext-akid-serial    30:03:82:01:00
akid ext-akid-twonames  30:59:80:14:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:A1:3E:A4:30:30:2E:31:0B:30:09:06:03:55:04:06:13:02:47:42:31:0F:30:0D:06:03:55:04:0A:0C:06:45:78:20:4C:74:64:31:0E:30:0C:06:03:55:04:03:0C:05:45:78:20:43:41:82:0A:63:61:2E:65:78:61:6D:70:6C:65:82:01:7F
akid ext-akid-kidserial 30:1A:80:14:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:82:02:05:09
akid ext-akid-dnsonly   30:24:80:14:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:A1:0C:82:0A:63:61:2E:65:78:61:6D:70:6C:65
akid ext-akid-negserial 30:04:82:02:FE:00
akid ext-akid-padserial 30:05:82:03:00:FE:DC
# And one whose third field is a [3] rather than the [2] serial, which is not
# an authorityKeyIdentifier at all. openssl reads the certificate and prints
# the extension's raw octets for it; derx refuses the certificate, so this is
# a certstricter case below rather than a certexts one and is not in the loop
# above. It exists because deleting the tag test that refuses it was a
# mutation nothing could catch: no other input here puts a wrongly tagged
# third field in one.
gen ext-akid-badtag -newkey rsa:2048 -sha256 -days 365 -subj '/CN=akidbad' \
	-addext '2.5.29.35=DER:30:19:80:14:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:83:01:05'

# ---------------------------------------------------------------------------
# The third name form, which is what openssl prints a directoryName as inside
# a CRL distribution point or a name constraint: `C = GB, O = "Ex, Ltd"`,
# spaces around the equals signs and quotes instead of backslashes. None of
# the 148 certificates here carries a directoryName in either extension, so
# these four fixtures are the whole of its coverage.
#
# One name carries every escaping rule and three of the four use it: C=GB
# unquoted, `Ex, Ltd` quoted for the comma, `a+b/c` quoted with a second
# attribute after it in the same SET, `a"b\c` backslashed and not quoted, a
# BMPString decoded and re-encoded with \NN, and a value with a leading and
# trailing space quoted for them.
ncdir() { # ncdir NAME OID HEX
	gen "$1" -newkey rsa:2048 -sha256 -days 365 -subj "/CN=$1" \
		-addext "$2=DER:$3"
}
# A name constraint whose subtree base is a directoryName, which PLAN.md and
# the README both said declined for the reason the authority key identifier
# did. It did not: it declined for this form, and the two are different
# renderers.
ncdir ext-nc-dir 2.5.29.30 30:72:A0:70:30:6E:A4:6C:30:6A:31:0B:30:09:06:03:55:04:06:13:02:47:42:31:10:30:0E:06:03:55:04:0A:0C:07:45:78:2C:20:4C:74:64:31:18:30:0C:06:03:55:04:03:0C:05:61:2B:62:2F:63:30:08:06:03:2A:03:04:0C:01:7A:31:0E:30:0C:06:03:55:04:03:0C:05:61:22:62:5C:63:31:0F:30:0D:06:03:55:04:03:1E:06:00:68:00:69:00:E9:31:0E:30:0C:06:03:55:04:03:0C:05:20:78:09:7A:20
# Two distribution points. The first is a full name holding that
# directoryName and a URI whose control octets openssl replaces with full
# stops, which is the other place GENERAL_NAME_print differs from the printer
# a subjectAltName goes through. The second is a cRLIssuer on its own, with no
# distributionPoint at all, which is where openssl's trailing blank line
# disappears: a point ending in a CRL Issuer has none.
ncdir ext-crldp-dir 2.5.29.31 30:81:FC:30:7B:A0:79:A0:77:A4:6C:30:6A:31:0B:30:09:06:03:55:04:06:13:02:47:42:31:10:30:0E:06:03:55:04:0A:0C:07:45:78:2C:20:4C:74:64:31:18:30:0C:06:03:55:04:03:0C:05:61:2B:62:2F:63:30:08:06:03:2A:03:04:0C:01:7A:31:0E:30:0C:06:03:55:04:03:0C:05:61:22:62:5C:63:31:0F:30:0D:06:03:55:04:03:1E:06:00:68:00:69:00:E9:31:0E:30:0C:06:03:55:04:03:0C:05:20:78:09:7A:20:86:07:61:09:62:7F:63:FF:64:30:7D:A2:7B:A4:6C:30:6A:31:0B:30:09:06:03:55:04:06:13:02:47:42:31:10:30:0E:06:03:55:04:0A:0C:07:45:78:2C:20:4C:74:64:31:18:30:0C:06:03:55:04:03:0C:05:61:2B:62:2F:63:30:08:06:03:2A:03:04:0C:01:7A:31:0E:30:0C:06:03:55:04:03:0C:05:61:22:62:5C:63:31:0F:30:0D:06:03:55:04:03:1E:06:00:68:00:69:00:E9:31:0E:30:0C:06:03:55:04:03:0C:05:20:78:09:7A:20:82:0B:63:72:6C:2E:65:78:61:6D:70:6C:65
# A nameRelativeToCRLIssuer with two attributes in it, which is what says how
# openssl separates them: one relative distinguished name, so ` + ` and no
# DirName: label.
ncdir ext-crldp-rel 2.5.29.31 30:21:30:1F:A0:1D:A1:1B:30:0E:06:03:55:04:03:0C:07:43:52:4C:31:2C:20:78:30:09:06:03:55:04:0A:0C:02:45:78
# A full name, reasons and a cRLIssuer in one point, which is the order
# openssl prints the three in and the only shape with no blank line anywhere.
ncdir ext-crldp-issuer 2.5.29.31 30:81:8B:30:81:88:A0:12:A0:10:86:0E:68:74:74:70:3A:2F:2F:61:2F:31:2E:63:72:6C:81:02:01:06:A2:6E:A4:6C:30:6A:31:0B:30:09:06:03:55:04:06:13:02:47:42:31:10:30:0E:06:03:55:04:0A:0C:07:45:78:2C:20:4C:74:64:31:18:30:0C:06:03:55:04:03:0C:05:61:2B:62:2F:63:30:08:06:03:2A:03:04:0C:01:7A:31:0E:30:0C:06:03:55:04:03:0C:05:61:22:62:5C:63:31:0F:30:0D:06:03:55:04:03:1E:06:00:68:00:69:00:E9:31:0E:30:0C:06:03:55:04:03:0C:05:20:78:09:7A:20
# The two GeneralName kinds that are one line each, which the item in PLAN.md
# had down as four remaining. Measured: openssl prints `X400Name:<unsupported>`
# for an x400Address whatever is inside it, including nothing, and
# `Registered ID:` and the OID for a registeredID -- openssl's LONG name where
# it has one, which is i2a_ASN1_OBJECT rather than the short name an attribute
# type gets, so 2.5.4.3 is `commonName` here and `CN` in a distinguished name.
# Three registeredIDs in one fixture: a short-named OID, a long-named one and
# one openssl cannot name. Both kinds render the same under either of
# openssl's two GeneralName printers, measured in a CRL distribution point as
# well, so one subjectAltName fixture each covers both paths.
ncdir ext-san-rid  2.5.29.17 30:14:88:03:55:04:03:88:08:2B:06:01:05:05:07:03:01:88:03:2A:03:04
ncdir ext-san-x400 2.5.29.17 30:14:A3:05:30:03:0C:01:78:A3:00:82:09:61:2E:65:78:61:6D:70:6C:65
# ediPartyName, which openssl prints as a constant like the x400Address and
# unlike it has a real template behind: `EdiPartyName:<unsupported>` under both
# printers, with nothing said about the contents, so what these two fixtures
# establish is that the constant is reached at all. The shape the constant
# depends on is measured by the declines further down.
#
# Four of the five tags openssl's DIRECTORYSTRING accepts are here: a
# UTF8String in both fields of the first name, then a BMPString, a
# UniversalString and, in the CRL distribution point, a TeletexString. The
# second fixture goes through openssl's other GeneralName printer, which
# renders this kind the same way, measured.
ncdir ext-san-edi   2.5.29.17 30:2D:A5:0E:A0:05:0C:03:61:73:67:A1:05:0C:03:70:74:79:A5:06:A1:04:1E:02:00:70:A5:08:A1:06:1C:04:00:00:00:70:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir ext-crldp-edi 2.5.29.31 30:28:30:26:A0:24:A0:22:A5:0E:A0:05:0C:03:61:73:67:A1:05:0C:03:70:74:79:A5:05:A1:03:14:01:71:82:09:61:2E:65:78:61:6D:70:6C:65
# Seven ediPartyNames openssl's template refuses, one rule each, each beside a
# dNSName so the certificate carries a subjectAltName openssl can read if it
# wants to. These go to certextdecline rather than certexts, because openssl
# dumps the extension's octets for them and there is no rendering to compare.
# Without them every rule in dirstring_tag() and edi_render() is slack: the
# positive fixtures above pass just as well with the tag set widened or the
# field order dropped, since no input here has the wrong shape.
ncdir edi-ia5     2.5.29.17 30:14:A5:07:A1:05:16:03:70:74:79:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir edi-imp     2.5.29.17 30:12:A5:05:81:03:70:74:79:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir edi-noparty 2.5.29.17 30:14:A5:07:A0:05:0C:03:61:73:67:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir edi-bmpodd  2.5.29.17 30:14:A5:07:A1:05:1E:03:00:00:70:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir edi-third   2.5.29.17 30:1C:A5:0F:A0:03:0C:01:61:A1:03:0C:01:70:A2:03:0C:01:78:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir edi-empty   2.5.29.17 30:0F:A5:02:A1:00:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir edi-twostr  2.5.29.17 30:15:A5:08:A1:06:0C:01:70:0C:01:71:82:09:61:2E:65:78:61:6D:70:6C:65
# otherName, for the five type-ids openssl has a rendering for. All five are
# in the first fixture, in the order openssl's own table has them, each with
# the value type it insists on: a UTF8String for UPN, XmppAddr, NAIRealm and
# SmtpUTF8Mailbox and an IA5String for SRVName. The last value is non-ASCII,
# since both printers pass the content octets through untouched.
#
# The second fixture is the same thing through GENERAL_NAME_print, which is
# the one place these two printers differ about this kind: measured,
# `othername: XmppAddr:x@e` in a subjectAltName against
# `othername:XmppAddr:x@e` in a CRL distribution point, one space.
ncdir ext-san-oth   2.5.29.17 30:6E:A0:13:06:0A:2B:06:01:04:01:82:37:14:02:03:A0:05:0C:03:75:40:65:A0:11:06:08:2B:06:01:05:05:07:08:05:A0:05:0C:03:78:40:65:A0:12:06:08:2B:06:01:05:05:07:08:07:A0:06:16:04:5F:73:2E:65:A0:11:06:08:2B:06:01:05:05:07:08:08:A0:05:0C:03:6E:2E:65:A0:12:06:08:2B:06:01:05:05:07:08:09:A0:06:0C:04:6D:40:C3:A9:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir ext-crldp-oth 2.5.29.31 30:38:30:36:A0:34:A0:32:A0:11:06:08:2B:06:01:05:05:07:08:05:A0:05:0C:03:78:40:65:A0:12:06:08:2B:06:01:05:05:07:08:07:A0:06:16:04:5F:73:2E:65:82:09:61:2E:65:78:61:6D:70:6C:65
# And the three inputs that say the value is checked against the type-id
# rather than taken as it comes. An XmppAddr whose value is an IA5String is
# refused by openssl outright; one with a NUL octet in it is where the two
# printers part, i2v_GENERAL_NAME refusing the extension where
# GENERAL_NAME_print stops at the NUL, so derx declines rather than pick. A
# single trailing NUL is refused too, which is worth its own input: openssl's
# x509v3_add_len_value tolerates one and the path these take does not.
ncdir oth-badtype 2.5.29.17 30:1C:A0:0F:06:08:2B:06:01:05:05:07:08:05:A0:03:16:01:76:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir oth-nul     2.5.29.17 30:1E:A0:11:06:08:2B:06:01:05:05:07:08:05:A0:05:0C:03:61:00:62:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir oth-tnul    2.5.29.17 30:1E:A0:11:06:08:2B:06:01:05:05:07:08:05:A0:05:0C:03:61:62:00:82:09:61:2E:65:78:61:6D:70:6C:65
# And eight shapes openssl's OTHERNAME template refuses, one test in
# on_parts() each. These were not guessed at: dropping the constructed test on
# the value's [0] wrapper left the suite at 551 passed, 0 failed with the five
# fixtures above in place, because nothing here carried a primitive one. Every
# test in that function was slack the same way.
ncdir oth-noval   2.5.29.17 30:17:A0:0A:06:08:2B:06:01:05:05:07:08:05:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir oth-bareval 2.5.29.17 30:1A:A0:0D:06:08:2B:06:01:05:05:07:08:05:0C:01:76:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir oth-prim0   2.5.29.17 30:1A:A0:0D:06:08:2B:06:01:05:05:07:08:05:80:01:76:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir oth-twoval  2.5.29.17 30:1F:A0:12:06:08:2B:06:01:05:05:07:08:05:A0:06:0C:01:76:0C:01:77:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir oth-noval0  2.5.29.17 30:19:A0:0C:06:08:2B:06:01:05:05:07:08:05:A0:00:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir oth-extra   2.5.29.17 30:1F:A0:12:06:08:2B:06:01:05:05:07:08:05:A0:03:0C:01:76:0C:01:78:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir oth-noid    2.5.29.17 30:15:A0:08:0C:01:78:A0:03:0C:01:76:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir oth-prim    2.5.29.17 30:0F:80:02:76:76:82:09:61:2E:65:78:61:6D:70:6C:65
# The two fixtures for GENERAL_NAME_print's fallback, which has no counterpart
# under the other printer: it renders every OtherName openssl's template
# accepts, so a type-id it does not know, a known one carrying the wrong value
# type and a known one carrying a value openssl cannot use are all
# `othername:<unsupported>` rather than a declined extension.
#
# Four otherNames in the CRL distribution point: an unknown type-id with a
# UTF8String, an XmppAddr with an IA5String, an XmppAddr whose UTF8String has a
# NUL in the middle of it, and an unknown type-id with an INTEGER. The third is
# the only input where both printers render and disagree: GENERAL_NAME_print
# stops at the NUL and prints `othername:XmppAddr:ab` for `ab 00 cd`.
#
# The nameConstraints one is there because it is the third extension routed to
# this printer and the only one where a GeneralName arrives as a subtree base
# rather than in a list. Two subtrees per side, so Permitted and Excluded are
# both reached.
ncdir ext-crldp-othfb 2.5.29.31 30:4F:30:4D:A0:4B:A0:49:A0:0A:06:03:2A:03:04:A0:03:0C:01:76:A0:0F:06:08:2B:06:01:05:05:07:08:05:A0:03:16:01:76:A0:13:06:08:2B:06:01:05:05:07:08:05:A0:07:0C:05:61:62:00:63:64:A0:0A:06:03:2A:03:04:A0:03:02:01:2A:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir ext-nc-othfb    2.5.29.30 30:48:A0:25:30:0C:A0:0A:06:03:2A:03:04:A0:03:0C:01:76:30:15:A0:13:06:08:2B:06:01:05:05:07:08:05:A0:07:0C:05:61:62:00:63:64:A1:1F:30:11:A0:0F:06:08:2B:06:01:05:05:07:08:05:A0:03:16:01:77:30:0A:82:08:2E:65:78:61:6D:70:6C:65
# i2v_GENERAL_NAME's own fallback, which is the other half of the same split:
# it names the type-id under openssl's LONG name where it has one and then
# either prints the value or writes the constant. Eight otherNames in one
# fixture: an unknown type-id with a UTF8String and with an IA5String, which
# are the two types it prints; with a PrintableString and with an INTEGER,
# which are not; with an empty IA5String, which prints as nothing rather than
# as the constant; with a value holding a tab and a DEL, which both printers
# pass through untouched; then 2.5.4.6 and 2.5.29.17, two type-ids openssl
# names, which is what says the long-name column is the one in use.
#
# The second fixture is a NUL octet in a fallback value. It is the constant
# there and a refused extension under the five known type-ids, so one rule
# does not carry over to the other and both need an input.
ncdir ext-san-othfb  2.5.29.17 30:72:A0:0C:06:03:2A:03:04:A0:05:0C:03:75:40:65:A0:0B:06:03:2A:03:04:A0:04:16:02:69:35:A0:0A:06:03:2A:03:04:A0:03:13:01:70:A0:0A:06:03:2A:03:04:A0:03:02:01:2A:A0:09:06:03:2A:03:04:A0:02:16:00:A0:0E:06:03:2A:03:04:A0:07:0C:05:61:09:62:7F:63:A0:0B:06:03:55:04:06:A0:04:0C:02:47:42:A0:0A:06:03:55:1D:11:A0:03:16:01:7A:82:09:61:2E:65:78:61:6D:70:6C:65
ncdir ext-san-othnul 2.5.29.17 30:19:A0:0C:06:03:2A:03:04:A0:05:0C:03:61:00:62:82:09:61:2E:65:78:61:6D:70:6C:65
# The gap the OID table used to leave, as a fixture rather than as a
# paragraph. Two otherNames and a registeredID whose type-ids openssl names
# and the 80 hand-typed rows did not: 2.5.4.16 is postalAddress and
# 0.9.2342.19200300.100.1.3 is rfc822Mailbox, so openssl writes
# `othername: postalAddress:x` and derx wrote `othername: 2.5.4.16:x`. That
# was a wrong answer with no witness anywhere in the suite, because nothing
# in /etc/ssl/certs carries an otherName and the fuzzer cannot build one.
# Deleting either row from oidnames.h turns this red.
ncdir ext-san-othname 2.5.29.17 30:2F:A0:0A:06:03:55:04:10:A0:03:0C:01:78:A0:11:06:0A:09:92:26:89:93:F2:2C:64:01:03:A0:03:16:01:79:88:03:55:04:10:82:09:61:2E:65:78:61:6D:70:6C:65
# An authorityInfoAccess with a single access description, which openssl
# renders on one line, so this is a value whose own extension takes the
# multi-line form elsewhere and the one-line form here. The distinction is
# openssl's rendering of the value rather than the extension, and nothing
# exercised it until Atos_TrustedRoot_2011's certificatePolicies turned the
# trust-store comparison red.
gen ext-aia1      -newkey rsa:2048 -sha256 -days 365 -subj '/CN=aia1' \
	-addext 'authorityInfoAccess=OCSP;URI:http://o.example/'
# crlDistributionPoints. 12 of the 148 certificates here carry one and all 12
# are the same shape, a single fullName of URIs, so the fixture is where the
# rest of the structure comes from: two distribution points, the first with
# two names and all nine reason flags, which is what established that openssl
# prints a name for bit 0 as well. It needs a config file rather than -addext,
# because the reasons and the second point can only be written as sections.
cat > "$T/crldp.cnf" <<'CNF'
[req]
distinguished_name = dn
[dn]
[ext]
basicConstraints = CA:TRUE
subjectKeyIdentifier = hash
crlDistributionPoints = dpa, dpb
[dpa]
fullname = URI:http://a.example/1.crl,URI:http://b.example/1.crl
reasons = unused,keyCompromise,CACompromise,affiliationChanged,superseded,cessationOfOperation,certificateHold,privilegeWithdrawn,AACompromise
[dpb]
fullname = URI:http://c.example/2.crl
CNF
gen ext-crldp     -newkey rsa:2048 -sha256 -days 365 -subj '/CN=crldp' \
	-config "$T/crldp.cnf" -extensions ext
# authorityInfoAccess, the first extension whose value needs more than one
# line. Six access descriptions: the four methods openssl names, one method
# OID it does not, and three GeneralName kinds, because the method name and
# the location are decoded by different code and a fixture of six URIs would
# exercise one of them. Exactly one of the 148 certificates in the trust store
# carries an AIA at all, so this fixture is most of its coverage.
gen ext-aia        -newkey rsa:2048 -sha256 -days 365 -subj '/CN=aia' \
	-addext 'authorityInfoAccess=OCSP;URI:http://ocsp.example/,caIssuers;URI:http://ca.example/x.crt,caRepository;URI:http://rep.example/,1.3.6.1.5.5.7.48.3;URI:http://ts.example/,1.3.6.1.4.1.99999.1;email:a@b.c,caIssuers;DNS:ca.example'
# RSASSA-PSS, the one signature algorithm whose parameters carry information.
# derx prints sigalg=rsassaPss and nothing about the hash, the MGF, the salt
# length or the trailer field, which openssl's -text spells out on four lines
# of its own; this fixture is here so that the rest of the certificate is
# compared and so that the gap is a measured one. It is also what found the
# trailing blanks oracle_fields now strips.
gen pss            -newkey rsa:2048 -sigopt rsa_padding_mode:pss -sha256 \
	-days 365 -subj '/CN=pss'

# Other DER the oracle can emit, to get shapes a certificate never contains.
# A certificate revocation list, which is a top-level structure the suite has
# never had: a revokedCertificates list, a revocationDate per entry,
# crlEntryExtensions and a CRL number.
#
# PLAN.md has `derx crl FILE` as a milestone-3 item and wrote its oracle down
# as the blocker: "openssl ca needs setting up to generate one, and there is
# no CRL on this machine". The second half is true and the first was an
# inference about how much setting up. It is four files and a twelve-line
# config section, below, signed with the CA key `gen` already made, and
# nothing interactive. So the oracle exists before `derx crl` does, and the
# CRL is an input to `derx parse` in the meantime, which is what found the two
# OID rows derx was missing: openssl names 2.5.29.20 and 2.5.29.21 and derx
# printed them in dotted form, so no CRL could ever have passed this diff.
mkdir -p "$T/ca/newcerts"
: > "$T/ca/index.txt"
echo 1000 > "$T/ca/crlnumber"
echo 01 > "$T/ca/serial"
cat > "$T/ca/ca.cnf" <<CNF
[ca]
default_ca = d
[d]
dir = $T/ca
database = $T/ca/index.txt
crlnumber = $T/ca/crlnumber
serial = $T/ca/serial
new_certs_dir = $T/ca/newcerts
certificate = $T/ca/ca.pem
private_key = $T/rsa2048-sha256.key
default_md = sha256
default_crl_days = 30
default_days = 365
policy = p
[p]
commonName = supplied
CNF
crlok=0
if [ -f "$T/rsa2048-sha256.der" ] &&
   openssl x509 -in "$T/rsa2048-sha256.der" -inform DER \
     -out "$T/ca/ca.pem" >/dev/null 2>&1 &&
   openssl req -new -nodes -newkey rsa:2048 -keyout "$T/ca/leaf.key" \
     -subj '/CN=revoked leaf' -out "$T/ca/leaf.csr" >/dev/null 2>&1 &&
   openssl ca -config "$T/ca/ca.cnf" -batch -in "$T/ca/leaf.csr" \
     -out "$T/ca/leaf.pem" >/dev/null 2>&1 &&
   openssl ca -config "$T/ca/ca.cnf" -revoke "$T/ca/leaf.pem" \
     -crl_reason keyCompromise >/dev/null 2>&1 &&
   openssl ca -config "$T/ca/ca.cnf" -gencrl -out "$T/ca/crl.pem" \
     >/dev/null 2>&1 &&
   openssl crl -in "$T/ca/crl.pem" -outform DER -out "$T/crl.der" \
     >/dev/null 2>&1; then
	crlok=1
	agree 'certificate revocation list, one revoked certificate' "$T/crl.der"
else
	skipt 'certificate revocation list' 'openssl ca would not generate one'
fi
# And one from a second encoder. gnutls certtool signs a CRL from the same key
# and makes different choices with it: it puts an authorityKeyIdentifier in,
# which openssl ca does not, so the two files are not the same structure twice.
# A skip rather than a refusal, since certtool is not the oracle here and
# openssl still judges the bytes.
if [ "$crlok" -eq 1 ] && command -v certtool >/dev/null 2>&1; then
	printf 'crl_next_update = 365\ncrl_number = 7\n' > "$T/ca/crl.tmpl"
	if certtool --generate-crl --load-ca-privkey "$T/rsa2048-sha256.key" \
	     --load-ca-certificate "$T/ca/ca.pem" --template "$T/ca/crl.tmpl" \
	     --outfile "$T/ca/crl2.pem" >/dev/null 2>&1 &&
	   openssl crl -in "$T/ca/crl2.pem" -outform DER -out "$T/crl2.der" \
	     >/dev/null 2>&1; then
		agree 'certificate revocation list from gnutls certtool' \
		      "$T/crl2.der"
	else
		skipt 'certificate revocation list from gnutls certtool' \
		      'certtool would not generate one'
	fi
else
	skipt 'certificate revocation list from gnutls certtool' \
	      'certtool is not installed'
fi
if openssl req -new -nodes -newkey rsa:2048 -keyout "$T/csr.key" -sha256 \
     -subj '/CN=csr' -outform DER -out "$T/csr.der" >/dev/null 2>&1; then
	agree 'certificate request (PKCS#10)' "$T/csr.der"
else
	skipt 'certificate request (PKCS#10)' 'openssl req -new failed'
fi
if openssl rsa -in "$T/rsa2048-sha256.key" -traditional -outform DER \
     -out "$T/rsakey.der" >/dev/null 2>&1; then
	# Nine INTEGERs, each 128 or 256 bytes: the widest integers in the suite.
	agree 'RSA private key (PKCS#1)' "$T/rsakey.der"
else
	skipt 'RSA private key (PKCS#1)' 'openssl rsa failed'
fi
if openssl pkcs8 -topk8 -nocrypt -in "$T/rsa2048-sha256.key" -outform DER \
     -out "$T/pkcs8.der" >/dev/null 2>&1; then
	# PrivateKeyInfo buries the key in an OCTET STRING, which openssl shows
	# as a hex dump rather than descending into: the long [HEX DUMP] path.
	agree 'PKCS#8 PrivateKeyInfo' "$T/pkcs8.der"
else
	skipt 'PKCS#8 PrivateKeyInfo' 'openssl pkcs8 failed'
fi
if openssl ec -in "$T/ec384-sha384.key" -outform DER -out "$T/eckey.der" \
     >/dev/null 2>&1; then
	agree 'EC private key' "$T/eckey.der"
else
	skipt 'EC private key' 'openssl ec failed'
fi
if openssl ecparam -name secp384r1 -outform DER -out "$T/ecparam.der" \
     >/dev/null 2>&1; then
	agree 'EC parameters (a bare OID)' "$T/ecparam.der"
else
	skipt 'EC parameters (a bare OID)' 'openssl ecparam failed'
fi

# ===========================================================================
# 5. the certificates already on this machine
# ===========================================================================
# Real-world DER, issued by real CAs over twenty-five years, carrying encoders'
# habits that nothing generated locally reproduces -- T61Strings,
# GeneralizedTime in a root from 2011, OIDs openssl itself cannot name. This
# is the group that finds what the fixtures cannot. Read-only.
CERTDIR=/etc/ssl/certs
ncert=0
if [ -d "$CERTDIR" ]; then
	for f in "$CERTDIR"/*.pem; do
		[ -f "$f" ] || continue
		b=$(basename "$f" .pem)
		openssl x509 -in "$f" -inform PEM -outform DER \
			-out "$T/corpus/$b.der" 2>/dev/null || continue
		ncert=$((ncert + 1))
	done
fi
# A loop over an empty glob is the classic silent pass, so the count is an
# assertion and not a note. 100 is well under the 148 present, so a thinned
# trust store still runs; an absent one fails loudly.
if [ "$ncert" -lt 100 ]; then
	bad "system trust store has at least 100 certificates" \
	    "found $ncert under $CERTDIR -- the corpus comparison below would be vacuous"
else
	ok "system trust store: $ncert certificates converted to DER"
	cbad=0; cfirst=''
	celem=0
	for f in "$T"/corpus/*.der; do
		"$D" parse "$f" > "$T/a.out" 2>"$T/a.err"; keep "$T/a.err"
		openssl asn1parse -i -in "$f" -inform DER > "$T/b.out" 2>/dev/null
		if cmp -s "$T/a.out" "$T/b.out"; then
			celem=$((celem + $(wc -l < "$T/b.out")))
		else
			cbad=$((cbad + 1))
			if [ -z "$cfirst" ]; then
				cfirst=$f
				cp "$T/a.out" "$T/c-derx.out"
				cp "$T/b.out" "$T/c-ssl.out"
			fi
		fi
	done
	elements=$((elements + celem))
	# Both halves are assertions. Zero differing certificates is the claim;
	# thousands of elements compared is the guard that the claim was
	# actually tested, because a loop that parses nothing differs from
	# nothing either.
	if [ "$celem" -le 5000 ]; then
		bad "$CERTDIR: elements byte-identical to asn1parse" \
		    "only $celem elements compared across $ncert certificates:" \
		    "expected thousands, so the comparison is not running"
	elif [ "$cbad" -ne 0 ]; then
		bad "$CERTDIR: $cbad of $ncert certificates differ" \
		    "first mismatch: $cfirst" \
		    "$(diff "$T/c-ssl.out" "$T/c-derx.out" 2>/dev/null | head -10)"
	else
		ok "$CERTDIR: $celem elements byte-identical to asn1parse"
	fi
fi

# ===========================================================================
# 6. derx cert, against three different openssl subcommands
# ===========================================================================
# The nine non-extension fields are compared as nine whole lines. Five of
# them are free: `openssl x509 -serial -issuer -subject -startdate -enddate`
# prints exactly "serial=", "issuer=", "subject=", "notBefore=" and
# "notAfter=", so derx uses those spellings and the comparison is a diff with
# no normalisation on either side. The other four -- version, sigalg, keyalg,
# keybits -- have no one-line flag and are extracted from -text.
#
# -nameopt RFC2253 rather than openssl's default, for one reason: RFC 2253 is
# a published specification with escaping rules that can be implemented from
# the document, where the default output is openssl's own habits and matching
# those would be imitation rather than agreement.
oracle_fields() { # oracle_fields FILE -> the nine lines, in derx's order
	# Two openssl invocations and one awk. It was five invocations and six
	# text filters, which is fine at 193 calls a run and not fine at the
	# 1,100 the corruption sweep below adds. The five whole lines are still
	# whole lines with nothing done to them on either side; openssl prints
	# them in the order the flags are given, which is how they can come out
	# of one process.
	openssl x509 -in "$1" -inform DER -noout -text > "$T/txt" 2>/dev/null
	openssl x509 -in "$1" -inform DER -noout -nameopt RFC2253 \
	    -serial -issuer -startdate -enddate -subject > "$T/five" 2>/dev/null
	# Nothing or nine lines, never some of the nine: a field openssl cannot
	# print has to be visible as a count the caller checks, not as a short
	# answer that happens to diff.
	awk -v f5="$T/five" '
	FILENAME == f5 { f[++nf] = $0; next }
	!vr && match($0, /^ *Version: /) { vr = 1
		s = substr($0, RSTART + RLENGTH); sub(/[^0-9].*$/, "", s)
		ver = "version=" s }
	# Trailing blanks come off these two. The -text output pads an
	# algorithm name when parameters follow it on lines of their own:
	# "Signature Algorithm: rsassaPss" arrives with eight spaces after it
	# in the Data block and with none at the bottom of the same output, so
	# the padding is layout and not part of the value. It is the only
	# normalisation on this side beyond picking the four fields out at all,
	# and it is here because a PSS fixture found it: derx prints
	# sigalg=rsassaPss and the comparison failed on whitespace.
	#
	# Note the apostrophes this comment does not contain. The awk program
	# is one single-quoted shell word, so one would end it.
	!sa && match($0, /^ *Signature Algorithm: /) { sa = 1
		s = substr($0, RSTART + RLENGTH); sub(/ +$/, "", s)
		sig = "sigalg=" s }
	!ka && match($0, /^ *Public Key Algorithm: /) { ka = 1
		s = substr($0, RSTART + RLENGTH); sub(/ +$/, "", s)
		kal = "keyalg=" s }
	!kb && match($0, /^ *Public-Key: \([0-9]* bit\)/) { kb = 1
		s = substr($0, RSTART, RLENGTH)
		sub(/^ *Public-Key: \(/, "", s); sub(/ bit\)$/, "", s)
		kbits = "keybits=" s }
	END {
		if (nf != 5 || !vr || !sa || !ka) exit 0
		print ver; print f[1]; print sig; print f[2]
		print f[3]; print f[4]; print f[5]; print kal
		# Ed25519 is the live case where openssl states no key size
		# at all, so "-" is the only honest value and the absence is
		# itself asserted.
		print kb ? kbits : "keybits=-"
	}' "$T/five" "$T/txt"
}

# The extension names and critical flags, in encoding order, out of -text.
oracle_extnames() {
	awk '/^ {8}X509v3 extensions:/ { e = 1; next }
	     e && /^ {4}[A-Za-z]/      { e = 0 }
	     e && /^ {12}[^ ]/ {
		s = $0; sub(/^ {12}/, "", s); c = "-"
		if (sub(/: critical$/, "", s)) c = "critical"
		else sub(/: *$/, "", s)
		printf "ext=%s:%s\n", s, c
	     }' "$1"
}

certfields() { # certfields NAME FILE
	_n=$1; _f=$2
	"$D" cert "$_f" > "$T/d.all" 2> "$T/d.err"; _cs=$?; keep "$T/d.err"
	if [ "$_cs" -ne 0 ]; then
		bad "$_n" "derx cert exited $_cs" "$(cat "$T/d.err")"; return
	fi
	# Both ext forms, because the multi-line one puts its value on `ext+=`
	# lines below the `ext=` line and this filter is what separates the nine
	# field lines from the extensions. A filter that only knew `ext=` leaked
	# two continuation lines into the field comparison the moment the first
	# multi-line decoder landed: measured, this assertion and the trust-store
	# loop below both failed on ACCVRAIZ1 with the ext+= lines in the diff.
	grep -vE '^ext\+?=' "$T/d.all" > "$T/d.out"
	oracle_fields "$_f" > "$T/o.out"
	# Nine, every time. Fewer means a sed above stopped matching and the
	# comparison silently shrank to the fields that still worked.
	if [ "$(wc -l < "$T/o.out")" -ne 9 ]; then
		bad "$_n" "the oracle produced $(wc -l < "$T/o.out") field lines, not 9" \
		    "$(cat "$T/o.out")"
		return
	fi
	if ! cmp -s "$T/d.out" "$T/o.out"; then
		bad "$_n" "$(diff "$T/o.out" "$T/d.out")"; return
	fi
	# And the extension names and critical flags in order.
	sed -E -n 's/^ext=([^:]*:(critical|-)):.*/ext=\1/p' "$T/d.all" > "$T/d.ext"
	oracle_extnames "$T/txt" > "$T/o.ext"
	if ! cmp -s "$T/d.ext" "$T/o.ext"; then
		bad "$_n" "extension names differ" "$(diff "$T/o.ext" "$T/d.ext")"; return
	fi
	ok "$_n"
}

# One extension's whole block, as openssl renders it, in the form derx prints
# it. Status 1 means the certificate does not carry it; status 0 means openssl
# rendered it and the expected block is on stdout.
#
# Two forms, because derx has two. openssl on one line gives
# `ext=NAME:critical|-:VALUE` with the leading blanks stripped off the value,
# as before. openssl on several gives an `ext=` line with an empty value field
# and one `ext+=` line per line openssl printed after the name, each carried
# verbatim, indentation and trailing blanks included. Nothing is normalised
# below line 1, so the comparison is a diff.
#
# There used to be a status 2 here, for "openssl needed more than one line and
# the one-line format cannot hold it", and every extension of that shape was
# excused from comparison by the status alone. The ext+= form holds them, so
# the status is gone: a decline is now a decline, judged by named_decline like
# any other.
oracle_ext() { # oracle_ext FILE SHORTNAME
	openssl x509 -in "$1" -inform DER -noout -ext "$2" 2>/dev/null > "$T/e.txt"
	[ -s "$T/e.txt" ] || return 1
	# openssl rendered this extension, so it is one the suite has an
	# oracle for, whether or not the value fits on one line. The name is
	# openssl's own first line, which is also the name derx prints.
	sed -n '1{s/: critical$//;s/: *$//;p;}' "$T/e.txt" >> "$T/ora.names"
	awk -v nl="$(wc -l < "$T/e.txt")" '
	     NR == 1 { c = "-"; s = $0
		       if (sub(/: critical$/, "", s)) c = "critical"
		       else sub(/: *$/, "", s)
		       h = "ext=" s ":" c ":"
		       if (nl != 2) print h
		       next }
	     NR == 2 && nl == 2 { v = $0; sub(/^ */, "", v); print h v; next }
	     { print "ext+=" $0 }' "$T/e.txt"
	return 0
}

# derx's block for one extension: its `ext=` line and every `ext+=` line under
# it. index() rather than a regex, because an extension name is openssl's text
# and "X509v3 Any Policy" is a pattern as well as a string.
derx_ext() { # derx_ext FILE NAME
	awk -v n="ext=$2:" 'index($0, n) == 1 { p = 1; print; next }
	     p && index($0, "ext+=") == 1 { print; next }
	     p { exit }' "$1"
}

EXTSN='basicConstraints keyUsage extendedKeyUsage subjectKeyIdentifier
       authorityKeyIdentifier subjectAltName inhibitAnyPolicy
       policyConstraints authorityInfoAccess crlDistributionPoints
       certificatePolicies privateKeyUsagePeriod nameConstraints'

# Whether a decline is one anything here has named. openssl rendered the value
# and the `ext=` form can hold it, in one line or several, so a "?" is derx
# having no decoder for something it claims to decode.
#
# This list is empty. It held subjectAltName until the slash-separated name
# renderer landed and Izenpe.com's DirName started agreeing, and
# authorityKeyIdentifier until the issuer-and-serial form landed with it, so
# every extension value openssl renders for any of the 148 certificates here
# is now compared and none is declined. The function stays rather than the
# call site losing its classification, because the next decline to arrive
# should fail the run and be read, not be absorbed: an empty list of named
# declines is a claim about this trust store, not a property of derx.
#
# This comment used to say that crlDistributionPoints and nameConstraints had
# no renderer for a directoryName. Both have had one since the spaced name
# form landed, and both now render every GeneralName kind, so there is nothing
# left here that openssl renders and derx will not. What remains is the
# opposite shape: values openssl's own decoder refuses, which have no
# rendering to agree with and are asserted by certextdecline below rather than
# counted as declines.
#
# The declines used to be judged by a ceiling instead, and a ceiling is slack a
# defect can sit in: authorityKeyIdentifier's was $ncert/10, 14 here, against 5
# measured, so nine more declines could arrive without failing anything, and
# its agreement floor of 14 would still be clear at 20 of the 29. A count being
# under a bound says nothing about what the items are.

# Which extensions derx answered, and which ones anything here asks openssl
# about. Both lists are accumulated as they go and compared once at the end.
#
# The reason they are not the same list: $EXTSN is derx's own set of decoders
# written out by hand, and every extension-value comparison in this file is
# driven by it. So a seventh decoder could be added to derx.c and no oracle
# would ever be pointed at it: openssl is asked about the six because the six
# are what we decided to decode, which is `zstdf` taking its required-construct
# list from the binary under test. The guard runs the other way round. Every
# `ext=` line derx prints a value for must name an extension openssl was asked
# about, so growing a decoder without growing the oracle fails rather than
# passing quietly.
answered() { # answered FILE -- the extensions derx printed a value for
	sed -E -n 's/^ext=([^:]*):(critical|-):(.*)$/\1\t\3/p' "$1" |
		awk -F'\t' '$2 != "?" { print $1 }' >> "$T/ans.names"
}
: > "$T/ans.names"
: > "$T/ora.names"

named_decline() { # named_decline SHORTNAME ORACLE_BLOCK
	return 1
}

# Counted per extension, because one total over six of them cannot tell an
# extension carried by every certificate from one carried by none. It was
# hiding exactly that: extendedKeyUsage appears in 0 of the 148 certificates
# in the trust store, contributes 0 of the 477 agreements, and nothing in this
# file said so. Three extensions supply 446 of the 477 between them, so the
# total tracks those three and absorbs the rest.
#
# Two groups, kept apart because their floors are of different kinds. The
# generated and hand-built fixtures are inputs this file builds, so their
# counts are fixed and asserted as equalities. The trust store is not ours,
# so each extension gets a floor that scales with $ncert.
for _sn in $EXTSN; do eval "fx_$_sn=0 ag_$_sn=0 dn_$_sn=0"; done

# certexts NAME FILE -- every supported extension the file carries must match
# openssl exactly. Used on the generated fixtures, where declining to decode
# is not an acceptable answer, so a derx that answered "?" to everything would
# fail here.
certexts() {
	_n=$1; _f=$2; _cmp=0
	"$D" cert "$_f" > "$T/d.all" 2>>"$ERRLOG"
	answered "$T/d.all"
	for _sn in $EXTSN; do
		_o=$(oracle_ext "$_f" "$_sn") || continue
		_name=${_o#ext=}; _name=${_name%%:*}
		_d=$(derx_ext "$T/d.all" "$_name")
		if [ "$_o" != "$_d" ]; then
			bad "$_n" "$_sn:" "  oracle: $_o" "  derx:   $_d"
			return
		fi
		eval "fx_$_sn=\$((fx_$_sn + 1))"
		_cmp=$((_cmp + 1))
	done
	if [ "$_cmp" -lt 1 ]; then
		bad "$_n" "no extension was compared: this assertion is vacuous"
	else
		ok "$_n ($_cmp extensions)"
	fi
}

# certextdecline NAME FILE SHORTNAME MARK -- openssl's own decoder refuses
# this extension's value, so `-ext` dumps the octets and there is nothing to
# agree with. derx has to print "?" for the extension and read the rest of the
# certificate. That is a third outcome beside certexts' agreement and
# certstricter's refusal, and until now it had no assertion of its own: every
# rule that only decides whether a value is renderable was therefore
# unchecked, because relaxing one changes no output on any input here.
#
# MARK is the text openssl prints when it DOES render this value. Without it
# the assertion would pass on a fixture openssl rendered perfectly well, as
# long as derx declined it, which is a wrong answer recorded as the right one.
certextdecline() {
	_n=$1; _f=$2; _sn=$3; _mk=$4
	"$D" cert "$_f" > "$T/d.all" 2>"$T/d.err"; _ds=$?; keep "$T/d.err"
	openssl x509 -in "$_f" -inform DER -noout -ext "$_sn" \
		> "$T/e.txt" 2>/dev/null; _os=$?
	_name=$(sed -n '1{s/: critical$//;s/: *$//;p;}' "$T/e.txt")
	_d=$(derx_ext "$T/d.all" "$_name")
	if [ "$_ds" -ne 0 ]; then
		bad "$_n" 'derx refused the certificate:' "$(cat "$T/d.err")"
	elif [ "$_os" -ne 0 ] || [ ! -s "$T/e.txt" ]; then
		bad "$_n" 'openssl printed nothing for this extension'
	elif grep -Fq -- "$_mk" "$T/e.txt"; then
		bad "$_n" 'openssl rendered the value, so this is not a decline:' \
		    "$(cat "$T/e.txt")"
	elif [ "$_d" != "ext=$_name:-:?" ]; then
		bad "$_n" "want ext=$_name:-:?" "got  $_d"
	else
		ok "$_n"
	fi
}

for c in rsa2048-sha256 rsa1024-sha1 rsa3072-sha512 ec256-sha256 ec384-sha384 \
         ec521-sha512 ed25519 longvalidity manyattrs dn-comma dn-spaces \
         dn-utf8 dn-multivalue ext-san ext-ku ext-leaf ext-inhibit \
         ext-pc-req ext-pc-inh ext-pc-both ext-aia ext-aia1 ext-crldp \
         ext-cp ext-cpref ext-pkup-both ext-pkup-nb ext-pkup-na \
         ext-nc ext-nc6 ext-ncmin ext-san-dir ext-san-dir-raw \
         ext-san-dir-fit ext-san-dir-cut ext-san-dir-wide \
         ext-akid-full ext-akid-issuer ext-akid-serial ext-akid-twonames \
         ext-akid-kidserial ext-akid-dnsonly ext-akid-negserial \
         ext-akid-padserial ext-nc-dir ext-crldp-dir ext-crldp-rel \
         ext-crldp-issuer ext-san-rid ext-san-x400 ext-san-edi \
         ext-crldp-edi ext-san-oth ext-crldp-oth ext-crldp-othfb \
         ext-nc-othfb ext-san-othfb ext-san-othnul ext-san-othname pss; do
	# A fixture openssl's generator refused is two assertions that never
	# run, and `continue` left nothing behind to say so: the suite simply
	# reported a smaller number. Counted as skips, so the assertion total
	# at the bottom of this file holds on a machine whose openssl refuses
	# an argument -- a 1024-bit key and SHA-1 are both candidates.
	if [ -f "$T/$c.der" ]; then
		certfields "cert fields: $c" "$T/$c.der"
		certexts   "cert extensions: $c" "$T/$c.der"
	else
		skipt "cert fields: $c"     'the fixture was not generated'
		skipt "cert extensions: $c" 'the fixture was not generated'
	fi
done

# The six whole-table subjects, through the field comparison alone. They carry
# three extensions each, all three already counted many times over, so putting
# them in the loop above would move the per-extension fixture counts by six
# without covering anything new. The coverage they do add is the short-name
# column, and it is the subject line that carries it.
dncarried=$((oidlnn - dndropped))
if [ "$dnn" -ne 6 ]; then
	bad 'every attribute type openssl names' \
	    "$dnn certificates built, expected 6" \
	    'the chunking moved and the assertion total below moved with it'
elif [ "$dncarried" -lt 1000 ]; then
	bad 'every attribute type openssl names' \
	    "$dncarried of $oidlnn attribute types carried, floor 1000" \
	    "openssl refused $dndropped of them as subject values"
else
	ok "every attribute type openssl names: $dncarried of $oidlnn carried across 6 certificates, $dndropped refused by openssl as a subject value"
fi
for c in dnall1 dnall2 dnall3 dnall4 dnall5 dnall6; do
	if [ -f "$T/$c.der" ]; then
		certfields "cert fields: $c" "$T/$c.der"
	else
		skipt "cert fields: $c" 'openssl would not build the subject'
	fi
done

# The ediPartyName shapes openssl refuses, one rule each. Watched red by
# widening dirstring_tag() to take any string tag, which makes the IA5String
# and the odd-length BMPString render, and by dropping the end-of-SEQUENCE
# test, which makes the third-field one render.
for c in edi-ia5:'an IA5String partyName, which DIRECTORYSTRING excludes' \
         edi-imp:'implicit tagging on the partyName' \
         edi-noparty:'a nameAssigner and no partyName' \
         edi-bmpodd:'a BMPString of odd length' \
         edi-third:'a third field after the partyName' \
         edi-empty:'a partyName field holding nothing' \
         edi-twostr:'a partyName field holding two strings'; do
	_f=${c%%:*}
	if [ -f "$T/$_f.der" ]; then
		certextdecline "cert extension declined: ${c#*:}" \
			"$T/$_f.der" subjectAltName EdiPartyName
	else
		skipt "cert extension declined: ${c#*:}" \
		      'the fixture was not generated'
	fi
done

# The same for otherName, where the rule being pinned is that the value's type
# is checked against the type-id instead of being taken as it arrives. The
# mark is different because the rendering openssl would have produced is.
for c in oth-badtype:'an XmppAddr whose value is an IA5String' \
         oth-nul:'an XmppAddr value with a NUL octet in it' \
         oth-tnul:'an XmppAddr value ending in a NUL octet' \
         oth-noval:'a type-id with no value after it' \
         oth-bareval:'a value with no [0] around it' \
         oth-prim0:'a primitive [0] around the value' \
         oth-twoval:'a [0] holding two values' \
         oth-noval0:'a [0] holding nothing' \
         oth-extra:'a third element after the value' \
         oth-noid:'a first element that is not an OID' \
         oth-prim:'a primitive [0] GeneralName'; do
	_f=${c%%:*}
	if [ -f "$T/$_f.der" ]; then
		certextdecline "cert extension declined: ${c#*:}" \
			"$T/$_f.der" subjectAltName othername
	else
		skipt "cert extension declined: ${c#*:}" \
		      'the fixture was not generated'
	fi
done

# ---------------------------------------------------------------------------
# A certificate assembled by hand, byte by byte, because openssl's own
# generator will not produce any of these and they are all real code paths:
#
#   - no version field at all, which is how a v1 certificate is encoded. The
#     absence carries the value, and nothing in /etc/ssl/certs is v1.
#   - an attribute type openssl has no name for (1.2.3.4), which it prints as
#     the dotted OID with the value dumped as "#" plus the hex of the whole
#     DER element, header included.
#   - a 16-bit RSA modulus, so the bit-length calculation is checked somewhere
#     other than a round 2048.
#
# openssl verifies no signature to print these fields, so the signature here
# is the four bytes DE AD BE EF and that is fine.
# ---------------------------------------------------------------------------
der "$T/hand.der" \
 30 81 a7 30 81 8e 02 01 01 30 0d 06 09 2a 86 48 86 f7 0d 01 01 0b 05 00 \
 30 1c 31 0e 30 0c 06 03 2a 03 04 13 05 68 65 6c 6c 6f 31 0a 30 08 06 03 \
 55 04 03 13 01 78 30 1e 17 0d 32 36 30 31 30 31 30 30 30 30 30 30 5a 17 \
 0d 32 37 30 31 30 31 30 30 30 30 30 30 5a 30 1c 31 0e 30 0c 06 03 2a 03 \
 04 13 05 68 65 6c 6c 6f 31 0a 30 08 06 03 55 04 03 13 01 78 30 1e 30 0d \
 06 09 2a 86 48 86 f7 0d 01 01 01 05 00 03 0d 00 30 0a 02 03 00 c1 23 02 \
 03 01 00 01 30 0d 06 09 2a 86 48 86 f7 0d 01 01 0b 05 00 03 05 00 de ad \
 be ef
agree      'hand-built v1 certificate parses'    "$T/hand.der"
certfields 'cert fields: hand-built v1, unknown attribute OID, 16-bit key' \
           "$T/hand.der"

# The same certificate with the commonName's value substituted, which is how
# the string conversions openssl applies before escaping get reached at all.
# The whole file is respelled per case rather than patched in place, because
# changing the value's length moves five enclosing lengths; respelling makes
# the arithmetic visible in one function instead of hidden in offsets.
#
# The 1.2.3.4 attribute stays in every one of these, so each case also
# re-checks the unknown-attribute hex dump.
#
# Two knobs: the commonName's value, as positional arguments, and the two Time
# elements, in $HC_TIME. HC_MOD is the RSA modulus INTEGER. Everything else is
# fixed.
HC_TIME='17 0d 32 36 30 31 30 31 30 30 30 30 30 30 5a
         17 0d 32 37 30 31 30 31 30 30 30 30 30 30 5a'
HC_MOD='02 03 00 c1 23'
# HC_EXP is the publicExponent INTEGER, 65537 as every real RSA key spells it.
# A knob because the component after the modulus had no test at all: derx read
# the modulus, printed a key size and never looked at the rest of the
# RSAPublicKey.
HC_EXP='02 03 01 00 01'
# HC_SIG is the whole signatureValue BIT STRING element. A knob because the
# count of unused bits in it had no check: a certificate holds five BIT STRINGs
# and the rule that the count cannot exceed 7 was on one of them.
HC_SIG='03 05 00 de ad be ef'
# HC_KEY replaces the whole subjectPublicKey BIT STRING, modulus and exponent
# included. Empty means the RSAPublicKey built out of HC_MOD and HC_EXP above.
# A knob because that BIT STRING is the fourth of the certificate's five, and
# the one rule derx has about it had no input.
HC_KEY=''
# The two AlgorithmIdentifiers, the one inside the TBSCertificate and the one
# beside the signature. Knobs because derx reads the algorithm OID out of each
# and had nothing at all to say about the rest of the SEQUENCE.
HC_ALG='30 0d 06 09 2a 86 48 86 f7 0d 01 01 0b 05 00'
HC_KEYALG='30 0d 06 09 2a 86 48 86 f7 0d 01 01 01 05 00'
HC_OUTALG='30 0d 06 09 2a 86 48 86 f7 0d 01 01 0b 05 00'
# The extensions, as a run of complete Extension elements. Empty by default,
# which is also what makes the certificate v1 -- a version field appears only
# when there are extensions to require it.
HC_EXTS=''
# issuerUniqueID [1] and subjectUniqueID [2], both IMPLICIT BIT STRINGs. X.509
# v2 fields that RFC 5280 4.1.2.8 tells conforming CAs not to generate, so
# nothing in /etc/ssl/certs has one and openssl will not make one.
HC_UID=''
# The version field, overridable so a non-minimal encoding of it can be built.
HC_VERFIELD='a0 03 02 01 02'
# Set to 0 around a fixture that is deliberately not valid DER, so the
# template self-check below does not report the intended defect as a problem
# with the harness.
HC_CHECK=1

handcert() { # handcert FILE VALUEHEX...  -- rebuild with this commonName value
	_f=$1; shift
	_vn=$#
	# shellcheck disable=SC2086
	_tn=$(set -- $HC_TIME; echo $#)
	# shellcheck disable=SC2086
	_mn=$(set -- $HC_MOD; echo $#)
	# shellcheck disable=SC2086
	_xn=$(set -- $HC_EXP; echo $#)
	# shellcheck disable=SC2086
	_gn=$(set -- $HC_SIG; echo $#)
	# shellcheck disable=SC2086
	_an=$(set -- $HC_ALG; echo $#)
	# shellcheck disable=SC2086
	_on=$(set -- $HC_OUTALG; echo $#)
	# shellcheck disable=SC2086
	_kn=$(set -- $HC_KEYALG; echo $#)
	# shellcheck disable=SC2086
	_en=$(set -- $HC_EXTS; echo $#)
	# shellcheck disable=SC2086
	_un=$(set -- $HC_UID; echo $#)
	if [ "$_en" -eq 0 ]; then
		_ver=''; _vern=0; _ext=''; _extn=0
	else
		_ver=$HC_VERFIELD
		# shellcheck disable=SC2086
		_vern=$(set -- $HC_VERFIELD; echo $#)
		_ext="a3 $(printf '%02x' $((_en + 2))) 30 $(printf '%02x' $_en) $HC_EXTS"
		_extn=$((_en + 4))
	fi
	# Name = SEQUENCE { SET{ 1.2.3.4=hello } (16), SET{ CN=value } (9+n) }
	_namec=$((16 + 9 + _vn))
	# SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier,
	# BIT STRING { SEQUENCE { modulus, exponent } } }
	_keyc=$((_mn + _xn))
	_key="03 $(printf '%02x' $((_keyc + 3))) 00 30 $(printf '%02x' $_keyc) $HC_MOD $HC_EXP"
	_keyn=$((_keyc + 5))
	if [ -n "$HC_KEY" ]; then
		_key=$HC_KEY
		# shellcheck disable=SC2086
		_keyn=$(set -- $HC_KEY; echo $#)
	fi
	_spki=$((2 + _kn + _keyn))
	# TBS = version serial(3) sigalg issuer validity subject spki exts
	_tbs=$((_vern + 3 + _an + (_namec + 2) + (_tn + 2) + (_namec + 2) \
	        + _spki + _un + _extn))
	# TBS header is three bytes (30 81 xx) because _tbs is always above 127
	# here; the outer sigalg and the signature are whatever HC_OUTALG and
	# HC_SIG spell.
	_all=$((_tbs + 3 + _on + _gn))
	# Both long-form lengths above are one byte, so the whole fixture has to
	# stay under 256. Said out loud rather than discovered as a parse error.
	[ "$_all" -le 255 ] || bad "handcert $_f" \
		"fixture is $_all bytes: too large for a one-byte long-form length"
	# shellcheck disable=SC2086
	der "$_f" 30 81 "$(printf '%02x' $_all)" \
	    30 81 "$(printf '%02x' $_tbs)" \
	    $_ver \
	    02 01 01 \
	    $HC_ALG \
	    30 "$(printf '%02x' $_namec)" \
	      31 0e 30 0c 06 03 2a 03 04 13 05 68 65 6c 6c 6f \
	      31 "$(printf '%02x' $((_vn + 7)))" \
	        30 "$(printf '%02x' $((_vn + 5)))" 06 03 55 04 03 "$@" \
	    30 "$(printf '%02x' $_tn)" $HC_TIME \
	    30 "$(printf '%02x' $_namec)" \
	      31 0e 30 0c 06 03 2a 03 04 13 05 68 65 6c 6c 6f \
	      31 "$(printf '%02x' $((_vn + 7)))" \
	        30 "$(printf '%02x' $((_vn + 5)))" 06 03 55 04 03 "$@" \
	    30 "$(printf '%02x' $((_spki - 2)))" \
	      $HC_KEYALG \
	      $_key \
	    $HC_UID \
	    $_ext \
	    $HC_OUTALG \
	    $HC_SIG
	# A fixture nobody can read proves nothing, so the shape is checked
	# every time the arithmetic above is exercised with new sizes.
	[ "$HC_CHECK" -eq 0 ] || "$D" parse "$_f" >/dev/null 2>&1 \
	  || bad "handcert template for $_f" "derx cannot parse the fixture"
}

# PrintableString "caf" + 0xE9. openssl runs every one-byte-per-character
# type through MBSTRING_ASC, which treats the byte as a code point, so 0xE9
# becomes U+00E9 and prints as \C3\A9 -- Latin-1, not the type's own charset.
handcert "$T/h-printable.der" 13 04 63 61 66 e9
certfields 'cert fields: PrintableString with a high byte' "$T/h-printable.der"
# T61String 0xC1. In T.61 that is a combining acute accent; openssl makes it
# U+00C1, Latin-1 capital A-acute. The oracle decides, not the standard.
handcert "$T/h-t61.der" 14 02 c1 61
certfields 'cert fields: T61String byte 0xC1 is Latin-1, not T.61' "$T/h-t61.der"
# BMPString: UCS-2 big endian, converted to UTF-8 and then hex-escaped.
handcert "$T/h-bmp.der" 1e 06 00 68 00 69 00 e9
certfields 'cert fields: BMPString' "$T/h-bmp.der"
# UniversalString: UCS-4 big endian.
handcert "$T/h-univ.der" 1c 08 00 00 00 68 00 00 00 e9
certfields 'cert fields: UniversalString' "$T/h-univ.der"
# The escapes, one fixture each, all in a UTF8String.
handcert "$T/h-del.der"  0c 03 61 7f 62
certfields 'cert fields: 0x7F escapes as \7F'        "$T/h-del.der"
handcert "$T/h-nul.der"  0c 03 61 00 62
certfields 'cert fields: NUL escapes as \00'         "$T/h-nul.der"
handcert "$T/h-tab.der"  0c 03 61 09 62
certfields 'cert fields: tab escapes as \09'         "$T/h-tab.der"
handcert "$T/h-comma.der" 0c 03 61 2c 62
certfields 'cert fields: comma escapes as backslash' "$T/h-comma.der"
handcert "$T/h-plus.der" 0c 03 61 2b 62
certfields 'cert fields: plus escapes as backslash'  "$T/h-plus.der"
handcert "$T/h-eq.der"   0c 03 61 3d 62
certfields 'cert fields: equals does not escape'     "$T/h-eq.der"
handcert "$T/h-lead.der" 0c 03 20 61 20
certfields 'cert fields: leading and trailing space escape' "$T/h-lead.der"
handcert "$T/h-hash.der" 0c 03 23 61 23
certfields 'cert fields: leading # escapes, trailing # does not' "$T/h-hash.der"
handcert "$T/h-utf8.der" 0c 04 68 c3 a9 69
certfields 'cert fields: UTF8String high bytes escape individually' "$T/h-utf8.der"

# A UTF8String that is not valid UTF-8, and a BMPString of odd length.
# openssl refuses the whole certificate for both, so these are reject cases
# for `derx cert` rather than comparisons -- and the assertion includes
# openssl's refusal, so "we agree it is unreadable" is measured.
certreject() { # certreject NAME FILE
	_n=$1; _f=$2
	"$D" cert "$_f" >/dev/null 2>"$T/d.err"; _ds=$?; keep "$T/d.err"
	openssl x509 -in "$_f" -inform DER -noout -subject >/dev/null 2>&1; _os=$?
	if [ "$_ds" -ne 1 ]; then
		bad "$_n" "want derx exit 1, got $_ds" "$(cat "$T/d.err")"
	elif ! grep -q '^derx: ' "$T/d.err"; then
		bad "$_n" "exit 1 but no 'derx: ' diagnostic"
	elif [ "$_os" -eq 0 ]; then
		bad "$_n" "openssl accepted it, so refusing is ours alone"
	else
		ok "$_n"
	fi
}
handcert "$T/h-badutf8.der" 0c 03 61 ff 62
certreject 'cert: invalid UTF-8 in a UTF8String' "$T/h-badutf8.der"
handcert "$T/h-oddbmp.der" 1e 03 00 61 00
certreject 'cert: BMPString of odd length' "$T/h-oddbmp.der"
handcert "$T/h-surrogate.der" 1e 04 d8 00 dc 00
certreject 'cert: BMPString containing a surrogate' "$T/h-surrogate.der"
handcert "$T/h-overlong.der" 0c 02 c0 af
certreject 'cert: overlong UTF-8 encoding' "$T/h-overlong.der"
# The five str_cp() refusals the coverage check named as unreached. The four
# above were the only ones with a file aimed at them, and they are all in the
# same function: the two length rules and the three code-point rules were
# compiled and never executed.
handcert "$T/h-univ-odd.der" 1c 03 00 00 61
certreject 'cert: UniversalString length not a multiple of 4' "$T/h-univ-odd.der"
handcert "$T/h-univ-big.der" 1c 04 00 11 00 00
certreject 'cert: UniversalString code point above U+10FFFF' "$T/h-univ-big.der"
handcert "$T/h-univ-sur.der" 1c 04 00 00 d8 00
certreject 'cert: UniversalString holding a surrogate' "$T/h-univ-sur.der"
handcert "$T/h-utf8-trunc.der" 0c 02 61 c3
certreject 'cert: UTF8String ending mid-character' "$T/h-utf8-trunc.der"
handcert "$T/h-utf8-cont.der" 0c 03 61 c3 61
certreject 'cert: UTF8String with a byte that is not a continuation' "$T/h-utf8-cont.der"
handcert "$T/h-utf8-sur.der" 0c 03 ed a0 80
certreject 'cert: UTF8String encoding a surrogate' "$T/h-utf8-sur.der"
# Attribute values that are not string types. openssl's X509_NAME template
# draws its line in an odd place -- its ASN1_PRINTABLE mask takes BIT STRING
# and SEQUENCE and dumps them as hex, but refuses INTEGER and VisibleString
# and then declines to read the certificate at all. derx draws a narrower
# line: anything it cannot render as text is refused. So two of these four
# are shared judgements and two are derx being stricter, and the suite says
# which is which rather than averaging them.
handcert "$T/h-intval.der" 02 01 2a
certreject 'cert: INTEGER as an attribute value, refused by both' "$T/h-intval.der"
handcert "$T/h-visval.der" 1a 03 61 62 63
certreject 'cert: VisibleString attribute value, refused by both' "$T/h-visval.der"

certstricter() { # certstricter NAME FILE -- openssl reads it, derx will not
	_n=$1; _f=$2
	"$D" cert "$_f" >/dev/null 2>"$T/d.err"; _ds=$?; keep "$T/d.err"
	openssl x509 -in "$_f" -inform DER -noout -subject >/dev/null 2>&1; _os=$?
	if [ "$_ds" -ne 1 ]; then
		bad "$_n" "want derx exit 1, got $_ds" "$(cat "$T/d.err")"
	elif ! grep -q '^derx: ' "$T/d.err"; then
		bad "$_n" "exit 1 but no 'derx: ' diagnostic"
	elif [ "$_os" -ne 0 ]; then
		bad "$_n" "openssl refused it too, so this is not a divergence"
	else
		ok "$_n"
	fi
}
handcert "$T/h-seqval.der" 30 02 05 00
certstricter 'cert: SEQUENCE attribute value, openssl dumps it and derx will not' \
	"$T/h-seqval.der"
handcert "$T/h-bitval.der" 03 02 00 07
certstricter 'cert: BIT STRING attribute value, openssl dumps it and derx will not' \
	"$T/h-bitval.der"
if [ -f "$T/ext-akid-badtag.der" ]; then
	certstricter 'cert: authority key identifier with a [3] third field' \
		"$T/ext-akid-badtag.der"
else
	skipt 'cert: authority key identifier with a [3] third field' \
	      'the fixture was not generated'
fi

# ---------------------------------------------------------------------------
# The two-digit year, and the two time encodings. RFC 5280 4.1.2.5 splits the
# century at 2050: 50 through 99 mean 19xx and 00 through 49 mean 20xx. Only a
# certificate dated exactly at the boundary can tell the right pivot from one
# that is off by one, and no generated fixture lands there -- openssl's own
# req would emit a GeneralizedTime for anything past 2049.
# ---------------------------------------------------------------------------
HC_TIME='17 0d 34 39 30 31 30 31 30 30 30 30 30 30 5a
         17 0d 35 30 30 31 30 31 30 30 30 30 30 30 5a'
handcert "$T/h-pivot.der" 13 01 78
certfields 'cert fields: UTCTime 49 is 2049 and 50 is 1950' "$T/h-pivot.der"
# GeneralizedTime in both positions, and then one of each, which is a shape a
# real certificate issued near 2050 will have.
HC_TIME='18 0f 32 30 34 39 30 31 30 31 30 30 30 30 30 30 5a
         18 0f 32 30 35 31 30 31 30 31 30 30 30 30 30 30 5a'
handcert "$T/h-gen.der" 13 01 78
certfields 'cert fields: GeneralizedTime in both positions' "$T/h-gen.der"
HC_TIME='17 0d 34 39 31 32 33 31 32 33 35 39 35 39 5a
         18 0f 32 30 35 30 30 31 30 31 30 30 30 30 30 30 5a'
handcert "$T/h-mixed.der" 13 01 78
certfields 'cert fields: UTCTime notBefore, GeneralizedTime notAfter' \
	"$T/h-mixed.der"
# A UTCTime with no seconds. X.680 allows that form; RFC 5280 4.1.2.5 does not,
# and openssl turns out to agree -- it refuses the certificate outright rather
# than defaulting the seconds to zero. Asserted as a shared refusal, which is
# where it belongs; it was written as a derx-is-stricter case and the oracle
# said otherwise.
HC_TIME='17 0b 32 36 30 31 30 31 30 30 30 30 5a
         17 0d 32 37 30 31 30 31 30 30 30 30 30 30 5a'
handcert "$T/h-nosec.der" 13 01 78
certreject 'cert: UTCTime without seconds, refused by both' "$T/h-nosec.der"
HC_TIME='17 0d 32 36 30 31 30 31 30 30 30 30 30 30 5a
         17 0d 32 37 30 31 30 31 30 30 30 30 30 30 5a'

# ---------------------------------------------------------------------------
# A modulus with a redundant leading zero byte. openssl ignores the padding
# and still says 16 bit; derx refuses the INTEGER, because X.690 8.3.2 applies
# in `derx cert` exactly as it does in `derx parse`.
#
# This fixture exists because of a mutation that survived without it: deleting
# the leading-zero scan from int_bits() changed nothing, since a *minimal*
# modulus has at most one pad byte and the two calculations agree there. With
# a second pad byte they disagree -- and with the INTEGER check shared, they
# cannot disagree on anything derx will read, which makes the mutation
# provably equivalent rather than merely untested.
# ---------------------------------------------------------------------------
HC_MOD='02 04 00 00 c1 23'
handcert "$T/h-padmod.der" 13 01 78
certstricter 'cert: modulus with two leading zero bytes' "$T/h-padmod.der"
# A one-byte modulus, so the bit length is counted inside a single byte.
HC_MOD='02 01 7f'
handcert "$T/h-tinymod.der" 13 01 78
certfields 'cert fields: a 7-bit RSA modulus' "$T/h-tinymod.der"
HC_MOD='02 02 00 80'
handcert "$T/h-8bitmod.der" 13 01 78
certfields 'cert fields: an 8-bit RSA modulus needing a sign pad' "$T/h-8bitmod.der"
HC_MOD='02 03 00 c1 23'

# ---------------------------------------------------------------------------
# The publicExponent, which nothing reached. derx read the modulus, printed a
# key size from it and never looked at the rest of the RSAPublicKey, so a key
# with no exponent at all and a key with a NULL after the exponent both came
# out as keybits=16. openssl declines to load either -- `-text` prints "Unable
# to load Public Key" and no Public-Key line -- so the oracle's answer to
# keybits is "-" and derx's was a number. It still reads the certificate, which
# is what makes these two derx being stricter rather than a shared refusal.
#
# Found by running `derx cert` over the 1016 inputs of the corruption sweep and
# comparing against openssl wherever openssl renders all nine fields: four of
# them corrupt the exponent's length or its first content byte, and those four
# were the only disagreements in the sweep.
# ---------------------------------------------------------------------------
HC_EXP=''
handcert "$T/h-noexp.der" 13 01 78
certstricter 'cert: an RSAPublicKey with no publicExponent' "$T/h-noexp.der"
HC_EXP='02 03 01 00 01 05 00'
handcert "$T/h-exptrail.der" 13 01 78
certstricter 'cert: a NULL after the publicExponent' "$T/h-exptrail.der"
HC_EXP='02 03 01 00 01'

# An empty subjectPublicKey BIT STRING, the fourth of the certificate's five.
# derx has one rule about this one and nothing had handed it a key with no
# unused-bits octet, which is also a key with no key in it.
HC_KEY='03 00'
HC_CHECK=0
handcert "$T/h-keyempty.der" 13 01 78
HC_CHECK=1
HC_KEY=''
certreject 'cert: an empty subjectPublicKey BIT STRING' "$T/h-keyempty.der"

# ---------------------------------------------------------------------------
# The signature's unused-bit count, which nothing checked. A certificate holds
# five BIT STRINGs -- subjectPublicKey, keyUsage, the two unique identifiers
# and signatureValue -- and X.690 8.6.2.2's rule that the first content octet
# counts unused bits and so cannot exceed 7 was on keyUsage alone;
# subjectPublicKey's stronger "exactly 0" covers its own case.
#
# openssl puts the boundary in the same place and both sides of it are its
# call: an unused count of 7 reads, 8 does not. 1 through 7 therefore have to
# stay readable here, since refusing them would be derx inventing a divergence.
# ---------------------------------------------------------------------------
HC_SIG='03 05 07 de ad be 80'
handcert "$T/h-sig7.der" 13 01 78
certfields 'cert fields: a signature declaring 7 unused bits, which openssl reads' \
	"$T/h-sig7.der"
HC_SIG='03 05 08 de ad be 00'
handcert "$T/h-sig8.der" 13 01 78
certreject 'cert: a signature declaring 8 unused bits, refused by both' \
	"$T/h-sig8.der"
HC_SIG='03 00'
handcert "$T/h-sig0.der" 13 01 78
certreject 'cert: a signature BIT STRING with no unused-bits octet, refused by both' \
	"$T/h-sig0.der"
HC_SIG='03 05 00 de ad be ef'

# ---------------------------------------------------------------------------
# The two AlgorithmIdentifiers. derx prints the algorithm OID from each and
# said nothing about the rest of the SEQUENCE: the parameters were never read
# and nothing forbade a third component, so a certificate with two NULLs where
# the parameters belong was read happily, and so was one whose outer
# signatureAlgorithm holds a NULL instead of an OID. openssl refuses both, and
# refused six of the inputs in the corruption sweep for the same reason.
#
# Reading an element derx does not print is not idle: it is what puts the
# bytes through hdr(), and requiring nothing after it is what makes the
# SEQUENCE exactly the two components its definition gives it.
# ---------------------------------------------------------------------------
HC_ALG='30 0f 06 09 2a 86 48 86 f7 0d 01 01 0b 05 00 05 00'
handcert "$T/h-algtrail.der" 13 01 78
certreject 'cert: two NULLs in an AlgorithmIdentifier, refused by both' \
	"$T/h-algtrail.der"
# And an end-of-contents element where the parameters belong. It is a DER
# element as far as hdr() is concerned and asn1parse prints it as EOC, so
# `derx parse` reads it and has to; it is not a type X.680 assigns, so
# openssl's ANY refuses it inside a certificate. Three of the corruption
# sweep's inputs are this shape, one for each of the three
# AlgorithmIdentifiers, and they were the last three derx read that openssl
# would not.
HC_ALG='30 0d 06 09 2a 86 48 86 f7 0d 01 01 0b 00 00'
handcert "$T/h-algeoc.der" 13 01 78
agree      'an end-of-contents element in an AlgorithmIdentifier parses' \
	"$T/h-algeoc.der"
certreject 'cert: an end-of-contents element where a parameter belongs, refused by both' \
	"$T/h-algeoc.der"
HC_ALG='30 0d 06 09 2a 86 48 86 f7 0d 01 01 0b 05 00'
HC_KEYALG='30 0f 06 09 2a 86 48 86 f7 0d 01 01 01 05 00 05 00'
handcert "$T/h-keyalgtrail.der" 13 01 78
certreject 'cert: two NULLs in the public key AlgorithmIdentifier, refused by both' \
	"$T/h-keyalgtrail.der"
HC_KEYALG='30 0d 06 09 2a 86 48 86 f7 0d 01 01 01 05 00'
HC_OUTALG='30 02 05 00'
handcert "$T/h-outalg.der" 13 01 78
certreject 'cert: a NULL where the outer signatureAlgorithm OID belongs, refused by both' \
	"$T/h-outalg.der"
HC_OUTALG='30 0f 06 09 2a 86 48 86 f7 0d 01 01 0b 05 00 05 00'
handcert "$T/h-outalgtrail.der" 13 01 78
certreject 'cert: two NULLs in the outer signatureAlgorithm, refused by both' \
	"$T/h-outalgtrail.der"
HC_OUTALG='30 0d 06 09 2a 86 48 86 f7 0d 01 01 0b 05 00'

# ---------------------------------------------------------------------------
# Extensions, hand-built, because openssl's generator cannot be made to emit
# any of these either.
#
# The first is the one that matters. A key usage BIT STRING declaring one
# unused bit, with that bit set to one: 03 02 01 87. openssl's
# ossl_c2i_ASN1_BIT_STRING masks the unused bits to zero as it parses, so it
# reports bits 0, 5 and 6 and not bit 7 -- and without this fixture, deleting
# the unused-bit arithmetic from derx's key usage decoder changed nothing,
# because every other key usage in the suite has its padding bits already
# zero. The mutation survived; this kills it.
# ---------------------------------------------------------------------------
HC_EXTS='30 0b 06 03 55 1d 0f 04 04 03 02 01 87'
handcert "$T/h-kupad.der" 13 01 78
certfields 'cert fields: key usage with a nonzero unused bit' "$T/h-kupad.der"
certexts   'cert extensions: unused bits are masked, not reported' "$T/h-kupad.der"
# All nine key usage bits, which needs two value octets and seven unused bits.
HC_EXTS='30 0c 06 03 55 1d 0f 04 05 03 03 07 ff 80'
handcert "$T/h-ku9.der" 13 01 78
certexts 'cert extensions: all nine key usage bits' "$T/h-ku9.der"
# critical TRUE on an extension, spelled out rather than left to openssl.
HC_EXTS='30 0e 06 03 55 1d 0f 01 01 ff 04 04 03 02 01 86'
handcert "$T/h-kucrit.der" 13 01 78
certfields 'cert fields: critical flag on key usage' "$T/h-kucrit.der"
certexts   'cert extensions: critical key usage' "$T/h-kucrit.der"
# critical FALSE encoded explicitly. DER says the DEFAULT value must be
# omitted, so this is a second encoding of "not critical" and derx refuses it.
HC_EXTS='30 0e 06 03 55 1d 0f 01 01 00 04 04 03 02 01 86'
handcert "$T/h-kucritfalse.der" 13 01 78
certstricter 'cert: critical FALSE encoded explicitly, which DER forbids' \
	"$T/h-kucritfalse.der"
# The two keyUsage BIT STRING rules, which the coverage check found had no
# input: the nine-bit fixture above is the only keyUsage anything built with
# an unusual shape, and it is a valid one. A certificate holds five BIT
# STRINGs and this is the third place where the unused-bits count is read, so
# the two rules here are the same shape as the signature and uniqueID ones
# that were found unreached before.
HC_EXTS='30 09 06 03 55 1d 0f 04 02 03 00'
handcert "$T/h-kuempty.der" 13 01 78
certstricter 'cert: a keyUsage BIT STRING with no unused-bits octet' \
	"$T/h-kuempty.der"
HC_EXTS='30 0b 06 03 55 1d 0f 04 04 03 02 09 80'
handcert "$T/h-ku9unused.der" 13 01 78
certstricter 'cert: a keyUsage declaring 9 unused bits' "$T/h-ku9unused.der"
# policyConstraints with [1] constructed where the second SkipCerts belongs.
# The decoder landed two commits ago with the shapes openssl can generate,
# which are the ones where both fields are primitive.
HC_EXTS='30 11 06 03 55 1d 24 04 0a 30 08 80 01 01 a1 03 02 01 01'
handcert "$T/h-pc-cons.der" 13 01 78
certstricter 'cert: policyConstraints with [1] constructed' "$T/h-pc-cons.der"
# An extension OID openssl has no name for: both sides print it dotted, and
# derx marks the value as one it does not decode.
HC_EXTS='30 0d 06 04 2a 03 04 05 04 05 30 03 01 01 ff'
handcert "$T/h-extunknown.der" 13 01 78
certfields 'cert fields: an extension openssl cannot name either' \
	"$T/h-extunknown.der"
# A version 1 certificate carrying an extension, which is the one place in
# this suite where two readers of the same bytes disagree. RFC 5280 4.1.2.1
# requires version 3 for extensions. openssl reads this file and prints it as
# version 1 with the key usage; GnuTLS certtool refuses it outright with
# "import error: Error in the certificate"; certlint, a sibling repository
# that has both as oracles, refuses it at its parser. derx follows openssl,
# because openssl is this project's declared authority, and that is a fact
# about this repository rather than evidence about which reading is right.
# README.md records the disagreement instead of settling it.
HC_VERFIELD=''
HC_EXTS='30 0b 06 03 55 1d 0f 04 04 03 02 01 86'
handcert "$T/h-v1ext.der" 13 01 78
agree      'version 1 carrying an extension parses'          "$T/h-v1ext.der"
certfields 'cert fields: version 1 carrying an extension'     "$T/h-v1ext.der"
certexts   'cert extensions: an extension in a version 1 certificate' \
	"$T/h-v1ext.der"
HC_VERFIELD='a0 03 02 01 02'
HC_EXTS=''

# The two obsolete unique identifiers, which derx skips rather than prints.
# Nothing else in the suite reaches that loop: deleting it left every
# assertion green until this fixture existed.
HC_UID='81 02 00 07 82 02 00 03'
HC_EXTS='30 0b 06 03 55 1d 0f 04 04 03 02 01 86'
handcert "$T/h-uid.der" 13 01 78
certfields 'cert fields: issuerUniqueID and subjectUniqueID are skipped' \
	"$T/h-uid.der"
certexts   'cert extensions: an extension after both unique IDs' "$T/h-uid.der"

# And the unused-bit rule on the two BIT STRINGs this loop skips. The comment
# above the signature's version of it names all five BIT STRINGs in a
# certificate and the fix reached one of them, so these two were skipped
# without being read: derx printed nine field lines for a uniqueID declaring
# 255 unused bits. openssl draws the line in the same place as it does for the
# signature, measured either side of it: 7 reads, 8 does not, and a uniqueID
# with no unused-bits octet does not. Both identifiers are asserted, because
# one loop body skipping both is exactly the shape where a fix lands on the
# first and the second keeps the defect.
HC_UID='81 02 07 80 82 02 00 03'
handcert "$T/h-uid7.der" 13 01 78
certfields 'cert fields: an issuerUniqueID declaring 7 unused bits, which openssl reads' \
	"$T/h-uid7.der"
HC_UID='81 02 08 00 82 02 00 03'
handcert "$T/h-uid8.der" 13 01 78
certreject 'cert: an issuerUniqueID declaring 8 unused bits, refused by both' \
	"$T/h-uid8.der"
HC_UID='81 02 00 07 82 02 ff 00'
handcert "$T/h-suid255.der" 13 01 78
certreject 'cert: a subjectUniqueID declaring 255 unused bits, refused by both' \
	"$T/h-suid255.der"
HC_UID='81 00 82 02 00 03'
handcert "$T/h-uidempty.der" 13 01 78
certreject 'cert: an issuerUniqueID with no unused-bits octet, refused by both' \
	"$T/h-uidempty.der"
HC_UID=''

# ---------------------------------------------------------------------------
# Six places where an element carries more than the structure allows. All of
# them exist because a mutation survived without them: deleting the
# "unexpected trailing bytes" check from the cursor's rd_end() left every
# assertion green, since nothing in the suite had any trailing bytes anywhere.
#
# openssl refuses five of the six outright -- its template-driven decoder is
# exact about how many components a SEQUENCE has -- so those are shared
# judgements. The sixth, a NULL sitting after the whole certificate, openssl
# reads happily, taking the first object in the file and ignoring the rest.
# ---------------------------------------------------------------------------
HC_EXTS='30 0d 06 03 55 1d 0f 04 04 03 02 01 86 05 00'
handcert "$T/h-exttrail.der" 13 01 78
certreject 'cert: a NULL after an extension value, refused by both' \
	"$T/h-exttrail.der"
HC_EXTS='30 0b 06 03 55 1d 0f 04 04 03 02 01 86'
# A non-minimal version INTEGER: 02 02 00 02 instead of 02 01 02.
HC_VERFIELD='a0 04 02 02 00 02'
HC_CHECK=0
handcert "$T/h-vernonmin.der" 13 01 78
HC_CHECK=1
certreject 'cert: non-minimal version INTEGER, refused by both' \
	"$T/h-vernonmin.der"
# A second INTEGER inside the version field.
HC_VERFIELD='a0 06 02 01 02 02 01 02'
handcert "$T/h-vertwo.der" 13 01 78
certreject 'cert: two INTEGERs in the version field, refused by both' \
	"$T/h-vertwo.der"
HC_VERFIELD='a0 03 02 01 02'
HC_EXTS=''
# Four more refusals the coverage check named, three of them through knobs
# this template already had.
#
# A version INTEGER of six bytes. int_value() takes five, because the value
# it returns is an unsigned long and a count that wide is not a count, and
# nothing had ever handed it one.
HC_EXTS='30 0b 06 03 55 1d 0f 04 04 03 02 01 86'
HC_VERFIELD='a0 08 02 06 00 ff ff ff ff ff'
handcert "$T/h-verbig.der" 13 01 78
certstricter 'cert: a version INTEGER too wide for a count' "$T/h-verbig.der"
HC_VERFIELD='a0 03 02 01 02'
# An extension critical flag of 01. DER has FF for true, and the explicit
# FALSE beside this one was the only BOOLEAN value anything tested:
# bool_true_or_die refuses three different ways and two of the three had a
# file aimed at them.
# HC_CHECK off: 01 is not a DER BOOLEAN anywhere, so `derx parse` refuses the
# whole file and the template self-check would report the intended defect.
HC_EXTS='30 0e 06 03 55 1d 0f 01 01 01 04 04 03 02 01 86'
HC_CHECK=0
handcert "$T/h-crit01.der" 13 01 78
HC_CHECK=1
certstricter 'cert: a critical flag of 01, where DER has FF' "$T/h-crit01.der"
HC_EXTS=''
# A notBefore of month 13. The digits and the trailing Z were checked and the
# date itself was not, so every assertion passed over a timestamp derx would
# have printed as month 13 of 2026.
HC_TIME='17 0d 32 36 31 33 30 31 30 30 30 30 30 30 5a
         17 0d 32 37 30 31 30 31 30 30 30 30 30 30 5a'
handcert "$T/h-mon13.der" 13 01 78
certstricter 'cert: a notBefore in month 13' "$T/h-mon13.der"
HC_TIME='17 0d 32 36 30 31 30 31 30 30 30 30 30 30 5a
         17 0d 32 37 30 31 30 31 30 30 30 30 30 30 5a'
# And an empty file through `derx cert`, which has its own refusal: `derx
# parse` of the same file says "no DER element" and was the only one of the
# two anything ran.
: > "$T/h-empty.der"
certreject 'cert: an empty file, refused by both' "$T/h-empty.der"

# A third Time in the validity SEQUENCE.
HC_TIME='17 0d 32 36 30 31 30 31 30 30 30 30 30 30 5a
         17 0d 32 37 30 31 30 31 30 30 30 30 30 30 5a
         17 0d 32 38 30 31 30 31 30 30 30 30 30 30 5a'
handcert "$T/h-threetimes.der" 13 01 78
certreject 'cert: three timestamps in the validity SEQUENCE, refused by both' \
	"$T/h-threetimes.der"
HC_TIME='17 0d 32 36 30 31 30 31 30 30 30 30 30 30 5a
         17 0d 32 37 30 31 30 31 30 30 30 30 30 30 5a'
# A third element in an attribute: OID, value, and then a NULL.
handcert "$T/h-atvtrail.der" 13 01 78 05 00
certreject 'cert: a NULL after an attribute value, refused by both' \
	"$T/h-atvtrail.der"
# And bytes after the certificate itself.
handcert "$T/h-base.der" 13 01 78
cat "$T/h-base.der" > "$T/h-after.der"
der "$T/nullel" 05 00
cat "$T/nullel" >> "$T/h-after.der"
certstricter 'cert: a NULL after the certificate' "$T/h-after.der"

# A distinguished name with more attributes than MAXATV, which derx refuses
# by name rather than printing. openssl reads it, so this is a place derx is
# stricter, and it is the only input anywhere that reaches the bound.
# print_name() sizes its array to a counting pass over the name now, so the
# bound is what keeps the length of that array off the input: without it a
# certificate decides how much stack derx asks for. 257 attributes is one
# past it; the structural reader has no opinion about how many there are, so
# the same file is an agreement for `derx parse`.
#
# 257 alone left the bound slack in the other direction. Every value of
# MAXATV from 25 to 256 leaves the whole suite green: 25 is the largest name
# any other input has, dn-all-types with one attribute of each type openssl
# names, and the next input up is this one at 257. Measured at 25, 26 and
# 255, all green, against 6 which fails the three dn-all-types assertions.
# That is 232 values and one behaviour, so a cap of 32 would have passed
# everything while refusing names openssl reads.
#
# A name of exactly 256 closes it from below: with the cap anywhere under
# 256 this certificate is refused instead of printed, and with it anywhere
# above, the 257 case below is printed instead of refused. 256 is the only
# value that passes both.
subj256=''
i=0
while [ "$i" -lt 256 ]; do subj256="$subj256/CN=a"; i=$((i + 1)); done
if openssl req -x509 -nodes -newkey rsa:2048 -keyout "$T/at256.key" \
     -subj "$subj256" -outform DER -out "$T/at256.der" >/dev/null 2>&1; then
	agree      'a name with 256 attributes parses' "$T/at256.der"
	certfields 'cert fields: a name with exactly as many attributes as derx holds' \
		"$T/at256.der"
else
	skipt 'a name with 256 attributes parses' 'openssl req refused the subject'
	skipt 'cert fields: a name with exactly as many attributes as derx holds' \
	      'openssl req refused the subject'
fi

manysubj=''
i=0
while [ "$i" -lt 257 ]; do manysubj="$manysubj/CN=a"; i=$((i + 1)); done
if openssl req -x509 -nodes -newkey rsa:2048 -keyout "$T/many.key" \
     -subj "$manysubj" -outform DER -out "$T/many.der" >/dev/null 2>&1; then
	agree        'a name with 257 attributes parses' "$T/many.der"
	certstricter 'cert: a name with more attributes than derx will hold' \
		"$T/many.der"
else
	skipt 'a name with 257 attributes parses' 'openssl req refused the subject'
	skipt 'cert: a name with more attributes than derx will hold' \
	      'openssl req refused the subject'
fi

# `derx cert` on things that are DER but are not certificates.
for f in csr rsakey pkcs8 eckey ecparam; do
	if [ ! -f "$T/$f.der" ]; then
		skipt "cert: refuses a $f, which is DER but not a certificate" \
		      'the fixture was not generated'
		continue
	fi
	"$D" cert "$T/$f.der" >/dev/null 2>"$T/d.err"; s=$?; keep "$T/d.err"
	if [ "$s" -eq 1 ] && grep -q '^derx: ' "$T/d.err"; then
		ok "cert: refuses a $f, which is DER but not a certificate"
	else
		bad "cert: refuses a $f, which is DER but not a certificate" \
		    "exit $s" "$(cat "$T/d.err")"
	fi
done

# ---------------------------------------------------------------------------
# The whole trust store through `derx cert`.
# ---------------------------------------------------------------------------
if [ "$ncert" -ge 100 ]; then
	fbad=0; ffirst=''; fcnt=0
	for f in "$T"/corpus/*.der; do
		"$D" cert "$f" > "$T/d.all" 2>>"$ERRLOG" || { fbad=$((fbad + 1))
			[ -n "$ffirst" ] || ffirst="$f (derx cert failed)"; continue; }
		grep -vE '^ext\+?=' "$T/d.all" > "$T/d.out"
		oracle_fields "$f" > "$T/o.out"
		sed -E -n 's/^ext=([^:]*:(critical|-)):.*/ext=\1/p' "$T/d.all" > "$T/d.ext"
		oracle_extnames "$T/txt" > "$T/o.ext"
		if cmp -s "$T/d.out" "$T/o.out" && cmp -s "$T/d.ext" "$T/o.ext"; then
			fcnt=$((fcnt + 1))
		else
			fbad=$((fbad + 1))
			if [ -z "$ffirst" ]; then
				ffirst=$f
				cp "$T/d.out" "$T/f-derx"; cp "$T/o.out" "$T/f-ssl"
				cat "$T/d.ext" >> "$T/f-derx"; cat "$T/o.ext" >> "$T/f-ssl"
			fi
		fi
	done
	if [ "$fcnt" -lt 100 ]; then
		bad 'cert fields: the whole trust store' \
		    "only $fcnt certificates compared, $fbad failed"
	elif [ "$fbad" -ne 0 ]; then
		bad 'cert fields: the whole trust store' "first failure: $ffirst" \
		    "$(diff "$T/f-ssl" "$T/f-derx" 2>/dev/null | head -12)"
	else
		ok "cert fields: $fcnt certificates, 9 fields and every extension name"
	fi

	# Extension values across the corpus. Here, unlike the fixtures,
	# declining is allowed: one certificate has a DirName in its
	# subjectAltName and five have an authority key identifier carrying an
	# issuer name and serial, which openssl renders with a DirName too, and
	# derx has no renderer for openssl's slash-separated form. So both
	# numbers are asserted, because a derx that answered "?" to everything
	# would otherwise pass this group while failing nothing.
	#
	# The declines used to include a class that was structural: openssl
	# needed more than one line and derx's format had nowhere to put it,
	# which excused the extension without anybody having decided to. The
	# ext+= form removes that excuse, so every decline here is now a gap
	# this repository names.
	eagree=0; edecline=0; ewrong=0; efirst=''
	for f in "$T"/corpus/*.der; do
		"$D" cert "$f" > "$T/d.all" 2>>"$ERRLOG" || continue
		answered "$T/d.all"
		for sn in $EXTSN; do
			o=$(oracle_ext "$f" "$sn") || continue
			name=${o#ext=}; name=${name%%:*}
			d=$(derx_ext "$T/d.all" "$name")
			# Only one comparison here: the second arm used to be
			# `[ "$d" = "ext=$name:${o#*:}" ]`, which rebuilds the
			# very string the first arm already tested, so it could
			# never be reached.
			if [ "$o" = "$d" ]; then
				eagree=$((eagree + 1))
				eval "ag_$sn=\$((ag_$sn + 1))"
			else
				case $d in
				*:'?')
				   # Classified rather than counted: openssl
				   # rendered this value, so see named_decline
				   # above for which declines anything here has
				   # named. The whole block goes in, not just
				   # its first line, because the text that
				   # names the gap can be on any line of it:
				   # the DirName of a full authority key
				   # identifier is on the third.
				   if named_decline "$sn" "$o"; then
					edecline=$((edecline + 1))
					eval "dn_$sn=\$((dn_$sn + 1))"
				   else
					ewrong=$((ewrong + 1))
					[ -n "$efirst" ] || efirst="$f $sn: derx answered ? where openssl printed a value: [$o]"
				   fi ;;
				*) ewrong=$((ewrong + 1))
				   [ -n "$efirst" ] || efirst="$f $sn: oracle [$o] derx [$d]" ;;
				esac
			fi
		done
	done
	if [ "$ewrong" -ne 0 ]; then
		bad 'cert extension values across the trust store' \
		    "$ewrong disagreements, $eagree agreements, $edecline declined" \
		    "$efirst"
	else
		# This line claims one thing only: nothing disagreed. It used to
		# carry the thresholds too, and when those moved to the
		# per-extension block below it was briefly left saying
		# "ok cert extension values: 328 agree, 155 declined" about a
		# derx with its subject key identifier decoder deleted. The
		# counts belong in the table below, next to the floors that
		# judge them.
		ok "cert extension values: $((eagree + edecline)) compared, $ewrong disagreed with openssl"
	fi
fi

# ---------------------------------------------------------------------------
# The same thirteen extensions, counted one at a time.
#
# What this replaces was a floor of two agreements per certificate and a
# ceiling of twenty declines over the whole group. Both held, and neither
# could see which of the six extensions was being exercised: an extension with
# three cases and one with three thousand both read as "agrees", and the total
# tracks whichever is largest. The first run of the per-extension count found
# extendedKeyUsage at 0 agreements and 0 declines over the entire trust store,
# because a CA root does not carry one, and its whole coverage anywhere in
# this suite is the single generated leaf fixture. The aggregate 477 said
# nothing about that and could not have.
#
# Measured over the 148 certificates in /etc/ssl/certs on this machine and the
# 27 fixtures that carry a supported extension. The store's own size moves, so
# the agreement figures move with it. The fixture column is the one this file
# asserts as an equality below, and it was stale here by five while the
# equalities were right, so it is now copied from a run rather than kept by
# hand:
#
#   extension                 agree  decline  per cert  floor      fixtures
#   basicConstraints            148        0     1.000  ncert*4/5        51
#   keyUsage                    145        0     0.980  ncert*4/5         7
#   extendedKeyUsage              0        0     0.000  0                 1
#   subjectKeyIdentifier        147        0     0.993  ncert*4/5        51
#   authorityKeyIdentifier       34        0     0.230  ncert/10         46
#   subjectAltName                3        0     0.020  1                 8
#   inhibitAnyPolicy              0        0     0.000  0                 1
#   policyConstraints             0        0     0.000  0                 3
#   authorityInfoAccess           1        0     0.007  0                 1
#   crlDistributionPoints        12        0     0.081  ncert/20          4
#   certificatePolicies           7        0     0.047  ncert/30          2
#   privateKeyUsagePeriod         1        0     0.007  0                 3
#   nameConstraints               0        0     0.000  0                 4
#
# The trust-store floors are fractions of $ncert rather than the measured
# numbers because the check above deliberately accepts a store of as few as
# 100 certificates, and a floor of 148 would call a thinned store a broken
# derx. 4/5 of ncert sits under the lowest of the three near-universal rates
# (0.980) with room for a store carrying a few more exceptions than this one;
# ncert/10 is half the measured authorityKeyIdentifier rate.
#
# The declines have no ceiling. They had one, and it was slack: 14 permitted
# against 5 measured for authorityKeyIdentifier, so nine real declines could
# arrive and fail nothing, with the agreement floor of 14 still clear at 20 of
# the 29. Each decline now has to match a gap this repository names, and any
# other decline is a disagreement. Which it is depends on the item, not on a
# count.
#
# authorityInfoAccess is floored at 0 for the same reason extendedKeyUsage is,
# and for once the number is 1 rather than 0: exactly one of the 148
# certificates carries one. A floor of 1 on a store this file accepts at 100
# certificates would be a floor resting on that single certificate staying in
# it.
#
# subjectAltName's floor is 1, the honest minimum: below 1 the extension is
# not exercised by this group at all. Its 3 agreements are the whole of its
# trust-store coverage and it is meant to go red if the store stops carrying
# a leaf certificate. The third of the three is Izenpe.com, whose DirName
# used to be the decline in the row beside it.
#
# extendedKeyUsage is floored at 0 here and at its exact fixture count below.
# A floor of 1 on the trust store would be a floor that has never been met,
# and raising the corpus to meet it means putting a leaf certificate in
# /etc/ssl/certs, which is not ours to edit.
# ---------------------------------------------------------------------------
# The fixture counts are exact. These inputs are built by this file: openssl's
# generator makes ext-san, ext-ku and ext-leaf, and the hand-built templates
# make the key usage cases. Nothing outside the repository can move them, so a
# floor would be weaker than an equality for no gain, and any edit that drops
# a fixture has to come here and say so.
fxexp_basicConstraints=60
fxexp_keyUsage=7
fxexp_extendedKeyUsage=1
fxexp_subjectKeyIdentifier=60
fxexp_authorityKeyIdentifier=55
fxexp_subjectAltName=13
fxexp_inhibitAnyPolicy=1
fxexp_policyConstraints=3
fxexp_authorityInfoAccess=2
fxexp_crlDistributionPoints=7
fxexp_certificatePolicies=2
fxexp_privateKeyUsagePeriod=3
fxexp_nameConstraints=5

ebad=''
# Nine, counted, not assumed. A per-extension check that iterates $EXTSN cannot
# see a name deleted from $EXTSN: the row disappears along with its floor.
# Deleting keyUsage from the list was tried, and this group reported "330
# agree, 6 declined" and passed, because the old aggregate floor was two
# agreements per certificate and 330 clears 300 comfortably. The four key
# usage fixtures did fail, through certexts' vacuity guard, so the suite went
# red, but nothing anywhere said that an extension's oracle had stopped
# running. This line does.
# shellcheck disable=SC2086
enames=$(set -- $EXTSN; echo $#)
if [ "$enames" -ne 13 ]; then
	bad 'per-extension counts' \
	    "EXTSN names $enames extensions, not the 13 derx decodes:" \
	    "a name removed from the list removes its floor with it"
fi
for sn in $EXTSN; do
	eval "a=\$ag_$sn; d=\$dn_$sn; x=\$fx_$sn; e=\$fxexp_$sn"
	# The fixture equality is checked either way; the trust-store floors
	# only when the trust-store group ran at all. Without this, an absent
	# /etc/ssl/certs would report six floor failures underneath the one
	# assertion that already says the store is missing, and the real
	# message would be the hardest of the seven to find.
	if [ "$ncert" -lt 100 ]; then
		[ "$x" -eq "$e" ] || ebad="$ebad
$sn: $x fixture agreements, expected exactly $e"
		continue
	fi
	case $sn in
	basicConstraints|keyUsage|subjectKeyIdentifier) amin=$((ncert * 4 / 5)) ;;
	authorityKeyIdentifier)                         amin=$((ncert / 10)) ;;
	subjectAltName)                                 amin=1 ;;
	# Neither of these appears anywhere in /etc/ssl/certs: a root does
	# not carry an extendedKeyUsage and none of the 148 has an
	# inhibitAnyPolicy. A floor of 1 would be a floor that has never
	# been met, and the fixture equality below is what covers both.
	extendedKeyUsage|inhibitAnyPolicy|policyConstraints) amin=0 ;;
	authorityInfoAccess)                            amin=0 ;;
	# 12 of the 148 carry one, so a tenth of the store is about half the
	# measured rate, the same margin authorityKeyIdentifier's floor has.
	crlDistributionPoints)                          amin=$((ncert / 20)) ;;
	# 7 of the 148, so a thirtieth of the store is a little under half the
	# measured rate.
	certificatePolicies)                            amin=$((ncert / 30)) ;;
	# 1 of the 148, Entrust's 2006 root. PLAN.md said nothing in the trust
	# store carried this extension, which was wrong, and the floor is 0
	# because a store this file accepts at 100 certificates cannot be
	# asked to keep that one.
	privateKeyUsagePeriod)                          amin=0 ;;
	# None of the 148, so the three fixtures are all of its coverage.
	nameConstraints)                                amin=0 ;;
	esac
	# The declines have no ceiling, because a ceiling is the wrong
	# instrument: an extra decline is a defect or it is not, and that
	# depends on what the item is rather than on how many arrived. There
	# used to be two classes and the larger of the two was openssl needing
	# more than one line for the value, which excused the extension without
	# anybody deciding to. That class is gone with the arrival of the ext+=
	# form, so every decline counted here is a gap this repository names,
	# recognised by what openssl printed. Any other decline was counted as
	# a disagreement by the loop above.
	printf '      %-24s trust store: %3d agree (floor %d), %d declined, all named  fixtures: %d\n' \
	    "$sn" "$a" "$amin" "$d" "$x"
	printf '      %-24s trust store: %3d agree (floor %d), %d declined, all named  fixtures: %d\n' \
	    "$sn" "$a" "$amin" "$d" "$x" >> "$T/out.lines"
	[ "$a" -ge "$amin" ] || ebad="$ebad
$sn: $a agreements over $ncert certificates, floor $amin"
	[ "$x" -eq "$e" ] || ebad="$ebad
$sn: $x fixture agreements, expected exactly $e"
done
if [ -n "$ebad" ]; then
	bad 'per-extension counts' "$ebad"
else
	ok 'per-extension counts: thirteen extensions, each above its own floor'
fi

# derx answered only where openssl was asked. See answered() above: the six
# extensions compared one at a time are the six derx decodes, so the oracle
# is pointed wherever derx has a decoder and nowhere else, and a seventh
# decoder would be judged by nothing. Both lists have to be non-empty as
# well, since two empty sets have no difference either.
sort -u "$T/ans.names" > "$T/ans.sorted"
sort -u "$T/ora.names" > "$T/ora.sorted"
unjudged=$(comm -23 "$T/ans.sorted" "$T/ora.sorted")
if [ ! -s "$T/ans.sorted" ] || [ ! -s "$T/ora.sorted" ]; then
	bad 'every extension value derx prints has an oracle' \
	    "derx answered for $(wc -l < "$T/ans.sorted") extensions and openssl" \
	    "was asked about $(wc -l < "$T/ora.sorted"): an empty list compares clean"
elif [ -n "$unjudged" ]; then
	bad 'every extension value derx prints has an oracle' \
	    'derx printed a value for an extension nothing in this file compares:' \
	    "$unjudged" \
	    'add it to EXTSN with its openssl short name, or print ? for it'
else
	ok "every extension value derx prints has an oracle ($(wc -l < "$T/ans.sorted") of $(wc -l < "$T/ora.sorted") extensions answered)"
fi

# ===========================================================================
# 7. malformed input: both programs refuse
# ===========================================================================
der "$T/m.der" 30
reject 'truncated: identifier with no length' "$T/m.der"
der "$T/m.der" 30 05 05 00
reject 'truncated: content shorter than length' "$T/m.der"
# Short by exactly one byte. Three bytes missing is caught by a bounds check
# that is off by one; one byte missing is not, and it is the overread that
# actually happens -- a length field describing one more byte than arrived.
der "$T/m.der" 04 03 61 62
reject 'truncated: content short by exactly one byte' "$T/m.der"
# Same, but one level down, so the byte past the end is a sibling's tag rather
# than a byte past the allocation. ASan cannot see this one; the oracle can.
der "$T/m.der" 30 04 04 03 61 62 05 00
reject 'child short by one byte reads into its sibling' "$T/m.der"
der "$T/m.der" 04 82 01
reject 'truncated: long-form length cut short' "$T/m.der"
der "$T/m.der" 04 84 7f ff ff ff 41
reject 'length declares 2GB in a 7 byte file' "$T/m.der"
# The SEQUENCE declares two content bytes and the OCTET STRING inside it
# declares five. Caught because hdr() is given the parent's end rather than
# the file's: with the file's end this would read into whatever follows.
der "$T/m.der" 30 02 04 05
reject 'child runs past its parent' "$T/m.der"
der "$T/m.der" 05 00 ff
reject 'trailing garbage after a complete element' "$T/m.der"
der "$T/m.der" 04 ff 41
reject 'length octet 0xff is reserved' "$T/m.der"
: > "$T/m.der"
reject 'empty input' "$T/m.der"
der "$T/m.der" 1f ff ff ff ff ff ff ff ff ff 7f 00
reject 'tag number wider than 64 bits' "$T/m.der"
# And the other of the two bounds on a tag number, which had no input aimed
# at it: 2^32 + 5, ten septets' worth short of the 64-bit check above, so it
# leaves the accumulator loop intact and fails only the width derx prints a
# tag at. Both call sites printed the same text until now, and the refusal
# census reads distinct format strings, so the format read as reached while
# this site was untested. Deleting the check left the suite at 427 passed, 0
# failed and derx printing `prim: NULL` for these bytes, the tag number
# truncated into an unsigned: a wrong answer, where openssl refuses with
# "header too long".
der "$T/m.der" 1f 90 80 80 80 05 00
reject 'tag number wider than the 32 bits derx prints' "$T/m.der"

# A chain of nested SEQUENCEs, each a valid wrapper for the next, is the
# shape that turns recursion into a stack overflow. openssl stops at a
# printed depth of 128 (ASN1_PARSE_MAXDEPTH) and so does derx, so both the
# accepted and the refused side of that boundary are the oracle's call.
# Built by awk rather than by der(), which spends a subprocess per byte: at
# 4000 levels that is 16000 of them. awk emits the headers outermost-first
# after computing the lengths innermost-first.
nest() { # nest FILE DEPTH -- DEPTH SEQUENCEs wrapping a NULL
	awk -v d="$2" 'function emit(c) { printf "%c", c }
	BEGIN {
		n = 2; k = 0
		for (i = 0; i < d; i++) {
			if (n < 128)      { hdr[k++] = sprintf("48 %d", n); n += 2 }
			else if (n < 256) { hdr[k++] = sprintf("48 129 %d", n); n += 3 }
			else              { hdr[k++] = sprintf("48 130 %d %d", \
						int(n / 256), n % 256); n += 4 }
		}
		for (i = k - 1; i >= 0; i--) {
			split(hdr[i], f, " ")
			for (j = 1; j in f; j++) emit(f[j] + 0)
		}
		emit(5); emit(0)
	}' > "$1"
}
nest "$T/n128.der" 128
agree 'nesting 128 deep, accepted by both' "$T/n128.der"
nest "$T/n129.der" 129
reject 'nesting 129 deep, refused by both' "$T/n129.der"
nest "$T/n4000.der" 4000
reject 'nesting 4000 deep is a diagnostic, not a stack overflow' "$T/n4000.der"

# ===========================================================================
# 8. valid BER that is not valid DER: openssl accepts, derx refuses
# ===========================================================================
# Every one of these is a second encoding of a value that DER already has one
# encoding for. The assertion includes openssl's exit 0, so "openssl is more
# permissive here" stays a measured fact.
der "$T/s.der" 30 80 05 00 00 00
stricter 'indefinite length (BER only)'              "$T/s.der"
der "$T/s.der" 04 81 05 68 65 6c 6c 6f
stricter 'long-form length for a length under 128'   "$T/s.der"
der "$T/s.der" 04 89 00 00 00 00 00 00 00 00 01 41
stricter 'long-form length with leading zero octets' "$T/s.der"
der "$T/s.der" 02 02 00 7f
stricter 'INTEGER with a redundant leading 00'       "$T/s.der"
der "$T/s.der" 02 02 ff ff
stricter 'INTEGER with a redundant leading FF'       "$T/s.der"
der "$T/s.der" 02 00
stricter 'INTEGER of zero length'                    "$T/s.der"
der "$T/s.der" 01 01 01
stricter 'BOOLEAN true encoded as 01, not FF'        "$T/s.der"
der "$T/s.der" 01 02 ff ff
stricter 'BOOLEAN of two bytes'                      "$T/s.der"
der "$T/s.der" 06 00
stricter 'OID of zero length'                        "$T/s.der"
der "$T/s.der" 06 03 2a 80 01
stricter 'OID arc padded with a zero septet'         "$T/s.der"
der "$T/s.der" 06 04 2a 86 48 87
stricter 'OID content ending mid-arc'                "$T/s.der"
der "$T/s.der" 24 06 04 01 61 04 01 62
stricter 'constructed OCTET STRING (BER segmenting)' "$T/s.der"
der "$T/s.der" 9f 80 01 00
stricter 'high tag number padded with a zero septet' "$T/s.der"
der "$T/s.der" 5f 01 00
stricter 'high tag number form used for tag 1'       "$T/s.der"

# ===========================================================================
# 9. the half openssl cannot judge: derx never crashes
# ===========================================================================
# Exit status 0 means parsed, 1 means refused, 2 means a usage error. Anything
# else is a defect: 86 is the sanitizers (see the Makefile -- that number
# exists because a sanitizer abort otherwise exits 1 and is indistinguishable
# from a clean refusal), and anything above 128 is death by signal.
#
# Forbidding a status above 2 is all this used to do, and that is a check
# with nothing on the other side of it: a program that exits 1 for every
# input, prints nothing and reads none of them passes both sweeps. Measured
# against a three-line stub: 1,524 inputs, two passes, nothing read.
#
# So the outcomes are counted apart and each sweep says what it expects of
# them. Every refusal has to carry its diagnostic, which is the same
# requirement `reject` makes and the thing the stub cannot produce; every
# prefix of a certificate has to be refused, since a file that stops in the
# middle of an element is one derx cannot read fully; and the corruption
# sweep has to leave most of its inputs still readable, or it is corrupting
# the file into something no code path reaches.
# The fifth and sixth arguments are the split itself, where it is known
# exactly, and empty where it is not. A floor is slack a defect can sit in:
# the corruption sweep's accept floor is the file's size, 508, against 892
# measured, so a change that refused 380 more of these inputs would pass it,
# and the one thing a passing run cannot see is a floor. The split is a
# function of the certificate's structure rather than of its key, measured
# over six freshly generated certificates: 508 bytes, 124 refused and 892
# parsed, the same three numbers every time. So it is asserted as an equality
# whenever the generated certificate is that size, and the floors are the
# fallback for the day openssl sizes it differently. Which of the two ran is
# in the ok line, because a check that quietly weakens itself is worse than
# the floor it replaced.
sweep() { # sweep NAME DIR MINREFUSE MINACCEPT [EXACTREF EXACTACC]
	_n=$1; _dir=$2; _minr=$3; _mina=$4; _eref=${5:-}; _eacc=${6:-}
	_bad=0; _cnt=0; _ref=0; _acc=0; _mute=0; _worst=''
	for _f in "$_dir"/*; do
		[ -f "$_f" ] || continue
		_cnt=$((_cnt + 1))
		"$D" parse "$_f" >/dev/null 2>"$T/s.err"; _s=$?; keep "$T/s.err"
		case $_s in
		0) _acc=$((_acc + 1)) ;;
		1) _ref=$((_ref + 1))
		   if ! grep -q '^derx: ' "$T/s.err"; then
			_mute=$((_mute + 1))
			[ -n "$_worst" ] || _worst="$_f: exit 1 with no 'derx: ' diagnostic"
		   fi ;;
		*) _bad=$((_bad + 1)); _worst="$_f exited $_s" ;;
		esac
	done
	if [ "$_cnt" -lt 2 ]; then
		bad "$_n" "only $_cnt inputs swept: this assertion is vacuous"
	elif [ "$_bad" -ne 0 ]; then
		bad "$_n" "$_bad of $_cnt inputs exited above 2" "$_worst"
	elif [ "$_mute" -ne 0 ]; then
		bad "$_n" "$_mute of $_ref refusals said nothing on stderr" "$_worst"
	elif [ "$_ref" -lt "$_minr" ]; then
		bad "$_n" "$_ref of $_cnt refused, floor $_minr"
	elif [ "$_acc" -lt "$_mina" ]; then
		bad "$_n" "$_acc of $_cnt parsed, floor $_mina"
	elif [ -n "$_eref" ] && [ "$_ref" -ne "$_eref" ]; then
		bad "$_n" "$_ref of $_cnt refused, expected exactly $_eref" \
		    "the split follows the structure of this certificate, so a" \
		    "different number is a different answer, not a different key"
	elif [ -n "$_eacc" ] && [ "$_acc" -ne "$_eacc" ]; then
		bad "$_n" "$_acc of $_cnt parsed, expected exactly $_eacc" \
		    "the split follows the structure of this certificate, so a" \
		    "different number is a different answer, not a different key"
	elif [ -n "$_eref" ]; then
		ok "$_n ($_cnt inputs: exactly $_ref refused, $_acc parsed)"
	else
		ok "$_n ($_cnt inputs: $_ref refused, $_acc parsed, floors only)"
	fi
}

# Every prefix of a real certificate. A length field read before the bytes it
# describes have arrived is the classic overread, and this walks every single
# place that can happen in one file.
mkdir -p "$T/trunc"
full="$T/rsa1024-sha1.der"
if [ -f "$full" ]; then
	size=$(wc -c < "$full")
	k=0
	while [ "$k" -lt "$size" ]; do
		head -c "$k" "$full" > "$T/trunc/$k"
		k=$((k + 1))
	done
	# Every one of the $size prefixes must be refused and none parsed: the
	# numbers are exact whatever size openssl gives the certificate, since
	# a prefix of a DER file whose top-level length covers the whole file
	# is short by construction. Given as the exact split as well as the
	# floor, so the ok line below says which it is.
	sweep "truncation sweep: every prefix of a certificate" "$T/trunc" \
	      "$size" 0 "$size" 0
else
	skipt 'truncation sweep' 'no generated certificate to truncate'
fi

# One byte of a real certificate replaced by 00 and by FF, at every offset.
# Corrupting a length or a tag in place is how you reach a code path that the
# structurally-valid corpus never touches.
mkcorrupt() { # mkcorrupt FILE DIR -- 00 and FF at every offset of FILE
	_cf=$1; _cd=$2
	mkdir -p "$_cd"
	_cs=$(wc -c < "$_cf"); _ck=0
	while [ "$_ck" -lt "$_cs" ]; do
		for _cv in 00 ff; do
			cp "$_cf" "$_cd/$_ck-$_cv"
			der "$T/byte" "$_cv"
			dd if="$T/byte" of="$_cd/$_ck-$_cv" bs=1 seek="$_ck" \
				count=1 conv=notrunc status=none
		done
		_ck=$((_ck + 1))
	done
}
mkdir -p "$T/mut"
if [ -f "$full" ]; then
	mkcorrupt "$full" "$T/mut"
	# Measured over six freshly generated certificates: 508 bytes each,
	# 124 of the 1016 corruptions refused and 892 still parsed, the same
	# three numbers every time, since the split follows the structure and
	# not the random key. So those two numbers are required exactly at that
	# size, and the floors below them, which are well under what was
	# measured, are what is left for a day openssl sizes the certificate
	# differently.
	if [ "$size" -eq 508 ]; then eref=124; eacc=892; else eref=''; eacc=''; fi
	sweep "single-byte corruption sweep: 00 and FF at every offset" "$T/mut" \
	      $((size / 8)) "$size" "$eref" "$eacc"
else
	skipt 'single-byte corruption sweep' 'no generated certificate to corrupt'
fi

# ===========================================================================
# 9a. the same question with no sampling left in it
# ===========================================================================
# The sweep above is exhaustive over the offsets of that certificate and a
# sample of the values: 00 and FF are 2 of the 255 a byte can be changed to,
# so 1,016 of 129,540, which is 0.78 per cent. And the two of them are not
# where the forms worth reaching are. Neither is 80 (indefinite length), 81
# (a long-form length), 1F (the high-tag-number form) or 24 (a constructed
# OCTET STRING), each of which this file otherwise has to reach by hand.
#
# Measured over the eleven bytes below, which is the whole point of them
# being eleven: all 255 values at every offset is 2,805 inputs, 1,441 of
# which reach a byte-for-byte comparison, and they exercise eight distinct
# DER rules. The same eleven offsets with 00 and FF is 20 inputs, 9
# comparisons and three rules. The five the exhaustive run reaches and the
# two values cannot are the indefinite length, both tag-form masks, the
# BOOLEAN length and the non-minimal OID arc.
#
# This is a fixed sample made exhaustive rather than a bigger one: there is
# no seed, no RNG and no subset, so a defect cannot sit in the part that was
# not picked. The file is eleven bytes because the whole space of a 508-byte
# file is 129,540 inputs and two process spawns each.
der "$T/x11.der" 30 09 06 03 55 04 03 02 02 ff 00
agree 'the eleven-byte fixture the exhaustive sweep corrupts' "$T/x11.der"
if command -v python3 >/dev/null 2>&1; then
	# t/fuzz.py classifies, because the classification is already written
	# there and the four outcomes that fail a run are the ones that matter
	# here too: a mismatch against asn1parse, an input derx reads that
	# openssl refuses, a status above 1, and a refusal with no diagnostic.
	# An OID openssl names and derx prints in dotted form is counted on
	# its own line and is not one of them, which is the same judgement the
	# fuzzer records.
	if python3 "$ROOT/t/fuzz.py" --derx "$D" --corrupt "$T/x11.der" \
	     --min-compared 1400 > "$T/exh.log" 2>&1; then
		ok 'exhaustive single-byte corruption sweep: every value, every offset'
		sed 's/^/      | /' "$T/exh.log"
	else
		bad 'exhaustive single-byte corruption sweep: every value, every offset' \
		    "$(cat "$T/exh.log")"
	fi
	# And the certificate's own 1,016 corruptions, through the same
	# classifier. The sweep above them reads no output at all: it asks for
	# an exit status at or below 2 and a diagnostic on every refusal,
	# which is the half openssl cannot judge, and nothing was asking
	# openssl about the other half. 892 of those inputs are parsed by
	# derx and their element listings were never compared with anything,
	# while the nine field lines of the same files were.
	#
	# --values 00,ff over the same file is the same set of inputs, which
	# is also where the shell sweep's 1,016 turns out to be 1,006: at ten
	# offsets the byte is already 00 or FF, so the shell writes the
	# certificate back unchanged and sweeps ten copies of it. 892 parsed
	# there against 882 compared here, and the ten are the difference.
	if [ -f "$full" ] && python3 "$ROOT/t/fuzz.py" --derx "$D" \
	     --corrupt "$full" --values 00,ff --min-compared 800 \
	     > "$T/mutcmp.log" 2>&1; then
		ok 'the corruption sweep inputs, diffed against asn1parse'
		sed 's/^/      | /' "$T/mutcmp.log"
	else
		bad 'the corruption sweep inputs, diffed against asn1parse' \
		    "$(cat "$T/mutcmp.log")"
	fi
else
	skipt 'exhaustive single-byte corruption sweep' 'python3 not found'
	skipt 'the corruption sweep inputs, diffed against asn1parse' \
	      'python3 not found'
fi

# ===========================================================================
# 9c. the same corruptions through derx cert, against the oracle
# ===========================================================================
# The two sweeps above assert that derx never exits above 2 and that every
# refusal says why, which is the half openssl cannot judge. The same 1,016
# inputs can be judged by openssl as well, and nothing was asking it: a
# corrupted certificate is either one derx refuses or one whose nine field
# lines have to equal openssl's.
#
# Three outcomes, and the third is why this group exists. derx refuses, which
# is fine and counted. Both read it, and the nine lines are compared, which is
# certfields' comparison over inputs nobody chose. Or derx reads it and openssl
# will not read it at all, which is the direction this project calls a defect
# rather than a divergence, since derx is then answering where nothing judges
# it.
#
# Measured before the components derx prints nothing about were read: 728
# compared and agreeing, 273 refused, and 15 read by derx alone -- four of
# which were a corrupted RSA publicExponent and are the reason that is read
# now. All three classes are printed, since the floor on how many were
# compared is the kind a passing run cannot see.
#
# The truncation sweep is not run through this: every prefix of a certificate
# is refused by both programs, so there would be nothing to compare and the
# floor would have to be zero.
#
# The fourth argument is the number compared, where it is known exactly. Same
# reasoning as the sweep above: 728 compared, 288 refused and 0 read by derx
# alone, measured over four freshly generated certificates, the split being a
# function of the certificate's structure and not of its key. A floor of 500
# against 728 lets 228 inputs move out of the comparison and report a pass,
# and that is the one thing the run which passes it cannot see.
certsweep() { # certsweep NAME DIR MINCOMPARED MINEXTLINES [EXACTCMP EXACTREF]
	_n=$1; _dir=$2; _min=$3; _minx=$4; _ecmp=${5:-}; _eref=${6:-}
	_cnt=0; _cmp=0; _ref=0; _wrong=0; _alone=0; _xl=0; _w=''
	for _f in "$_dir"/*; do
		[ -f "$_f" ] || continue
		_cnt=$((_cnt + 1))
		if ! "$D" cert "$_f" > "$T/cs.d" 2>>"$ERRLOG"; then
			_ref=$((_ref + 1)); continue
		fi
		oracle_fields "$_f" > "$T/cs.o" 2>/dev/null
		if [ "$(wc -l < "$T/cs.o")" -ne 9 ]; then
			_alone=$((_alone + 1))
			[ -n "$_w" ] || _w="$_f: derx read it, openssl produced no field lines"
			continue
		fi
		_cmp=$((_cmp + 1))
		# ext+= as well, for the reason certfields says. No input this
		# sweep corrupts carries a multi-line extension, so unlike the
		# other two filters this one is not exercised by anything here;
		# it is moved because leaving it narrow would make the first
		# sweep over such a certificate wrong rather than red.
		grep -vE '^ext\+?=' "$T/cs.d" > "$T/cs.d9"
		# And the extension names, which this sweep threw away: it
		# compared the nine field lines and dropped every ext= line,
		# over all 1,648 of its inputs, while certfields and the
		# trust-store loop below both compare them. oracle_fields
		# leaves the -text output in $T/txt, which is where
		# oracle_extnames reads from.
		sed -E -n 's/^ext=([^:]*:(critical|-)):.*/ext=\1/p' \
		    "$T/cs.d" > "$T/cs.dx"
		oracle_extnames "$T/txt" > "$T/cs.ox"
		_xl=$((_xl + $(wc -l < "$T/cs.dx")))
		cmp -s "$T/cs.d9" "$T/cs.o" && cmp -s "$T/cs.dx" "$T/cs.ox" \
		    && continue
		_wrong=$((_wrong + 1))
		[ -n "$_w" ] || _w="$_f: $(diff "$T/cs.o" "$T/cs.d9" | tr '\n' ' ')"
	done
	if [ "$_wrong" -ne 0 ]; then
		bad "$_n" "$_wrong of $_cmp comparisons differ from openssl" "$_w"
	elif [ "$_alone" -ne 0 ]; then
		bad "$_n" "$_alone of $_cnt inputs read by derx and not by openssl" "$_w"
	elif [ "$_cmp" -lt "$_min" ]; then
		bad "$_n" "$_cmp of $_cnt inputs compared, floor $_min"
	elif [ -n "$_ecmp" ] && [ "$_cmp" -ne "$_ecmp" ]; then
		bad "$_n" "$_cmp of $_cnt compared, expected exactly $_ecmp" \
		    "$_ref refused, and the split follows this certificate's structure"
	elif [ -n "$_eref" ] && [ "$_ref" -ne "$_eref" ]; then
		bad "$_n" "$_ref of $_cnt refused, expected exactly $_eref"
	elif [ "$_xl" -lt "$_minx" ]; then
		bad "$_n" "$_xl extension lines compared, floor $_minx" \
		    'the nine fields agreeing says nothing about the extensions'
	elif [ -n "$_ecmp" ]; then
		ok "$_n ($_cnt inputs: exactly $_cmp compared, $_ref refused, 0 read by derx alone, $_xl ext lines)"
	else
		ok "$_n ($_cnt inputs: $_cmp compared, $_ref refused, 0 read by derx alone, $_xl ext lines, floor only)"
	fi
}
if [ -f "$full" ]; then
	# 2178 extension lines is three per compared certificate, openssl req
	# having put basicConstraints, subjectKeyIdentifier and
	# authorityKeyIdentifier in it. A floor rather than an equality,
	# because how many extensions openssl generates is openssl's to
	# change; the measured value is in the ok line either way.
	if [ "$size" -eq 508 ]; then ecmp=726; eref=290; eext=2178
	else ecmp=''; eref=''; eext=1; fi
	certsweep "cert sweep: the same corruptions through derx cert" "$T/mut" \
	          500 "$eext" "$ecmp" "$eref"
else
	skipt 'cert sweep: the same corruptions through derx cert' \
	      'no generated certificate to corrupt'
fi

# The same again on an Ed25519 certificate, because one certificate is one key
# algorithm. Everything above corrupts an RSA certificate, so the branch that
# reads an RSAPublicKey has been through 1,016 corruptions and the two
# branches beside it through none: the EC one takes its key size from the
# curve OID and the Ed25519 one prints keybits=- because openssl states no
# size. Ed25519 is the one chosen here because openssl holds its key to a
# fixed 32 bytes, so it is where openssl is most likely to refuse a key derx
# will read -- which is the class this group exists to keep at zero.
#
# Measured at 316 bytes: 370 compared, 262 refused, 0 read by derx alone. The
# EC certificate was measured the same way by hand and gives 0 as well, and
# is not in the suite, because 632 more inputs are another twelve seconds for
# a branch that reads no key material at all.
#
# Both splits moved by two when the full authority key identifier landed, and
# the inputs are worth naming because an exact equality is only as useful as
# the explanation of a change to it. Corrupting the keyIdentifier's length
# octet to 00, or its tag octet to anything, leaves octets inside the
# authority key identifier's SEQUENCE where derx now reads a field it did not
# read before, and the field is not the [2] serial, so derx refuses the
# certificate. openssl's own decoder fails on both and prints the extension's
# raw octets rather than its fields, so nothing is lost by the refusal: it is
# the same stricter direction every other expect() inside an extension
# decoder already takes, and reading a field is what applies the DER rules
# to it.
#
# The first of those two is also why the third field is refused rather than
# declined. The twenty octets left trailing are a SHA-1 of the public key,
# fresh every run, and a decline meant derx exited 0 whenever the first two
# of them happened to form an element header that fits in the remaining
# eighteen. Measured over twelve freshly generated certificates: 2 exited 0
# and 10 refused, so this exact split was right five runs in six and the
# suite was flaky without saying so. With the refusal it is 12 of 12, and the
# whole sweep's figure was then measured over five more certificates: 290
# refused of 1016 every time.
if [ -f "$T/ed25519.der" ]; then
	mkcorrupt "$T/ed25519.der" "$T/mut-ed"
	edsize=$(wc -c < "$T/ed25519.der")
	if [ "$edsize" -eq 316 ]; then ecmp=370; eref=262; eext=1110
	else ecmp=''; eref=''; eext=1; fi
	certsweep "cert sweep: an Ed25519 certificate's corruptions" "$T/mut-ed" \
	          300 "$eext" "$ecmp" "$eref"
else
	skipt "cert sweep: an Ed25519 certificate's corruptions" \
	      'no Ed25519 certificate to corrupt'
fi

# ===========================================================================
# 9b. the differential fuzzer
# ===========================================================================
# The two sweeps above are systematic but shallow: one certificate, one byte
# at a time, and almost every result is refused by both programs before any
# value is printed. t/fuzz.py mutates the whole corpus instead, and three of
# its eight mutators keep the framing intact, so most of its mutants are
# valid DER files that say something strange and both programs parse them.
# That is where the comparison happens, so the run asserts a floor on how
# many mutants reached one: "0 differences" over inputs nobody could parse
# is a vacuous pass, and the floor is what makes it impossible here.
#
# Fixed seed, no wall clock: a failure here reproduces exactly, and the
# fuzzer writes the bytes out as well. Its scratch is its own mkdtemp, not
# $T, so a longer run started by hand does not collide with this one.
#
# --cert runs `derx cert` over every mutant as well, which is a different
# reader from `derx parse`: the nine fields, both name renderers, the two
# time forms and thirteen extension decoders. None of that had ever been
# handed a malformed input by anything here except the two sweeps above, and
# neither of the certificates those corrupt carries a subjectAltName with a
# directoryName, an authorityInfoAccess, a CRL distribution point, a policy
# or a name constraint. This corpus is every file the suite builds, so the
# mutants reach all of them.
#
# Only the two classes that need no oracle are judged, an exit above 1 and an
# exit 1 with nothing on stderr, because the field comparison is certsweep's
# job and duplicating it in python would be a second oracle to keep in step.
# Measured rather than assumed: with a read planted one past print_name()'s
# attribute array and ASAN_OPTIONS=exitcode=86, 120 mutants through `derx
# parse` alone report 0 crashed, and the same 120 with --cert report 74. The
# blind spot was the whole of `derx cert`.
#
# --min-cert is there because --cert is a flag that can go missing from this
# line without anything noticing: the run would stay green and report one
# fewer number.
if command -v python3 >/dev/null 2>&1; then
	if python3 "$ROOT/t/fuzz.py" --derx "$D" --seed 1 --count 600 \
	     --min-compared 250 --cert --min-cert 600 --quiet \
	     "$T"/corpus/*.der "$T"/*.der \
	     > "$T/fuzz.log" 2>&1; then
		ok "differential fuzzer, 600 mutants"
		sed 's/^/      | /' "$T/fuzz.log"
	else
		bad 'differential fuzzer, 600 mutants' "$(cat "$T/fuzz.log")"
	fi
	# Determinism is what makes a failure here worth having: the seed is
	# the only entropy, mutant i is a pure function of (seed, i), and that
	# is the promise behind "reproduce with --start i --count 1". --digest
	# prints the bytes' SHA-256 without running either program, so the
	# three claims below are checked exactly rather than through their
	# effect on a summary line.
	#
	# The first version of this compared two whole fuzzer logs, and it
	# passed with --seed deliberately ignored: the logs differ on the
	# line that echoes the seed back, so cmp saw a difference and never
	# looked at the mutants. That assertion was checking its own echo.
	python3 "$ROOT/t/fuzz.py" --seed 2 --start 0 --count 40 --digest \
	    "$T"/corpus/*.der > "$T/f2.dig" 2>&1
	python3 "$ROOT/t/fuzz.py" --seed 2 --start 30 --count 10 --digest \
	    "$T"/corpus/*.der > "$T/f2tail.dig" 2>&1
	python3 "$ROOT/t/fuzz.py" --seed 3 --start 0 --count 40 --digest \
	    "$T"/corpus/*.der > "$T/f3.dig" 2>&1
	tail -10 "$T/f2.dig" > "$T/f2last.dig"
	if [ "$(wc -l < "$T/f2.dig")" -ne 40 ]; then
		bad 'fuzzer: mutant i is a pure function of (seed, i)' \
		    "--digest printed $(wc -l < "$T/f2.dig") lines, wanted 40"
	elif ! cmp -s "$T/f2last.dig" "$T/f2tail.dig"; then
		bad 'fuzzer: mutant i is a pure function of (seed, i)' \
		    "--start 30 --count 10 is not the tail of --count 40:" \
		    "a saved failure would not replay" \
		    "$(diff "$T/f2last.dig" "$T/f2tail.dig" | head -6)"
	elif cmp -s "$T/f2.dig" "$T/f3.dig"; then
		bad 'fuzzer: mutant i is a pure function of (seed, i)' \
		    'seeds 2 and 3 produced the same 40 mutants: --seed is not wired up'
	else
		ok 'fuzzer: mutant i is a pure function of (seed, i)'
	fi
else
	skipt 'differential fuzzer' 'python3 not found'
	skipt 'fuzzer: mutant i is a pure function of (seed, i)' 'python3 not found'
fi

# ===========================================================================
# 10. the command line itself
# ===========================================================================
# Exit 2 is reserved for "derx was invoked wrongly" and must stay distinct
# from exit 1, "the input was not DER". A suite that asserted only "nonzero"
# would not notice the two merging.
#
# The status was all this checked, so six cases asserted that something did
# not happen and nothing that it did: a stand-in exiting 1 with no output
# passed both of the exit-1 cases. The two statuses have two different
# messages, and requiring the right one is what keeps them apart in the
# output as well as in the exit code. Exit 1 must carry a "derx: " line,
# which is the same requirement reject() makes of every refusal; exit 2 must
# carry the usage line, since a program told to do something it has no
# subcommand for has nothing to say about an input it never opened.
cli() { # cli NAME WANT_STATUS -- ARGS...
	_n=$1; _w=$2; shift 3
	"$D" "$@" >/dev/null 2>"$T/c.err"; _s=$?; keep "$T/c.err"
	if [ "$_s" -ne "$_w" ]; then
		bad "$_n" "want exit $_w, got $_s" "$(cat "$T/c.err")"; return
	fi
	case $_w in
	1) _pat='^derx: ' ;;
	2) _pat='^usage: ' ;;
	*) _pat='' ;;
	esac
	if [ -n "$_pat" ] && ! grep -q "$_pat" "$T/c.err"; then
		bad "$_n" "exit $_w but no line matching $_pat on stderr" \
		    "$(cat "$T/c.err")"; return
	fi
	ok "$_n"
}
cli 'no arguments is a usage error'        2 -- 
cli 'one argument is a usage error'        2 -- parse
cli 'three arguments is a usage error'     2 -- parse a b
# Reported as an unknown subcommand, not as a file that would not open: the
# file is deliberately not touched until the subcommand is known good.
cli 'unknown subcommand is a usage error'  2 -- frobnicate "$T/h-base.der"
cli 'unreadable file is not a usage error' 1 -- parse /nonexistent-derx-xyz
cli 'unreadable file for cert'             1 -- cert  /nonexistent-derx-xyz

# The usage line against the subcommands main() dispatches on. Two lists from
# two places: the words the program advertises, read out of its own output,
# and the words it compares argv[1] against, read out of derx.c the way the
# OID table and the die() formats already are. A subcommand added to one and
# not the other has no other witness than somebody reading both files, and
# vtparse found the live version of that in its own help text, which
# documented six of its eight options and carried a version string no code
# read. derx's usage line is one line long, which is exactly why it is cheap
# to check rather than cheap to believe.
#
# Then both directions behaviourally, because the lists agreeing says nothing
# about the dispatch working: every advertised subcommand must do something
# other than exit 2 on a real certificate, and a word that is in neither list
# must exit 2. The second half is already covered by the `frobnicate` case
# above; this one is the first half.
"$D" 2>"$T/u.usage"
awk '{ for (i = 1; i < NF; i++) if ($i == "derx") print $(i + 1) }' \
    "$T/u.usage" | sort -u > "$T/u.adv"
sed -n 's/.*strcmp(argv\[1\], "\([a-z]*\)").*/\1/p' "$ROOT/derx.c" |
	sort -u > "$T/u.src"
if [ ! -s "$T/u.adv" ] || [ ! -s "$T/u.src" ]; then
	bad 'the usage line names the subcommands main() dispatches' \
	    "advertised $(wc -l < "$T/u.adv"), dispatched $(wc -l < "$T/u.src")" \
	    'an empty list compares clean against anything'
elif ! cmp -s "$T/u.adv" "$T/u.src"; then
	bad 'the usage line names the subcommands main() dispatches' \
	    "$(diff "$T/u.src" "$T/u.adv")"
else
	ok "usage line: $(tr '\n' ' ' < "$T/u.adv")names the $(wc -l < "$T/u.src") subcommands main() dispatches"
fi
_ubad=''
while IFS= read -r _uc; do
	"$D" "$_uc" "$T/h-base.der" >/dev/null 2>&1
	[ $? -ne 2 ] || _ubad="$_ubad $_uc"
done < "$T/u.adv"
if [ -n "$_ubad" ]; then
	bad 'every advertised subcommand is one derx runs' \
	    "exited 2 on a certificate derx parses:$_ubad"
else
	ok 'every advertised subcommand is one derx runs'
fi

# A FILE of "-" is stdin, for either subcommand. These three used to compare
# derx's output against derx's output, read by name, which is the one thing
# this file says nowhere else happens: a program that printed nothing on
# both paths agreed with itself three times, and the third of them did not
# even require the output to be non-empty. The oracle judges all three now,
# which is also the only way the comparison can fail for a reason.
openssl asn1parse -i -in "$T/h-base.der" -inform DER > "$T/o.stdin" 2>/dev/null
oracle_fields "$T/h-base.der" > "$T/o.fields"
if [ "$(wc -l < "$T/o.stdin")" -lt 5 ] || [ "$(wc -l < "$T/o.fields")" -ne 9 ]; then
	bad 'the oracle read the stdin fixture' \
	    "asn1parse printed $(wc -l < "$T/o.stdin") lines and x509 $(wc -l < "$T/o.fields") fields"
	bad 'parse reads stdin when FILE is -' 'no oracle output to compare against'
	bad 'cert reads stdin when FILE is -' 'no oracle output to compare against'
	bad 'stdin arriving one byte at a time reads the same' \
	    'no oracle output to compare against'
else
	ok "the oracle read the stdin fixture ($(wc -l < "$T/o.stdin") elements, 9 fields)"
	"$D" parse - < "$T/h-base.der" > "$T/bystdin.out" 2>&1
	if cmp -s "$T/o.stdin" "$T/bystdin.out"; then
		ok 'parse reads stdin when FILE is -'
	else
		bad 'parse reads stdin when FILE is -' \
		    "$(diff "$T/o.stdin" "$T/bystdin.out" | head -14)"
	fi
	# h-base.der is the hand-built v1 and carries no extensions, so the
	# nine field lines are the whole of `derx cert` on it.
	"$D" cert - < "$T/h-base.der" > "$T/bystdin.out" 2>&1
	if cmp -s "$T/o.fields" "$T/bystdin.out"; then
		ok 'cert reads stdin when FILE is -'
	else
		bad 'cert reads stdin when FILE is -' \
		    "$(diff "$T/o.fields" "$T/bystdin.out")"
	fi
	# Stdin is read with fread in a loop, so a pipe that delivers the file
	# one byte at a time must produce the same thing as one that does not.
	dd if="$T/h-base.der" bs=1 2>/dev/null | "$D" parse - > "$T/bypipe.out" 2>&1
	if cmp -s "$T/o.stdin" "$T/bypipe.out"; then
		ok 'stdin arriving one byte at a time reads the same'
	else
		bad 'stdin arriving one byte at a time reads the same' \
		    "$(diff "$T/o.stdin" "$T/bypipe.out" | head -14)"
	fi
fi

# Two refusals about the file and the output stream rather than about the
# bytes in between. The coverage check in section 12 named both: neither was
# reached by any of the 2,941 refusals the run printed.
#
# fread on a directory fails rather than returning zero bytes, so ferror()
# fires and slurp() refuses. openssl asn1parse exits 1 on the same path, so
# this is a shared refusal and reject() asserts that too.
reject 'a directory is an I/O error, not an empty file' "$T"

# A write that fails has to be a refusal. derx prints as it parses and checks
# fflush at the end, so without that check a full disk is an exit 0 with most
# of the output missing. openssl exits 0 here, which is the one case in this
# file where derx refuses and the oracle does not even notice, so the status
# below is asserted against openssl rather than compared with it.
if [ -w /dev/full ]; then
	"$D" parse "$T/h-base.der" > /dev/full 2> "$T/c.err"; _ws=$?
	keep "$T/c.err"
	openssl asn1parse -i -in "$T/h-base.der" -inform DER > /dev/full 2>&1
	_os=$?
	if [ "$_ws" -ne 1 ]; then
		bad 'a write that cannot be written is a refusal' \
		    "want exit 1, got $_ws" "$(cat "$T/c.err")"
	elif ! grep -q '^derx: write error' "$T/c.err"; then
		bad 'a write that cannot be written is a refusal' \
		    'exit 1 with no write error on stderr' "$(cat "$T/c.err")"
	elif [ "$_os" -ne 0 ]; then
		bad 'a write that cannot be written is a refusal' \
		    "openssl exited $_os, where it used to exit 0" \
		    'the divergence this records has gone, so the README is wrong'
	else
		ok 'a write that cannot be written is a refusal (openssl exits 0)'
	fi
else
	skipt 'a write that cannot be written is a refusal' 'no /dev/full here'
fi

# ===========================================================================
# 11. the harness's own failure paths
# ===========================================================================
# Every assertion in this file is a function that can report a pass or a
# failure, and a check that has never been seen to report a failure may be
# checking nothing. These run the harness itself against inputs chosen to
# make it fail, and assert that it does. `guard` runs an assertion in a
# subshell, so its counters cannot reach the ones here, and requires its
# output to begin with FAIL.
#
# This is the half of the planned harness mutation sweep that belongs in the
# suite rather than in a record of one afternoon. Each guard below was
# watched to go red by deleting the check it covers, and the check it covers
# is named beside it.
guard() { # guard NAME ASSERTION ARGS... -- the assertion must report a failure
	_gn=$1; shift
	_gout=$("$@" 2>&1)
	case $_gout in
	FAIL*) ok "harness: $_gn" ;;
	*) bad "harness: $_gn" 'the assertion did not fail. It printed:' "$_gout" ;;
	esac
}

# agree() must notice a differing value. Covers the cmp.
#
# This used to be handed secp192k1, an OID openssl names and derx printed in
# dotted form, on the grounds that the missing-name gap was the one
# disagreement the suite could produce on demand. That was a guard resting on
# a defect: growing the OID table removes the gap and leaves this green
# forever with the cmp deleted, which is the thing it exists to catch. The
# difference comes from a stub standing in for derx instead, which nothing
# derx does can take away.
cat > "$T/g-stub" <<'STUB'
#!/bin/sh
echo '    0:d=0  hl=2 l=   3 prim: OBJECT            :not-the-name'
STUB
chmod +x "$T/g-stub"
openssl asn1parse -genstr OID:1.3.132.0.31 -out "$T/g-name.der" -noout 2>/dev/null
_saveD=$D; D=$T/g-stub
guard 'agree fails on a differing OBJECT value' agree 'probe' "$T/g-name.der"
D=$_saveD
# And must not read a shared refusal as an agreement. The input is the empty
# file because it is the only one here that makes the comparison genuinely
# vacuous: openssl prints "Error in encoding" on stdout for most of what it
# refuses, so for a truncated element the diff fails on its own and says
# nothing about agree()'s guards. On the empty file both programs print
# nothing at all, and with the three status and line-count checks deleted
# together agree() compares two empty files and reports a pass. Measured: any
# one or two of the three can go without changing a verdict, and all three
# together turn that probe green, which is what this guard is for.
: > "$T/g-none.der"
der "$T/g-short.der" 04 03 61 62
guard 'agree fails when both programs refuse the input' agree 'probe' "$T/g-none.der"
# reject() must notice derx accepting what was called malformed.
der "$T/g-null.der" 05 00
guard 'reject fails when derx accepts the input' reject 'probe' "$T/g-null.der"
# And must notice the oracle's verdict. This file is BER that openssl reads,
# so asserting it as a shared refusal has to fail: that check is the whole
# difference between `reject` and `stricter`, and without it "openssl agrees
# this is not DER" and "openssl reads it happily" are the same assertion.
der "$T/g-ber.der" 04 81 05 68 65 6c 6c 6f
guard 'reject fails when openssl accepts what is claimed as shared' \
	reject 'probe' "$T/g-ber.der"
# The same two directions for `derx cert`. h-after.der is a certificate with
# a NULL after it, which openssl reads and derx refuses; h-nosec.der has a
# UTCTime with no seconds, which both refuse.
guard 'certreject fails when openssl accepts the certificate' \
	certreject 'probe' "$T/h-after.der"
guard 'certstricter fails when openssl refuses it too' \
	certstricter 'probe' "$T/h-nosec.der"
# certexts() must not pass over a certificate carrying none of the six
# extensions it compares. h-base.der is the hand-built v1, which has no
# extensions at all.
guard 'certexts fails when no extension was compared' \
	certexts 'probe' "$T/h-base.der"
# certextdecline() must notice openssl rendering the value. Pointed at the
# ediPartyName fixture openssl renders perfectly well, the MARK check is the
# only thing between a decline and a derx that answered "?" to something the
# oracle had an answer for.
if [ -f "$T/ext-san-edi.der" ]; then
	guard 'certextdecline fails when openssl rendered the value' \
		certextdecline 'probe' "$T/ext-san-edi.der" \
		subjectAltName EdiPartyName
else
	skipt 'harness: certextdecline fails when openssl rendered the value' \
	      'the fixture was not generated'
fi
# sweep() the same, over a directory with nothing in it.
mkdir -p "$T/g-empty"
guard 'sweep fails on an empty directory' sweep 'probe' "$T/g-empty" 0 0

# Three checks are about how the program under test behaves rather than about
# any input, so no file can make them fail: that a refusal carries a
# diagnostic, that exit 1 and exit 2 stay apart, and that the sweeps call
# anything above 2 a defect. A mutation sweep over this file left all three
# alive for that reason. They are falsifiable against a program that does
# the wrong thing, so these three run the harness against a stub that is not
# derx, named so nothing here can be read as an assertion about derx.
with_stub() { # with_stub STUB ASSERTION ARGS... -- $D is the stub, in a subshell
	D=$1; shift; "$@"
}
printf '#!/bin/sh\nexit 1\n' > "$T/g-quiet"
printf '#!/bin/sh\necho "derx: refused" >&2\nexit 2\n' > "$T/g-exit2"
printf '#!/bin/sh\nexit 86\n' > "$T/g-abort"
chmod +x "$T/g-quiet" "$T/g-exit2" "$T/g-abort"
guard 'reject fails on a refusal with no diagnostic' \
	with_stub "$T/g-quiet" reject 'probe' "$T/g-short.der"
# Exit 2 is "derx was invoked wrongly" and must never be read as "the input
# was refused", which is the three-valued status the whole reject group rests
# on. The stub prints a diagnostic, so only the status can fail it.
guard 'reject fails on exit 2 where it wants exit 1' \
	with_stub "$T/g-exit2" reject 'probe' "$T/g-short.der"
# 86 is the sanitizer abort. Under `make test-asan` that is the difference
# between a clean refusal and a heap overflow, and the sweeps are the only
# thing that looks at it.
mkdir -p "$T/g-two"; cp "$T/g-null.der" "$T/g-two/a"; cp "$T/g-null.der" "$T/g-two/b"
guard 'sweep fails on a status above 2' \
	with_stub "$T/g-abort" sweep 'probe' "$T/g-two" 0 0
# And on a refusal with nothing on stderr, which is what a stand-in that
# reads no input looks like from outside. Before this, both sweeps passed
# against that stub over all 1,524 of their inputs.
guard 'sweep fails on a refusal with no diagnostic' \
	with_stub "$T/g-quiet" sweep 'probe' "$T/g-two" 0 0
# cli() the same, in both directions. The quiet stub has the status the
# unreadable-file cases want and says nothing; the exit-2 stub has the
# status the usage cases want and prints a refusal instead of a usage line.
guard 'cli fails when exit 1 carries no diagnostic' \
	with_stub "$T/g-quiet" cli 'probe' 1 -- parse "$T/g-null.der"
guard 'cli fails when exit 2 carries no usage line' \
	with_stub "$T/g-exit2" cli 'probe' 2 -- parse "$T/g-null.der"
# certsweep's two failing directions, against a stub that accepts everything
# and prints nothing, which is what a program that reads no input looks like
# from outside. Over the two NULL elements openssl has no field lines for, that
# is the "read by derx alone" branch; over a certificate openssl reads, it is
# the comparison branch.
printf '#!/bin/sh\nexit 0\n' > "$T/g-zero"
chmod +x "$T/g-zero"
guard 'certsweep fails when derx reads what openssl will not' \
	with_stub "$T/g-zero" certsweep 'probe' "$T/g-two" 0 0
mkdir -p "$T/g-cert"; cp "$T/h-base.der" "$T/g-cert/a"
guard 'certsweep fails when the nine lines differ' \
	with_stub "$T/g-zero" certsweep 'probe' "$T/g-cert" 0 0

# ===========================================================================
# 12. every refusal derx can print, against the ones this run provoked
# ===========================================================================
# derx refuses in exactly one way: die(), with a format string at the call
# site. This reads all of those format strings out of derx.c, turns each into
# a pattern, and matches them against every refusal the run above printed.
# What falls out is the set of error paths that compile, are reachable from
# main, and were never executed by any input in the suite.
#
# The unreached ones are written down below, line by line, rather than
# compared against a count. A ratio cannot tell a new error path that nothing
# tests from one of the paths already measured as unreachable, so a count
# would quietly absorb the next one.
#
# The refusals come from the helpers above, which append each stderr they
# already capture, and from t/fuzz.py, which makes most of the invocations in
# a run: without the fuzzer's share this would be measuring the hand-built
# fixtures alone.
[ -f "$T/fuzz.err" ] && cat "$T/fuzz.err" >> "$ERRLOG"

# The format of every die() call, in source order, with the two-line
# concatenations joined. Read out of derx.c rather than copied here for the
# same reason the OID table is: a copy is a second list to keep in step, and
# the whole point is to notice an error path nobody wrote a test for.
awk 'BEGIN { RS = "\0" }
{
	s = $0
	while ((k = index(s, "die(")) > 0) {
		s = substr(s, k + 4)
		f = ""
		while (1) {
			sub(/^[ \t\n]+/, "", s)
			if (substr(s, 1, 1) != "\"") break
			t = substr(s, 2)
			lit = ""
			while (1) {
				c = substr(t, 1, 1)
				if (c == "\\") { lit = lit substr(t, 1, 2)
					t = substr(t, 3); continue }
				if (c == "\"") { t = substr(t, 2); break }
				lit = lit c
				t = substr(t, 2)
			}
			f = f lit
			s = t
		}
		if (f != "") print f
	}
}' "$ROOT/derx.c" > "$T/cov.formats"

awk -v fmtf="$T/cov.formats" '
# A format becomes an anchored pattern: the metacharacters are escaped and
# every conversion specifier becomes a wildcard.
function tore(s,   r) {
	r = s
	gsub(/[\\.[\]()*+?^$|{}]/, "\\\\&", r)
	gsub(/%[#0-9.+ -]*(hh|h|ll|l|z|j|t|L)?[diouxXeEfgGaAcsp]/, ".*", r)
	return "^" r "$"
}
# How much of a format is literal text, so that the more specific of two
# matching formats is the one credited. Two call sites print "%u unused bits,
# at most 7 are possible", one of them with the component name substituted
# and one with "signatureValue" written in, and a signatureValue refusal
# matches both patterns while only one call site can have produced it.
function literal(s,   r) {
	r = s
	gsub(/%[#0-9.+ -]*(hh|h|ll|l|z|j|t|L)?[diouxXeEfgGaAcsp]/, "", r)
	return length(r)
}
FILENAME == fmtf {
	if (!($0 in idx)) { nf++; fmt[nf] = $0; idx[$0] = nf
			    re[nf] = tore($0); lit[nf] = literal($0) }
	next
}
/^derx: / {
	body = substr($0, 7)
	best = -1; n = 0
	for (i = 1; i <= nf; i++)
		if (body ~ re[i]) {
			if (lit[i] > best) { best = lit[i]; n = 1; w = i }
			else if (lit[i] == best) n++
		}
	lines++
	if (best < 0) { unmatched++; if (uex == "") uex = $0 }
	else if (n > 1) { ambig++; if (aex == "") aex = $0 }
	else hit[w]++
}
END {
	for (i = 1; i <= nf; i++) {
		if (hit[i] > 0) reached++
		else print "unreached " fmt[i]
	}
	print "total " nf
	print "reached " reached + 0
	print "lines " lines + 0
	print "unmatched " unmatched + 0
	print "ambiguous " ambig + 0
	print "example-unmatched " uex
	print "example-ambiguous " aex
}' "$T/cov.formats" "$ERRLOG" > "$T/cov.out"

sed -n 's/^unreached //p' "$T/cov.out" > "$T/cov.got"
covtot=$(sed -n 's/^total //p' "$T/cov.out")
covreach=$(sed -n 's/^reached //p' "$T/cov.out")
covlines=$(sed -n 's/^lines //p' "$T/cov.out")
covunm=$(sed -n 's/^unmatched //p' "$T/cov.out")
covamb=$(sed -n 's/^ambiguous //p' "$T/cov.out")

# The refusals this run provoked and the refusals derx can print are two lists
# read from different places, and a line matching nothing would mean the
# extraction above had stopped seeing part of derx.c. A line matching two
# formats would mean the reached set is bigger than the paths actually run,
# which is the direction that turns this check into decoration.
if [ "$covlines" -lt 100 ]; then
	bad 'the refusal log holds what the run printed' \
	    "$covlines refusals logged, floor 100" \
	    'the helpers stopped appending, so every path reads as unreached'
elif [ "$covunm" -ne 0 ]; then
	bad 'every logged refusal is one derx.c can print' \
	    "$covunm of $covlines logged lines match no die() format" \
	    "$(sed -n 's/^example-unmatched //p' "$T/cov.out")"
elif [ "$covamb" -ne 0 ]; then
	bad 'every logged refusal names one die() call' \
	    "$covamb of $covlines logged lines match two formats equally well" \
	    "$(sed -n 's/^example-ambiguous //p' "$T/cov.out")"
else
	ok "refusals: $covlines logged, each matching exactly one of $covtot formats"
fi

# The unreached set, written down. Each line is a format string in derx.c that
# no input in this suite reaches. Removing an entry means the path now has a
# test; adding one means a new refusal arrived with nothing aimed at it.
#
# Both of the two left are unreachable by construction rather than untested,
# and the argument for each is the reason this is a list and not a number.
#
# "out of memory" is malloc and realloc failing in slurp(), which no input
# can cause. A ulimit could, and is not used here: the same file runs against
# the ASan build, which reserves its shadow mapping up front, so a virtual
# memory limit small enough to fail a 64 KiB malloc stops that build from
# starting at all.
#
# "truncated at %zu: no identifier octet" is the first line of hdr(), and
# hdr() has two callers. walk() calls it inside `while (i < end)` and
# rd_peek() refuses on `!rd_more(r)` before calling it, so neither can pass
# an offset at or past the end. Measured by deleting the line: 401 passed, 1
# failed, and the one failure is this check noticing the format had gone. It
# is kept because hdr() is where every bound in the program is enforced, and
# an invariant held by its callers is one a third caller would have to know
# about; the comparison it costs is one per element.
cat > "$T/cov.want" <<'UNREACHED'
out of memory
truncated at %zu: no identifier octet
UNREACHED
if cmp -s "$T/cov.want" "$T/cov.got"; then
	ok "refusals: $covreach of $covtot reached, the rest the written-down set"
else
	bad 'the unreached refusals are the ones written down' \
	    "$covreach of $covtot reached" \
	    "$(diff "$T/cov.want" "$T/cov.got")"
fi

# The figures README.md states in its prose, against the ones this run
# measured. The quoted block above is checked line by line; the sentences
# around it were not checked at all, and three of the five below were wrong
# when this was written: the element total was 677 short, and the two refusal
# figures were a format behind. Each is extracted by an anchored sed rather
# than by a loose number match, and an extraction that matches nothing is a
# failure rather than a pass, which is the trap the OID table reader already
# guards against.
rdfig() { # rdfig NAME WANT FILE SEDEXPR
	_got=$(sed -n "$4" "$ROOT/$3" | tr -d ,)
	if [ -z "$_got" ]; then
		bad "$3: $1" \
		    'no figure matched the sed, so this check read nothing'
	elif [ "$_got" != "$2" ]; then
		bad "$3: $1" "$3 says $_got, this run measured $2"
	else
		ok "$3: $1 is $2, the figure this run measured"
	fi
}
# Two of the five move with /etc/ssl/certs rather than with this tree, so they
# are checked only against the store this file was written on, the same guard
# the corruption sweeps use for their exact splits. The element total moves
# with it too, since 9,484 of it comes from there.
if [ "$ncert" -eq 148 ]; then
	rdfig 'the element total' "$elements" README.md \
	      's/^Currently \*\*\([0-9,]*\) DER elements\*\*.*/\1/p'
	rdfig "the trust store's share of it" "$celem" README.md \
	      's/^Currently .*of which \([0-9,]*\) come$/\1/p'
	rdfig 'the number of certificates in the trust store' "$ncert" README.md \
	      's/^from the distinct certificates in `\/etc\/ssl\/certs`, \([0-9]*\) of them on this$/\1/p'
else
	skipt 'README.md: the element total' "the trust store is $ncert, not the 148 the README was written on"
	skipt "README.md: the trust store's share of it" "the trust store is $ncert, not 148"
	skipt 'README.md: the number of certificates in the trust store' "the trust store is $ncert, not 148"
fi
rdfig 'the number of refusal formats in derx.c' "$covtot" README.md \
      's/^site\. There are \([0-9]*\) distinct ones\..*/\1/p'
rdfig 'the number of them a run reaches' "$covreach" README.md \
      's/^\([0-9]*\) of the [0-9]* are reached by the refusals.*/\1/p'

# And the one figure in PLAN.md that a run can check. It said 69 hand-typed
# entries against 80 rows in derx.c, which is the same staleness the README
# had and in the file that is supposed to say what to do next: the item's
# argument is that the table is the most fragile thing here, and the number
# carrying that argument was eleven rows out of date. The long names are
# generated now, so the figure it reads is the short-name column that is
# still typed, which is what the item's remains: block argues from.
rdfig 'the hand-typed short-name table size' "$oidn" PLAN.md \
      's/^      remains: the short-name column. \([0-9]*\) attribute types are hand-typed$/\1/p'

# ===========================================================================
# 12c. the run README.md quotes
# ===========================================================================
# README.md quotes a run of this file, abridged with `...` where a group of
# assertions repeats. Every line of it was true when it was pasted and
# nothing checked that it stayed true. Measured when this check was written:
# the version line said OpenSSL 3.5.7 with 3.5.9 installed, the two cert
# sweep lines were from before the authority key identifier decoder, and
# `466 passed` had been right four commits earlier. Three of those were
# figures somebody had updated by hand and missed.
#
# So each quoted line has to be a line this run printed. $T/out.lines is what
# ok() and the per-extension table wrote; six classes of quoted line are not
# in it and are skipped by pattern below, each for a stated reason rather than
# because the check could not find them:
#
#   `...`                 the README's own elision marker
#   oracle:, under test:  facts about the machine, not about this tree. The
#                         openssl version is quoted so a reader knows which
#                         one produced the run, and requiring it to match
#                         would make the suite red on any other build.
#   `      | ` details    printed by a sed beside the ok line rather than
#                         through ok(), and re-wrapped in the README to fit
#                         the page, so no verbatim match exists. Their fuzzer
#                         figures move between runs of one tree as well: the
#                         corpus includes the certificates openssl generated
#                         during the run, each with a fresh key, and a
#                         corruption of a random key byte is refused or not
#                         depending on the bytes beside it.
#   refusals: N logged    the same drift, in a count: 2963, 2964 and 2971
#                         over three runs of one tree.
#   assertions:, elements:   printed after this check runs
#   the two closing counts   printed after this check runs, and not by ok()
#
# A floor on how many lines were checked, because a pattern wide enough to
# skip everything would otherwise pass. The 116 lines of the block divide as
# 85 checked, 14 continuation details, 7 elisions, 2 blank, 2 header, 3
# printed after this check and 2 closing counts, plus the one refusal count
# that drifts. The floor is 70, under the 85 by about the size of the largest
# group a future edit might legitimately remove.
#
# The block's last line is this check's own ok line, which cannot be looked
# for in $T/out.lines because it is printed after the comparison. It is
# compared against the text about to be printed instead, so the count inside
# it is checked rather than quoted: adding or removing a quoted line means
# editing that figure in the README as well.
awk 'start && /^```/ { exit }
     start { print }
     /^oracle: OpenSSL/ { start = 1; print }' "$ROOT/README.md" > "$T/rd.quoted"
: > "$T/rd.missing"
rdn=0
rdself=''
while IFS= read -r l; do
	case $l in
	''|'...') continue ;;
	'oracle: '*|'under test: '*) continue ;;
	'      | '*) continue ;;
	'ok    refusals: '*' logged, '*) continue ;;
	'ok    assertions: '*|'ok    elements: '*) continue ;;
	# This check's own line, which cannot be in $T/out.lines because it
	# is printed after the comparison that would look for it. Compared
	# against the text about to be printed instead, so the count in it is
	# checked rather than merely quoted.
	'ok    README.md: '*' quoted lines, '*) rdself=$l; continue ;;
	*' passed, '*' failed, '*|*' DER elements compared against '*) continue ;;
	esac
	rdn=$((rdn + 1))
	grep -Fxq -- "$l" "$T/out.lines" || printf '%s\n' "$l" >> "$T/rd.missing"
done < "$T/rd.quoted"
if [ "$rdn" -lt 70 ]; then
	bad 'README.md quotes a run this file can reproduce' \
	    "only $rdn quoted lines were checked, floor 70" \
	    'the skip patterns above are swallowing the block'
elif [ -s "$T/rd.missing" ]; then
	bad 'README.md quotes a run this file can reproduce' \
	    "$(wc -l < "$T/rd.missing") of $rdn quoted lines are not in this run:" \
	    "$(cat "$T/rd.missing")"
elif [ "$rdself" != "ok    README.md: $rdn quoted lines, each one this run printed" ]; then
	bad 'README.md quotes a run this file can reproduce' \
	    'the block does not hold this check own line, or holds a stale count:' \
	    "  README.md: [$rdself]" \
	    "  this run:  [ok    README.md: $rdn quoted lines, each one this run printed]"
else
	ok "README.md: $rdn quoted lines, each one this run printed"
fi

# ===========================================================================
# 13. what this file itself ran
# ===========================================================================
# A block of assertions that stops running leaves nothing behind but a
# smaller number. Breaking the sed that reads the OID table out of derx.c on
# purpose took 69 assertions away and the run reported "219 passed, 0
# failed": green, with nothing in the output saying that a group had stopped.
#
# So the count is asserted against a literal. It is a constant wherever this
# suite can be green at all: every input is either built here or counted as a
# skip when openssl's generator refuses it, and the trust-store groups add
# assertions per group rather than per certificate, so a store of 100
# certificates runs the same assertions as one of 148. Adding an assertion
# means editing the number here, which is the point -- the README quotes it.
#
# The element total cannot be a literal the same way, since 9,484 of the
# 12,891 come from whatever /etc/ssl/certs holds. The fixtures' share can:
# it is $elements less the trust store's $celem, and a floor on that catches
# agree() quietly stopping counting, which the total cannot, because the
# trust store's 9,484 would still clear any floor worth setting.
_ran=$((pass + fail + skip))
if [ "$_ran" -ne 1871 ]; then
	bad 'every assertion this file contains ran' \
	    "$_ran assertions above this line, expected 1871" \
	    'a group that stopped running is invisible in any other way'
else
	ok "assertions: $_ran above this line, the number this file expects"
fi
_fxel=$((elements - celem))
if [ "$_fxel" -lt 1000 ]; then
	bad 'the fixtures reached a byte-for-byte comparison' \
	    "$_fxel elements outside the trust store, floor 1000" \
	    "(total $elements, of which $celem is /etc/ssl/certs)"
else
	ok "elements: $_fxel from the fixtures, $celem from the trust store"
fi

printf '\n%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skip"
printf '%d DER elements compared against openssl asn1parse\n' "$elements"
[ "$fail" -eq 0 ]
