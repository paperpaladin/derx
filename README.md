# derx

An ASN.1 DER reader and X.509 certificate printer in one C11 file, written to
be checked against `openssl`, not against my own reading of X.690.

```
derx parse FILE    the DER structure: offset, depth, header length, length,
                   constructed/primitive, tag, value
derx cert  FILE    X.509 certificate fields
```

`FILE` of `-` reads stdin. Input is DER. There is no base64 decoder here, so a
PEM file has to go through `openssl x509 -outform DER` first.

## Build

```
make          # derx
make test         # runs make overread first
make test-asan
make overread     # the sanitizer gate on slurp(), on its own
make clean
```

Pure C11, gcc, no libraries: not even zlib. `openssl` is called by the test
harness and never by `derx`.

## The oracle

`openssl` 3.5.9 decides whether `derx` read the bytes correctly. Nothing in
`t/run.sh` is an expected value I wrote down.

The main assertion is as strong as an assertion gets, because it is a diff:

```
derx parse FILE   ==   openssl asn1parse -i -in FILE -inform DER
```

byte for byte, on anything that is valid DER. That was the first design
decision and it shaped everything else: the column layout, the tag names,
the value formats are openssl's, down to the trailing blanks on a line with no
value, so there is no normalisation step in the middle that could be wrong in
a way that hides a disagreement.

Currently **19,184 DER elements** compare identically, of which 9,484 come
from the distinct certificates in `/etc/ssl/certs`, 148 of them on this
machine. Both of those move with whatever is installed there.

Those are fixed inputs. `t/fuzz.py` is the same diff against inputs nobody
chose: it mutates the corpus and runs both programs over every mutant. Every
mutant also goes through `derx cert`, which is a different reader: the nine
fields, both name renderers and thirteen extension decoders. Nothing had ever
handed any of that a malformed input except the two corruption sweeps, and
neither certificate those corrupt carries a subject alternative name with a
directoryName, an authority information access, a CRL distribution point, a
policy or a name constraint. What that was worth is measured rather than
argued: with a read planted one past `print_name()`'s attribute array and
`ASAN_OPTIONS=exitcode=86`, 120 mutants through `derx parse` alone report 0
crashed and the same 120 with `derx cert` report 74. At the
seed and count `make test` uses, 600 mutants, around 377 of them are parsed by
both programs and compared, and the count that reached a comparison is
asserted, not just the count that differed. A run where every mutant was
refused before parsing has compared nothing and must not report a pass.

"Around" is the honest word and this file used to give an exact number.
Consecutive runs of an unchanged tree reported 372, 373 and 374 when it said
371: the mutant stream is a pure function of the seed and of the corpus, and
16 of the corpus files are certificates `openssl req` generated during that
run, with a fresh key each time. Adding a fixture moves it too, since the
corpus is every file the suite builds, which is why it reads 377 now. What is
asserted is the floor of 250, which is why the wandering does not matter; what
was wrong was presenting the figure as fixed.

`derx cert` is judged by three different openssl subcommands. Five of its nine
fields are free: `openssl x509 -noout -serial -issuer -subject -startdate
-enddate` prints lines beginning `serial=`, `issuer=`, `subject=`,
`notBefore=` and `notAfter=`, so `derx cert` uses those exact spellings and
the comparison is again a plain diff. The other four, version, signature
algorithm, key algorithm, key size, have no one-line flag and come out of
`-text`. Extension values are checked one at a time against
`openssl x509 -ext NAME`.

### The `ext=` lines, and why there are two shapes of them

`derx cert` prints nine field lines and then one extension per `ext=` line:

```
ext=X509v3 Basic Constraints:critical:CA:TRUE
```

the name, the critical flag as `critical` or `-`, and the value as openssl
renders it with the leading blanks stripped. That holds a value openssl writes
on one line. It cannot hold the ones openssl spreads over several, and five of
the extensions in `/etc/ssl/certs` are that shape: CRL distribution points,
authority information access, certificate policies, name constraints, and an
authority key identifier carrying an issuer name and serial. For those the
value field is empty and one `ext+=` line follows per line openssl printed
after the name:

```
ext=Authority Information Access:-:
ext+=    OCSP - URI:http://ocsp.accv.es
ext+=    CA Issuers - URI:http://www.accv.es/.../raizaccv1.crt
```

Verbatim, indentation and trailing blanks included, which is the same decision
as the `parse` output: the oracle side strips `ext+=` off openssl's lines and
diffs, so there is no normalisation in the middle to be wrong in a way that
hides a disagreement. A planted two-space indent instead of openssl's four
fails three assertions.

An empty value field cannot be read as a value of its own, because a
multi-line value always has at least one `ext+=` line under it and a decoder
with nothing to print declines instead. `?` in the value field still means
`derx` has no decoder for that extension.

Which form a value takes follows openssl's rendering of **that value**, not
the extension it belongs to. `Atos_TrustedRoot_2011` is why that is in the
code and not only in this file: its `certificatePolicies` is one policy with
no qualifiers, so openssl renders the whole value as
`Policy: 1.3.6.1.4.1.6189.3.4.1.1` on one line, where six other certificates
in the same store need four lines for the same extension. A decoder that can
produce more than one line counts its lines first and keeps a single one on
the `ext=` line without openssl's indentation, which is what the oracle does
to a one-line value. It was found by the trust-store comparison going red on
1 certificate out of 148, and the same latent bug was in the
`authorityInfoAccess` decoder, where a certificate with a single access
description renders on one line. There is one in the fixtures now.

Changing this moved three things in the harness and two of them were caught
rather than remembered. The filter separating the nine field lines from the
extensions read `grep -v '^ext='`, which leaks `ext+=` lines into the field
comparison: with the first multi-line decoder in place and the old filter,
`cert fields` for the trust store failed on `ACCVRAIZ1` with the two leaked
lines in the diff. And the backwards guard described below caught the new
decoder before any oracle had been pointed at it. The third filter, in the
corruption sweep, is moved for consistency and is exercised by nothing: no
input that sweep corrupts carries a multi-line extension.

The harness also lost a decline class to this. An extension openssl rendered
on several lines used to be excused from comparison by that fact alone, since
the format had nowhere to put it. Now every decline has to match a gap this
repository names.

Names are printed per `-nameopt RFC2253`, not openssl's default output.
Not because it is prettier: RFC 2253 is a published document whose escaping
rules can be implemented from the text, where matching openssl's default would
be imitating one program's habits.

### Ranked, least controlled first

1. `/etc/ssl/certs`. 148 real certificates issued by real CAs over
   twenty-five years, read-only. They carry encoder habits nothing generated
   locally reproduces: a T61String in Entrust's 1999 root, a GeneralizedTime in
   Certum's 2011 one, OIDs openssl itself cannot name and prints in dotted
   form, an authority key identifier carrying a full issuer name and serial.
2. Objects from openssl's own encoder. RSA at 1024, 2048 and 3072 bits
   against SHA-1, SHA-256 and SHA-512; EC on P-256, P-384 and P-521; Ed25519;
   a `notAfter` past 2049, which forces a GeneralizedTime and so puts two
   different time encodings in one certificate; a subject carrying all 24
   X.520 attribute types; names with an embedded comma, with leading and
   trailing spaces, and a multi-valued RDN; SAN, EKU and basic constraints.
   Then five shapes a certificate never has: a PKCS#10 request, a PKCS#1
   private key whose nine INTEGERs are the widest in the suite, a PKCS#8
   PrivateKeyInfo for the long hex-dump path, an EC private key, and EC
   parameters, which are a bare OID with no SEQUENCE around them.
3. Hand-built DER, byte by byte. The tag-name table for all 31 universal
   tags, the three other tag classes, the high-tag-number form, every INTEGER
   sign boundary, and a complete v1 certificate with an attribute type openssl
   cannot name and a 16-bit RSA modulus. This group exists because openssl's
   generator will not emit any of it, and every one of these is a live code
   path. The certificate template has knobs for the commonName value, the
   validity, the modulus, the extensions and the unique identifiers.
4. Malformed input, where both programs refuse. Truncation at every
   boundary, a child overrunning its parent, a length declaring two gigabytes,
   nesting 4000 deep, a tag number too wide to represent.
5. Valid BER that is not valid DER, where openssl accepts and `derx`
   refuses. Each of these asserts openssl's exit 0 as well, so "openssl is
   more permissive here" stays a measured fact, not a claim in this
   file. The list is in [What derx refuses that openssl
   accepts](#what-derx-refuses-that-openssl-accepts).
6. Two sweeps openssl cannot judge. Every prefix of a real certificate
   (508 inputs) and every single-byte corruption to `00` and to `FF` at every
   offset (1016 inputs), asserting only that the exit status stays at or below
   2, never a signal, never a sanitizer abort. openssl has an opinion about
   what bytes mean. It has none about whether we read outside them.

   And one certificate is one key algorithm. Everything above corrupts an RSA
   certificate, so the branch reading an `RSAPublicKey` has been through 1,016
   corruptions and the two beside it through none. An Ed25519 certificate goes
   through the same cert sweep now, 632 inputs, 370 compared and 0 read by
   `derx` alone, because openssl holds an Ed25519 key to a fixed 32 bytes and
   that is where it is likeliest to refuse a key `derx` would read. It found
   nothing, and the reason is worth keeping: a single-byte corruption cannot
   produce a short key with intact framing, because changing a length byte
   breaks the lengths around it. So that group is a guard over a second key
   algorithm's fields rather than a group that found something, and it costs
   about ten seconds. The EC certificate was measured the same way by hand, also
   0, and is not in the suite.

   Which was all that was asked of those 1,016 for as long as they existed.
   892 of them are parsed by `derx` and their element listings were compared
   with nothing, while the nine `derx cert` field lines of the same files were
   compared. They go through `asn1parse` as well now: 882 comparisons, the
   ten short of 892 being the offsets where the byte is already `00` or `FF`,
   so the shell writes the certificate back unchanged and sweeps ten copies
   of it.
7. One sweep with no sampling left in it. `00` and `FF` are 2 of the 255
   values a byte can be changed to, so that second sweep is 1,016 inputs out
   of 129,540, 0.78 per cent of the single-byte corruptions of that one file,
   and the two values it writes are not where the interesting forms are:
   neither is `80` (indefinite length), `81` (a long-form length), `1F` (the
   high-tag-number form) or `24` (a constructed OCTET STRING). So an
   eleven-byte fixture is corrupted exhaustively instead, all 255 values at
   every offset, and each of the 2,805 results is judged by `asn1parse`
   rather than only for its exit status: 1,441 reach a byte-for-byte
   comparison and eight distinct DER rules are exercised. The same eleven
   offsets with `00` and `FF` give 20 inputs, 9 comparisons and three rules.
   Exhaustive over a small input beats a sample of a large one, because a
   sample is the same sample however often it runs.

### `make test`

```
oracle: OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)
under test: ./derx

ok    tag 0: the name openssl prints
...
ok    tag 30: the name openssl prints
ok    universal tag 1 may not be constructed
...
ok    universal tag 17 may not be primitive
ok    universal tag 0 is classified neither way
...
ok    universal tag 29 is classified neither way
ok    application class, primitive
ok    high tag number, universal 129
ok    INTEGER -512, kept zero byte
ok    INTEGER -65535, dropped zero byte
ok    OCTET STRING 0x7f is not printable
ok    OID 2.999, not 26.39
ok    OID arc wider than 64 bits
ok    OID table: 24 rows read out of derx.c
ok    OID table row 2.5.4.3
...
ok    OID table row 0.9.2342.19200300.100.1.1
ok    generated OID table: 1336 rows read out of oidnames.h
ok    generated OID row 1.2.840.113549.1.1.11
...
ok    OID short names: 24 rows in derx.c, all of them openssl's own, out of 1336 in obj_mac.h
ok    no OID openssl names is left out of oidnames.h (27 excluded values, every one dotted under openssl too)
ok    every attribute type openssl names: 1329 of 1336 carried across 6 certificates, 7 refused by openssl as a subject value
ok    cert: rsa2048-sha256
...
ok    system trust store: 148 certificates converted to DER
ok    /etc/ssl/certs: 9484 elements byte-identical to asn1parse
ok    cert fields: hand-built v1, unknown attribute OID, 16-bit key
ok    cert fields: T61String byte 0xC1 is Latin-1, not T.61
ok    cert fields: UTCTime 49 is 2049 and 50 is 1950
ok    cert fields: key usage with a nonzero unused bit
ok    cert fields: version 1 carrying an extension
ok    cert fields: issuerUniqueID and subjectUniqueID are skipped
ok    cert fields: 148 certificates, 9 fields and every extension name
ok    cert extension values: 498 compared, 0 disagreed with openssl
      basicConstraints         trust store: 148 agree (floor 118), 0 declined, all named  fixtures: 60
      keyUsage                 trust store: 145 agree (floor 118), 0 declined, all named  fixtures: 7
      extendedKeyUsage         trust store:   0 agree (floor 0), 0 declined, all named  fixtures: 1
      subjectKeyIdentifier     trust store: 147 agree (floor 118), 0 declined, all named  fixtures: 60
      authorityKeyIdentifier   trust store:  34 agree (floor 14), 0 declined, all named  fixtures: 55
      subjectAltName           trust store:   3 agree (floor 1), 0 declined, all named  fixtures: 13
      inhibitAnyPolicy         trust store:   0 agree (floor 0), 0 declined, all named  fixtures: 1
      policyConstraints        trust store:   0 agree (floor 0), 0 declined, all named  fixtures: 3
      authorityInfoAccess      trust store:   1 agree (floor 0), 0 declined, all named  fixtures: 2
      crlDistributionPoints    trust store:  12 agree (floor 7), 0 declined, all named  fixtures: 7
      certificatePolicies      trust store:   7 agree (floor 4), 0 declined, all named  fixtures: 2
      privateKeyUsagePeriod    trust store:   1 agree (floor 0), 0 declined, all named  fixtures: 3
      nameConstraints          trust store:   0 agree (floor 0), 0 declined, all named  fixtures: 5
ok    per-extension counts: thirteen extensions, each above its own floor
ok    every extension value derx prints has an oracle (13 of 13 extensions answered)
ok    truncated: content short by exactly one byte
ok    child short by one byte reads into its sibling
ok    nesting 128 deep, accepted by both
ok    nesting 129 deep, refused by both
ok    indefinite length (BER only)
ok    constructed OCTET STRING (BER segmenting)
ok    truncation sweep: every prefix of a certificate (508 inputs: exactly 508 refused, 0 parsed)
ok    single-byte corruption sweep: 00 and FF at every offset (1016 inputs: exactly 124 refused, 892 parsed)
ok    cert sweep: the same corruptions through derx cert (1016 inputs: exactly 726 compared, 290 refused, 0 read by derx alone, 2178 ext lines)
ok    cert sweep: an Ed25519 certificate's corruptions (632 inputs: exactly 370 compared, 262 refused, 0 read by derx alone, 1110 ext lines)
ok    the eleven-byte fixture the exhaustive sweep corrupts
ok    exhaustive single-byte corruption sweep: every value, every offset
      | fuzz: 2805 single-byte corruptions of t/tmp/x11.der, 11 bytes, 256
      | values at each offset
      | fuzz: 1441 compared and agreed, 0 mismatched, 37 differed only in an
      | OID name, 294 refused by derx alone, 1033 refused by both, 0 accepted
      | by derx alone, 0 crashed, 0 undiagnosed
ok    the corruption sweep inputs, diffed against asn1parse
      | fuzz: 1006 single-byte corruptions of t/tmp/rsa1024-sha1.der, 508
      | bytes, 2 values at each offset
      | fuzz: 882 compared and agreed, 0 mismatched, 0 differed only in an
      | OID name, 11 refused by derx alone, 113 refused by both, 0 accepted
      | by derx alone, 0 crashed, 0 undiagnosed
ok    differential fuzzer, 600 mutants
      | fuzz: 364 compared and agreed, 0 mismatched, 4 differed only in an
      | OID name, 94 refused by derx alone, 138 refused by both, 0 accepted
      | by derx alone, 0 crashed, 0 undiagnosed
      | fuzz: 600 of them also went through `derx cert`
ok    fuzzer: mutant i is a pure function of (seed, i)
ok    the oracle read the stdin fixture (36 elements, 9 fields)
ok    stdin arriving one byte at a time reads the same
ok    a name with 256 attributes parses
ok    cert fields: a name with exactly as many attributes as derx holds
ok    a directory is an I/O error, not an empty file
ok    a write that cannot be written is a refusal (openssl exits 0)
ok    harness: agree fails on a differing OBJECT value
ok    harness: agree fails when both programs refuse the input
ok    harness: reject fails when derx accepts the input
ok    harness: reject fails when openssl accepts what is claimed as shared
ok    harness: certreject fails when openssl accepts the certificate
ok    harness: certstricter fails when openssl refuses it too
ok    harness: certexts fails when no extension was compared
ok    harness: sweep fails on an empty directory
ok    harness: reject fails on a refusal with no diagnostic
ok    harness: reject fails on exit 2 where it wants exit 1
ok    harness: sweep fails on a status above 2
ok    harness: sweep fails on a refusal with no diagnostic
ok    harness: cli fails when exit 1 carries no diagnostic
ok    harness: cli fails when exit 2 carries no usage line
ok    refusals: 2968 logged, each matching exactly one of 70 formats
ok    refusals: 68 of 70 reached, the rest the written-down set
ok    README.md: 85 quoted lines, each one this run printed
ok    README.md: the element total is 19184, the figure this run measured
...
ok    README.md: the number of them a run reaches is 68, the figure this run measured
ok    assertions: 1871 above this line, the number this file expects
ok    elements: 9700 from the fixtures, 9484 from the trust store

1873 passed, 0 failed, 0 skipped
19184 DER elements compared against openssl asn1parse
```

That block is checked rather than pasted. `t/run.sh` reads it back out of
this file and every line of it has to be a line the run printed, because each
one was true when it was written and nothing kept it that way: the version
line said OpenSSL 3.5.7 with 3.5.9 installed, the OID table line said 70 rows
against 80 in `derx.c`, and both cert sweep lines were from before the
authority key identifier decoder. Three stale figures in a block somebody had
updated by hand twice. 80 of its 110 lines are compared; the rest are the
`...` elisions, the fourteen continuation lines a `sed` prints beside an `ok`
line rather than through it, the two header lines, which are facts about this
machine and not about this tree, the four lines printed after the check runs,
and the one refusal count that moves between runs. The reasons are in
`t/run.sh` beside the patterns that skip them. The 107th is the check's own
`ok` line, which cannot be looked for in a run that has not printed it yet
and is compared against the text about to be printed, so the count inside it
is checked and not just quoted. Watched red three ways, by
changing a row of the per-extension table, the OID row count and the
certificate count by one each.

The last nineteen lines are the suite checking itself. Fourteen of them run an
assertion against an input, or against a stub program, chosen to make that
assertion fail, and require it to fail: a check that has never been seen to
report a failure may be checking nothing, and ten of twenty mutations to
`t/run.sh` used to leave it green. Two are the refusal coverage described in
[Every refusal derx can print](#every-refusal-derx-can-print). The
seventeenth is the number of assertions
the file ran, compared against a literal, because a group that stops running
leaves nothing behind but a smaller number. The last one splits the element
total into the part the fixtures produce and the part that comes from
whatever is in `/etc/ssl/certs`, so the share that moves with the machine is
visible and the share that does not can have a floor. Both are in
[Breaking the harness on purpose](#breaking-the-harness-on-purpose).

`make test` depends on `make overread`, which is the sanitizer gate on the
four places in the program where a buffer could be larger than its contents.
It prints four lines of its own above the suite:

```
ok    overread: ASan sees the planted read one byte past the file
ok    overread: ASan sees the planted read past the OID text
ok    overread: ASan sees the planted read past the attribute array
ok    overread: ASan sees the planted read past the timestamp digits
```

Each builds a binary with a deliberate read compiled in and fails unless ASan
reports it and the process exits 86. `derx` itself exits 0, 1 or 2 and nothing
else, so 86 cannot be read as a refusal, a usage error or a crash.
`-DDERX_OVERREAD` reads `b[n]`, one byte past the end of the input buffer, and
wants a `heap-buffer-overflow`. `-DDERX_OVERREAD_ATV` reads `a[na]` in
`print_name()`, one past the attributes a certificate's name actually carried,
and wants a `dynamic-stack-buffer-overflow`, which is a different class and is
asked for by name rather than as "some error happened".
`-DDERX_OVERREAD_OID` reads one past the dotted text of an OBJECT IDENTIFIER
and wants the same class, for the same reason: that text used to live in
`char txt[OIDTEXTMAX]`, 512 bytes holding the seven characters of `2.5.4.3`.
`-DDERX_OVERREAD_TIME` reads one past the digits of a timestamp, which lived
in `int d[14]` whatever the timestamp was. Everything either one
builds lives in a fresh `mktemp -d` and is removed, so nothing is left in the
tree.

The gate asks ASan alone on purpose. With `-fsanitize=undefined` as well,
UBSan reaches both plants first and halts on its own message, so the target
would be asserting a string from the wrong instrument. That second message is
worth knowing though: sizing the array to the count is also what gives UBSan a
bound to check, so it reports `index 1 out of bounds for type Atv [*]` where
the fixed array gave it nothing to say.

The gate exists because nothing else in the suite can see the property. With
the `realloc` down to the file's exact size removed from `slurp()`, the whole
suite reports `342 passed, 0 failed` and `make test-asan` reports the same,
while `make overread` fails with `exit 0, no heap-buffer-overflow reported`.
Both numbers were measured that way, not assumed.

One flake, found and fixed in the commit that caused it, because the measured
split above was what noticed. The authority key identifier decoder declined a
third field that was not the `[2]` serial instead of refusing it, and the
corruption that sets the keyIdentifier's length octet to 00 leaves twenty
octets of SHA-1 trailing inside that SEQUENCE. Whether `derx` exited 0 or 1
then depended on whether the first two of them formed an element header that
fitted in the remaining eighteen. Measured over twelve freshly generated
certificates: 2 exited 0 and 10 refused, so `exactly 727 compared` was right
about five runs in six. Refusing either way makes it 12 of 12, and the sweep's
own figure was re-measured over five more certificates at 290 refused of 1016
every time. The suite had been flaky for the length of one commit and the
thing that caught it was an equality rather than a floor.

`make test-asan` runs the identical suite under
`-fsanitize=address,undefined`, including all four sweeps. Both were
re-measured at this commit and the plain one three times, because the figure
that was here before turned out to be stale rather than moved: 157, 161 and
171 seconds plain, and 245 sanitized.

What it said before was 95 and 163, and the 95 was not a figure this session's
work moved. The parent commit, built in a fresh `git worktree` and timed
twice, gives 150 and 182 seconds against those three, so the suite costs the
same either side of 53 added assertions and the pair had already drifted by
about seventy per cent before any of them existed. This machine's spread
between two runs of one tree is wider than the difference between the two
trees, which is the honest reading of all five numbers and the reason for
measuring the parent rather than subtracting.

The one cost this session added that can be attributed is the fuzzer's
`derx cert` pass, measured on its own over the same 600 mutants: 3.4 seconds
against 3.8 on the plain build, and 11.0 against 17.9 under the sanitizers.
Seven seconds of the 245, which is what a reader would want before taking
`--cert` off that line.

Neither target got slower from anything in this paragraph's history: the
pair has moved five times and each move was a group of inputs being added.
45 and 70 seconds before `derx cert` went through the corruption sweep, 70
and 100 after, 90 and 146 with the exhaustive sweep, whose 2,805 inputs are
two process spawns each, 95 and 163 with the Ed25519 cert sweep's 632, and
these with everything above. `make test-asan` is not a dependency of
`make test`, so it is a target somebody has to remember, which is why the
figures here are re-measured rather than quoted from the last time.
`ASAN_OPTIONS=exitcode=86` is load-bearing and not decoration. A sanitizer
abort exits 1 by default, the suite asserts exit 1 for "cleanly refused this
input", and without the override a heap overflow would have scored as a
correct diagnostic. That collision is a defect `inflate` found the hard way in
this same set of repositories, and the number is copied from there.

`UBSAN_OPTIONS=halt_on_error=1` beside it was copied from the same place, and
it has now been measured here instead of inherited. A signed left shift past
the width of `int`, planted with its result discarded so that nothing the
suite compares changes:

| where it was planted | `UBSAN_OPTIONS` | the suite said |
|---|---|---|
| `cmd_parse`, which every input reaches | `exitcode=86` alone | 422 passed, 5 failed |
| `cmd_parse` | `halt_on_error=1` as well | 168 passed, 324 failed |
| `cp_walk`, which only a certificatePolicies value reaches | `exitcode=86` alone | **427 passed, 0 failed** |

The last row is the measurement. UBSan printed `left shift of 2 by 31 places
cannot be represented in type 'int'` on stderr and the whole suite passed,
because the only assertions here that can hear a diagnostic from a run that
exits 0 are the two stdin comparisons and the differential fuzzer, and a
certificate policies value does not reach any of them. `exitcode=86` alone
does nothing for UBSan: the code is used only if UBSan halts, and by default
it reports and continues. The same binary on the same input exits 0 with
`exitcode=86` alone and 86 with `halt_on_error=1`, measured directly as well.

So the first row is the misleading one. Five failures out of 427 look like the
suite catching it, and what they actually show is a hot path and two
assertions that happen to compare stderr. A hundred lines of this program are
not on that path.

If `openssl` is not on `PATH`, `t/run.sh` exits 2 instead of reporting skips.
Every expected value comes from it, so without it the suite would be comparing
`derx` to `derx`, and that is no pass at all.

## What works

- Definite-length DER, all four tag classes, the high-tag-number form, nesting
  to openssl's own limit of 128.
- The form rules: 22 universal tags that may only be primitive and 3 that may
  only be constructed, each refused in the wrong form, with openssl's
  acceptance of all 25 asserted beside the refusal. The six tags openssl has
  no name for are classified neither way, and both forms of those are
  compared rather than refused.
- Values printed for the tags openssl prints values for: BOOLEAN, INTEGER and
  ENUMERATED (sign and magnitude, including the negation of a negative), OBJECT
  IDENTIFIER (arbitrary-width arcs, named from a 75-entry table or dotted),
  OCTET STRING (as text when it looks like text, as hex otherwise), and
  UTF8String, NumericString, PrintableString, T61String, IA5String, UTCTime,
  GeneralizedTime and VisibleString as raw bytes.
- From a certificate: version, serial, signature algorithm, issuer and subject
  as RFC 2253 strings, validity in openssl's date layout, public key algorithm
  and size for RSA and EC.
- Thirteen extensions decoded: basic constraints, key usage, extended key
  usage, subject key identifier, authority key identifier,
  subject alternative name (DNS, IP, email, URI, DirName, X400Name,
  Registered ID, EdiPartyName, othername for five type-ids), inhibit any
  policy, policy constraints, authority
  information access, CRL distribution points (all three of a point's fields,
  including a cRLIssuer and a relative name), certificate policies (the CPS
  and userNotice qualifiers), private key usage period, and name
  constraints. Every other extension's name
  and critical flag is still printed and still checked. Only its value is not
  decoded.
- Every component of a certificate is read as DER, including the ones `derx`
  prints nothing about: both AlgorithmIdentifiers' parameters, the outer
  signatureAlgorithm's own OID, the signature's unused-bit octet and the
  publicExponent. None of those appear in the output and all of them are put
  through the same header and length rules as the rest, because the
  alternative is reading a certificate openssl will not read. Fifteen of the
  1,016 single-byte corruptions were exactly that before these were added.
- Every malformed input is refused with a diagnostic on stderr and exit 1.
  Exit 2 is reserved for a usage error. Nothing reads or writes out of bounds,
  under ASan and UBSan, across 1524 mutated inputs, and `make overread` is the
  gate that keeps that claim worth making.

  The whole file was swept for buffers declared larger than their data, the
  shape that turns the sanitizer off, rather than revisiting the one function
  that was fixed last time. There is exactly one heap allocation in `derx.c`,
  `slurp()`'s input buffer, and it is the one already trimmed to the file's
  exact size. There is no writable object with static storage at all: `.data`
  and `.bss` are both zero bytes, and every static object is a `const` table.
  So the variant that no sizing fix reaches, a fixed array in static storage
  holding untrusted input, is absent here by construction rather than by care.
  Ten stack arrays remain, each bounded by a guard that calls `die()`, and a
  planted read one past the end of one of them is reported as a
  `stack-buffer-overflow` with a line number, measured rather than assumed.
  The eleventh was `print_name()`'s attribute array, the one place no
  allocation size could reach, and it is sized to the name that was decoded
  now rather than to a fixed 256, with a probe of its own in
  `make overread`.

## What does not work

This is the half of the document that matters.

### ASN.1 that derx does not handle

- No indefinite lengths, which means no BER. This is deliberate. It is
  the first thing DER removes, but it also means `derx` cannot read a CMS or
  PKCS#7 blob produced by a streaming encoder, a real and common
  shape. openssl reads those and prints `l=inf`.
- No constructed strings. BER lets an OCTET STRING travel as a sequence of
  segments. DER does not, so `derx` refuses it. Same reasoning, same
  consequence: a legitimate BER file is unreadable.
- No REAL, no EXTERNAL, no EMBEDDED PDV, no CHARACTER STRING, no
  RELATIVE-OID, no TIME. Their headers are decoded and their tag names
  printed, since openssl does the same, but no content is interpreted. openssl
  prints no value for any of them either, so `derx parse` agrees, but the
  agreement is two programs both declining, not two programs both decoding.
- Tags 11, 13, 14, 15 and 29 are not classified as primitive-only or
  constructed-only, where the other 26 universal tags are. openssl has no name
  for them, so the oracle has no opinion, and inventing one would be writing a
  test against my own expectation.
- BMPString and UniversalString are decoded only inside a distinguished
  name. In `derx parse` they print no value, as openssl does;
  there is no `--show-strings` mode that would decode them, because there would
  be nothing to check it against.
- An OID arc wider than about 2^425, or an OID beyond roughly 127 arcs, is
  refused by name, not printed. openssl reaches for a BIGNUM and has
  no such limit. Marked `shortcut:` in the source with the upgrade path.
- The first arc of an OID must fit in 64 bits. Unpacking 40*X + Y needs
  arithmetic; the later arcs go through arbitrary-precision decimal and agree
  with openssl at 2^71.
- A DER object larger than RAM cannot be parsed at all. The whole file is
  read into one buffer. Marked `shortcut:`.
- A distinguished name with more than 256 attributes is refused by name.
  Marked `shortcut:`. The certificates on this machine use at most five.

### X.509 that derx does not decode

- No cryptography of any kind. No signature is verified, no hash is
  computed, no key is used. `derx cert` will happily print the fields of a
  certificate whose signature is four bytes of `DE AD BE EF`, and the test
  suite relies on that. **`derx` tells you what a certificate says, never
  whether it is true.** Do not make a trust decision with it.
- No chain building, no validation, no expiry check, no name matching, no
  revocation. It prints `notAfter`. It has no opinion about today's date.
- Key sizes only for RSA and EC, and for EC only the three curves the
  corpus and the fixtures contain (P-256, P-384, P-521). Any other algorithm
  prints `keybits=-`. For Ed25519 that is not a gap but the honest answer:
  openssl prints `ED25519 Public-Key:` with no bit count, so there is no number
  to agree with, and the suite asserts the absence.
- Subject alternative name covers all nine GeneralName kinds, dNSName,
  iPAddress, rfc822Name, uniformResourceIdentifier, directoryName,
  x400Address, registeredID, ediPartyName and otherName. Nothing in it
  declines any more, so the `?` an unrenderable value produces is now reached
  only by a value openssl refuses as well, where there is nothing to agree
  with. The one way an otherName could still be wrong rather than declined was
  a type-id openssl names and the OID table here did not; the table is
  generated from `obj_mac.h` now and that gap is closed.

  The two that came off that list are one line each and both were measured
  rather than assumed. openssl prints `X400Name:<unsupported>` for an
  x400Address whatever is inside it, including nothing at all, so `derx`
  checks the form and reads no further: a primitive `[3]` fails openssl's own
  decoder and prints the extension's raw octets, and the constructed one is
  accepted with any content. A registeredID is `Registered ID:` and the OID
  under openssl's LONG name where it has one, which is a different column of
  the table from the one a relative distinguished name uses: 2.5.4.3 is
  `commonName` here and `CN` in a subject.

  An ediPartyName prints the constant `EdiPartyName:<unsupported>` under both
  of openssl's GeneralName printers, and unlike the x400Address it has a real
  template behind the constant, so a malformed one is refused and the
  extension's raw octets are printed instead. What the constant is conditional
  on had to be measured one tag at a time: `SEQUENCE { [0] EXPLICIT
  DirectoryString OPTIONAL, [1] EXPLICIT DirectoryString }`, where openssl
  refuses an empty SEQUENCE, a nameAssigner with no partyName, the two fields
  in the other order, a third field, an untagged field, implicit tagging on
  either field and a primitive `[5]`. Its DirectoryString is openssl's own
  `DIRECTORYSTRING` and not the set of string tags `derx` renders elsewhere:
  PrintableString, TeletexString, BMPString, UniversalString and UTF8String
  are accepted and IA5String is not, an odd-length BMPString and a
  UniversalString whose length is not a multiple of four are both refused, and
  the content of a UTF8String is not checked at all, so a lone `FF FE`
  renders.

  Those rules only decide whether a value is renderable, so relaxing any of
  them changes no output on an input that is well formed, and the two
  fixtures above pass just as well with the tag set widened or the field
  order dropped. The suite had no assertion for that class at all: a
  `certexts` fixture is one openssl renders and `derx` must match, a
  `certstricter` fixture is one `derx` refuses outright, and neither covers
  the third outcome, where openssl's own decoder refuses the value, `-ext`
  dumps the octets and `derx` has to print `?` and read the rest of the
  certificate. `certextdecline` is that assertion, with seven ediPartyName
  fixtures behind it, one rule each, and eleven more for otherName, three
  for the value check described below and eight for the shape under it. It takes the text openssl prints when it
  does render the value, because without that it would pass on a fixture
  openssl rendered perfectly well as long as `derx` declined it, which is a
  wrong answer recorded as the right one.

  An otherName is a table of five type-ids, and the table carries a value type
  as well as a name, because openssl checks the two against each other: UPN,
  XmppAddr, NAIRealm and SmtpUTF8Mailbox each insist on a UTF8String and
  SRVName on an IA5String, and a type-id from the table carrying anything else
  makes openssl refuse the extension. The names are literals in openssl's own
  printers rather than either column of the OID table, which `obj_mac.h`
  settles: 1.3.6.1.5.5.7.8.9 prints as `SmtpUTF8Mailbox` where its long name
  is `Smtp UTF8 Mailbox`, and 1.3.6.1.4.1.311.20.2.3 prints as `UPN` where its
  names are `msUPN` and `Microsoft User Principal Name`.

  A NUL octet in the value is the one place the two printers part about this
  kind, and `derx` declines rather than pick: `i2v_GENERAL_NAME` refuses the
  whole extension and `GENERAL_NAME_print` stops at the NUL and prints what
  came before it. A single trailing NUL is refused as well, so openssl's
  tolerance of one in `x509v3_add_len_value` is not on this path.

  The shape around it is `SEQUENCE { type-id OBJECT IDENTIFIER,
  value [0] EXPLICIT ANY }`, with eight fixtures for the eight ways openssl's
  template refuses one. Those eight are there because the tests that read the
  shape were measured to be slack rather than assumed to be covered: dropping
  the constructed test on the value's `[0]` wrapper left the suite at
  `551 passed, 0 failed`, since nothing here carried a primitive one.

  The fallback for a type-id openssl does not know is a rendering under one
  printer and a constant under the other, which is what made `gn_render()`
  take a `dnform` argument of its own. `GENERAL_NAME_print` writes
  `othername:<unsupported>` for every OtherName its template accepts and does
  not recognise, so an unknown type-id, a known one carrying the wrong value
  type and a known one carrying a NUL are all renderable there and two of the
  three are a declined extension under `i2v_GENERAL_NAME`. Whether a
  GeneralName can be rendered at all now depends on the printer, where before
  only its form did.

  A NUL is also the only value both printers render and disagree about:
  `GENERAL_NAME_print` writes it through a `BIO_printf` that stops at the
  first NUL octet, the same rule a DisplayText's text follows, so `ab 00 cd`
  prints as `othername:XmppAddr:ab`.

  `i2v_GENERAL_NAME`'s own fallback is the other half of that split. It names
  the type-id under openssl's long name where it has one, measured: 2.5.4.6 is
  `countryName` and 2.5.29.17 is `X509v3 Subject Alternative Name`, the same
  column `i2a_ASN1_OBJECT` uses for a registeredID. Then it prints the value,
  but only for an IA5String or a UTF8String with no NUL octet in it: a
  PrintableString, an INTEGER and a value carrying a NUL all get
  `<unsupported>`, where an empty IA5String prints as nothing.

  Naming the type-id put this on the OID table, which had 80 hand-typed rows
  against the 1,336 names openssl knows, so an otherName whose type-id openssl
  named and `derx` did not was a wrong answer and not a decline, exactly as it
  was for a registeredID. Nothing in `/etc/ssl/certs` carries an otherName at
  all and nothing the fuzzer can reach builds one, so no input here was
  affected, which is the worst state for a wrong answer to be in: exposure
  with no witness. `oidnames.h` holds all 1,336 now, generated from
  `obj_mac.h` by `t/oidgen.py`, and each row is driven through both programs.
  `ext-san-othname` is the witness the gap never had: two otherNames and a
  registeredID whose type-ids openssl names and the hand-typed table did not,
  2.5.4.16 as `postalAddress` and 0.9.2342.19200300.100.1.3 as
  `rfc822Mailbox`. Deleting either row from `oidnames.h` turns it red.

  A decline is not a refusal. `derx` still parses the file, still prints the
  extension's name and critical flag, and still agrees with openssl about
  both; it declines only the value. The suite counts declines apart from
  disagreements for that reason, and the list of named ones is empty, so the
  next decline to arrive in the trust store fails the run rather than being
  absorbed. A ceiling on how many arrive would pass a defect that arrives as
  one more of them, and did.

  `directoryName` needed a second name renderer, `put_oneline()`, and it is a
  different renderer rather than a flag on the RFC 2253 one. openssl writes a
  name inside a subjectAltName with `X509_NAME_oneline`, which goes through
  the attributes in encoding order, separates them with `/`, separates two
  attributes of the same relative distinguished name with `+`, and escapes
  `/` and `+` and nothing else. An octet below 0x20 or above 0x7E becomes
  `\xNN`, uppercase. The comma, the equals sign, the backslash, the quote,
  the semicolon, the angle brackets, a leading `#` and a leading or trailing
  space all travel unescaped, which is the opposite of the RFC 2253 rule for
  every one of them, and the escaping runs over the content octets with no
  character decoding at all: openssl writes the three characters of a
  BMPString `hie` with an acute as `\x00h\x00i\x00\xE9`.

  Every one of those rules was measured from DER built by hand and fed
  through `openssl x509 -ext subjectAltName`, because the one DirName in
  `/etc/ssl/certs` needs no escaping and so establishes none of them. Two
  fixtures carry them: one name holding both escapes, a multi-valued relative
  distinguished name, an attribute type openssl has no name for and every
  character RFC 2253 escapes and this form does not, and a second holding a
  BMPString, a UniversalString and a T61String for the raw-octet rule.
  Replacing the loop with the RFC 2253 one fails that second fixture and no
  other.

  It also truncates, which is the part no specification would have told us.
  openssl renders into a 256-byte buffer on the stack and stops before the
  first attribute that would not fit, printing the ones before it and nothing
  after. The budget charges 1 for the separator, the characters of the
  attribute's short name, 1 for the equals sign, and the width the value
  takes *after* escaping, so control octets exhaust it four times faster than
  printable ones. Three fixtures sit on that boundary: four 49-octet
  commonNames come to 212, a fifth of 39 octets lands on 255 and renders, one
  of 40 lands on 256 and the whole attribute disappears, and ten tab octets
  are forty characters rather than ten and disappear the same way. A renderer
  counting octets instead of escaped width passes the first two and fails the
  third.

  The third renderer, `put_spaced()`, is what a directoryName becomes inside
  a CRL distribution point or a name constraint, and openssl's choice of
  which to use is per extension rather than per value: `i2v_GENERAL_NAME`
  writes the slash form and `GENERAL_NAME_print` writes this one, so the same
  name under the same attributes renders two ways and `derx` has to be told
  which printer an extension goes through.

  Its separators are `, ` between attributes and ` + ` between two attributes
  of one relative distinguished name, with a space each side of the equals
  sign, and the order is the encoding's. The value escaping is RFC 2253's, so
  the character decoding is `put_dstring()`'s and a BMPString comes out as
  UTF-8 with `\NN` for the bytes above 0x7F, which is the opposite of the
  slash form's raw octets. What is new is `ESC_QUOTE`: where RFC 2253 would
  write a backslash, this form puts the whole value in double quotes and
  leaves the character alone. Measured one character at a time: `,` `+` `<`
  `>` `;` and a leading `#` and a leading or trailing space all quote, `"`
  and `\` are backslashed with no quotes, an octet below 0x20 or above 0x7E
  is `\NN`, and `=` and `/` are neither. So `a",b` is `"a\",b"`, quoted for
  the comma with the quote still backslashed inside it, and a value of `"`
  alone is `\"` with no quotes at all.

  The same two printers disagree about one other thing, which was a wrong
  answer rather than a decline and had no input anywhere. An rfc822Name,
  dNSName or uniformResourceIdentifier goes through `ASN1_STRING_print` in
  `GENERAL_NAME_print`, which replaces every byte outside 0x20 to 0x7E with a
  full stop, and `i2v_GENERAL_NAME` passes the bytes through. Measured with a
  URI of four bytes including a tab, a DEL and `0xFF`: `URI:a.b.c.d` in a CRL
  distribution point and the bytes themselves in a subject alternative name.
  A fixture carries it now.

  Two value types are declined rather than rendered. openssl's `X509_NAME`
  template also accepts a BIT STRING and a SEQUENCE as an attribute value and
  prints their octets through the same escaping, measured: `/CN=\x07` for the
  bit string `03 02 00 07` and `/CN=0\x02\x05\x00` for `30 02 05 00`, the
  header included. That is a rendering of a value rather than of a name and
  `derx` declines it, the same narrow line `print_name()` already takes.
  openssl's own decoder refuses a VisibleString or a GeneralString there and
  prints the raw bytes of the extension instead, so there is nothing to agree
  with for those two.
- The other extensions are names only. Netscape cert type, and anything else
  the trust store or a fixture happens to carry: the extension's name and
  critical flag are printed and compared, and the value prints as `?`.
  `inhibitAnyPolicy` and `policyConstraints` have come off that list, because
  openssl renders both on a single line and the format therefore holds them.
  `authorityInfoAccess` has come off it too, and it is the first value that
  needs the multi-line form: a method name and a GeneralName per access
  description, which openssl writes as `OCSP - URI:...` indented four. One of
  the 148 certificates carries one, so a generated fixture with six
  descriptions is most of its coverage: four method OIDs openssl names, one it
  does not and prints in dotted form, and three GeneralName kinds, because the
  method and the location go through different code.
  `crlDistributionPoints` has come off it as well, and it is 12 of the 148
  certificates here. All 12 are one shape, a single `Full Name:` of URIs, so
  the structure comes from a generated fixture instead: two distribution
  points, the first with two names and all nine reason flags, which is what
  established that openssl prints a name for reason bit 0 too. All three of a
  distribution point's fields are decoded now, including the two that used to
  decline for want of the third name renderer: a `cRLIssuer`, which openssl
  labels `CRL Issuer:` and then prints one GeneralName per line under, and a
  `nameRelativeToCRLIssuer`, which it labels `Relative Name:` and prints as
  one relative distinguished name with no `DirName:` in front of it. All three
  fields are optional, so a point carrying a `cRLIssuer` and nothing else is a
  shape openssl prints and `derx` now reads.

  The blank line is openssl's too, and the rule for it was wrong here until a
  point with a `cRLIssuer` existed to measure. `openssl x509 -ext
  crlDistributionPoints` ends in two newlines on all 12 certificates in the
  store and on the fixtures that have only a full name, which is what this
  said: a bare `ext+=` line after every distribution point. What openssl
  actually does is write a newline before every point except the first and
  terminate the last name of a `Full Name:` or a `Reasons:` block with
  another, while `GENERAL_NAMES_print` leaves the last line of a `CRL Issuer:`
  block unterminated for the printer's own closing newline to finish. So a
  point ending in a `CRL Issuer:` has no blank line after it and every other
  point does. True of the 12 and false in general, which is the shape of
  mistake a corpus of one shape produces. Printing the blank unconditionally
  fails two fixtures and never printing it fails two others.
  `certificatePolicies` is the last of the three, 7 of the 148 certificates.
  The policy OID, a CPS qualifier and a userNotice with an explicitText are
  all in the store; two policies in one extension, two CPS qualifiers in one
  policy, and a noticeRef come from fixtures, which is what established that
  openssl puts no blank line between policies or qualifiers where it does put
  one between distribution points, and that the notice numbers are labelled
  `Number:` for one and `Numbers:` for several. A qualifier OID that is
  neither CPS nor userNotice declines the whole value.

  Two of those certificates hold their explicitText as a BMPString, and
  openssl prints a DisplayText with `BIO_printf("%.*s")`, which stops at the
  first NUL octet. A BMPString has 00 before every ASCII character, so what
  openssl actually writes is `Explicit Text: ` and then the end of the line.
  `derx` stops at the same octet, because the format is openssl's and not
  ours. Printing the whole string instead fails two assertions.

  The authority key identifier is the last of them, and the only one whose
  own label depends on what follows it. openssl names the keyIdentifier
  `keyid` when an issuer or a serial is present and leaves it unnamed when it
  is alone, so 29 of the 148 certificates here print as bare hex on one line
  and 5 print three lines with `keyid:`, a `DirName:`, and `serial:`. Eight
  fixtures cover the field combinations, since no certificate here carries
  anything but all three, and two of the eight are about the serial: openssl
  prints its magnitude, so the DER padding in front of Certigna's
  `00 FE DC E3 ...` is dropped and a negative serial prints its absolute
  value with no sign. A ninth shape, an issuer holding two GeneralNames, is
  what established that openssl gives each its own line here where it joins
  the same two with `, ` inside a subjectAltName: the same `i2v` output
  through a multi-line extension method and a single-line one.

  A third field that is not the `[2]` serial is refused rather than declined,
  which is the line `policyConstraints` already takes with its second field:
  such a value is not an authority key identifier at all, and openssl's own
  decoder fails on one and prints the extension's raw octets, so there is no
  rendering of it to agree with. A generated fixture carrying a `[3]` there
  is a `certstricter` case, openssl reading the certificate and `derx`
  refusing it, which is what kills the mutation that deletes the tag test.
  It was a decline until that mutation turned out to be uncatchable, and
  the change paid twice: see the flake it fixed, below.

  `privateKeyUsagePeriod` is off the names-only list too, and it is there
  because a BLOCKED note went stale. PLAN.md had it as having no fixture route
  at all: `openssl req -addext privateKeyUsagePeriod=...` refuses the
  argument, which is true, and nothing in the trust store was thought to carry
  one, which was not. `-addext 2.5.29.16=DER:30:22:80:0F:...` hands openssl
  the content octets and `openssl x509 -ext privateKeyUsagePeriod` then names
  the extension, so the oracle is the ordinary one and three fixtures cover
  both fields, each alone and together. And `Entrust_Root_Certification_Authority`
  in `/etc/ssl/certs` carries one, which `derx` had been printing as `?`.

  Both fields are IMPLICIT GeneralizedTimes, so the context tag replaces the
  universal one (X.690 8.14.4) and `print_time()` is handed the tag the base
  type would have had, which is what keeps its length rule on them. Dropping
  the tag test on the fields is caught by the notAfter-only fixture and by
  nothing else, which is the same thing the `policyConstraints` fixtures
  found: a missing optional field is where a decoder reads the next element as
  the one it expected.

  `nameConstraints` is the last of the names-only group with an oracle, and
  none of the 148 certificates carries one, so three fixtures are all of its
  coverage. The first has permitted and excluded subtrees over four
  GeneralName kinds and established two things: openssl prints `Permitted:`
  before `Excluded:` whatever order the config asks for, and a subtree's
  iPAddress is eight octets rendered as `IP:10.0.0.0/255.0.0.0`, where a
  subjectAltName's four are `IP Address:10.0.0.1`. Different labels, different
  lengths, and different code in openssl. The second fixture is the IPv6 form,
  thirty-two octets. The third is raw DER, because openssl's config has no
  syntax for a subtree's `minimum`: with one of 1 present, openssl prints the
  base and nothing else, measured, so `derx` reads the field and prints
  nothing for it, the way it already treats an AlgorithmIdentifier's
  parameters. A subtree whose base is a directoryName is decoded now, by the
  third name renderer rather than by the one the authority key identifier
  wanted: openssl prints a name constraint through `GENERAL_NAME_print` and a
  subjectAltName through `i2v_GENERAL_NAME`, measured from one hand-built name
  put through both as `/C=GB/O=Ex Ltd, Inc./CN=a\+b\/c` against
  `C = GB, O = "Ex Ltd, Inc.", CN = "a+b/c"`. The fourth fixture is that name
  as a permitted subtree.
  The first is one INTEGER. The second is two optional IMPLICIT SkipCerts,
  which openssl prints with a comma between them when both are there, so it
  has three shapes and a fixture each. Neither appears in `/etc/ssl/certs`, so
  generated fixtures are the whole of their coverage and both trust-store
  floors are 0, for the same reason `extendedKeyUsage`'s is.
- No CRLs, no PKCS#7, no PKCS#12, no OCSP, no CSR field printing. `derx
  cert` refuses a certificate request, and the suite asserts that it does.
  There is no `derx crl`, but the oracle for one exists now: PLAN.md had the
  item blocked on "openssl ca needs setting up to generate one, and there is
  no CRL on this machine", and the setting up is four files and a twelve-line
  config section. Two CRLs are generated per run, one by `openssl ca` and one
  by `gnutls certtool`, and both go through `derx parse` against `asn1parse`.
  That is how the two missing OID rows were found: openssl names 2.5.29.20
  and 2.5.29.21 and `derx` printed the dotted form, so no CRL could have
  passed the diff.
- The two obsolete unique identifiers are skipped: their content is read far
  enough to judge it and never printed, because `openssl x509 -text` prints
  nothing about them either and there would be nothing to compare a value
  against. What is judged is the unused-bit count. `issuerUniqueID` and
  `subjectUniqueID` are BIT STRINGs and this paragraph used to say the rule
  that the count cannot exceed 7 was applied to the other three and not to
  these two, which was true: `derx cert` printed nine field lines for a
  certificate whose unique identifier declared 255 unused bits, where openssl
  declines to load the certificate at all. openssl puts the boundary in the
  same place as it does for the signature, measured either side: 7 reads, 8
  does not, and a unique identifier with no unused-bits octet does not. Four
  fixtures, one of them the readable side of the boundary. Nothing in the
  corpus or the sweeps carries either field, so the only inputs reaching that
  loop are hand-built.
- A signature algorithm's parameters are not examined. An RSASSA-PSS
  certificate prints `sigalg=rsassaPss` and nothing about the hash, the MGF,
  the salt length or the trailer field inside the parameters, where openssl's
  `-text` spells all four out on lines of their own. There is a PSS fixture
  now, so the rest of that certificate is compared: the nine fields, its three
  extensions and all 66 of its elements against asn1parse. Only the
  parameters are undecoded, and the parameters are the item in `PLAN.md`.

  Two things came out of adding it. The OID table had `rsassaPss` and not
  `mgf1`, so no PSS certificate could have passed the corpus diff at all:
  openssl names `1.2.840.113549.1.1.8` and `derx` printed it as digits. And
  `openssl x509 -text` pads an algorithm name with blanks when parameters
  follow it on their own lines, eight of them after `rsassaPss` in the Data
  block and none after the same name at the bottom of the same output, so
  `oracle_fields` strips trailing blanks from the two algorithm lines. That is
  the only normalisation on the oracle's side beyond picking the four `-text`
  fields out at all, and it is written down here because a weakened oracle
  that nobody mentions is worse than a gap.
- The OID table was 80 entries and data I typed, which made an OID openssl
  names and `derx` does not a wrong answer rather than a decline: `derx parse`
  printed digits where asn1parse printed a name. Loud rather than silent,
  since it fails the corpus diff, but it also meant a certificate carrying an
  OID outside the table broke the suite instead of degrading.

  `oidnames.h` is generated from `/usr/include/openssl/obj_mac.h` by
  `t/oidgen.py` now and holds 1,336 rows, every OID openssl's own header
  names and can encode. Each row is driven through both programs: `openssl
  asn1parse -genstr OID:<dotted>` encodes the row's own dotted value and
  asn1parse names it back, so a name copied wrongly fails on that row and so
  does an arc chain expanded wrongly, since the name openssl prints belongs to
  the OID that was actually encoded. All 1,336 agree.

  Which of openssl's names belongs in which column is the part that had to be
  measured rather than assumed. `i2a_ASN1_OBJECT` goes through `OBJ_obj2txt`
  and prints the LONG name, falling back to the short one, and that is the
  column `asn1parse`, an extension name, an extended key usage, an access
  method, a registeredID and an otherName's type-id all take. RFC2253 goes
  through `OBJ_nid2sn` and prints the short name, so 2.5.4.3 is `commonName`
  under the first and `CN` under the second. Both columns are generated, and
  three names openssl prints are in neither: `SmtpUTF8Mailbox` and `UPN` are
  literals in openssl's own switch over five otherName type-ids, not names
  out of the object table.

  The short-name column was the same wrong answer twice over while it had 24
  hand-typed rows. RFC2253 carries `XN_FLAG_DUMP_UNKNOWN_FIELDS`, so openssl
  writes `2.5.4.16=#0C0161` for an attribute type whose NID is undefined and
  `postalAddress=a` for one it has, and `derx` decided that from its own
  table: the wrong name and the wrong value form on every attribute type
  openssl knows and `derx` did not. Six certificates carry 1,329 of the 1,336
  between them, read back through `-nameopt RFC2253`, which is the oracle
  that column had never had beyond those 24. Six rather than one because
  `derx` refuses a name of more than 256 attributes where openssl does not,
  and seven are dropped because openssl will not take `v` as their value:
  countryName wants two characters, and four Russian registry numbers want a
  fixed count of digits.

  What this does not fix: the table is this machine's openssl, 3.5.9. An
  openssl that has learned a new OID turns the suite red until the file is
  regenerated, which is deliberate and is one command. A clone without
  libssl-dev cannot regenerate it and skips that check; the per-row diffs
  still run, because they need only `openssl` itself.

  The fuzzer measured the old gap, because mutating the content of an OID is
  how you reach the arcs no real certificate in the corpus carries. Over
  10,000 mutants at three seeds it found 30 files both programs parsed where
  the only difference was openssl having a name and `derx` printing digits:
  `supportedApplicationContext`, `x121Address`, `dmdName`, `X509v3 CRL
  Number`, `secp192k1` and so on. Those were wrong answers, and the fuzzer
  counts them on their own line rather than inside the mismatch count, which
  is a judgement call and the reason it is written down here: they were one
  known missing table, not thirty separate bugs. Re-measured over the same
  10,000 mutants at the same three seeds against the generated table: 0, over
  20,143 comparisons. The category is kept rather than deleted, because it is
  how a future gap would announce itself. The test for it is narrow on
  purpose. Every differing line must be an OBJECT line
  identical in offset, depth, header length and length, with `derx`'s value
  purely numeric and openssl's not. A *different* name, or different digits,
  stays a mismatch and fails the run.

### Where derx and openssl are not comparable

- Error messages and partial output. When both refuse a file, only the exit
  status is compared. openssl's diagnostics and ours differ entirely, and both
  programs print the elements they managed to read before stopping, so the
  stdout of a failed parse is not compared either.
- An input openssl refuses to read as a certificate has no cert oracle.
  A VisibleString or an INTEGER as an attribute value makes openssl decline to
  build a name at all, so for those inputs there is nothing to compare `derx
  cert` against. `derx` refuses them too, and the suite asserts the shared
  refusal, but that is agreement about unreadability, not about meaning.
- `derx parse` of a key usage BIT STRING's bits. openssl's asn1parse prints
  no value for a BIT STRING, so the bit-level decoding is only checked through
  `derx cert` and `openssl x509 -ext keyUsage`.

### Where openssl and GnuTLS disagree

openssl is the only oracle here, and two places on this machine show what
that costs. Both were found through `certlint`, a sibling repository that
runs OpenSSL and GnuTLS against each other, and both were re-measured here
rather than quoted.

A version 1 certificate carrying an extension. RFC 5280 4.1.2.1 requires
version 3 for extensions. `openssl x509 -text` reads the file and prints
`Version: 1 (0x0)` with the key usage underneath it; `certtool
--certificate-info` refuses the whole file with `import error: Error in the
certificate`; `certlint` refuses it at its parser. `derx` reads it and prints
`version=1` with the extension, so it is doing what its oracle does. There is
a hand-built fixture for it and three assertions on it, all of them against
openssl, which is the honest limit of what this suite can say.

The bit length of a P-521 key. openssl prints `Public-Key: (521 bit)`.
certtool prints `Algorithm Security Level: Future (528 bits)`, which is 66
bytes rounded up to a byte boundary and is also a differently named quantity.
`derx` prints `keybits=521` because openssl's line is what it is compared
against.

Neither is settled here. A reader with one oracle cannot say which of two
oracles is right, and picking the one that makes `derx` look correct would be
choosing the answer first. What `derx` can say is which program it agrees
with, and it says so.

### What derx refuses that openssl accepts

Forty-two cases in `derx parse` and fourteen more in `derx cert`. Each one is
asserted in the suite *including openssl's exit 0*, so the divergence is
measured, not described. Twenty-five of the forty-two are the wrong form of
one tag, a row each in the table below.

This section used to open by saying that DER is a subset of BER, openssl reads
BER, and so "each of these is a second encoding of a value that DER already
has one encoding for". That is true of seven rows and false of the rest, which
matters because it understates `derx`'s position: in thirteen of these cases
X.690 forbids the encoding outright and openssl reads it anyway, so `derx` is
following the specification rather than being strict about a sender's option.
The clauses are from X.690 (02/2021), ISO/IEC 8825-1:2021, read rather than
recalled.

The last column says which kind each row is. **BER** is a second encoding BER
permits and DER does not. **forbidden** is an encoding the specification does
not allow at all. **ours** is a limit of `derx`'s own, refusing valid DER.

| input | openssl | derx | kind |
|---|---|---|---|
| indefinite length | `l=inf` | refused | BER: 8.1.3.2 b) permits it, 10.1 forbids it |
| long-form length for a length under 128 | read | refused | BER: 8.1.3.3 makes the form a sender's option, 10.1 wants the minimum octets |
| long-form length with leading zero octets | read | refused | BER: 8.1.3.5 NOTE 2 is explicit that more octets than the minimum are a sender's option |
| INTEGER with a redundant leading `00` or `FF` | `BAD INTEGER` | refused | forbidden: 8.3.2 a) and b) |
| INTEGER of zero length | `BAD INTEGER:[]` | refused | forbidden: 8.3.1, one or more octets |
| BOOLEAN `TRUE` encoded as `01` | `:1` | refused | BER: 8.2.2 allows any non-zero octet, 11.1 requires all eight bits set |
| BOOLEAN of two bytes | `BAD BOOLEAN` | refused | forbidden: 8.2.1, a single octet |
| OID of zero length | `BAD OBJECT:[]` | refused | forbidden: 8.19.2 and 8.19.3 |
| OID arc padded with a zero septet | `BAD OBJECT` | refused | forbidden: 8.19.2, the leading octet of a subidentifier shall not be `80` |
| OID content ending mid-arc | `BAD OBJECT` | refused | forbidden: 8.19.2, bit 8 of the last octet of a subidentifier is zero |
| a first arc of more than 64 bits | `2.1180591620717411303343` | refused | ours |
| a later arc of more than 128 decimal digits | all 129 printed | refused | ours |
| a dotted text longer than 512 characters | all 803 printed | refused | ours |
| constructed OCTET STRING, and the other 21 tags that may only be primitive | read and descended | refused | BER: 8.7.1 makes the form a sender's option, 10.2 forbids the constructed one |
| EXTERNAL, SEQUENCE or SET in the primitive form | read | refused | forbidden: 8.9.1 and 8.11.1, shall be constructed |
| high tag number padded with a zero septet | read | refused | forbidden: 8.1.2.4.2 c) |
| high tag number form used for a tag below 31 | read | refused | forbidden: 8.1.2.2, tags 0 to 30 are a single octet |
| SEQUENCE or BIT STRING as an attribute value | dumped as hex | refused | ours, and the one row where a published spelling exists: see below |
| `critical FALSE` encoded explicitly | read as not critical | refused | BER: 11.5 omits a component equal to its default |
| a critical flag of `01` | read as critical | refused | BER: 8.2.2 against 11.1, as above |
| a `keyUsage` BIT STRING with no unused-bits octet | read, no usage printed | refused | forbidden: 8.6.2.3 |
| a `keyUsage` declaring 9 unused bits | read, no usage printed | refused | forbidden: 8.6.2.2, the count is in the range zero to seven |
| `policyConstraints` with `[1]` constructed | read, extension not decoded | refused | forbidden: 8.14.4 a), an implicit tag keeps the base encoding's form |
| a version INTEGER of six bytes | read | refused | forbidden: RFC 5280 4.1.2.1, the version is 0, 1 or 2 |
| a `notBefore` in month 13 | read | refused | forbidden: RFC 5280 4.1.2.5 |
| a modulus with two leading zero bytes | padding ignored | refused | forbidden: 8.3.2 |
| a NULL after the certificate | first object taken | refused | forbidden: nothing in the structure admits trailing bytes |
| an RSAPublicKey with no publicExponent | `Unable to load Public Key`, no key size | refused | forbidden: RFC 8017 A.1.1 |
| a NULL after the publicExponent | `Unable to load Public Key`, no key size | refused | forbidden: RFC 8017 A.1.1 |
| a name with more than 256 attributes | read | refused by name | ours |

The four `ours` rows that are limits are limits of this program, not readings
of the specification: three OID bounds and `MAXATV`. Each has a `shortcut:`
comment in `derx.c` naming its ceiling and its upgrade path, and each refuses
input that is valid DER. They are in this table because the table is about
what `derx` will not read, and keeping them out of it would make the table
look like a list of openssl's faults.

The attribute-value row is the one where `derx` declines a spelling a
published document defines. RFC 2253 section 2.4 says that if the
AttributeValue "is of a type which does not have a string representation
defined for it, then it is simply encoded as an octothorpe character ('#'
ASCII 35) followed by the hexadecimal representation of each of the bytes of
the BER encoding", and that is exactly what openssl prints: `CN=#30020500` for
a SEQUENCE value, measured. `derx` has that code and uses it only for a string
value under an attribute type it cannot name, so refusing here is a choice
rather than a missing renderer.

It is kept, for a reason that is about the oracle rather than about the RFC.
openssl's `X509_NAME` template accepts BIT STRING and SEQUENCE as attribute
values and refuses INTEGER and VisibleString, declining to read the
certificate at all for those. Printing `#hex` for everything would mean
printing a name openssl refuses to produce; printing it for exactly the two
openssl takes would mean copying one program's mask, which is the thing this
project refuses to do about name rendering elsewhere. So the two shapes stay
refused and the suite records that two of the four are shared judgements and
two are `derx` alone, rather than averaging them.

## Every refusal derx can print

`derx` refuses in one way: `die()`, with a format string written at the call
site. There are 70 distinct ones. `t/run.sh` reads them out of `derx.c`, turns
each into a pattern, and matches them against every refusal the run printed,
including the ones `t/fuzz.py` provoked, which is most of them. What comes out
is the set of error paths that compile and that no input in the suite
executes.

68 of the 70 are reached by the refusals a run provokes, about 3,415 of them.
That figure moves a little from run to run and the exact one is in the output
rather than here: most of those refusals come from the fuzzer, whose corpus
holds certificates openssl generates with a fresh key each run. What does not
move is which formats were reached. The other two
are written down in `t/run.sh` entry by entry rather than left as a ratio, so
a new refusal with no test fails the suite instead of moving a percentage:

```
out of memory
truncated at %zu: no identifier octet
```

Neither is untested; both are unreachable by construction, and the argument
is what makes the list worth more than the ratio. `out of memory` is `malloc`
and `realloc` failing in `slurp()`. A `ulimit -v` would reach it and is not
used, because the same file runs against the ASan build, which reserves its
shadow mapping up front and will not start under a limit small enough to fail
a 64 KiB allocation.

Counting distinct formats is what the census can do, and it is weaker than
counting call sites: two `die()` calls printing the same text are one entry,
and either one of them being reached marks the entry reached. Three formats
were in that position. `tag number too large at %zu` came from both bounds on
a tag number, the 64-bit one inside the accumulator loop and the 32-bit one on
the width `derx` prints a tag at, and the only input aimed at either reached
the first. Deleting the second left the suite at **427 passed, 0 failed**,
with `1f 90 80 80 80 05 00`, a tag number of 2^32 + 5, truncated into an
`unsigned` and printed as `prim: NULL`. That is a wrong answer and not a
refusal, on bytes openssl rejects with "header too long", and nothing here
could see it. The two bounds say different things now and there is an input
aimed at each. `non-minimal tag number at %zu` was the same shape with both
sites already tested, and it is split for the same reason.

`out of memory` is still two call sites under one format, `malloc` and
`realloc` in `slurp()`, and it is left alone: both are the same unreachable
condition in the same function, so splitting the format would put a second
line in the written-down list saying what the first one says.

`truncated at %zu: no identifier octet` is the first line of `hdr()`, and
`hdr()` has two callers: `walk()` calls it inside `while (i < end)` and
`rd_peek()` refuses on `!rd_more(r)` before calling it, so neither can hand
it an offset at or past the end of the enclosing element. Deleting the line
gives 401 passed, 1 failed, and the one failure is this check noticing that
the format string had gone, which is also what makes the written-down list a
constraint on `derx.c` and not only on the suite. It stays, because `hdr()`
is where every bound in the program is enforced and an invariant held by its
callers is one a third caller would have to know about.

The thirteen that came off that list are below.

Two came off that list immediately. `fread` on a directory fails rather than
returning zero bytes, so `derx parse DIR` is `read error on DIR` and openssl
asn1parse exits 1 on the same path. And `derx parse FILE > /dev/full` is
`write error`: derx prints as it parses and checks `fflush` at the end, so
without that check a full disk would be an exit 0 with most of the output
missing. openssl exits 0 there, which is the one place in this suite where
derx refuses and the oracle does not notice anything, so that status is
asserted as a fact about openssl rather than used as the judgement.

Five more were the same function. `str_cp()` decodes one character of a
directory string, and the four refusals with fixtures (the odd-length
BMPString, the surrogate in one, the bad UTF-8 lead byte, the overlong
encoding) were the only four of its nine that anything reached. The two
UniversalString length and code-point rules and the three remaining
UTF8String rules now have a hand-built certificate each, all six refused by
openssl as well.

Three more were the OID bounds, and they came out as divergences rather than
shared refusals: openssl reaches for a BIGNUM where derx has a uint64 for the
first arc, 128 decimal digits for the rest and a 512-byte text buffer, so it
prints a value in all three cases that derx will not print at all. They are
in the table above now.

Four were certificate fields: a version INTEGER of six bytes, which is wider
than the count `int_value()` returns; an extension critical flag of `01`,
where the explicit `FALSE` beside it was the only BOOLEAN value anything had
tested; a `notBefore` in month 13, where the digits and the trailing `Z` were
checked and the date never was; and an empty file through `derx cert`, which
has its own refusal that `derx parse` of the same file does not use.

Three were extension values: both `keyUsage` BIT STRING rules and the
`policyConstraints` tag check. The `keyUsage` pair is the same shape as the
signature and uniqueID unused-bit counts that were found unreached earlier.
openssl reads all three certificates, so they are stricter rows as well.

The last fixture is an empty `subjectPublicKey` BIT STRING, which is the
fourth of the certificate's five and the only one of the five whose rule had
no input. The hand-built template grew an `HC_KEY` knob for it, the way it
already had one for the signature. openssl refuses that certificate too. The check is copied from `sqlr`, where the same measurement
came out at 28 of 68.

The matching credits the most specific format when two could have produced a
line: `%s: %u unused bits, at most 7 are possible` and `signatureValue: %u
unused bits, at most 7 are possible` are different call sites and a
`signatureValue` refusal matches both patterns. A line matching two formats
equally well, or matching none at all, fails the run, because the first means
the reached set is larger than the paths that ran and the second means the
extraction has stopped seeing part of `derx.c`.

## Where the tests are still weak

- The corruption sweeps compared nine of a certificate's lines and threw the
  rest away. `derx cert` prints nine field lines and one `ext=` line per
  extension; `certsweep` ran `grep -v` over the `ext=` lines and compared
  what was left, so 1,648 corrupted certificates had their extension names
  and critical flags read by `derx` and judged by nothing. `certfields` and
  the trust-store loop both compare them, which is what makes this a check
  that did not travel rather than one nobody thought of. Both sweeps compare
  them now: 2,184 lines and 1,116 lines, 0 disagreements, with a floor on
  each so a change that stops comparing them is visible. Measured against a
  planted defect, the extension critical flag always printed as `-`: before,
  48 assertions failed and neither sweep was among them; after, both are.

- One threshold was slack by 232 values and is not any more. `MAXATV` is 256,
  the number of attributes in a distinguished name `derx` will hold, and the
  only input that reached it had 257 and had to be refused. Every value from
  25 to 256 left the whole suite green, measured at 25, 26 and 255: 25 is the
  largest name any other input has (`dn-all-types`, one attribute of each
  type openssl names), and nothing sat between 26 and 256. So a cap of 32
  would have passed every check while refusing names openssl reads. A
  generated certificate with exactly 256 attributes closes it from below,
  since anything under 256 refuses that one and anything over prints the 257
  one: 256 is now the only value that passes both. Measured at 255: `cert
  fields: a name with exactly as many attributes as derx holds` is the one
  failure.
- The fuzzer is not coverage-guided. `t/fuzz.py` mutates and compares, and
  it has no idea which branches of `derx.c` it reached. Five of its eight
  mutators are blind byte edits whose results are mostly refused by both
  programs before anything is printed; the other three keep the framing
  intact, which is why most of its comparisons happen at all. Measured at
  seed 1 over 1000 mutants: of the structure-aware mutators, swapping two
  siblings reached a comparison 168 times out of 168, a content byte 201 of 240
  and a retag 114 out of 218, against 0 out of 61 for truncation and 1 out of
  58 for splicing. So the honest description is a mutation fuzzer with a
  differential oracle, not a coverage-guided one: nothing steers it toward an
  unvisited branch, and a path that needs two coordinated edits to reach is
  as unlikely on the thousandth mutant as on the first.
- The fuzzer has found one class of wrong answer and no others. Over 10,000
  mutants at three seeds there were 0 mismatches and 30 OID-name gaps, all of
  the one kind described above. That is a real result, not a vacuous one, and
  the numbers that make it not vacuous are the 6,390 mutants that both
  programs parsed and compared. But "no crashes, no disagreements" over this
  corpus is a weaker statement than it sounds: the corpus is 148 CA
  certificates and 70 generated files, all of which `derx` already parses, so
  the mutants are all a short edit distance from something that works.
- What the fuzzer is checked against is planted defects, and all four
  planted were already covered. Four defects were put into `derx.c` one at a
  time and the fuzzer caught all four at the seed and count `make test` uses:
  an off-by-one in the two's-complement negation (2 mismatches), a misspelled
  tag-21 name (4 mismatches), the non-minimal INTEGER rule deleted (3
  mismatches), and the content-length bounds check deleted (31 crashes and 31
  files accepted that openssl refused). The honest caveat is that the
  existing hand-built assertions also caught all four, so none of them
  demonstrates reach the suite did not already have. The two things the
  fuzzer found that nothing else did are the OID-name gap and the sanitizer
  blindness in item 7 below.
- The corpus the fuzzer mutates is this machine's `/etc/ssl/certs`. The
  mutant stream is a pure function of the seed *and the corpus*, so the same
  seed on a machine with a different trust store is a different run. The
  reproduction that always works is the saved file, which the fuzzer writes
  for every failure.
- The deep-nesting limit is tested at 128, 129 and 4000, not at the stack.
  4000 levels is refused by the depth check, which means the recursion itself
  has never been pushed to where it would actually break. It cannot be, while
  the check is there, and that is the point, but it does mean the claim is
  "the check works", not "the recursion is safe without it".
- One mutation survives and should not be chased. Deleting the leading-zero
  scan from `int_bits()` leaves every assertion in the suite green, and it is provably
  equivalent on anything `derx` will read. A minimal INTEGER has at most one
  leading zero byte, and only when the next byte has its high bit set. In that
  case the version with the scan computes `(n-2)*8 + 8` and the version without
  computes `(n-1)*8 + 0`, because the bit-counting loop contributes nothing for
  a zero top byte. The two differ only on a second pad byte, which X.690 8.3.2
  forbids and which `int_check()` refuses before `int_bits()` ever runs.
- The fix for that buffer did not travel one function, and this is what
  finding the rest cost. `print_name()`'s attribute array was sized to a
  counting pass and the dotted text of an OBJECT IDENTIFIER was still held in
  `char txt[OIDTEXTMAX]` at every one of the eight places that reads one: 512
  bytes for the seven characters of `2.5.4.3`. A read one past the text,
  built with `-fsanitize=address,undefined`, printed no diagnostic of any
  kind and exited 0. Every caller sizes its buffer to a counting pass over
  the OID now, `oid_text()` taking a NULL output to mean "count only", and
  the same read is a `dynamic-stack-buffer-overflow`. `make overread` plants
  it. Both suites stay at 402 passed with the change, so the gate is again
  the only witness.

  Then the grep that should have come first, over the whole file rather than
  the function that had just been fixed. It found two more. `print_time()`
  held the twelve digits of a UTCTime in `int d[14]`, sized to the longer of
  the two forms it reads, so a read at `d[ndigit]` sat two slots short of the
  end: measured, no diagnostic from either sanitizer and exit 0. And
  `oid_text()` built every arc of the dotted text in one
  `char buf[OIDARCDIGITS + 24]`, 152 bytes where a three-digit arc writes
  four. Both are sized to their contents now, which for the arc meant
  splitting the buffer into the two unrelated things it was holding: the
  packed first two arcs, which `snprintf` bounds to 24 bytes, and the decimal
  text of one later arc, which is a VLA of the digits that arc produced. The
  timestamp fix is gated by the fourth probe; the arc one is not, because
  planting a read there needs an OID with a multi-digit arc and a fifth
  build, and that is said here rather than left for someone to assume.

  What no sizing reaches: `unsigned char d[OIDARCDIGITS]`, the working digit
  array of the long multiplication, whose 128 bytes *are* the bound while it
  grows one digit at a time, and the two small `snprintf` scratch buffers,
  which are bounded by `snprintf` and only ever read as strings. Said here
  rather than left as a claim that the program has none left.

- The buffer that was larger than its contents is fixed, and this entry stays
  because of what it took to see. `print_name()` held the flattened
  attributes of a distinguished name in `Atv a[256]` where the certificates
  here use at most five, so a read at `a[na]`, one past the attributes
  actually decoded, never left the array: planted and built with
  `-fsanitize=address,undefined` it produced no diagnostic of any kind and
  the program exited 0. There was no redzone to cross. It was never a live
  defect, since every write is guarded and the printing loop runs from
  `na - 1` down, and that is exactly why nothing could find it.

  `print_name()` walks the name twice now, once to count the attributes and
  once to fill an array sized to that count. The same planted read is a
  `dynamic-stack-buffer-overflow` with a line number, and `make overread`
  plants it on every `make test`. No build flag and no second configuration,
  which is where this differs from `jsonc`'s arena: there was no speed to
  protect, so there is one path rather than two.

  Two things that did not move, both measured. With the array put back to
  `Atv a[256]`, `make test` and `make test-asan` both still report `342
  passed, 0 failed`, and `make overread` is the only thing that fails. And the
  bound itself had never been reached by any input. `MAXATV` is what keeps the
  length of that array off the certificate, and with a counting pass it is the
  certificate that proposes the length, so there is a fixture now with 257
  attributes in its subject: openssl generates it and reads it, `derx cert`
  refuses it by name, and deleting the bound turns that one assertion red
  where nothing would have noticed before.

- No oracle for an unknown attribute type with a non-string value. openssl
  dumps it as hex and `derx` refuses it; a *known* attribute type with a string
  value under an unnamed OID is covered by the hand-built fixture, but the
  cross product is not.
- Six extensions are decoded and one of them has no trust-store coverage at
  all. That sentence was invisible until the group was counted per extension
  instead of in total. `extendedKeyUsage` appears in 0 of the 148 certificates
  in `/etc/ssl/certs`, because a CA root does not carry one, and its whole
  coverage anywhere in this suite is the single generated leaf fixture
  `ext-ku`. Deleting that one fixture takes it to zero everywhere, and the old
  aggregate assertion stayed green when that was tried: 477 agreements, 6
  declines, both inside their thresholds.

  The counts are now per extension, printed, and each has its own floor.
  `basicConstraints`, `keyUsage` and `subjectKeyIdentifier` supply 446 of the
  477 between them, so the total tracked those three and absorbed everything
  else; an extension with two cases and one with a hundred and fifty both read
  as "agrees".

  The floors are still floors on the trust-store side and not the measured
  numbers, deliberately. The group above accepts a store of as few as 100
  certificates on the stated grounds that a thinned store should still run, and
  an exact 148 would call a thinned store a broken `derx`. They are fractions
  of the store's size: four fifths of it for the three near-universal
  extensions, a tenth for `authorityKeyIdentifier`, 1 for `subjectAltName`,
  which is the honest minimum below which it is not exercised at all. The
  fixture counts are exact equalities, because those inputs are built by
  `t/run.sh` and nothing outside the repository can move them.

  Those eight comparisons are driven by a list of the extensions `derx`
  decodes, which is a list taken from the program under test: openssl is asked
  about exactly the extensions we decided to decode, so a seventh decoder
  would be judged by nothing at all. One assertion runs the other way round.
  Every `ext=` line `derx` prints a value for has to name an extension openssl
  was asked about, and both lists have to be non-empty, since two empty sets
  have no difference either. Measured: 8 answered of 8 asked about. A planted
  seventh decoder, printing `URI:planted` for CRL distribution points, fails
  that line and nothing else.

## On being wrong

The project's thesis is that the oracle beats my reading of the standard, and
it collected receipts:

- openssl's tag names are not X.680's. Tag 20 is TeletexString in the
  standard and `T61STRING` to openssl. Tag 26 is VisibleString and prints as
  `VISIBLESTRING`, not the `ISO64STRING` an older openssl used. Both were wrong
  in the first draft of the table and the suite said so on the first run.
- openssl's string conversion is not the types' own charsets. Every
  one-byte-per-character type goes through `MBSTRING_ASC`, which treats the
  byte as a code point, so a T61String byte `0xC1` becomes U+00C1, Latin-1
  capital A-acute, and not T.61's combining acute accent, the character the
  type's charset says it is. A PrintableString byte `0xE9` gets the same
  treatment, despite `0xE9` not being in PrintableString's charset at all.
- The 40*X+Y unpacking caps X at 2. Without the cap, `2.999` decodes as
  `26.39`. Checked at 0.0, 0.39, 1.0, 2.0 and 2.999.
- openssl keeps some leading zeros in a negative magnitude and drops
  others. -512 is `FE 00` and prints as `-0200`; `FF 00 01` negates to
  `00 FF FF` and prints as `-FFFF`. One rule, two appearances, and I had
  guessed a different rule.
- A UTCTime with no seconds is refused by openssl, not defaulted to zero.
  That test was written as a derx-is-stricter case and reclassified.

## The harness is usually the bug

Most of the defects recorded across these repositories were in a test rig, not
in the code. Ten of this one's were:

1. The off-by-one the suite could not see. Changing the content bounds
   check from `end - i < len` to `end - i + 1 < len` left all 121 assertions
   green. Every truncation fixture was short by three bytes or more, so a check
   that is off by one still caught them. Short by exactly one is the overread
   that actually happens, and the nested version of it, where the byte past
   the child's end is its sibling's tag, inside the file, is invisible
   to ASan and visible only because openssl refuses the file.
2. The two-digit year pivot had no boundary case. `>= 50` versus `>= 49`
   changed nothing, because openssl's own generator emits a GeneralizedTime for
   anything past 2049 and so cannot produce a certificate at the boundary.
3. The key usage unused-bit count was dead arithmetic. Deleting it changed
   nothing, because every key usage in the corpus has its padding bits already
   zero.
4. The unique-identifier skip was dead code. Deleting it changed nothing,
   because RFC 5280 tells CAs not to generate those fields and none of the 148
   certificates has one.
5. `rd_end()`'s trailing-bytes check was dead. Deleting it changed nothing,
   because no fixture had trailing bytes anywhere. Six do now.
6. Two fixtures were wrong while derx was right. The "child runs past its
   parent" case was `30 06 05 00 05 00 05 00`, a valid SEQUENCE of three
   NULLs. And the hand-built certificate's length arithmetic assumed a
   four-byte TBSCertificate header where it is three, so fifteen fixtures were
   one byte short and `derx` correctly rejected every one of them.
   `handcert()` now verifies that `derx` can parse each template it builds.

7. `make test-asan` could not see a read past the end of the file. `slurp()`
   allocated 64 KiB and never gave the slack back, so for a 1 KiB certificate
   every byte a parser bug might read past the last content octet was inside
   a live allocation and no sanitizer had anything to say about it. The
   fuzzer found this by catching the planted missing bounds check as "derx
   accepted 33 files openssl refused" while ASan reported zero errors on all
   600 mutants. `slurp()` now reallocs down to the exact file size, and the
   same plant produces 31 ASan aborts. This is the general shape of the trap:
   a sanitizer gate that has never been watched to fail is a gate whose reach
   is a guess.
8. The fuzzer's own determinism assertion was checking its own echo. It
   ran the fuzzer twice at one seed and once at another and compared the
   logs, and it passed with `--seed` deliberately ignored, because the logs
   still differ on the line that prints the seed back. It now compares
   SHA-256 digests of the mutants themselves, in three claims: 40 mutants are
   produced, `--start 30 --count 10` is byte-identical to the last ten of
   them, which is the promise that a saved failure replays by index, and
   seeds 2 and 3 do not produce the same 40. Both ways of breaking the seed
   wiring are now caught.
9. The fix to item 7 had no gate, so it could be undone silently. `slurp()`
   was corrected on 18 October and the correction was written up here and in
   `PLAN.md`, and nothing has checked it since. Removing the `realloc` leaves
   the whole suite reporting `342 passed, 0 failed`, under the sanitizers as
   well as without them. `make overread` is the only thing that notices, and
   it is a dependency of `make test` rather than a target somebody has to
   remember, because two repositories in this collection had the target and
   never ran it.
10. An extension's oracle could stop running without anything saying so.
   The trust-store extension group reported one total, and deleting
   `keyUsage` from the harness's list of extensions to ask openssl about left
   that total at `330 agree, 6 declined`, which cleared the floor of two
   agreements per certificate and passed. Four key usage fixtures did fail,
   through the vacuity guard in `certexts`, so the suite went red, but nothing
   in it said that an oracle had stopped running: the group that was supposed
   to measure keyUsage printed a pass. The first version of the per-extension
   replacement had the same hole, because it iterates that list and a deleted
   name takes its row and its floor with it. The list's length is asserted
   now.
11. A table can be enumerated in the source and never driven. The 69 rows of
   `oidtab[]` were described in `derx.c` as verified by diff, and the
   verification was conditional on some input carrying the OID: 14 rows are
   carried by nothing in `/etc/ssl/certs`, nothing openssl's generator emits
   and no fixture, so they were typed and read back by nothing. Measured by
   collecting every OBJECT name the oracle prints over every input the suite
   builds and subtracting it from the table, not by reading the code.
   Misspelling `Time Stamping` in one of those rows left the suite at `288
   passed, 1 failed` once the new group existed and would have passed before
   it. Nothing was wrong in the table; the claim about it was wrong.
12. The main oracle could be disconnected without a word being said.
   Replacing the `cmp` in `agree()` with `true`, so that the diff between
   `derx parse` and `asn1parse` never runs, left `289 passed, 0 failed`. One
   word turned the strongest assertion in the project into 163 passes over
   comparisons that did not happen, and nothing else in the file compares
   those two byte streams. It is caught now by a probe on an OID openssl
   names and `derx` does not, the one disagreement this suite can produce on
   demand.

Fifty-one distinct mutations were applied, twenty-five to the DER reader,
twenty-six to the certificate reader. Six survived a suite that was green at
the time: the off-by-one above, the year pivot, the key usage padding bits, the
unique-identifier skip, `rd_end()`, and `int_check()` not being shared between
the two subcommands. Five are now killed by a named assertion. The sixth is the
provably equivalent one above and will stay alive.

Five more were applied against the per-extension counts and the overread gate,
three to `derx.c` and two to `t/run.sh`, and all five are killed. Two of the
five, the third and the fifth, were passed by the whole suite as it stood, and
a third had the extension group reporting a pass while the suite went red
somewhere else. The old numbers are worth writing down beside them:

| mutation | old suite | now |
|---|---|---|
| `keyUsage` declines when its BIT STRING carries two value octets | 475 agree, 8 declined, group passed; killed only by a fixture | two disagreements, each named with its certificate, and its fixture count 5 against 6 |
| `keyUsage` removed from the harness's extension list | `330 agree, 6 declined`, group passed | the list's length is 5, not 6 |
| the `ext-ku` fixture removed, which is the only `extendedKeyUsage` input anywhere | 477 agree, 6 declined, nothing failed | `extendedKeyUsage: 0 fixture agreements, expected exactly 1` |
| `subjectKeyIdentifier` stops being decoded | 16 fixtures failed | also the agreement floor, 147 named disagreements and the fixture count |
| the `realloc` down to the exact file size removed from `slurp()` | `342 passed, 0 failed`, with the sanitizers on | `make overread` fails, `exit 0, no heap-buffer-overflow reported` |

A sixth was applied later, against the decline ceilings those four left in
place: `print_ext_value` declines an authority key identifier whose
keyIdentifier starts below `0x30`, which moves four of the 29 trust-store
agreements to declines. The ceiling was `ncert/10`, 14, so `9 declined` passed
it, and the agreement floor of 14 was clear at 25. What caught it was the
fixture count, 15 against 16, and only because one of the sixteen fixtures is
generated with a fresh key each run and that key's identifier happened to start
with `0x17`: at a different minute the same defect passes. With each decline
classified instead, the four certificates are named in the output and the
ceilings are gone.

The fourth row found a defect in the replacement rather than in `derx`. Once
the thresholds moved out of the aggregate assertion it was left printing
`ok cert extension values: 328 agree, 155 declined`, a pass announcing a
number that should have failed, which is the shape of defect this collection
keeps finding: a line that says a check passed with no branch that could make
it say anything else. It reports what it actually checks now, that nothing
disagreed with openssl, and the counts sit next to the floors that judge them.

The two mutations to `t/run.sh` are not the planned harness sweep, which is
still queued in `PLAN.md` and will go over the whole file. They are there
because a per-extension count can only be broken from the harness: an
extension deleted from the list of names to ask openssl about takes its own
floor away with it, and that is not a defect `derx.c` can express.

No equivalent mutants in this group, and that is a thinner result than five
out of five looks. These five were written to exercise the assertions that
were just added, so all five dying says those assertions are wired up. It says
nothing about reach the suite does not have.

Four more were applied against the per-row OID table group, two to `derx.c`
and two to `t/run.sh`, and all four are killed:

| mutation | without the group | with it |
|---|---|---|
| `Time Stamping` misspelled, a row no input carries | nothing fails | `FAIL OID table row 1.3.6.1.5.5.7.3.8`, 288 passed, 1 failed |
| `ED448`'s dotted value changed to 1.3.101.114 | nothing fails | openssl prints the dotted form, derx prints `ED448`, 288 passed, 1 failed |
| the `sed` that reads the rows out of `derx.c` matches nothing | the group's 69 assertions disappear and the suite reports 219 passed | `0 dotted values parsed out of 69 rows in the block, floor 69` |
| the `awk` range that finds the table matches nothing | both counts are 0 and agree with each other | the floor of 69 fails |

The first two are the whole point of the group and the second two are why it
has a count: a group that reads its inputs out of a file can stop reading
them, and 69 assertions quietly becoming none is a pass with a smaller
number. The third mutation is what put the assertion count in the suite,
described below, since 219 against 289 was visible only to somebody who
remembered the number.

The one survivor of the earlier sweeps was re-measured rather than quoted:
deleting the leading-zero scan from `int_bits()` still leaves every
assertion in the suite green. No count is given, because that one moves with
every commit and the claim does not.

Three were applied against the attribute array, all killed, and the first
two are a pair worth reading together. Putting the array back to `Atv a[256]`
leaves `make test` and `make test-asan` both at `342 passed, 0 failed` with
`make overread` the only thing that fails, which is the same shape as the
`slurp()` row above: the gate is the only witness. Deleting the `MAXATV`
bound, which is what keeps the array's length off the certificate now that it
is sized by a counting pass, fails the new 257-attribute assertion and
nothing else, and would have failed nothing at all a commit ago. And
compiling the planted read with `-fsanitize=address,undefined` against the
fixed array produced no diagnostic from either sanitizer, measured with the
same probe the gate uses rather than with a separate experiment.

Three more were applied against the form rules, all killed and each at the
resolution it should have. Dropping one term from `prim_only` fails exactly
one assertion, the one for that tag. Deleting the constructed-form refusal
altogether fails 23: the 22 tags plus the constructed OCTET STRING case that
was already in section 8. Deleting the primitive-form refusal fails exactly
3. The per-bit measurement was done outside the suite, by compiling 25
copies of `derx` with one term missing from the mask in each, because 25
suite runs at 45 seconds is a worse way to learn the same thing.
13. The same shape again, in a bitmask rather than a table. 25 of the 31
   universal tags are classified in `derx.c` as primitive-only or
   constructed-only, and the suite drove one of those 25, the constructed
   OCTET STRING. Deleting `(1u << 2)` from `prim_only`, which lets a
   constructed INTEGER through, left every assertion green. 25 copies of
   `derx` were compiled, one term removed from the mask in each, and
   dropping bit N makes derx accept the wrong form of tag N and nothing
   else, so the 25 assertions now in the suite stand one to one against
   them. Found by asking the same question the OID table had just answered,
   rather than by a new idea.

### Breaking the harness on purpose

`PLAN.md` had an item for mutating this file instead of `derx.c`, on the
grounds that most of the defects above were in it. 20 mutations were applied,
one at a time, each run against an unmodified `derx`. Ten of the twenty left
the suite reporting `289 passed, 0 failed`.

Twelve are killed now. Eleven assertions run the harness against an input, or
against a stub program, chosen to make it fail, and require it to fail;
`guard` runs one assertion inside a command substitution, where its counters
cannot reach the real ones, and reads its first word. Two more assertions
count what the file did.

The right-hand column is the only assertion that failed in each of those
runs, which is how "ten of the twenty were invisible" is known: remove that
one assertion and the run has nothing to report. For the first row that was
measured rather than reasoned, by putting the mutation into the file as it
stood before this work: `289 passed, 0 failed`, with the diff that the whole
project rests on disconnected.

| mutation to t/run.sh | the only assertion that fails |
|---|---|
| the `cmp` in `agree()` replaced by `true` | the probe against a stub printing a name that is not the one openssl prints |
| `agree()`'s three status and line-count checks deleted together | the probe on the empty file, where both programs print nothing |
| `agree()` stops adding to the element count | `0 elements outside the trust store, floor 1000` |
| `reject()`'s check on openssl's exit status deleted | the probe asserting a BER file as a shared refusal, which is the whole difference between `reject` and `stricter` |
| `reject()`'s diagnostic check deleted | the probe against a stub that exits 1 in silence |
| `reject()` accepts any nonzero status, not exactly 1 | the probe against a stub that exits 2 |
| `sweep()`'s threshold raised from 2 to 200 | the probe against a stub that exits 86, which is what a sanitizer abort exits |
| `sweep()`'s empty-directory check deleted | the probe over an empty directory |
| `certexts()`'s no-extension-compared check deleted | the probe over the hand-built v1, which carries no extension |
| section 8 deleted, the fourteen BER cases openssl accepts | `317 assertions above this line, expected 331`, measured when the literal was 331 |
| the oracle call in `agree()` replaced by `true` | not one assertion but 163, from the branch that refuses to compare against an oracle that printed nothing |
| `certfields()`'s nine-field-lines check deleted | not one but 39, from the field diff itself |

The last two were already visible, and the second of them is worth naming
for what it says about that check: deleting it does not let anything through,
because the diff underneath fails anyway. What the check buys is the
message, which names the `sed` that stopped matching instead of printing
nine lines of difference.

One question the sweep does not answer, worth stating because a sibling
repository took an oracle's exit status for agreement and counted an oracle
that read nothing as one that agreed: can a comparison here tell "openssl
said the same thing" from "openssl said nothing"? In `agree()` it can, and
the probe above is what holds it. The trust-store loop does not go through
`agree()`, and there the answer rests on a measurement rather than on a
check. `openssl asn1parse` writes `Error in encoding` to *stdout* for input
it refuses, and prints nothing at all only for an empty file, which that loop
cannot contain: every file in it was written by `openssl x509 -outform DER`
from a certificate openssl had just read. So two empty outputs comparing
equal is unreachable there, and the backstop if it ever were not is the floor
of 5,000 elements, which a loop comparing nothing cannot clear. No check was
added for it, because a check nobody can watch fail is the thing this section
is about.

Eight survive, in two classes, and neither is a hole a harness can close
from the inside.

Three are `agree()`'s own guards taken one at a time: the check on derx's
exit status, the check on openssl's, and the check that the oracle printed
something. Each is masked by the other two and by the `cmp`, so no single
deletion changes any verdict. The reason is specific and worth writing
down: openssl prints `Error in encoding` on *stdout* for most of what it
refuses, so for a malformed input the diff fails on its own. The empty file
is the only input here where both programs print nothing at all, which makes
it the only probe that can see those three checks missing, and it takes all
three before it does. The branch for "openssl refused it and derx did not"
cannot be reached by any input at all: it needs a file `derx` accepts and
openssl rejects, and the fuzzer measures that set as empty over 10,000
mutants.

Five are floors and ceilings weakened: the corpus floor of 5,000 elements
dropped to 0, the floor of 100 certificates dropped to 0,
`basicConstraints`'s agreement floor dropped to 0, the fuzzer's
`--min-compared` dropped from 250 to 0, and `handcert`'s check that `derx`
can parse each template it builds. A floor that has been lowered cannot be
caught by the run that passes it, since the measured value still clears it;
what defends those is that every one of them prints its measured value next
to the floor, so the number is in the output whether or not it is being
judged. Where the number can be known exactly, that is better than
reporting it, and two of the sweeps' floors have since been replaced by
equalities: 124 refused and 892 parsed of the 1,016 corruptions, measured the
same over six freshly generated certificates because the split follows the
certificate's structure and not its key. The accept floor there was the
file's size, 508, so 380 inputs could move from parsed to refused without
failing anything; with the equality one input moving fails it, and a planted
refusal of a BIT STRING declaring 255 unused bits, which moves exactly one,
is caught by that line and by nothing else in the suite. The equality applies
while the generated certificate is 508 bytes and the ok line says which of
the two ran, since a check that quietly weakens itself is worse than the
floor it replaced.

The cert sweep's floor went the same way, and it was the loosest of the three:
500 against 728 compared, so 228 inputs could leave the comparison and report
a pass. 728 compared, 288 refused and 0 read by derx alone, measured over four
freshly generated certificates. A planted refusal of a certificate whose
signature ends in FF moves exactly one input and fails that line alone. `handcert`'s self-check is the odd one out: it survives because all 40
templates it builds parse today, and it is there for the next one that does
not.

Two numbers in the commit messages are wrong and are corrected here,
not rewritten there. Commit 08 says twenty-eight mutations against the certificate
reader where twenty-six actually applied, two were no-ops, because the text
they targeted had already moved, and it says four survived where six did; it
names four in its own list and then describes the fifth and sixth as "changes
the sweep forced", the same fact told twice and counted once.

## Design

One file, `derx.c`, 1392 lines, 372 of them comment-only: 28% of the non-blank
lines, not the "well over half" this used to claim, explaining why openssl
does something rather than what the code does.

```
slurp  ->  hdr()  ->  walk()           derx parse
                  ->  Rd cursor  ->  cmd_cert()
```

Four decisions worth naming:

`hdr()` takes the end of the enclosing element, not of the file. It is the
only bounds argument in the program. An element whose length runs past its
parent is an error at the point of decode, not a read that lands in a
sibling and produces plausible nonsense, and there is exactly one place to get
that check right.

Every DER restriction lives in `hdr()` or in a shared checker. A reader
that is strict about indefinite lengths in one function and lax about
non-minimal integers in another is strict nowhere, because the lax path is the
one hostile input takes. `int_check()` is shared by all three places an
INTEGER's content is read. That is what makes `derx cert` exactly as strict as
`derx parse`. It was not, until a mutation pointed it out.

One rejection path. `die()` is the only way out of a bad input, status 1
with a line on stderr. Two ways out would give the harness two things to
confuse with a crash, and the entire robustness claim is that "refused" and
"crashed" stay distinguishable from outside.

OID arcs accumulate as decimal digits, not into a `uint64_t`. Not defensive
programming: openssl uses a BIGNUM and `1.2.2361183241434822606848` is a legal
OID, so a 64-bit accumulator does not fail on it, it silently prints a
different OID.

## License

GPL-3.0, matching openssl's own GPL-compatible siblings in this set and the
other seventeen repositories here. See `LICENSE`.
