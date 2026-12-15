# PLAN

## Contract

```
derx parse FILE    print the DER structure of FILE
derx cert  FILE    print the X.509 certificate fields of FILE
```

`FILE` of `-` reads stdin. Input is DER only. There is no base64 decoder.

`derx parse` prints one line per ASN.1 element, in encoding order, descending
into every constructed element. Each line carries the element's offset in the
file, its nesting depth, the number of header octets, the number of content
octets, whether it is constructed or primitive, its tag, and its value where
the tag has one worth printing.

**That output is specified as being byte-identical to `openssl asn1parse -i -in
FILE -inform DER` for every input that is valid DER.** The column layout, the
tag names, the value formats and the trailing blanks are openssl's, not a
format of our own. Where the two differ, `derx` is wrong by definition.

`derx cert` prints nine `key=value` lines, version, serial, sigalg, issuer,
notBefore, notAfter, subject, keyalg, keybits, and then one `ext=` line per
certificate extension.

An `ext=` line is `ext=NAME:critical|-:VALUE`, where VALUE is what openssl
renders with its leading blanks stripped. Where openssl renders the value on
more than one line, the value field is empty and one `ext+=` line follows per
line openssl printed after the name, carrying openssl's own text with
openssl's own indentation and trailing blanks:

```
ext=Authority Information Access:-:
ext+=    OCSP - URI:http://ocsp.accv.es
```

Verbatim, so the comparison stays a diff: the oracle side strips the `ext+=`
and nothing is normalised. An empty value field is unambiguous because a
multi-line value always has at least one `ext+=` line under it, and `?` in the
value field still means `derx` has no decoder for that extension. Five of the nine use the spellings
`openssl x509 -noout -serial -issuer -subject -startdate -enddate` already
prints, so those lines are comparable without normalisation. Names follow
RFC 2253, as `openssl x509 -nameopt RFC2253` renders it.

`derx` reads DER, not BER. Every place where DER admits one encoding and
BER admits several, `derx` takes the DER one and refuses the others, even where
openssl reads them. Those refusals are enumerated in `README.md` and each is
asserted in the suite together with openssl's acceptance.

Exit status is three-valued and the split must never blur: `0` parsed, `1` the
input was refused and a `derx: ` line says why on stderr, `2` `derx` itself was
invoked wrongly and no input was read.

`derx` performs no cryptography. No signature is verified, no hash computed, no
key used. It reports what a certificate says and never whether it is true.

## Hard invariant

**Nothing is ever read outside the bytes that were handed to us, and every
input is either parsed in agreement with openssl or refused with a message,
never accepted and misread.**

Three halves, and the second is the one that costs the most to get wrong:

1. No out-of-bounds access, ever. `hdr()` is the only place with a bounds
   argument and it is given the end of the *enclosing* element, not of the
   file, so an element overrunning its parent is an error at the point of
   decode, not a read into a sibling. Verified under
   `-fsanitize=address,undefined` across 1524 mutated inputs, every prefix of
   a certificate, every single-byte corruption to `00` and `FF` at every
   offset, and 600 fuzzer mutants, with `ASAN_OPTIONS=exitcode=86` so a
   sanitizer abort cannot be mistaken for a clean refusal. `slurp()` reallocs
   the buffer down to the file's exact size for this to mean anything: while
   it over-allocated 64 KiB, a read past the end of a 1 KiB certificate was
   inside a live allocation and ASan saw nothing. `make overread`, a dependency
   of `make test`, is what holds that: it plants two reads, one past the input
   buffer and one past `print_name()`'s attribute array, and fails unless ASan
   reports each of them by its own class. With either fix removed, every other
   assertion in the suite still passes, sanitizers and all.
2. Agreement, not resemblance. For valid DER, `derx parse` output equals
   `openssl asn1parse -i` byte for byte. Not "looks like", not "contains the
   same facts": equal, as `cmp` sees it. A single differing space anywhere
   fails the suite.
3. Refusal is loud and distinguishable. Exit 1 plus a diagnostic, never a
   crash, never a signal, never silently truncated output presented as
   complete. An input `derx` cannot read fully is one it reads not at all.

If any of those three is violated the project has failed, in that order of
severity. A DER reader that misreads quietly is worse than one that cannot
read, because everything downstream of it believes it.

## Oracle

`/usr/bin/openssl` 3.5.7. Ranked by how little of each I control:

1. The distinct certificates in `/etc/ssl/certs`, 148 of them on this machine.
   Issued by real CAs over twenty-five years, read-only, not mine in any
   sense. 9,484 elements, byte-identical. They carry things no local generator produces: a T61String
   in Entrust's 1999 root, a GeneralizedTime in Certum's 2011 one, OIDs openssl
   itself cannot name, an authority key identifier with a full issuer name and
   serial. This is the group that finds what the fixtures cannot.
2. `openssl asn1parse -i`, as a diff. The strongest form an assertion can
   take: there is no expected value, no normalisation and no tolerance, just
   two byte streams that have to be equal. `t/fuzz.py` applies the same diff
   to inputs nobody chose, 600 mutants of the corpus per run, of which
   around 373 are parsed by both programs and compared. The figure moves by
   a unit or two between runs of an unchanged tree, because 16 of the corpus
   files are certificates openssl generated during the run; the floor of 250
   is the part that is asserted. It is also how every row of the
   OID name table is read back: `asn1parse -genstr` encodes the row's dotted
   value, asn1parse names it, and the line has to match.
3. `openssl x509 -serial -issuer -subject -startdate -enddate`. Five
   whole-line comparisons with nothing in the middle, because openssl's own
   output prefixes were adopted as the format.
4. `openssl x509 -ext NAME`, per extension, and `openssl x509 -text` for
   the four fields with no one-line flag and for the extension name and
   critical-flag sequence. These need a `sed` or an `awk` on the oracle's side,
   which makes them weaker than 2 and 3, so each is guarded by a count: nine
   field lines exactly, and a floor per extension rather than one total, since
   a total over six extensions cannot tell which of them is being asked about.
   One of the six, `extendedKeyUsage`, turned out to have no trust-store
   coverage at all.
5. Objects from openssl's own encoder. Twenty-five of them: three RSA
   sizes against three digests, three EC curves, Ed25519, a validity past
   2049, all 24 X.520 attribute types, awkward distinguished names, a
   multi-valued RDN, SAN/EKU/basicConstraints, plus a PKCS#10 request, a
   PKCS#1 key, a PKCS#8 PrivateKeyInfo, an EC key and bare EC parameters.
   Weaker than 1 because I chose the arguments.
6. openssl's acceptance of inputs we refuse. Forty-seven cases where openssl
   reads what derx will not, 25 of them one tag each in the wrong form. Asserting openssl's exit 0 is what keeps
   "openssl is more permissive here" a measurement, not a claim.
7. Hand-built DER. The weakest of the openssl-backed groups, because I
   wrote the bytes, but openssl still judges the output, and this is the only
   way to reach a v1 certificate, an unnamed attribute type, a UTCTime at the
   century boundary, a key usage with a nonzero padding bit, or the obsolete
   unique identifiers. Every one of those came from a mutation surviving.
8. The sanitizers. Not an oracle about meaning at all. They have no
   opinion about what the bytes say. They judge the half openssl cannot: that
   we stayed inside the buffer.
9. Our own mutation sweep. Fifty-six deliberate defects, fifty-five killed
   by a named assertion and one provably equivalent. The weakest link, since
   the mutations are mine, but it is what found five dead checks, one real
   off-by-one that 121 green assertions had not, and an aggregate extension
   count that reported a pass over 155 declines.

Nothing in `t/run.sh` checks `derx` against `derx`. That was not true until
the three stdin assertions were rewritten: each read the same file by name
and on stdin and compared the two, so a `derx` that printed nothing agreed
with itself. A missing `openssl` exits 2 instead of reporting skips: with no
oracle there is no pass to report.

GnuTLS `certtool` is not an oracle here, and two places where it reads the
same bytes differently are recorded in the README rather than settled: a
version 1 certificate carrying an extension, which openssl reads and
certtool refuses to import, and the bit length of a P-521 key, which openssl
gives as 521 and certtool as 528. `derx` follows openssl in both, because
openssl is this project's declared authority. That is a fact about this
repository, not evidence about which reading is right, and a suite with one
oracle cannot make it one.

## Non-goals

- Cryptography. No signature verification, no hashing, no key operations.
  This is permanent. The moment `derx` claims a certificate is *valid* it needs
  a constant-time bignum, a trust store policy and a CVE process, and it stops
  being a one-file DER reader. Printing what the bytes say is a complete job.
- Chain building, validation, expiry, hostname matching, revocation. Same
  reason.
- BER. Indefinite lengths and constructed strings are what DER exists to
  remove. Accepting them would make the `D` in the name false. The cost is
  named in the README: a streamed CMS or PKCS#7 blob is unreadable.
- PEM. A base64 decoder is twenty lines and would blur the contract, which
  is about DER. `openssl x509 -outform DER` exists, and the test harness uses
  it on 148 files per run.
- Encoding. `derx` reads. It does not write DER. A round-trip oracle
  against our own reader would be exactly the kind of self-consistency check
  this project is organised against, and the real oracle for an encoder is
  `openssl asn1parse` accepting our output: a different project.
- CRLs, PKCS#7, PKCS#12, OCSP, CSR field printing. The structural reader
  already handles all of them as DER. Naming their fields is scope without an
  invariant.
- A library. One program, two subcommands.
- Printing every extension. Eight are decoded, and the reason is the same for
  all eight: openssl renders the whole value on a single line, which is what
  makes a per-extension oracle possible. The rest print their name and
  critical flag, which is checked, and `?` for the value, which is honest.
  This used to say six, with the number doing the work the rule does. The
  seventh and eighth are `inhibitAnyPolicy` and `policyConstraints`, both out
  of milestone 2, and both single-line in openssl's own rendering.
- An `--lax` or `--ber` flag. Two modes means two contracts, and the second
  one would have openssl's BER behaviour as its spec, a moving target.

## Commit sequence

Every commit builds, verified by checking each one out into a fresh clone,
removing the artifacts so a stale binary cannot fake a pass, and rebuilding.
Every commit after the fifth is green through `cq c`. Granularity is for
`git bisect` and `git revert`. No count is given here because a count in a
file that is itself committed is always one behind.

- [x] `Makefile`, `LICENSE`, `.gitignore`, and `derx.c` reduced to input,
      `hdr()` and the exact asn1parse column layout, one top-level element per
      line, no recursion and no values.
      why: the column format is the oracle. If offset, depth, header length and
      length are not byte-identical then nothing downstream can be compared at
      all, so it is the one piece that cannot be added later. Deriving it from
      the oracle's output, not from openssl's source is the whole method
      in miniature.
- [x] Recursion into constructed elements, with openssl's own depth limit of
      128 measured, not assumed.
      why: structure is the main claim and the recursion is where a hostile
      input turns into a stack overflow. Both sides of the 128/129 boundary are
      now the oracle's call, not a guess that happens to be safe.
- [x] Values: BOOLEAN, INTEGER and ENUMERATED, OCTET STRING, the string tags.
      why: the negative-INTEGER magnitude is the only real arithmetic in the
      printer and deserved isolating; it is also where three DER restrictions
      that openssl merely complains about became refusals.
- [x] OBJECT IDENTIFIER: arbitrary-width arcs and the name table.
      why: separable, and the one place a 64-bit accumulator would be silently
      wrong instead of failing. Landing it last among the value types means
      the corpus diff went from "every OBJECT line differs" to zero in one
      commit, a clean before and after.
- [x] `t/run.sh`: 121 assertions, the four assertion kinds, and the guards
      against the suite doing nothing.
      why: everything above was judged by eye against openssl until this
      point. The guards, both programs must have accepted, the oracle must
      have printed something, the corpus must have at least 100 certificates
      and 5000 elements, are the reason this file is worth more than the
      assertions in it.
- [x] The off-by-one fixture the suite could not see.
      why: a mutation survived 121 green assertions. Kept as its own commit so
      the history records that the sweep found something a complete-looking
      suite had missed.
- [x] `derx cert`, judged by three openssl subcommands, and the hand-built
      certificate.
      why: the certificate reader is a different program from the structural
      reader (it has field semantics, not just encoding) so it gets its own
      oracles and its own commit. The hand-built fixture is here because v1
      and unnamed attribute types are unreachable through openssl's generator.
- [x] Twenty-eight mutations against the certificate reader; four survived and
      twenty-two assertions were added.
      why: a green suite proves nothing about the assertions that are not in
      it. Each of the four survivors named a dead check: the year pivot, the
      key usage padding bits, the unique-identifier skip, and `rd_end()`
      entirely, and the fixes made `derx cert` as strict as `derx parse`,
      which it had quietly not been.
- [x] The command line and stdin.
      why: `FILE` of `-` was in the usage line and in the contract and nothing
      ran it, and the three-valued exit status that every reject assertion
      leans on had never been pinned down. Found a real bug: a typo in the
      subcommand reported a file error with status 1.
- [x] `README.md`, then `PLAN.md`, as separate commits.
      why: the transcript and the "what does not work" list are a different
      artifact from the contract and the forward plan, and someone reverting
      one rarely wants to revert the other. Also: `cq c` stages the whole
      working tree, so writing both files and then calling it twice produces
      one commit and a "nothing to commit". Staged by hand instead.
- [x] Correct the mutation counts, which commit 08 got wrong in two ways.
      why: it claimed twenty-eight mutations where twenty-six applied and four
      survivors where six did, having counted two of them as "changes the
      sweep forced" instead. A count that flatters the work is the same defect
      as a test that passes by doing nothing, so it is corrected in the README
      and named there, not rewritten in history.

### Milestone 1: close the testing gaps

- [x] A differential fuzzer: mutate a seed corpus, run both `derx parse` and
      `openssl asn1parse`, and report any input where the exit statuses or the
      outputs disagree, with a shrinker.
      done: `t/fuzz.py`, 236 lines, eight mutators, five of them blind byte
      edits and three that keep the framing intact so the mutant is valid DER
      saying something strange. Those three are what makes the run
      non-vacuous: at the seed `make test` uses, around 373 of 600 mutants are
      parsed by both programs and compared, and that floor is asserted, since
      "0 differences" over inputs nobody could parse has tested nothing.
      Mutant i is a pure function of (seed, i) with no wall clock anywhere,
      every failure is saved as a file and shrunk, and the suite checks the
      reproducibility claim by digest rather than by effect. Four outcomes
      counted apart: agreement, mismatch, derx-refuses-what-openssl-accepts,
      and both refusing. Over 10,000 mutants at three seeds: 6,390
      comparisons, 0 mismatches, 0 crashes, and 30 files where openssl names
      an OID derx prints in dotted form, which is the one wrong answer it
      found and is counted on its own line.
      Two defects found. `slurp()` over-allocated by 64 KiB, so `make
      test-asan` could not see a read past the end of the file at all: the
      planted missing bounds check produced zero ASan errors in 600 mutants
      and 33 files accepted that openssl refused. After the realloc-down fix
      the same plant produces 31 ASan aborts. And the first version of the
      fuzzer's own determinism assertion passed with `--seed` ignored,
      because the two logs it compared differ on the line that echoes the
      seed.
      why: the current corruption sweep is 00 and FF at every offset of one
      certificate, systematic but shallow, and it never produces a
      structurally valid file that is semantically strange. This is the largest
      honest gap in the suite and the one place where the oracle is free:
      openssl is already installed and already the authority, so a fuzzer costs
      nothing but the loop.
- [x] Record the per-extension agreement counts as exact numbers, not a
      floor of 400 and a ceiling of 20.
      done: six extensions counted apart, printed, each with its own floor.
      The trust store yields 150, 147, 0, 149, 29 and 2 agreements and 0, 0,
      0, 0, 5 and 1 declines; the fixtures yield 16, 6, 1, 16, 16 and 1, and
      those six are asserted as exact equalities, since `t/run.sh` builds
      those inputs and nothing outside the repository can move them. The
      trust-store floors are fractions of the store's size rather than the
      measured numbers, because the group above deliberately accepts as few as
      100 certificates and an exact 150 would call a thinned store a broken
      derx. Declines are held at exactly zero for the four extensions with no
      multi-line form, which the aggregate ceiling of 20 could not say:
      fourteen keyUsage values turning into "?" passed it.
      What the count found: `extendedKeyUsage` agrees 0 times across the whole
      trust store, because a CA root does not carry one, and its entire
      coverage anywhere in the suite is the one generated leaf fixture. The
      aggregate 477 said nothing about that and could not have. Deleting that
      fixture left the old assertion green.
      Five mutations, all killed, three of them passed by the suite as it
      stood. One found a defect in the replacement: with the thresholds moved
      out, the aggregate line was left printing "ok cert extension values:
      328 agree, 155 declined", a pass announcing a number that should have
      failed.
      why: the README named this as a weakness. A change that moved twenty
      values from "agree" to "decline" would have passed.
- [x] A `make overread` gate on `slurp()`, run by `make test`.
      done: `-DDERX_OVERREAD` compiles a read of `b[n]` and the target fails
      unless ASan reports a heap-buffer-overflow and the process exits 86,
      which derx itself never produces. Watched to go red: with the `realloc`
      down to the exact file size removed, `make test` and `make test-asan`
      both report 289 passed, 0 failed and the gate is the only thing that
      fails. It builds in a fresh `mktemp -d` and leaves nothing behind.
      The whole file was swept rather than the one function. There is exactly
      one heap allocation in `derx.c` and it is the one already fixed; `.data`
      and `.bss` are zero bytes, so the static-storage variant cannot occur
      here; the ten stack arrays are each bounded by a guard that calls
      `die()`, and a planted read past one is reported as a
      stack-buffer-overflow. A null result, measured.
      why: the fix landed on 18 October with nothing checking it, and two
      repositories in this collection had this target and never ran it. A
      sanitizer gate nobody has watched fail is a gate whose reach is a guess.
- [x] Drive every row of the OID name table through both programs, instead
      of waiting for an input to carry the OID.
      done: 69 rows read out of `derx.c` by the harness, each encoded with
      `openssl asn1parse -genstr OID:<dotted>` and diffed against
      `asn1parse`. 69 new assertions and 69 more elements, all agreeing, so
      the table held: what did not hold was the claim in `derx.c` that every
      row was verified by diff. 14 rows are carried by nothing in
      `/etc/ssl/certs`, nothing openssl's generator emits and no fixture, so
      they had been typed and read back by nothing: `rsassaPss`,
      `ecdsa-with-SHA1`, `ED448`, seven extension names and four of the seven
      extended key usage purposes. Measured by collecting every OBJECT name
      the oracle prints over every input the suite builds and subtracting it
      from the table.
      Four mutations, all killed. Misspelling `Time Stamping` and changing
      `ED448`'s dotted value both leave the rest of the suite green and fail
      only their own row. Breaking the `sed` that reads the rows drops the
      group's 69 assertions, and the row count catches it; breaking the `awk`
      range leaves both counts at 0 and agreeing, and the floor of 69 catches
      that.
      why: `vtparse` enumerated 3584 table entries without driving the parser
      with any of them, so a cell right in the table and wrong in the code
      read as working. This is the same shape in the other direction, and the
      14 unexercised rows were the measure of it.
- [x] Mutation-test `t/run.sh` itself: break the harness, not the code
      and confirm the breakage is visible.
      done: 20 mutations over the whole file, one at a time, each run against
      an unmodified `derx`. Ten of the twenty left the suite reporting 289
      passed, 0 failed, the worst being the `cmp` in `agree()` replaced by
      `true`: one word, and the diff this project is built on stopped running
      while 163 assertions reported passes.
      Twelve are killed now, by eleven assertions that run the harness
      against an input or a stub program chosen to make it fail and require
      it to fail, and by a count of the assertions the file ran compared
      against a literal. Each of the eleven was watched to go red by deleting
      the check it covers. The three stub guards exist because three checks
      are about how the program under test behaves rather than about any
      input, so no file can falsify them: that a refusal carries a
      diagnostic, that exit 1 and exit 2 stay apart, and that a status above
      2 is a defect rather than a refusal.
      Eight survive and the README names them. Three are `agree()`'s own
      guards taken one at a time, each masked by the other two, together
      closing one hole that the empty file is the only input able to reach,
      since openssl prints "Error in encoding" on stdout for most of what it
      refuses. Five are floors and ceilings weakened, which the run that
      passes them cannot see; all five print their measured value beside the
      floor, which is the only defence available from inside.
      why: most of the defects recorded across these repositories were in a
      test rig. Ten of this one's were, and the sweep found a eleventh and a
      twelfth: an oracle that can be disconnected in silence, and an element
      count that can stop counting.
- [x] Drive both tag-form masks, one assertion per tag, instead of the one
      bit of the 25 the suite was reaching.
      done: 22 tags that may only be primitive, asserted in the constructed
      form, 3 that may only be constructed, asserted in the primitive form,
      and the 6 openssl has no name for, which are classified neither way and
      are compared in both forms instead. openssl read every wrong-form
      element it was shown, all 31 tags in both forms, exit 0 every time, so
      all 25 refusals are places derx is stricter and `stricter` asserts
      openssl's acceptance beside derx's refusal.
      Measured per bit rather than argued: 25 copies of derx compiled with
      one term removed from the mask, and dropping bit N makes derx accept
      the wrong form of tag N and nothing else. Through the suite, dropping
      one term fails exactly one assertion, deleting the constructed-form
      refusal fails 23 and deleting the primitive-form refusal fails 3.
      why: the same question as the OID table row above, asked of the other
      piece of data in `derx.c` that the suite was not driving. The suite
      reached 1 of the 25 bits, the constructed OCTET STRING, so a mask
      written wrong in 24 places would have read as working.
- [x] A fixture for a version 1 certificate carrying an extension, and the
      two places GnuTLS reads these bytes differently.
      done: `certlint`, a sibling with OpenSSL and GnuTLS as oracles, records
      seven contradictions between them; two are about bytes `derx` reads and
      both were re-measured here. A v1 certificate with an extension is read
      by openssl and by `derx`, which prints version=1 and the extension, and
      refused outright by `certtool` with an import error. A P-521 key is 521
      bits to openssl and 528 to `certtool`, under a differently named
      heading. `derx` follows openssl in both because openssl is its declared
      authority; the README records the disagreement and does not settle it.
      The fixture was the missing part: the v1-plus-extension shape had no
      test at all, so the behaviour was undocumented as well as unasserted.
      why: a suite with one oracle cannot say which of two oracles is right,
      and picking the one that makes `derx` correct would be choosing the
      answer first. What it can do is name the choice and test the shape.
- [x] Size `print_name()`'s attribute array to what was actually decoded.
      done: `print_name()` walks the name twice, once to count the attributes
      and once to fill an array sized to that count, through one function
      called with a null array for the counting pass so that both passes
      validate identically. The planted read at `a[na]` is a
      `dynamic-stack-buffer-overflow` where it used to be invisible, and
      `make overread` has a second probe for it, run by `make test`.
      No build flag, which is where this deviates from the item as written:
      `jsonc` needs one because its arena is there for speed, and there is no
      speed here to protect, so two configurations would have been two code
      paths to keep in step for nothing. Watched red by putting the array
      back to `Atv a[256]`: `make test` and `make test-asan` both still
      report 338 passed, 0 failed and the gate is the only thing that fails.
      The bound turned out to matter more than before and to be untested.
      `MAXATV` is what keeps the array's length off the input, and with a
      counting pass the certificate proposes that length, so a fixture now
      carries 257 attributes in its subject: openssl generates and reads it,
      `derx cert` refuses it by name, `derx parse` agrees with asn1parse over
      all 2090 of its elements, and deleting the bound turns that assertion
      red where nothing in the suite would have noticed.
      why: `Atv a[256]` held at most five attributes for anything here, and a
      planted read at `a[na]` produced no diagnostic from ASan or UBSan and
      exited 0, because it was inside the array. It was the one place in
      `derx.c` that no allocation size reached and the only survivor of the
      buffer sweep.

### Milestone 1b: four shapes found in sibling repositories

Each of the four is a way a suite reports a pass over work it did not do, and
each was found somewhere else in this collection first. They are asked of
`derx` here one at a time, and ruling one out counts as answering it.

- [x] A whitelist that forbids without ever requiring: both crash sweeps.
      done: `sweep()` asserted that nothing exited above 2 and nothing else,
      so a three-line stand-in exiting 1 with no output passed both sweeps
      over all 1,524 of their inputs without reading any of them. That is
      `vtparse`'s shape: the permitted set was right and no case required
      anything to arrive. It now counts the outcomes apart, requires every
      refusal to carry its `derx: ` diagnostic, and takes a floor on each
      class from the caller: all 508 prefixes of a certificate must be
      refused, and the 1016 single-byte corruptions must leave at least 508
      still readable. Measured over five freshly generated certificates,
      the corruption split is 124 refused and 892 parsed every time, the
      structure rather than the random key deciding it.
      The diagnostic requirement is watched by a new guard that runs
      `sweep` against the silent stub and requires it to fail; deleting the
      requirement turns that guard red and nothing else. The two floors are
      the kind a passing run cannot see, so both print their measured value
      beside them.
      why: the sweeps are the half of the contract openssl cannot judge, so
      they are the one group with no oracle behind them, which is exactly
      where a check with nothing on the other side of it survives.
- [x] Two empty things compare clean: the three stdin assertions.
      done: `parse -`, `cert -` and the one-byte-at-a-time pipe each
      compared derx's output against derx's own output read by name, so the
      group could only ever say that the two paths agree with each other.
      Two of the three required the output to be non-empty and the third did
      not, so the silent stub passed it. All three compare against openssl
      now, `asn1parse` for the two parse cases and the nine `x509` field
      lines for `cert`, with one assertion above them requiring the oracle
      to have produced both. Measured: the silent stub passed one of the
      three before and fails all three now.
      why: `tarx` found `diff -r` clean over two empty directories and
      `zipc` found five assertions passing between two absences. The shape
      here was milder and had a second edge, a sentence in this file saying
      nothing compares derx against derx while three assertions did.

- [x] A skip counted as a pass: the six command-line cases.
      done: `cli()` compared the exit status and nothing else, so each of
      its six cases asserted that something had not happened and nothing
      that it had. The two statuses carry two different messages and now
      each case requires its own: exit 1 a `derx: ` line, which is what
      `reject()` already demands of every refusal, and exit 2 the usage
      line, since a program told to run a subcommand it does not have has
      nothing to say about a file it never opened. Two guards watch it, one
      per direction, against the stubs that were already here: deleting the
      requirement turns both red. The silent stub passed two of the six
      before and fails all six now.
      why: `cc` found a three-line stand-in passing 28 of its 423 cases,
      every refusal case that never required a diagnostic. Here it was two
      of six, and the exit-2 half had the same gap in the other direction.


### Milestone 1c: three more shapes found in sibling repositories

Same idea as 1b. Each was found somewhere else in this collection first and is
asked of `derx` here on its own.

- [x] A threshold with slack in it is somewhere a defect can sit: the
      per-extension decline ceilings.
      done: `authorityKeyIdentifier` was allowed `ncert/10` declines, 14
      against 5 measured, and `subjectAltName` `ncert/30` against 1. Each
      decline is now classified instead, either by openssl needing more than
      one line for the value or by matching a gap this repository names and
      recognises from openssl's own output, and any other decline fails. The
      four extensions with no multi-line form needed a ceiling of exactly zero
      to say the same thing less precisely. Watched red with a plant that moves
      four trust-store agreements to declines: the old group printed 9 declines
      against a ceiling of 14 and passed, and what caught it was a fixture
      whose key is generated fresh each run and happened to fall in the planted
      band.
      why: `classv` allowed one false accept as a ratchet, and when a real
      defect arrived as one more false accept the slack absorbed it. A count
      being under a bound says nothing about what the items are.
- [x] A rule applied where the thing it judges does not live: `rd_end` inside
      the RSAPublicKey.
      done: the rule that a structure holds exactly the components its
      definition gives it was applied to the BIT STRING's content and not to
      the SEQUENCE inside it, and the publicExponent was never read. A
      certificate with no exponent, and one with a NULL after the exponent,
      both printed a key size taken from the modulus where openssl declines to
      load the key and states no size. Two fixtures, both asserted with
      openssl's acceptance beside them.
      why: `classv` ran a structural rule wherever an attribute's name
      appeared rather than where the spec attaches it and produced a false
      reject. This is the same question asked of a program that walks DER by
      tag, and the answer here was the opposite direction: a rule that was not
      running where it belonged, so derx answered where the oracle would not.
- [x] A fix that did not travel: the BIT STRING unused-bit count.
      done: a certificate holds five BIT STRINGs and X.690 8.6.2.2's rule that
      the first content octet counts unused bits, and so cannot exceed 7, was
      on one of them. `subjectPublicKey` has the stronger "exactly 0" and
      covers itself; `signatureValue` had nothing, so a signature declaring
      255 unused bits and one with no unused-bits octet at all were both read.
      openssl puts the boundary in the same place, measured: 7 reads, 8 does
      not. Three fixtures, one of them the readable side of the boundary, since
      refusing 1 through 7 would be a divergence derx invented.
      why: a fix landed on one of a pair of neighbours twice in this
      collection in a day, in a portfolio generator and in `zipc`. The
      question to ask is not whether the function named in the report is fixed
      but whether the shape appears elsewhere in the file.
- [x] `derx cert` over the two sweeps, compared against openssl rather than
      only for a crash.
      done: `certsweep`, over the 1,016 single-byte corruptions. Three
      outcomes counted apart: 728 inputs where openssl renders all nine field
      lines and derx's nine have to equal them, 288 refusals, and 0 where derx
      reads a certificate openssl will not read at all. That third class was
      15 when the measurement was first run by hand, and closing it is the
      three commits above; the last three of the fifteen were an
      end-of-contents element in an AlgorithmIdentifier's parameters, which
      `derx parse` has to accept because asn1parse prints it and `derx cert`
      must not, so the rule sits in the certificate reader rather than in
      hdr(). Two guards run `certsweep` against a stub that accepts everything
      and prints nothing, one for each failing direction. Watched red by
      reverting the publicExponent read.
      The truncation sweep is not run through it: every prefix of a
      certificate is refused by both programs, so there would be nothing to
      compare.
      Eight fixtures came out of it, each watched red on its own, and the
      class being empty is what makes the sweep assertable at 0 rather than
      under a bound.
      why: the two sweeps assert only that `derx parse` does not crash, which
      is the half openssl cannot judge. The other half is free: the same
      inputs, the same oracle already in the file, and one comparison per
      input rather than one verdict per sweep.

### Milestone 1d: the same four shapes, asked again

The four shapes of milestone 1b and 1c are not questions a repository answers
once. Each item here is one of them asked a second time, in a place the first
pass did not reach.

- [x] A fix that did not travel, again: the unused-bit rule on the two unique
      identifiers.
      done: the comment beside the signature's version of this rule names all
      five BIT STRINGs in a certificate and says the rule was on one of them.
      It then landed on `signatureValue` and not on the two the same sentence
      names, which `cmd_cert` skips: `derx cert` printed nine field lines for
      a certificate whose `subjectUniqueID` declared 255 unused bits, and one
      whose `issuerUniqueID` had no unused-bits octet at all, where openssl
      declines to load either certificate. Measured either side of the
      boundary, which is where openssl puts it for the signature too: 7 reads,
      8 does not. Four fixtures, one of them the readable side, and three of
      them watched red with the rule reverted while nothing else moved.
      why: the previous session's own commit message said a fix landing on one
      of a pair of neighbours had happened twice in this collection in a day.
      It happened again in the commit that said so, and the grep that finds it
      is for the shape rather than for the function: every BIT STRING in the
      file, not the one the last report named.

- [x] A fixed sample is the same sample however often it runs: the corruption
      sweep's two byte values.
      done: the sweep is exhaustive over the offsets of one certificate and a
      sample of the values, 00 and FF being 2 of the 255 a byte can be changed
      to, so 1,016 inputs out of 129,540, 0.78 per cent. Neither value is 80,
      81, 1F or 24, which are the indefinite length, a long-form length, the
      high-tag-number form and a constructed OCTET STRING, so four of the
      forms this file otherwise reaches by hand are unreachable by corruption.
      An eleven-byte fixture is now corrupted exhaustively instead, all 255
      values at every offset, through `t/fuzz.py --corrupt`, which reuses the
      fuzzer's classifier so each of the 2,805 results is judged by asn1parse
      rather than only for its exit status. Measured: 1,441 reach a
      byte-for-byte comparison and eight distinct DER rules fire, against 9
      comparisons and three rules for 00 and FF at the same eleven offsets.
      Watched red with one blank moved in the "appl [ %u ]" format: 124 of the
      2,805 become mismatches, where the shell sweep over the same kind of
      input stays green because it reads no output.
      One thing the report needed: a defect in a printer fails hundreds of
      these at once, so only the first eight are described and the class
      counts, which are never capped, carry the rest. A cap without that line
      would hide a crash behind five hundred mismatches.
      why: `tarx` found nine defects sitting in the 96.5 per cent of an
      archive a fixed seed never touched, and replaced the sample with an
      exhaustive sweep over something small. The same question asked here has
      the same answer, and the arithmetic was never written down: the sweep
      reads as exhaustive because it says "every offset".

- [x] A rule applied where the thing it judges does not live, again: the
      corruption sweep's own inputs.
      done: 892 of the 1,016 corruptions are parsed by `derx parse` and
      nothing compared the output. The sweep over them asks for an exit
      status at or below 2 and a diagnostic on every refusal, which is the
      half openssl cannot judge, and the nine field lines of the same files
      were already compared through `certsweep` while the element listings
      were not. They go through the same classifier as the exhaustive sweep
      now: 882 comparisons, 0 mismatches, 0 inputs read by derx alone.
      Watched red with one tag name changed from EOC to EOX: 42 of the 882
      comparisons become mismatches, the shell sweep over the same 1,016
      inputs stays green because it reads no output, and the differential
      fuzzer reports 0 mismatched over its 600 mutants, so this group caught
      a defect the other two could not.
      Also measured on the way: 1,016 inputs is 1,006 corruptions. At ten
      offsets the certificate's byte is already 00 or FF, so the shell writes
      it back unchanged and sweeps ten copies of the original.
      why: milestone 1c asked this of a structural rule inside `derx.c`. The
      same question about the harness is which of its inputs reach which of
      its oracles, and the answer was that the strongest oracle in the file
      was not pointed at the largest group of inputs in the file.

- [x] A threshold with slack in it, again: the corruption sweep's own floors.
      done: the sweep took a refusal floor of size/8, 63 against 124
      measured, and an accept floor of the file's size, 508 against 892, so
      380 of its inputs could move from parsed to refused and fail nothing.
      The split is a function of the certificate's structure rather than of
      its key, measured over six freshly generated certificates as 508 bytes,
      124 refused and 892 parsed every time, so both are now required
      exactly, with the floors kept as the fallback for a day openssl sizes
      the certificate differently and the ok line saying which of the two
      ran. The truncation sweep is given its exact split too, which needs no
      condition: every prefix is refused and none parsed, whatever the size.
      Watched red with a planted refusal of a BIT STRING declaring 255
      unused bits inside `derx parse`, over-strict in a way no valid
      certificate can show: it moves one input of the 1,016, fails this line
      and nothing else in the suite.
      why: `classv` and `vtparse` both had a real defect sitting inside a
      bound's slack. The answer here is not a tighter floor but a number that
      is known rather than bounded, which is available whenever the inputs
      are built by this file.
      landed in two parts: the second is the cert sweep's own floor, which was
      the loosest of the three at 500 against 728 compared, so 228 inputs
      could leave the comparison and still report a pass. 728 compared, 288
      refused and 0 read by derx alone, measured over four freshly generated
      certificates. Watched red with a planted refusal of a certificate whose
      signature ends in FF, which moves one input and fails that line alone.

- [x] A required list read off the subject's own output, again: `$EXTSN`.
      done: the six per-extension comparisons are driven by a list of the six
      extensions `derx` decodes, so openssl is asked about exactly what we
      decided to decode and a seventh decoder would be judged by nothing. The
      new assertion runs the other way round: every `ext=` line `derx` prints
      a value for has to name an extension openssl was asked about, and both
      lists have to be non-empty, since two empty sets have no difference
      either. 6 answered of 6 asked about. Watched red with a seventh decoder
      planted in `print_ext_value`, printing `URI:planted` for CRL
      distribution points, which 13 of the trust store's certificates carry:
      it fails that line and nothing else in the suite.
      Prophylactic rather than a found defect, and worth saying so. The
      dispatch in `print_ext_value` cannot answer for a seventh extension
      today, so this is a guard on the next decoder rather than a bug fixed.
      Milestone 2's first item is that decoder.
      why: `zstdf` took its required-construct list from the binary under test
      and 45 of 128 entries turned out to be tautologies. The same question
      here has a narrower answer, because each of the six is compared against
      openssl rather than against derx, but the set is still derx's own, and
      the thing it cannot see is a decoder nobody wrote an oracle for.

- [x] One certificate is one key algorithm: the cert sweep's single fixture.
      done: every sweep corrupts the RSA certificate, so the branch reading an
      `RSAPublicKey` had been through 1,016 corruptions and the two beside it
      through none. An Ed25519 certificate goes through `certsweep` as well
      now: 632 inputs, exactly 370 compared, 262 refused, 0 read by derx
      alone. Those two figures were 372 and 260 when this was written and the
      full authority key identifier moved them, for the reason written down
      beside the split in `t/run.sh`. Ed25519 rather than EC because openssl holds that key to a fixed
      32 bytes, which is where it is likeliest to refuse a key derx would
      read.
      It found nothing, and the reason belongs with the result: a single-byte
      corruption cannot produce a short key with intact framing, because
      changing a length byte breaks the lengths around it. So this is a guard
      over a second key algorithm's nine fields rather than a find, and it
      costs about ten seconds of the run. Watched red by deleting the
      subjectPublicKey unused-bits rule, which both cert sweeps catch. The EC
      certificate was measured the same way by hand, also 0, and is left out.
      why: the same sampling question as the byte values, asked about which
      fixture rather than which value. The answer came out weaker, and saying
      so is the point: a negative result measured is worth more than a sweep
      nobody sized.

- [x] Every refusal derx can print, compared against the ones the suite
      provokes.
      The 67 distinct `die()` format strings are read out of `derx.c`, turned
      into patterns and matched against every refusal a run prints, the
      fuzzer's included: 2,941 lines, 47 of the 67 formats reached. The
      twenty that nothing reaches are written down in `t/run.sh` and in the
      README, so the next error path with no test fails the suite rather than
      moving a ratio. Watched red both ways: a planted `die()` nothing can
      reach is named in the diff, and breaking the extraction turns all 2,941
      lines into refusals derx cannot print.
      why: copied from `sqlr`, where the same check came out at 28 of 68 and
      produced almost every commit of that session. derx has the larger
      refusal vocabulary of the two and an exhaustive corruption sweep that
      nobody had asked which error paths it reaches.

- [x] Pin MAXATV from below, because a threshold with slack is a threshold
      nothing measured.
      Every value from 25 to 256 left all 402 checks green, measured at 25,
      26 and 255. 25 is the largest name any other input holds and the only
      input above the bound has 257, so 232 values had one behaviour and a
      cap of 32 would have passed the suite while refusing names openssl
      reads. A generated certificate with exactly 256 attributes closes it:
      under 256 that one is refused, over 256 the 257 one is printed. Watched
      red at 255.
      why: the shape came from tarx, where a 1 MiB cap stood where GNU tar
      accepts 256 MiB and every value from 768 to 1,048,576 passed 269
      checks. The question to ask of any constant is not whether it is right
      but how many other values the suite would accept.

- [x] Compare the extension lines in the corruption sweeps, which dropped
      them.
      certsweep compared the nine field lines and ran grep -v over every
      ext= line, so 1,648 corrupted certificates had their extension names
      and critical flags printed by derx and judged by nothing, while
      certfields and the trust-store loop both compared them. Now 2,184 and
      1,116 lines compared, 0 disagreements, each with a floor. Watched with
      the critical flag planted as always "-": 48 assertions failed before
      and neither sweep was one of them, both are now.
      why: the shape is dbginfo comparing DIEs as a multiset of (tag, name),
      where flattening the tree left the suite green. A comparison that
      drops a class of output lines is the same defect one level down, and
      the sweep is where it hides, because the number of inputs reads as
      strength.

- [x] The dotted OID text, in a buffer 512 bytes long for seven characters.
      The attribute array in print_name() was sized to a counting pass and
      the OID text one function away was not, at all eight places that read
      one. A read one past the text inside char txt[OIDTEXTMAX] produced no
      diagnostic from ASan or UBSan and exited 0; sized to a counting pass
      over the OID, the same read is a dynamic-stack-buffer-overflow and
      make overread plants it as a third probe. make test and make test-asan
      both stay at 402 passed, so the gate is the only witness.
      why: nine independent discoveries of this shape across the collection
      say the correct response to the third was a mechanical search, not a
      careful fix. Here the careful fix had already landed and the grep one
      function away had not been run.

- [x] Grep the whole file for the shape, rather than the function that was
      fixed last.
      Two more: print_time() held the twelve digits of a UTCTime in
      int d[14], sized to the longer of the two forms it reads, where a read
      at d[ndigit] produced no diagnostic from ASan or UBSan and exit 0; and
      oid_text() built every arc of the dotted text in one
      char buf[OIDARCDIGITS + 24], 152 bytes where a three-digit arc writes
      four. Both sized to their contents, the timestamp one gated by a
      fourth probe in make overread. The arc one is not gated and the README
      says so.
      remains: unsigned char d[OIDARCDIGITS] in oid_text(), whose 128 bytes
      are the bound while the long multiplication grows into them, and the
      two snprintf scratch buffers. No sizing fix reaches either and both
      are named in the README.
      why: nine independent discoveries of this shape across the collection
      say a defect class found repeatedly by hand is a search nobody has
      written yet. The search here took one grep and found two instances in
      a 1,546-line file that had just had the same fix applied twice.

- [x] Ask of every rule in derx whether it is applied at the right level,
      rather than only whether it is applied.
      Two candidates, measured rather than reasoned about. The RDN grouping
      in print_name() is the one that looked most exposed: a Name is a
      SEQUENCE OF SET OF attributes and the whole structure survives in one
      flat array as a per-attribute set number, which decides whether
      RFC2253 joins two attributes with + or with a comma. Replacing that
      with an unconditional comma fails one assertion, cert fields:
      dn-multivalue, so the two levels are pinned by a fixture that was
      already there. Ruled out.
      The one that was not pinned is in the harness and has its own commit:
      certsweep compared nine of the lines derx cert prints and dropped
      every ext= line.
      why: dbginfo compared DIEs as a multiset of (tag, name) and a multiset
      has no parents, so flattening its tree left the suite green. The
      question is cheap to ask of any rule that spans two levels, and both
      answers here took one plant each.

### Milestone 2: the extensions that are names only

- [x] CRL distribution points, authority information access and certificate
      policies.
      landed: the multi-line `ext=` form, and `authorityInfoAccess` as its
      first user. The format is written down in the Contract above and in the
      README: an empty value field and one `ext+=` line per line openssl
      printed, verbatim. Three places in the harness read extension lines and
      the filter separating the nine field lines from them knew only `ext=`, so
      with the first multi-line decoder in place and the old filter, `cert
      fields` over the trust store failed on ACCVRAIZ1 with the two leaked
      lines in the diff. The backwards guard caught the new decoder before any
      oracle was pointed at it, which is what it was built for. A planted
      two-space indent in place of openssl's four fails three assertions.
      The harness also lost a decline class: an extension openssl rendered on
      several lines used to be excused from comparison by that alone, and now
      every decline has to match a gap this repository names.
      landed: `crlDistributionPoints`, with the reason flags. The 12
      certificates here are all one shape, a single fullName of URIs, so a
      generated fixture supplies the rest: two distribution points, the first
      with two names and all nine reasons. That fixture needs a config file,
      since the reasons and a second point cannot be written with `-addext`.
      Two findings from it. openssl's `-ext` output for this extension ends in
      two newlines where no other extension's does, so a bare `ext+=` line
      follows every distribution point, and deleting it fails three
      assertions. And openssl prints a name for reason bit 0, which the ASN.1
      calls `unused`.
      Declined when this landed: a `cRLIssuer` and a
      `nameRelativeToCRLIssuer`, both of which openssl renders with spaces
      around the equals signs and quotes around a value that needs escaping,
      a third name format after RFC 2253 and the slash-separated one. Both are
      decoded now, by `put_spaced()`, together with a name constraint's
      directoryName base and the full stops `ASN1_STRING_print` puts in place
      of a URI's control octets. The blank-line rule in this decoder was wrong
      until a point with a `cRLIssuer` existed to measure against: a point
      ending in one has no blank line after it where every other point does,
      and all 12 in the trust store are the shape that does.
      landed: `certificatePolicies`, the last of the three, so this item is
      done. 7 of the 148 carry one. Four things measured rather than guessed:
      openssl puts no blank line between policies or between qualifiers,
      where it does put one between distribution points; the notice numbers
      are labelled `Number:` for one and `Numbers:` for several; a
      DisplayText is printed with `%.*s`, so a BMPString explicitText stops
      at its first NUL octet and openssl writes nothing after
      `Explicit Text: `, which is what two of the certificates here do; and
      a value's form follows openssl's rendering of that value rather than
      the extension. That last one was a defect, found by the trust-store
      comparison going red on 1 certificate of 148:
      `Atos_TrustedRoot_2011` is one policy with no qualifiers, which openssl
      renders on one line, so `derx` has to use the one-line form for it and
      the multi-line form for the other six. The same latent bug was in the
      `authorityInfoAccess` decoder, since a single access description also
      renders on one line, and there is a fixture for it now.
      why: these three are the ones actually present in the corpus with `?` as
      their value. The format change came first because it is a change to the
      output contract and moves every extension assertion.
- [x] The full authority key identifier, with `authorityCertIssuer` and
      `authorityCertSerialNumber`.
      landed: all three fields, and the five certificates in the trust store
      that carry them now agree, so `authorityKeyIdentifier` goes from 29
      agreements and 5 declines to 34 and 0. Three things measured rather
      than guessed. openssl labels the keyIdentifier `keyid` only when an
      issuer or a serial follows it, which is why the keyid-only form 29 of
      the 148 carry prints as bare hex and why the label is the new part
      rather than the value. It gives each GeneralName of the issuer its own
      line, where the same `i2v` output inside a subjectAltName is joined
      with `, ` on one, so the fixture carrying a directoryName and a dNSName
      in one issuer is what says which of openssl's two printing modes
      applies. And the serial is printed as a magnitude, not as its content
      octets: `00 FE DC E3 ...` loses the DER padding, `00` alone keeps it,
      and a negative serial prints its absolute value with no sign, which is
      exactly what `print_int` already computed for asn1parse, so the two
      share one body with a separator and a sign flag.
      Eight fixtures for the field combinations, since the trust store
      supplies only the all-three shape. Six mutations caught, one survivor
      written down: deleting the `[2]` tag test on the third field changes
      no output anywhere, because nothing here builds an authority key
      identifier with a fourth element or a wrongly tagged third one, and
      openssl's own decoder fails on such a value and prints raw octets, so
      there is no rendering to agree with either way.
      Both corruption sweeps moved by one input, from 728 compared to 727 and
      372 to 371. At offset 323 of the generated RSA certificate, 00 over the
      keyIdentifier's length leaves its twenty octets as trailing bytes of the
      enclosing SEQUENCE; the old decoder declined without looking at them and
      the new one reads the next field, whose header claims 26 content octets
      with 18 available, so derx refuses. openssl's decoder fails on it too.
      why: 5 of the 148 certificates here carry one and `derx` declines all
      five. This item used to say it was cheap once the multi-line form
      existed, and that is wrong. Measured, with the form in place: all five
      render as `keyid:`, then `DirName:/C=FR/O=Dhimyotis/CN=Certigna`, then
      `serial:`, so every one of them needs the slash-separated oneline name
      renderer that the item below describes and nothing here has. There is no
      shape without it to land first: `openssl req -addext
      authorityKeyIdentifier=keyid,issuer` puts the issuer in as a DirName too.
      So this item is blocked behind the next one, not behind the format.
- [x] The remaining two GeneralName kinds: `otherName` and `ediPartyName`.
      landed: `directoryName`, and the renderer it needed. `put_oneline()`
      writes the slash-separated form `X509_NAME_oneline` produces, which is
      a renderer of its own rather than a flag on the RFC 2253 one: encoding
      order, `/` between attributes and `+` inside one relative distinguished
      name, `/` and `+` the only characters escaped, `\xNN` for an octet
      below 0x20 or above 0x7E, and no character decoding at all, so a
      BMPString's NUL padding is printed. Every rule came from DER built by
      hand, because the one DirName in the trust store needs no escaping and
      establishes none of them; the item's own suggestion of a config file
      with a dirName section would not have reached two of the rules, since
      openssl's config syntax can express neither a multi-valued relative
      distinguished name nor a control octet.
      The rule nothing would have predicted is that openssl truncates:
      `X509_NAME_oneline` renders into a 256-byte stack buffer and drops the
      first attribute that would not fit and everything after it, counting
      the escaped width rather than the octets, so ten tab octets cost forty.
      Three fixtures sit on that boundary at 255 and 256.
      It is wired into `subjectAltName` and `authorityInfoAccess` only.
      `crlDistributionPoints` and `nameConstraints` print a GeneralName
      through openssl's other printer, `GENERAL_NAME_print`, and the two
      disagree about a directoryName and about nothing else `derx` decodes:
      measured from one name through both, `/C=GB/O=Ex Ltd, Inc./CN=a\+b\/c`
      against `C = GB, O = "Ex Ltd, Inc.", CN = "a+b/c"`. So `derx` now has
      to be told which printer renders an extension, and the two that use the
      second one still decline a directoryName.
      landed: `x400Address` and `registeredID` as well, which this item had
      as two of four remaining. Both are one line and both were measured
      through `-addext OID=DER:`, since `openssl req` has no syntax for
      either. openssl prints `X400Name:<unsupported>` for an x400Address
      whatever is inside it, including nothing, and checks only the form: a
      primitive `[3]` fails its decoder and prints the extension's raw
      octets, so `derx` requires the constructed form and reads no further,
      there being nothing to agree about while openssl says nothing. A
      registeredID is `Registered ID:` and the OID under openssl's LONG name
      where it has one, from `i2a_ASN1_OBJECT`, which is a different column
      of the table from the short name a relative distinguished name uses:
      2.5.4.3 is `commonName` there and `CN` in a subject. One fixture each,
      the registeredID one holding a short-named OID, a long-named one and
      one openssl cannot name. Four mutations caught, one not: deleting the
      OID decode in the scan pass changes nothing, because no fixture carries
      a malformed arc in a registeredID and the print pass would die on it
      anyway, one line later.
      landed: `ediPartyName`, whose shape is now measured rather than read
      off RFC 5280. The template is SEQUENCE { [0] EXPLICIT DirectoryString
      OPTIONAL, [1] EXPLICIT DirectoryString }, and openssl refuses an empty
      SEQUENCE, a nameAssigner with no partyName, the two fields in the other
      order, a third field, an untagged field, implicit tagging on either
      field and a primitive [5]. Its DirectoryString is openssl's own
      DIRECTORYSTRING, which is a narrower set than the string tags derx
      renders anywhere else: PrintableString, TeletexString, BMPString,
      UniversalString and UTF8String, with IA5String out, an odd-length
      BMPString and a UniversalString whose length is not a multiple of four
      both refused, and no check at all on a UTF8String's content. Both of
      openssl's GeneralName printers write the same constant for it, so this
      kind needed no new renderer, only the shape.
      landed: `otherName` for the five type-ids openssl has a rendering for,
      UPN, XmppAddr, SRVName, NAIRealm and SmtpUTF8Mailbox. The table carries
      a value type as well as a name, because openssl checks the two against
      each other: the first four insist on a UTF8String and SRVName on an
      IA5String, and a type-id from the table carrying anything else makes
      openssl refuse the extension. The names are literals in openssl's
      printers rather than the OID's name in either column, which obj_mac.h
      settles: 1.3.6.1.5.5.7.8.9 prints as SmtpUTF8Mailbox where its long
      name is "Smtp UTF8 Mailbox", and 1.3.6.1.4.1.311.20.2.3 prints as UPN
      where its names are msUPN and "Microsoft User Principal Name".
      landed: the fallback for a type-id openssl does not know, which is where
      this item stopped being about a kind and became about the two printers.
      It is the first GeneralName kind whose RENDERABILITY differs between
      them, not just its spelling, so `gn_render()` now takes the `dnform`
      argument `gn_put()` already had. GENERAL_NAME_print writes
      `othername:<unsupported>` for every OtherName its template accepts and
      does not recognise, so an unknown type-id, a known one carrying the
      wrong value type and a known one carrying a NUL are all renderable
      there and two of the three are a refused extension under
      i2v_GENERAL_NAME. i2v's own fallback names the type-id under openssl's
      LONG name and then prints the value for an IA5String or a UTF8String
      with no NUL in it and `<unsupported>` for anything else, where an empty
      IA5String prints as nothing. A NUL is the one value both printers
      render and disagree about: GENERAL_NAME_print stops at it, through the
      same BIO_printf a DisplayText goes through, so `ab 00 cd` prints as
      `othername:XmppAddr:ab`.
      Naming the type-id puts an otherName on the OID table, so a type-id
      openssl names and derx does not is a wrong answer here rather than a
      decline, the same exposure a registeredID has. No input in the suite
      reaches it and the item below is what closes it.
      Eighteen inputs openssl refuses go through a new assertion,
      `certextdecline`, which is the third outcome the suite had no case for:
      openssl's own decoder refuses the value, `-ext` dumps the octets, and
      derx has to print `?` and read the rest of the certificate. Every rule
      that only decides whether a value is renderable was slack without it,
      measured rather than assumed: dropping the constructed test on an
      OtherName's value wrapper left the suite at 551 passed, 0 failed.
      why: one corpus certificate has a `DirName` in its subjectAltName and
      that makes the whole value decline. The other four may stay out.
- [x] Name constraints, private key usage period.
      landed: `inhibitAnyPolicy` and `policyConstraints`, two of the four
      names this line started with. The
      whole value is one INTEGER, openssl prints the number on a line of its
      own under the extension's name, and `oracle_ext` reads that as a
      one-line value like the other six. A generated fixture is the whole of
      its coverage, since none of the 148 certificates here carries one, so
      its trust-store floor is 0 and its fixture count an exact 1. Watched red
      by deleting the decoder: `certexts` fails for the fixture and the
      per-extension counts fail for the row, which is the pair that catches a
      decoder going missing.
      `policyConstraints` is two optional IMPLICIT SkipCerts and openssl
      prints both on one line with a comma between them, measured with each
      field alone and with both. Three shapes, three fixtures, because a
      missing optional field is where a decoder reads the next element as the
      one it expected: watched red by dropping the tag test on the first
      field, which makes the inhibit-only fixture read
      `Inhibit Policy Mapping:2` as `Require Explicit Policy:2`, and that
      fixture is the only one of the three that sees it.
      landed: `privateKeyUsagePeriod`, which this item had as blocked on
      having no way to build the bytes. Two things in that note were wrong.
      `openssl req -addext privateKeyUsagePeriod=...` does refuse the
      argument, but `-addext 2.5.29.16=DER:30:22:80:0F:...` hands openssl the
      content octets, and `openssl x509 -ext privateKeyUsagePeriod` names the
      extension afterwards, so the oracle is the same one the other eleven
      use and no `handcert` template was needed. And the trust store does
      carry one: `Entrust_Root_Certification_Authority`, which `derx` had
      been printing as `?`. Three fixtures, both fields each alone and
      together, and openssl keeps all three shapes on one line. Both fields
      are IMPLICIT GeneralizedTimes; dropping the tag test on them is caught
      by the notAfter-only fixture and by nothing else.
      landed: `nameConstraints` as well, so this item is done. None of the
      148 certificates here carries one and three fixtures are its whole
      coverage. Two things measured: openssl prints `Permitted:` before
      `Excluded:` whatever order the config asks for, and a subtree's
      iPAddress is eight octets rendered `IP:10.0.0.0/255.0.0.0` where a
      subjectAltName's four are `IP Address:10.0.0.1`, which is a second IP
      renderer rather than a reuse. A subtree's `minimum` has no config
      syntax, so the third fixture is raw DER through `-addext
      2.5.29.30=DER:...`: openssl prints the base and nothing else for it, so
      derx reads the field and prints nothing, and deleting that read makes
      the fixture a refusal. A subtree whose base is a directoryName declined
      when this landed, and not for the reason written here: the full
      authority key identifier wanted the slash-separated renderer, a name
      constraint wants the spaced one, and openssl prints the two extensions
      through different functions. It is decoded now.
      why: a BLOCKED entry is a claim with a shelf life. This one was written
      from the behaviour of one openssl argument and generalised to "there is
      nothing to generate one with", and it also asserted something about the
      trust store that a single loop would have checked.

### Milestone 3: beyond the certificate

- [ ] `derx crl FILE`, against `openssl crl -noout -text`.
      landed: the oracle, which this item had written down as the blocker.
      "There is no CRL on this machine" is true and "openssl ca needs setting
      up" was an inference about how much setting up: it is four files and a
      twelve-line config section, signed with a key the suite already
      generates, and nothing interactive. `t/run.sh` now issues a
      certificate, revokes it with `-crl_reason keyCompromise` and generates
      the CRL, and `gnutls certtool --generate-crl` makes a second one from
      the same key, which is a different encoder's habits rather than the
      same structure twice: certtool puts an authorityKeyIdentifier in and
      openssl's `ca` does not.
      Both go through `derx parse` against `asn1parse` as ordinary `agree`
      inputs, which found two OID rows derx did not have: openssl names
      2.5.29.20 and 2.5.29.21 and derx printed them in dotted form, so no
      CRL could ever have passed this diff. 80 rows in the table now.
      remains: `derx crl FILE` itself. The oracle for it is
      `openssl crl -noout -text`, whose layout is a third one to measure
      after `-text` and `-ext`: a revokedCertificates list with a serial, a
      revocation date and crlEntryExtensions per entry, and the CRL's own
      extensions above them.
      why: a CRL is the same AlgorithmIdentifier, Name, Time and extension
      machinery already written, re-assembled, so it is mostly free, and it
      doubles the structural coverage of those pieces against a different
      openssl subcommand. The oracle has to come first.
- [ ] RSASSA-PSS signature algorithm parameters.
      landed: the fixture, and the two things it found. `openssl req -x509
      -sigopt rsa_padding_mode:pss` generates one, so the certificate is now
      in the suite: 66 elements against asn1parse, nine fields, three
      extensions. The OID table had `rsassaPss` and not `mgf1`, so no PSS
      certificate could have passed the corpus diff -- openssl names
      1.2.840.113549.1.1.8 and derx printed digits. And `-text` pads an
      algorithm name with blanks when its parameters follow on their own
      lines, eight after `rsassaPss` in the Data block and none after the same
      name at the bottom of the same output, so `oracle_fields` strips
      trailing blanks from the two algorithm lines. That is a weakening of the
      oracle and is written down in the README beside the gap.
      remains: the parameters themselves. `derx cert` prints
      `sigalg=rsassaPss` and nothing about the hash, the MGF, the salt length
      or the trailer field. openssl puts each on its own line, so this needs
      the same multi-line `ext=` form milestone 2 wants, or a second line
      under `sigalg=`, which is a change to the output contract.
      why: the README named this as both unimplemented and untested. It is the
      one signature algorithm whose parameters carry information, and openssl's
      `-text` spells out the hash, the MGF and the salt length, so the oracle
      is there the moment a fixture exists.
- [ ] A `--der` output mode that re-encodes what was parsed, with `openssl
      asn1parse` on the result as the oracle and byte-identity with the input
      as the invariant.
      why: this is the smallest step that makes `derx` an encoder as well, and
      it has a real external check, not a round trip through our own
      reader. Listed here and not above because it changes what the project is.
- [ ] Grow the OID table from openssl's `objects.txt` at build time.
      measured: the premise that this needs "a file that is not in this
      repository" is true of `objects.txt`, which ships in openssl's source
      and not in its package, and it understates what is on the machine.
      `/usr/include/openssl/obj_mac.h` is here, from `libssl-dev`, with 1,380
      `OBJ_` definitions, 1,353 short names and 873 long names: openssl knows
      about thirteen hundred OID names and `derx` has 80 of them. Its `OBJ_`
      macros give each arc relative to its parent, so producing a dotted form
      means expanding a chain of them, which is most of the work this item
      is. The gap is already measured from the other side as well: 3 to 5 of
      the fuzzer's 600 mutants per run differ from `asn1parse` only in an OID
      name `derx` prints in dotted form.
      measured: the long-name column of the table now has a third caller, an
      otherName's type-id, after a registeredID and the extension names. 873
      long names against the 80 rows here means a subjectAltName carrying an
      otherName whose type-id openssl names is a wrong answer rather than a
      decline. No input in the suite reaches it, because nothing in
      /etc/ssl/certs carries an otherName and the fuzzer cannot build one, so
      this is exposure rather than a failure. It is the same shape as the
      registeredID one and it is what makes this item worth more than the
      fuzzer's three to five mutants a run.
      landed: the long-name column, all 1,336 rows of it. `t/oidgen.py`
      expands `obj_mac.h` into `oidnames.h`, which is committed rather than
      built, so a clone needs no openssl headers to compile; the suite
      regenerates it and requires the two to match, which is where an openssl
      that has learned a new OID shows up. Every row goes through the same
      per-row diff the 80 did, 1,336 of them, and all agree. The fuzzer's
      oidgap count is 0 where it was 3 to 5 per 600.
      The premise about `objects.txt` not being in the package is true and
      was the wrong file to want. `apt-cache policy libssl-dev` reports
      3.5.9-1~deb13u1 installed, and that package ships `obj_mac.h`.
      Which of openssl's names each printer uses had to be measured per
      printer rather than taken from the header. `i2a_ASN1_OBJECT` prints the
      long name falling back to the short one; RFC2253 prints the short name;
      and the five otherName type-ids openssl has a switch for print literals
      that are in neither column, `SmtpUTF8Mailbox` against a long name of
      `Smtp UTF8 Mailbox` and `UPN` against `msUPN`.
      remains: the short-name column. 24 attribute types are hand-typed
      in `derx.c` and checked against `-nameopt RFC2253` output by a generated
      certificate carrying all of them, and against `t/oidgen.py --short` by
      the same rule read off the header. The other 1,312 OIDs openssl has a
      short name for have no row here, so an attribute type openssl names and
      `derx` prints in dotted form inside a DN is the same wrong answer this
      item just closed on the other column. Generating it is the mirror rule,
      `SN` falling back to `LN`; what it needs is the oracle, a certificate
      whose distinguished name carries every one of them, and openssl's own
      -subj parser is what would have to build it.
      landed: that column, as the third field of `oidnames.h`, with the
      oracle it needed. `openssl req -x509 -subj` does accept a dotted OID as
      an attribute type, so six certificates carry 1,329 of the 1,336 between
      them and `-nameopt RFC2253` names them all back. Six rather than one
      because `derx` refuses a name of more than 256 attributes where openssl
      does not, which is a refusal and not a wrong answer; seven are dropped
      because openssl refuses a value of `v` for them, countryName wanting
      two characters and four Russian registry numbers a fixed count of
      digits, and the number dropped is printed.
      The wrong answer was double. RFC2253 carries
      XN_FLAG_DUMP_UNKNOWN_FIELDS, so openssl writes `2.5.4.16=#0C0161` for
      an attribute type whose NID is undefined and `postalAddress=a` for one
      it has, and `derx` keyed that on its own 24 rows: the wrong name and
      the wrong value form on every other attribute type openssl knows. The
      generated table is openssl's whole NID set, so the two conditions are
      the same condition now.
      why: 80 hand-typed entries is the most fragile thing in the repository,
      and the failure mode is the suite breaking when a new certificate
      appears. Generating the table from openssl's own data would make the
      names the oracle's, not mine, but it also introduces a build
      step and a file that is not in this repository, so it comes last.
      That figure is checked against `derx.c` by the suite now rather than
      kept by hand: it said 69 while the table held 80.
- [ ] The corruption sweep's exact split is not key-independent, and its
      comment says it is.
      measured: `sweep` is told to require exactly 124 refusals and 892
      parses over the 1,016 single-byte corruptions of `rsa1024-sha1.der`,
      and the comment beside it says "the split follows the structure and
      not the random key", measured over six certificates. One run during
      this session reported 125 of 1016 refused, and `cert sweep` reported
      725 compared where it wants 726, in the same run. So the claim is
      wrong at least once in some tens of runs.
      measured: twelve freshly generated certificates at the same 508 bytes,
      corrupted the same way outside the suite, all gave 124 derx refusals.
      What does vary across those twelve is how many of the 1,016 are
      duplicates of the original byte, 9 to 12 of them, which `corruptions()`
      in `t/fuzz.py` skips by construction and `mkcorrupt` does not, so that
      is not the source either.
      Not the new fixture: two full runs with `ext-san-othname` in the tree
      gave 124 and passed.
      why: a flake is a defect, and this one makes an unrelated commit red
      at random, which is how a gate gets a `--no-verify` habit. The two
      answers are a deterministic input, which keeps the exactness, or a
      floor with the measured value printed beside it, which is what the
      rest of this file does where a number moves with the machine. The
      first is better and needs a certificate whose key does not change: an
      Ed25519 key is 32 fixed bytes and its signature is deterministic, so
      `-set_serial` and a hand-built key would give a byte-identical
      certificate, but it is a different structure from an RSA one and the
      minimal-INTEGER rule on a modulus is part of what this sweep reaches.
