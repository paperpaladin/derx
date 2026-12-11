CC      = gcc
# -ffile-prefix-map is not optional: with -g, gcc writes its working directory
# into DWARF .debug_line_str, so the same source in two different directories
# produces two different binaries and the build stops being reproducible. It is
# on the non-debug CFLAGS too, so the flag cannot be lost by editing one line.
CFLAGS  = -std=c11 -O2 -Wall -Wextra -Wpedantic -ffile-prefix-map=$(CURDIR)=.

derx: derx.c
	$(CC) $(CFLAGS) -o $@ $<

test: derx overread
	t/run.sh ./derx

# The gate for the only heap buffer in the program. `slurp()` reallocs down to
# the file's exact size, and no assertion in t/run.sh can see whether it still
# does: while it over-allocated 64 KiB, a read one byte past a 1 KiB
# certificate was inside a live allocation and ASan said nothing, so
# `make test-asan` printed a clean run over an area smaller than it looked.
# This is a dependency of `test` and not a target somebody has to remember,
# because a gate nothing runs is a gate that does not exist.
#
# -DDERX_OVERREAD compiles a deliberate read of b[n] and this target FAILS
# unless ASan reports it. 86 is the witness: derx exits 0, 1 or 2 and nothing
# else, so the status cannot be confused with a clean refusal, a usage error
# or a segfault. The fixture is the two bytes 05 00, a DER NULL, which makes
# the exact allocation two bytes long and b[2] one past the end of it.
#
# The fourth probe is the digits of a timestamp. print_time() held the twelve
# of a UTCTime in `int d[14]`, sized to the longer of the two forms it reads,
# so a read at d[ndigit] was two slots short of the end of the array:
# measured, no diagnostic from ASan or UBSan and exit 0. Sized to the digits
# the timestamp has, the same read is a dynamic-stack-buffer-overflow. It
# reuses the certificate the attribute-array probe generates, since a
# certificate is where a timestamp arrives.
#
# The third probe is the dotted text of an OBJECT IDENTIFIER. Every caller
# held it in `char txt[OIDTEXTMAX]`, 512 bytes for the seven characters of
# 2.5.4.3, which is the same blindness as the two below and in eight places
# rather than one: a read one past the text was inside the array, and both
# ASan and UBSan reported nothing while the process exited 0. The buffers are
# sized to a counting pass over the OID now, the way the attribute array
# already was, so the same read is a dynamic-stack-buffer-overflow. The fix
# that reached print_name() had not travelled one function.
#
# The second probe is the same idea for the attribute array of a
# distinguished name. "The only other place in derx.c where a buffer could be
# larger than its data" is what this comment used to say, and a grep of the
# file found three more. print_name() held the flattened
# attributes of a distinguished name in `Atv a[256]` and the certificates
# here use at most five, so a read at a[na] stayed inside the array:
# measured with this exact probe, ASan and UBSan both reported nothing and
# the process exited 0. The array is sized to the counting pass now, and the
# same read is a dynamic-stack-buffer-overflow. That is a different ASan
# class from the first probe, so the two are checked for different strings
# rather than for "an error happened".
#
# Everything goes in a fresh mkdtemp. t/tmp is a fixed path that t/run.sh
# deletes on startup, so putting the probe binary there would mean two
# concurrent runs destroying each other.
# ASan alone, deliberately. With -fsanitize=undefined as well, UBSan reaches
# both plants first and halts on its own message, so the gate would be
# asserting a string from the wrong instrument: `load of address ... with
# insufficient space` for the first and `index 1 out of bounds for type
# Atv [*]` for the second. That second one is worth knowing, since sizing the
# array to the count is also what gives UBSan a bound to check, so the fix
# is visible to two instruments where the fixed array was visible to neither.
# What this target is for is the memory the sanitizer can see, so it asks
# ASan and names the class it expects.
SANBUILD = $(CC) -std=c11 -g -O1 -fsanitize=address \
	-fno-omit-frame-pointer -ffile-prefix-map=$(CURDIR)=. \
	-Wall -Wextra -Wpedantic
PROBEOPT = ASAN_OPTIONS=exitcode=86

overread: derx.c
	@W=$$(mktemp -d) || exit 1; bad=0; \
	$(SANBUILD) -DDERX_OVERREAD -o "$$W/p1" derx.c || \
		{ rm -rf "$$W"; exit 1; }; \
	printf '\005\000' > "$$W/null.der"; \
	$(PROBEOPT) "$$W/p1" parse "$$W/null.der" > /dev/null 2> "$$W/log1"; \
	s=$$?; \
	if [ $$s -eq 86 ] && grep -q heap-buffer-overflow "$$W/log1"; then \
		echo "ok    overread: ASan sees the planted read one byte past the file"; \
	else \
		echo "FAIL  overread: exit $$s, no heap-buffer-overflow reported."; \
		echo "      slurp() is over-allocating again, and every ASan run"; \
		echo "      in this suite is blind past the end of the input."; \
		sed 's/^/      | /' "$$W/log1"; bad=1; \
	fi; \
	$(SANBUILD) -DDERX_OVERREAD_OID -o "$$W/p3" derx.c || \
		{ rm -rf "$$W"; exit 1; }; \
	printf '\006\003\125\004\003' > "$$W/oid.der"; \
	$(PROBEOPT) "$$W/p3" parse "$$W/oid.der" > /dev/null 2> "$$W/log3"; \
	s=$$?; \
	if [ $$s -eq 86 ] && grep -q dynamic-stack-buffer-overflow "$$W/log3"; then \
		echo "ok    overread: ASan sees the planted read past the OID text"; \
	else \
		echo "FAIL  overread: exit $$s, no dynamic-stack-buffer-overflow."; \
		echo "      the dotted OID text is in a buffer larger than"; \
		echo "      itself again, and every ASan run in this suite is"; \
		echo "      blind past the end of it."; \
		sed 's/^/      | /' "$$W/log3"; bad=1; \
	fi; \
	$(SANBUILD) -DDERX_OVERREAD_ATV -o "$$W/p2" derx.c || \
		{ rm -rf "$$W"; exit 1; }; \
	if openssl req -x509 -nodes -newkey rsa:2048 -keyout "$$W/k" \
	     -subj '/CN=x' -outform DER -out "$$W/c.der" > /dev/null 2>&1; then \
		$(PROBEOPT) "$$W/p2" cert "$$W/c.der" > /dev/null 2> "$$W/log2"; \
		s=$$?; \
		if [ $$s -eq 86 ] && \
		   grep -q dynamic-stack-buffer-overflow "$$W/log2"; then \
			echo "ok    overread: ASan sees the planted read past the attribute array"; \
		else \
			echo "FAIL  overread: exit $$s, no dynamic-stack-buffer-overflow."; \
			echo "      print_name()'s array is larger than the name again,"; \
			echo "      and a read past the decoded attributes is invisible."; \
			sed 's/^/      | /' "$$W/log2"; bad=1; \
		fi; \
	else \
		echo "FAIL  overread: openssl would not generate a certificate,"; \
		echo "      so the attribute-array probe had no input to read."; \
		bad=1; \
	fi; \
	$(SANBUILD) -DDERX_OVERREAD_TIME -o "$$W/p4" derx.c || \
		{ rm -rf "$$W"; exit 1; }; \
	if [ -f "$$W/c.der" ]; then \
		$(PROBEOPT) "$$W/p4" cert "$$W/c.der" > /dev/null 2> "$$W/log4"; \
		s=$$?; \
		if [ $$s -eq 86 ] && \
		   grep -q dynamic-stack-buffer-overflow "$$W/log4"; then \
			echo "ok    overread: ASan sees the planted read past the timestamp digits"; \
		else \
			echo "FAIL  overread: exit $$s, no dynamic-stack-buffer-overflow."; \
			echo "      print_time() is holding the digits in an array"; \
			echo "      larger than the timestamp again."; \
			sed 's/^/      | /' "$$W/log4"; bad=1; \
		fi; \
	else \
		echo "FAIL  overread: no certificate for the timestamp probe"; \
		bad=1; \
	fi; \
	rm -rf "$$W"; exit $$bad

# A DER reader parses hostile bytes by definition, so the same suite has to
# pass with the sanitizers on. Separate binary so `make test` stays fast.
#
# exitcode=86 is load-bearing, not decoration. By default a sanitizer abort
# exits 1, and t/run.sh asserts exit 1 for "cleanly rejected this input" - so
# without this, test-asan silently could not fail: a heap overflow would score
# as a correct diagnostic.
#
# halt_on_error is the same shape for UBSan and it has now been measured here
# rather than inherited from inflate. A signed left shift past the width of
# int, planted with its result discarded so nothing the suite compares
# changes:
#
#   where it was planted            UBSAN_OPTIONS            the suite said
#   cmd_parse, run by every input   exitcode=86 alone        422 passed, 5 failed
#   cmd_parse                       halt_on_error=1 as well  168 passed, 324 failed
#   cp_walk, only a policies value  exitcode=86 alone        427 passed, 0 failed
#
# The last line is the one that matters. UBSan printed "left shift of 2 by 31
# places cannot be represented in type 'int'" on stderr and the whole suite
# passed, because the only assertions that can hear a diagnostic from a run
# that exits 0 are the two stdin comparisons and the fuzzer, and a
# certificatePolicies value does not reach them. exitcode=86 on its own is
# decoration for UBSan: the code is used only if UBSan halts, and it does not.
# Measured directly too: the same binary on the same input exits 0 with
# exitcode=86 alone and 86 with halt_on_error=1.
SANOPT = ASAN_OPTIONS=exitcode=86 \
	 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:exitcode=86

test-asan: derx.c
	$(CC) -std=c11 -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer \
		-ffile-prefix-map=$(CURDIR)=. -Wall -Wextra -Wpedantic \
		-o derx-asan derx.c
	$(SANOPT) t/run.sh ./derx-asan

clean:
	rm -f derx derx-asan
	rm -rf t/tmp t/fuzz-fail t/fuzz.*/

.PHONY: test test-asan overread clean
