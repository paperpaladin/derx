/*
 * derx - ASN.1 DER reader and X.509 certificate printer.
 *
 *   derx parse FILE    the DER structure: offset, depth, header length,
 *                      length, constructed/primitive, tag, value
 *   derx cert  FILE     X.509 certificate fields
 *
 * FILE of "-" reads stdin. Input is DER; there is no base64 decoder here.
 *
 * The authority on correctness is /usr/bin/openssl, not this code. `derx
 * parse` is written to be byte-identical to `openssl asn1parse -i -inform DER`
 * on every input that is valid DER, so the test is a diff rather than a
 * collection of expectations I wrote down myself. Where derx is deliberately
 * stricter than openssl -- openssl reads BER, we read DER -- t/run.sh asserts
 * that divergence explicitly instead of hiding it. See t/run.sh and README.md.
 *
 * Copyright (C) 2026  PLACEHOLDER.  Licensed under the GPLv3 (see LICENSE).
 */
#define _POSIX_C_SOURCE 200809L
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * One rejection path, on purpose. "derx rejected this input" and "derx
 * crashed" have to stay distinguishable from outside, because the whole
 * robustness claim is that the first happens and the second does not; a
 * second way out of the program is a second thing for the harness to be
 * confused by. Everything that is not valid DER ends here, status 1.
 */
static void die(const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	fputs("derx: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
	exit(1);
}

/* ------------------------------------------------------------------ input */

/* shortcut: the whole file is read into one buffer, so a DER object larger
 * than RAM cannot be parsed at all. Certificates are kilobytes and the
 * offsets printed by asn1parse are absolute, so streaming would buy nothing
 * here; the upgrade path is a windowed reader keyed on the fact that a
 * definite length tells you up front how far the element reaches. */
static uint8_t *slurp(const char *path, size_t *outn) {
	FILE *f = strcmp(path, "-") == 0 ? stdin : fopen(path, "rb");
	if (!f) die("cannot open %s", path);
	size_t cap = 1u << 16, n = 0;
	uint8_t *p = malloc(cap);
	if (!p) die("out of memory");
	for (;;) {
		if (n == cap) {
			cap *= 2;
			uint8_t *q = realloc(p, cap);
			if (!q) die("out of memory");
			p = q;
		}
		size_t got = fread(p + n, 1, cap - n, f);
		n += got;
		if (got == 0) break;
	}
	if (ferror(f)) die("read error on %s", path);
	if (f != stdin) fclose(f);
	/* Shrink to exactly the file's size. Without this the buffer is at
	 * least 64 KiB for a 1 KiB certificate, so a parser bug that reads
	 * past the last content byte reads allocated memory and no sanitizer
	 * can see it: `make test-asan` was blind to the whole class. The
	 * differential fuzzer found that by catching a planted missing bounds
	 * check as "derx accepted what openssl refused" while ASan stayed
	 * silent on all 600 mutants. */
	uint8_t *q = realloc(p, n ? n : 1);
	if (q) p = q;
	*outn = n;
	return p;
}

/* ------------------------------------------------------------ tag decoding */

#define CLS_UNIV 0
#define CLS_APPL 1
#define CLS_CONT 2
#define CLS_PRIV 3

typedef struct {
	size_t off;  /* offset of the identifier octet */
	size_t hl;   /* identifier + length octets */
	size_t len;  /* content length */
	unsigned cls;
	unsigned tag;
	int cons;    /* constructed */
} Hdr;

/*
 * Decode one identifier-and-length at `off`. `end` is the end of the
 * *enclosing* element, not of the file: passing the parent's end is what
 * makes a child that overruns its parent an error rather than a read into a
 * sibling, and it is the only bounds argument in the program, so there is one
 * place to get it right.
 *
 * Every DER restriction that a BER reader may ignore is enforced here rather
 * than at the call sites. A reader that is strict in some places and lax in
 * others is strict nowhere: the lax path is the one an attacker picks.
 */
static void hdr(const uint8_t *b, size_t end, size_t off, Hdr *h) {
	size_t i = off;
	if (i >= end) die("truncated at %zu: no identifier octet", off);
	unsigned id = b[i++];
	h->off = off;
	h->cls = id >> 6;
	h->cons = (id & 0x20) != 0;
	h->tag = id & 0x1f;

	if (h->tag == 0x1f) {
		/* X.690 8.1.2.4: tag numbers above 30 travel as base-128
		 * continuation bytes, high bit set on all but the last. The
		 * two degenerate forms are already illegal in BER: a leading
		 * 0x80 pads the number with a zero septet, and a number below
		 * 31 had a one-byte form available. */
		if (i < end && b[i] == 0x80)
			die("non-minimal tag number at %zu: leading zero septet", off);
		uint64_t t = 0;
		for (;;) {
			if (i >= end) die("truncated tag number at %zu", off);
			if (t > (UINT64_MAX >> 7))
				die("tag number at %zu needs more than 64 bits", off);
			t = (t << 7) | (b[i] & 0x7fu);
			if (!(b[i++] & 0x80)) break;
		}
		if (t < 0x1f)
			die("non-minimal tag number at %zu: the one-byte form "
			    "holds this tag", off);
		/* The printed form is "<ASN1 %u>" / "cont [ %u ]", so the tag
		 * has to fit the width we print it at; a 2^32 tag number is
		 * not a thing any real encoder emits.
		 *
		 * This used to print the same message as the 64-bit check
		 * above, and the refusal census reads distinct format strings
		 * out of this file, so one format covered two call sites and
		 * the only input aiming at either reached the other. Deleting
		 * this line left the suite at 427 passed, 0 failed while
		 * `1f 90 80 80 80 05 00`, a tag number of 2^32 + 5, truncated
		 * into `unsigned` and printed as `prim: NULL`: a wrong answer
		 * rather than a refusal, on bytes openssl rejects with
		 * "header too long". Two messages, two entries in the census,
		 * and an input aimed at each. */
		if (t > 0xffffffffu)
			die("tag number at %zu needs more than 32 bits", off);
		h->tag = (unsigned)t;
	}

	if (i >= end) die("truncated at %zu: no length octet", off);
	unsigned l0 = b[i++];
	size_t len;
	if (l0 < 0x80) {
		len = l0;
	} else if (l0 == 0x80) {
		/* X.690 10.1: DER is definite-length only. BER's indefinite
		 * form, terminated by an end-of-contents pair, means a reader
		 * cannot know where an element ends without parsing all of it
		 * -- which is exactly the property a length field exists to
		 * provide. openssl accepts it and prints "l=inf". We do not. */
		die("indefinite length at %zu: DER requires a definite length", off);
	} else if (l0 == 0xff) {
		die("reserved length octet 0xff at %zu", off);
	} else {
		unsigned k = l0 & 0x7fu;
		if (end - i < k) die("truncated length at %zu", off);
		if (b[i] == 0) die("non-minimal length at %zu: leading zero octet", off);
		/* The leading-zero check above means a k wider than a size_t
		 * really is a length no address space can hold, not just a
		 * padded small number. */
		if (k > sizeof(size_t)) die("length at %zu does not fit in size_t", off);
		len = 0;
		for (unsigned j = 0; j < k; j++) len = (len << 8) | b[i++];
		/* X.690 10.1 again: lengths under 128 must use the short
		 * form, so there is exactly one encoding of each length. */
		if (len < 0x80) die("non-minimal length at %zu: short form required", off);
	}
	/*
	 * X.690 10.2: where a type's value is primitive, DER requires the
	 * primitive form. BER's alternative is a constructed string, split
	 * into segments -- so "hello" can travel as one OCTET STRING or as
	 * five, and a reader that accepts both has two encodings for one
	 * value, which is the exact property DER exists to remove. The three
	 * universal tags that are SEQUENCE types go the other way and may
	 * only be constructed.
	 *
	 * Tags 11, 13, 14, 15 and 29 are classified neither way on purpose:
	 * openssl has no name for them, so the oracle has no opinion about
	 * them and neither do we.
	 */
	if (h->cls == CLS_UNIV && h->tag <= 30) {
		static const uint32_t prim_only =
			(1u << 1) | (1u << 2) | (1u << 3) | (1u << 4) |
			(1u << 5) | (1u << 6) | (1u << 7) | (1u << 9) |
			(1u << 10) | (1u << 12) | (1u << 18) | (1u << 19) |
			(1u << 20) | (1u << 21) | (1u << 22) | (1u << 23) |
			(1u << 24) | (1u << 25) | (1u << 26) | (1u << 27) |
			(1u << 28) | (1u << 30);
		static const uint32_t cons_only =
			(1u << 8) | (1u << 16) | (1u << 17);
		uint32_t bit = 1u << h->tag;
		if (h->cons && (prim_only & bit))
			die("constructed universal tag %u at %zu: DER requires "
			    "the primitive form", h->tag, off);
		if (!h->cons && (cons_only & bit))
			die("primitive universal tag %u at %zu: DER requires "
			    "the constructed form", h->tag, off);
	}

	h->hl = i - off;
	h->len = len;
	if (end - i < len)
		die("element at %zu claims %zu content bytes, %zu available",
		    off, len, end - i);
}

/* --------------------------------------------------------------- tag names */

/*
 * The names openssl's ASN1_tag2str prints, which are not all the names X.680
 * uses -- tag 26 is VisibleString in the standard and "VISIBLESTRING" here,
 * tag 20 is TeletexString and "T61STRING" here. These are the oracle's
 * spelling because the test is a diff against the oracle; t/run.sh feeds a
 * one-element file for every tag from 0 to 30 and asserts all 31 agree.
 */
static const char *univ_name[31] = {
	"EOC", "BOOLEAN", "INTEGER", "BIT STRING", "OCTET STRING", "NULL",
	"OBJECT", "OBJECT DESCRIPTOR", "EXTERNAL", "REAL", "ENUMERATED",
	"<ASN1 11>", "UTF8STRING", "<ASN1 13>", "<ASN1 14>", "<ASN1 15>",
	"SEQUENCE", "SET", "NUMERICSTRING", "PRINTABLESTRING", "T61STRING",
	"VIDEOTEXSTRING", "IA5STRING", "UTCTIME", "GENERALIZEDTIME",
	"GRAPHICSTRING", "VISIBLESTRING", "GENERALSTRING", "UNIVERSALSTRING",
	"<ASN1 29>", "BMPSTRING"
};

/* Returns a pointer into `scratch` for the forms that have to be formatted. */
static const char *tagname(const Hdr *h, char *scratch, size_t ns) {
	switch (h->cls) {
	case CLS_UNIV:
		if (h->tag <= 30) return univ_name[h->tag];
		snprintf(scratch, ns, "<ASN1 %u>", h->tag);
		return scratch;
	case CLS_APPL: snprintf(scratch, ns, "appl [ %u ]", h->tag); return scratch;
	case CLS_CONT: snprintf(scratch, ns, "cont [ %u ]", h->tag); return scratch;
	default:       snprintf(scratch, ns, "priv [ %u ]", h->tag); return scratch;
	}
}

/*
 * asn1parse's column layout, reproduced exactly, including the trailing
 * blanks on a line with no value. Deriving it from the output rather than
 * from openssl's source: offset %5, depth %-2 followed by a literal space,
 * length %4, then the depth as indentation (depth + 1 spaces), then the tag
 * name left-padded to 18. Anything off by one space here makes every later
 * comparison a diff of whitespace, so this is the one function the whole
 * oracle rests on.
 */
static void print_hdr(const Hdr *h, int depth) {
	char scratch[32];
	printf("%5zu:d=%-2d hl=%zu l=%4zu %s:%*s%-18s",
	       h->off, depth, h->hl, h->len, h->cons ? "cons" : "prim",
	       depth + 1, "", tagname(h, scratch, sizeof scratch));
}

/* -------------------------------------------------------------------- OIDs */

/*
 * The names openssl prints for the OIDs this project meets. Three columns:
 * the dotted form, the long name asn1parse prints for an OBJECT, and the
 * name X509_NAME_print_ex prints for a relative distinguished name under
 * -nameopt RFC2253, which is openssl's short name where it has one and the
 * long name where it does not.
 *
 * This table is data I typed, which makes it the weakest thing in the
 * program. Every row is verified by diff, and that sentence was false for 14
 * of them for as long as the verification waited for an input to carry the
 * OID: rsassaPss, ecdsa-with-SHA1, ED448, seven of the extension names and
 * four of the extended key usage purposes appear in nothing under
 * /etc/ssl/certs, nothing openssl's generator emits and no fixture. t/run.sh
 * encodes every row's own dotted value with `openssl asn1parse -genstr` and
 * diffs derx's line against asn1parse's, so a misspelled name fails on its
 * own row, and so does a wrong dotted value, since the name openssl prints
 * belongs to the OID that was encoded rather than the one that was meant.
 * The RDN column is verified against `openssl x509 -nameopt RFC2253
 * -subject`, by a generated certificate carrying all 24 attribute types,
 * which is also where those rows came from: asking openssl, not memory.
 *
 * An OID absent from the table prints in dotted form, which is also what
 * openssl does for an OID it does not know -- so the two agree there as well,
 * and 1.3.6.1.4.1.311.21.1 in the corpus is a live example of that path.
 * The failure that cannot happen silently is an OID openssl names and we do
 * not: that is a diff, every time, on every certificate containing it.
 */
static const struct { const char *dotted, *ln, *rdn; } oidtab[] = {
	/* X.520 attribute types, in the order openssl printed them back */
	{ "2.5.4.3",  "commonName",             "CN" },
	{ "2.5.4.10", "organizationName",       "O" },
	{ "2.5.4.11", "organizationalUnitName", "OU" },
	{ "2.5.4.6",  "countryName",            "C" },
	{ "2.5.4.7",  "localityName",           "L" },
	{ "2.5.4.8",  "stateOrProvinceName",    "ST" },
	{ "2.5.4.9",  "streetAddress",          "street" },
	{ "2.5.4.17", "postalCode",             "postalCode" },
	{ "2.5.4.12", "title",                  "title" },
	{ "2.5.4.4",  "surname",                "SN" },
	{ "2.5.4.42", "givenName",              "GN" },
	{ "2.5.4.43", "initials",               "initials" },
	{ "2.5.4.15", "businessCategory",       "businessCategory" },
	{ "2.5.4.5",  "serialNumber",           "serialNumber" },
	{ "2.5.4.46", "dnQualifier",            "dnQualifier" },
	{ "2.5.4.65", "pseudonym",              "pseudonym" },
	{ "2.5.4.97", "organizationIdentifier", "organizationIdentifier" },
	{ "2.5.4.13", "description",            "description" },
	{ "2.5.4.41", "name",                   "name" },
	{ "2.5.4.44", "generationQualifier",    "generationQualifier" },
	{ "2.5.4.45", "x500UniqueIdentifier",   "x500UniqueIdentifier" },
	{ "1.2.840.113549.1.9.1",        "emailAddress",    "emailAddress" },
	{ "0.9.2342.19200300.100.1.25",  "domainComponent", "DC" },
	{ "0.9.2342.19200300.100.1.1",   "userId",          "UID" },

	/* algorithms */
	{ "1.2.840.113549.1.1.1",  "rsaEncryption",           NULL },
	{ "1.2.840.113549.1.1.5",  "sha1WithRSAEncryption",   NULL },
	{ "1.2.840.113549.1.1.8",  "mgf1",                    NULL },
	{ "1.2.840.113549.1.1.10", "rsassaPss",               NULL },
	{ "1.2.840.113549.1.1.11", "sha256WithRSAEncryption", NULL },
	{ "1.2.840.113549.1.1.12", "sha384WithRSAEncryption", NULL },
	{ "1.2.840.113549.1.1.13", "sha512WithRSAEncryption", NULL },
	{ "1.2.840.10045.2.1",     "id-ecPublicKey",          NULL },
	{ "1.2.840.10045.4.1",     "ecdsa-with-SHA1",         NULL },
	{ "1.2.840.10045.4.3.2",   "ecdsa-with-SHA256",       NULL },
	{ "1.2.840.10045.4.3.3",   "ecdsa-with-SHA384",       NULL },
	{ "1.2.840.10045.4.3.4",   "ecdsa-with-SHA512",       NULL },
	{ "1.2.840.10045.3.1.7",   "prime256v1",              NULL },
	{ "1.3.132.0.34",          "secp384r1",               NULL },
	{ "1.3.132.0.35",          "secp521r1",               NULL },
	{ "1.3.101.112",           "ED25519",                 NULL },
	{ "1.3.101.113",           "ED448",                   NULL },
	{ "2.16.840.1.101.3.4.2.1", "sha256",                 NULL },
	{ "2.16.840.1.101.3.4.2.2", "sha384",                 NULL },
	{ "2.16.840.1.101.3.4.2.3", "sha512",                 NULL },

	/* certificate extensions */
	{ "2.5.29.9",  "X509v3 Subject Directory Attributes", NULL },
	{ "2.5.29.14", "X509v3 Subject Key Identifier",       NULL },
	{ "2.5.29.15", "X509v3 Key Usage",                    NULL },
	{ "2.5.29.16", "X509v3 Private Key Usage Period",     NULL },
	{ "2.5.29.17", "X509v3 Subject Alternative Name",     NULL },
	{ "2.5.29.18", "X509v3 Issuer Alternative Name",      NULL },
	{ "2.5.29.19", "X509v3 Basic Constraints",            NULL },
	{ "2.5.29.20", "X509v3 CRL Number",                  NULL },
	{ "2.5.29.21", "X509v3 CRL Reason Code",             NULL },
	{ "2.5.29.30", "X509v3 Name Constraints",             NULL },
	{ "2.5.29.31", "X509v3 CRL Distribution Points",      NULL },
	{ "2.5.29.32", "X509v3 Certificate Policies",         NULL },
	{ "2.5.29.33", "X509v3 Policy Mappings",              NULL },
	{ "2.5.29.35", "X509v3 Authority Key Identifier",     NULL },
	{ "2.5.29.36", "X509v3 Policy Constraints",           NULL },
	{ "2.5.29.37", "X509v3 Extended Key Usage",           NULL },
	{ "2.5.29.46", "X509v3 Freshest CRL",                 NULL },
	{ "2.5.29.54", "X509v3 Inhibit Any Policy",           NULL },
	{ "2.5.29.32.0", "X509v3 Any Policy",                 NULL },
	{ "1.3.6.1.5.5.7.2.1", "Policy Qualifier CPS",        NULL },
	{ "1.3.6.1.5.5.7.2.2", "Policy Qualifier User Notice", NULL },
	{ "1.3.6.1.5.5.7.1.1", "Authority Information Access", NULL },

	/* access methods, used by the authorityInfoAccess decoder */
	{ "1.3.6.1.5.5.7.48.1", "OCSP",             NULL },
	{ "1.3.6.1.5.5.7.48.2", "CA Issuers",       NULL },
	{ "1.3.6.1.5.5.7.48.3", "AD Time Stamping", NULL },
	{ "1.3.6.1.5.5.7.48.4", "ad dvcs",          NULL },
	{ "1.3.6.1.5.5.7.48.5", "CA Repository",    NULL },

	/* extended key usage purposes, used by `derx cert` */
	{ "1.3.6.1.5.5.7.3.1", "TLS Web Server Authentication", NULL },
	{ "1.3.6.1.5.5.7.3.2", "TLS Web Client Authentication", NULL },
	{ "1.3.6.1.5.5.7.3.3", "Code Signing",                  NULL },
	{ "1.3.6.1.5.5.7.3.4", "E-mail Protection",             NULL },
	{ "1.3.6.1.5.5.7.3.8", "Time Stamping",                 NULL },
	{ "1.3.6.1.5.5.7.3.9", "OCSP Signing",                  NULL },
	{ "2.5.29.37.0",       "Any Extended Key Usage",        NULL },

	{ "2.16.840.1.113730.1.1", "Netscape Cert Type",      NULL },
	{ "2.23.42.7.0",       "setCext-hashedRoot",          NULL },
};
#define NOID ((int)(sizeof oidtab / sizeof *oidtab))

/* The rest of openssl's long names, generated from obj_mac.h by t/oidgen.py.
 * 80 hand-typed rows against openssl's 1,336 named OIDs meant that an OID
 * openssl names and derx printed in dotted form was a WRONG ANSWER and not a
 * decline, everywhere i2a_ASN1_OBJECT is the oracle: an extension name, an
 * extended key usage, an access method, a registeredID and the type-id of an
 * otherName. Nothing in /etc/ssl/certs carries an otherName and the fuzzer
 * cannot build one, so that last was exposure rather than a failure, which is
 * the worst state for it to be in. */
#include "oidnames.h"

/* shortcut: two linear scans, 1,416 strcmp at worst, on a table that is
 * sorted. The dotted text is built per element anyway, so this is not what a
 * parse spends its time on; bsearch over oidln is the upgrade path if it ever
 * is. */
static const char *oid_ln(const char *dotted) {
	for (int i = 0; i < NOID; i++)
		if (strcmp(oidtab[i].dotted, dotted) == 0) return oidtab[i].ln;
	for (int i = 0; i < NOIDLN; i++)
		if (strcmp(oidln[i].dotted, dotted) == 0) return oidln[i].ln;
	return NULL;
}

/* openssl's short name where it has one, long name where it does not, NULL
 * for an OID that is not an attribute type we know. */
static const char *oid_rdn(const char *dotted) {
	for (int i = 0; i < NOID; i++)
		if (strcmp(oidtab[i].dotted, dotted) == 0) return oidtab[i].rdn;
	return NULL;
}

/* shortcut: one fixed buffer for the dotted text and 128 decimal digits per
 * arc, so an arc above about 2^425 or an OID beyond 127 arcs is refused by
 * name instead of printed. openssl needs a BIGNUM to print either and no
 * registry contains one; the upgrade path is a growable digit array and a
 * growable output buffer, which is the same loop with realloc in it. */
#define OIDTEXTMAX 512
#define OIDARCDIGITS 128

static void oid_append(char *out, size_t *len, const char *s) {
	size_t n = strlen(s);
	if (*len + n + 1 > OIDTEXTMAX) die("OID longer than %d characters", OIDTEXTMAX);
	if (out != NULL) memcpy(out + *len, s, n + 1);
	*len += n;
}

/*
 * Decode the content of an OBJECT IDENTIFIER into dotted decimal.
 *
 * X.690 8.19: the arcs are base-128 with the high bit set on every byte but
 * the last of each arc, and the first two arcs are packed into one number as
 * 40*X + Y. The unpacking has a wart worth naming: X is capped at 2, so arc
 * values of 80 and above all belong to X=2 and Y runs past 39 -- which is why
 * 2.999 is a legal OID and encodes as the single arc 1079.
 *
 * Arcs are accumulated as decimal digits rather than into a uint64, because
 * With `out` NULL nothing is written and only *outlen is computed, which is
 * what oid_len() below uses: every caller sizes its buffer to the text it is
 * about to hold, because a fixed 512-byte array holding the seven characters
 * of 2.5.4.3 is the shape no sanitizer can see. Measured with a read one
 * past the text: inside `char txt[OIDTEXTMAX]`, ASan and UBSan both reported
 * nothing and the process exited 0. print_name() was given the same
 * treatment for its attribute array and this, one function away, kept the
 * defect.
 *
 * openssl prints arbitrarily wide arcs (it reaches for a BIGNUM) and
 * 1.2.2361183241434822606848 is a legal OID that a 64-bit accumulator turns
 * into a wrong answer rather than an error. Only the first arc goes through a
 * uint64, because unpacking 40*X + Y needs arithmetic and an arc that wide in
 * the first position does not exist.
 */
static void oid_text(const uint8_t *p, size_t n, char *out, size_t *outlen) {
	if (n == 0) die("OBJECT IDENTIFIER of zero length");
	if (p[n - 1] & 0x80) die("OBJECT IDENTIFIER ends mid-arc");
	*outlen = 0;
	if (out != NULL) out[0] = '\0';

	size_t i = 0;
	int first = 1;
	while (i < n) {
		size_t beg = i;
		/* X.690 8.19.2: an arc's leading byte may not be 0x80, which
		 * would pad the value with a zero septet. openssl rejects
		 * this too, printing "BAD OBJECT". */
		if (p[beg] == 0x80) die("non-minimal OID arc at content byte %zu", beg);
		while (p[i] & 0x80) i++;   /* the final byte above guarantees a stop */
		i++;

		if (first) {
			uint64_t v = 0;
			for (size_t j = beg; j < i; j++) {
				if (v > (UINT64_MAX >> 7))
					die("first OID arc wider than 64 bits");
				v = (v << 7) | (p[j] & 0x7fu);
			}
			unsigned long x = v < 80 ? (unsigned long)(v / 40) : 2;
			/* "2." and twenty digits at most, since v is a
			 * uint64. snprintf truncates rather than overruns
			 * and the result is only ever read as a string. */
			char two[24];
			snprintf(two, sizeof two, "%lu.%llu", x,
			         (unsigned long long)(v - 40 * x));
			oid_append(out, outlen, two);
			first = 0;
			continue;
		}
		/* Decimal long multiplication: value = value*128 + septet,
		 * least significant digit first so a carry just extends the
		 * array. */
		unsigned char d[OIDARCDIGITS];
		size_t nd = 1;
		d[0] = 0;
		for (size_t j = beg; j < i; j++) {
			unsigned carry = p[j] & 0x7fu;
			for (size_t k = 0; k < nd; k++) {
				unsigned v = d[k] * 128u + carry;
				d[k] = (unsigned char)(v % 10);
				carry = v / 10;
			}
			while (carry) {
				if (nd == sizeof d)
					die("OID arc wider than %d decimal digits",
					    OIDARCDIGITS);
				d[nd++] = (unsigned char)(carry % 10);
				carry /= 10;
			}
		}
		/* Sized to the digits this arc actually produced. The buffer
		 * this replaces was OIDARCDIGITS + 24 bytes, so a three-digit
		 * arc left 148 of them unused and a read past the text was
		 * inside the array. */
		char arc[nd + 2];
		arc[0] = '.';
		size_t w = 1;
		for (size_t k = nd; k-- > 0;) arc[w++] = (char)('0' + d[k]);
		arc[w] = '\0';
		oid_append(out, outlen, arc);
	}
}

/* ------------------------------------------------------------ values */

/*
 * Which universal tags asn1parse prints a value for, and in what shape. This
 * is not "which tags have printable content" -- BIT STRING and BMPSTRING both
 * have content and openssl prints neither -- it is a list openssl happens to
 * carry, so it is reproduced as a list and checked tag by tag against the
 * oracle rather than derived from a principle that does not exist.
 *
 * Note the ':' is unconditional for the string tags: a zero-length
 * PrintableString prints as ":" and nothing else.
 */
static int is_rawstring(unsigned tag) {
	switch (tag) {
	case 12: case 18: case 19: case 20: case 22: case 23: case 24: case 26:
		return 1;
	default:
		return 0;
	}
}

/* openssl's test, byte for byte: printable means every byte is in the range
 * ' ' to '~' inclusive, or is one of tab, newline or carriage return. 0x7f is
 * not printable because it is greater than '~'. */
static int octets_printable(const uint8_t *p, size_t n) {
	for (size_t i = 0; i < n; i++)
		if ((p[i] < ' ' && p[i] != '\n' && p[i] != '\r' && p[i] != '\t')
		    || p[i] > '~')
			return 0;
	return 1;
}

static void put_hex(const uint8_t *p, size_t n) {
	for (size_t i = 0; i < n; i++) printf("%02X", p[i]);
}

/*
 * INTEGER and ENUMERATED. openssl prints sign-and-magnitude -- "-81" for the
 * two bytes FF 7F -- because it has already decoded into an ASN1_INTEGER,
 * which stores the magnitude and the sign separately. So a negative value has
 * to be negated before it can be printed, and the negation is done without a
 * buffer: for the last nonzero byte take its two's complement, for every byte
 * before it take the ones' complement, and everything after it is zero. That
 * is exactly invert-and-add-one carried out in place.
 *
 * Leading zero *bytes* of the magnitude are dropped, but no further: openssl
 * prints -512 (FE 00) as "-0200", keeping the low zero byte, and FF 00 01 as
 * "-FFFF", dropping the high one.
 */
/* X.690 8.3.2: the first nine bits may not be all zero or all one, or the
 * first octet is redundant. DER has one encoding per value and this is the
 * rule that makes that true for integers; openssl accepts the redundant form,
 * printing "BAD INTEGER" in asn1parse and quietly ignoring the padding
 * everywhere else. Shared by every place an INTEGER's content is read, so the
 * rule holds in `derx cert` exactly as it does in `derx parse` -- a reader
 * that is strict in one subcommand and lax in the other is lax. */
static void int_check(const uint8_t *p, size_t n) {
	if (n == 0) die("INTEGER of zero length");
	if (n > 1 && ((p[0] == 0x00 && p[1] < 0x80) || (p[0] == 0xff && p[1] >= 0x80)))
		die("non-minimal INTEGER: redundant leading byte %02X", p[0]);
}

/*
 * `sep` between the octets and whether to write the sign, because openssl
 * prints the same magnitude two ways and from the same ASN1_INTEGER. In
 * asn1parse it is "-0200" for the two bytes FE 00; in an authority key
 * identifier's serial it is "02:00", colon-separated and unsigned, since
 * i2v_AUTHORITY_KEYID hands ->data to OPENSSL_buf2hexstr and that field
 * holds the magnitude with the sign already taken off it. One body rather
 * than two, because the leading-byte rules are the interesting part and a
 * copy of them would be a second place to keep them right: 00 FE DC prints
 * as FE:DC with the DER padding dropped, 00 alone prints as 00, and a
 * negative serial prints its absolute value with no sign at all. All three
 * measured against openssl, the first two from certificates in the trust
 * store.
 */
static void put_int_mag(const uint8_t *p, size_t n, const char *sep, int sign) {
	int_check(p, n);
	if (!(p[0] & 0x80)) {
		size_t s = (n > 1 && p[0] == 0) ? 1 : 0;
		for (size_t i = s; i < n; i++)
			printf("%s%02X", i > s ? sep : "", p[i]);
		return;
	}
	size_t k = n - 1;                      /* last nonzero byte */
	while (k > 0 && p[k] == 0) k--;
	size_t s = 0;                          /* first nonzero magnitude byte */
	while (s < k && p[s] == 0xff) s++;
	if (sign) putchar('-');
	for (size_t i = s; i < n; i++) {
		unsigned v = i > k ? 0u
		           : i == k ? (0x100u - p[i]) & 0xffu
		           : (unsigned)(uint8_t)~p[i];
		printf("%s%02X", i > s ? sep : "", v);
	}
}

static void print_int(const uint8_t *p, size_t n) {
	put_int_mag(p, n, "", 1);
}

static void print_value(const uint8_t *b, const Hdr *h) {
	const uint8_t *p = b + h->off + h->hl;
	size_t n = h->len;
	if (h->cls != CLS_UNIV) return;  /* openssl prints no value for these */

	switch (h->tag) {
	case 1:
		/* X.690 11.1: DER encodes TRUE as a single 0xff octet, so
		 * there is one encoding of each truth value. openssl prints
		 * "BAD BOOLEAN" for anything else and carries on; a BOOLEAN
		 * that is neither 0x00 nor 0xff is an encoder that is not
		 * emitting DER, and nothing good is downstream of that. */
		if (n != 1) die("BOOLEAN of length %zu, must be 1", n);
		if (p[0] != 0x00 && p[0] != 0xff)
			die("non-DER BOOLEAN %02X, must be 00 or FF", p[0]);
		printf(":%u", p[0]);
		return;
	case 2: case 10:
		putchar(':');
		print_int(p, n);
		return;
	case 6: {
		size_t len;
		oid_text(p, n, NULL, &len);
		char txt[len + 1];
		oid_text(p, n, txt, &len);
#ifdef DERX_OVERREAD_OID
		/* The witness for the third probe in `make overread`. The
		 * dotted text used to live in a fixed 512-byte array, where
		 * this read was inside it and neither sanitizer could see
		 * anything: measured, exit 0 and no diagnostic. */
		fprintf(stderr, "derx: oid probe read %02x\n", txt[len + 1]);
#endif
		const char *ln = oid_ln(txt);
		printf(":%s", ln ? ln : txt);
		return;
	}
	case 4:
		/* An octet string holds bytes, and openssl guesses: if they
		 * all look like text it shows them as text, otherwise as hex
		 * behind a "[HEX DUMP]:" marker. Empty prints nothing at all,
		 * not even the colon -- unlike the string tags. */
		if (n == 0) return;
		if (octets_printable(p, n)) {
			putchar(':');
			fwrite(p, 1, n, stdout);
		} else {
			fputs("[HEX DUMP]:", stdout);
			put_hex(p, n);
		}
		return;
	default:
		if (is_rawstring(h->tag)) {
			putchar(':');
			fwrite(p, 1, n, stdout);
		}
		return;
	}
}

/* ----------------------------------------------------------------- parse */

/*
 * 128 is openssl's ASN1_PARSE_MAXDEPTH, confirmed by experiment rather than
 * assumed: a chain of N nested SEQUENCEs is accepted by asn1parse up to and
 * including a printed depth of 128 and prints "BAD RECURSION DEPTH" with exit
 * 1 at 129. Matching the number exactly keeps the accept/reject boundary the
 * oracle's rather than ours, and a limit has to exist regardless -- walk()
 * recurses, each level of nesting costs two input bytes, and a 1MB file of
 * "\x30\x02" repeated would otherwise be a stack overflow instead of a
 * diagnostic.
 */
#define MAXDEPTH 128

static void walk(const uint8_t *b, size_t beg, size_t end, int depth) {
	size_t i = beg;
	/* A file may hold several top-level elements, and a constructed
	 * element holds a run of them; openssl walks both the same way and
	 * errors if the last one is short, so one loop serves both. */
	while (i < end) {
		Hdr h;
		hdr(b, end, i, &h);
		print_hdr(&h, depth);
		if (!h.cons) print_value(b, &h);
		putchar('\n');
		if (h.cons) {
			if (depth >= MAXDEPTH)
				die("nesting deeper than %d at offset %zu",
				    MAXDEPTH, h.off);
			walk(b, h.off + h.hl, h.off + h.hl + h.len, depth + 1);
		}
		i = h.off + h.hl + h.len;
	}
}

static void cmd_parse(const uint8_t *b, size_t n) {
	/* Nothing is not a DER element. openssl says "offset out of range"
	 * and exits 1 here, and an empty file silently succeeding is how a
	 * suite ends up asserting against no output at all. */
	if (n == 0) die("empty input: no DER element");
	walk(b, 0, n, 0);
}

/* ======================================================== X.509 (RFC 5280) */

/*
 * A cursor over one element's content. Everything below walks the certificate
 * with these three calls and never indexes the buffer directly, so the bound
 * that hdr() enforces -- the end of the enclosing element -- is the only
 * bound there is.
 */
typedef struct { const uint8_t *b; size_t i, end; } Rd;

static int rd_more(const Rd *r) { return r->i < r->end; }

static Hdr rd_peek(const Rd *r, const char *what) {
	if (!rd_more(r)) die("%s: expected another element, found none", what);
	Hdr h;
	hdr(r->b, r->end, r->i, &h);
	return h;
}
static Hdr rd_next(Rd *r, const char *what) {
	Hdr h = rd_peek(r, what);
	r->i = h.off + h.hl + h.len;
	return h;
}
static Rd rd_in(const Rd *r, const Hdr *h) {
	Rd s;
	s.b = r->b;
	s.i = h->off + h->hl;
	s.end = s.i + h->len;
	return s;
}
static void rd_end(const Rd *r, const char *what) {
	if (rd_more(r)) die("%s: %zu unexpected trailing bytes at %zu",
	                    what, r->end - r->i, r->i);
}
static const uint8_t *content(const Hdr *h, const uint8_t *b) {
	return b + h->off + h->hl;
}

static void expect(const Hdr *h, unsigned cls, unsigned tag, int cons,
                   const char *what) {
	if (h->cls != cls || h->tag != tag || h->cons != cons)
		die("%s: expected class %u tag %u %s at %zu, found class %u "
		    "tag %u %s", what, cls, tag, cons ? "constructed" : "primitive",
		    h->off, h->cls, h->tag, h->cons ? "constructed" : "primitive");
}

/* A small non-negative INTEGER: version numbers, path lengths. */
/* The content of an INTEGER as a number, without looking at the tag. Split
 * out of small_int() for the IMPLICIT [0] and [1] SkipCerts inside a
 * policyConstraints, which are INTEGERs that do not say so: a context tag
 * replaces the universal one, and the DER rules on the content are the same
 * rules. int_check() rejects a zero length before p[0] is read. */
static unsigned long int_value(const Hdr *h, const uint8_t *b) {
	const uint8_t *p = content(h, b);
	int_check(p, h->len);
	if (p[0] & 0x80) die("negative INTEGER where a count was expected");
	if (h->len > 5 || (h->len == 5 && p[0] != 0))
		die("INTEGER too large for a count at %zu", h->off);
	unsigned long v = 0;
	for (size_t i = 0; i < h->len; i++) v = (v << 8) | p[i];
	return v;
}

static unsigned long small_int(const Hdr *h, const uint8_t *b) {
	expect(h, CLS_UNIV, 2, 0, "integer");
	return int_value(h, b);
}

/* The length of that dotted form, so a caller can size its buffer to it. The
 * counting pass decodes the same bytes twice, the way print_name() does, and
 * dies in the same place either way. */
static size_t oid_len(const Hdr *h, const uint8_t *b) {
	expect(h, CLS_UNIV, 6, 0, "object identifier");
	size_t len;
	oid_text(content(h, b), h->len, NULL, &len);
	return len;
}

/* The dotted form of an OBJECT, into caller-supplied storage. */
static const char *oid_of(const Hdr *h, const uint8_t *b, char *txt) {
	expect(h, CLS_UNIV, 6, 0, "object identifier");
	size_t len;
	oid_text(content(h, b), h->len, txt, &len);
	return txt;
}

/*
 * An AlgorithmIdentifier is SEQUENCE { algorithm OBJECT IDENTIFIER, parameters
 * ANY DEFINED BY algorithm OPTIONAL }. derx prints the algorithm and has
 * nothing to say about the parameters, which is not a reason to leave them
 * unread: reading the element is what applies hdr()'s DER rules to it, and
 * requiring nothing after it is what makes the SEQUENCE exactly two
 * components. Neither happened, so a corrupted parameters field was a
 * certificate derx read and openssl refused outright.
 */
static void alg_params(Rd *r, const char *what) {
	if (rd_more(r)) {
		Hdr h = rd_next(r, what);
		/* The parameters are ANY, so there is no expected tag to
		 * check them against -- except that universal tag 0 is not a
		 * type. X.680 assigns none, and the end-of-contents octets
		 * X.690 spells that way exist only inside BER's
		 * indefinite-length form, which DER forbids. So an element
		 * with that tag matches no component of anything, and
		 * openssl's ANY refuses it: measured on the three inputs of
		 * the corruption sweep that derx read and openssl would not.
		 *
		 * `derx parse` still prints it, because asn1parse prints
		 * "EOC" and the suite asserts that agreement. This is a rule
		 * about the slot the element is sitting in, not about the tag
		 * on its own, so it lives here and not in hdr(). */
		if (h.cls == CLS_UNIV && h.tag == 0)
			die("%s: universal tag 0 where a parameter belongs at %zu",
			    what, h.off);
	}
	rd_end(r, what);
}

/* ------------------------------------------------------------ directory strings */

/*
 * One character of a directory string as a Unicode code point, advancing *i.
 *
 * openssl converts every string type to UTF-8 before escaping it, and what it
 * converts *with* is worth naming because it is not what the standards say:
 * the one-byte-per-character types all go through MBSTRING_ASC, which treats
 * each byte as a code point. So a T61String byte 0xC1 becomes U+00C1, Latin-1
 * capital A with acute, and not T.61's combining acute accent. Checked against
 * the oracle with a hand-built certificate, because openssl's own generator
 * will not emit one. See t/run.sh.
 */
static unsigned long str_cp(const uint8_t *p, size_t n, size_t *i, unsigned tag) {
	size_t k = *i;
	unsigned long c;
	switch (tag) {
	case 30: /* BMPString: UCS-2, big endian */
		if (n - k < 2) die("BMPString of odd length");
		*i = k + 2;
		c = ((unsigned long)p[k] << 8) | p[k + 1];
		if (c >= 0xd800 && c <= 0xdfff)
			die("BMPString containing a UTF-16 surrogate");
		return c;
	case 28: /* UniversalString: UCS-4, big endian */
		if (n - k < 4) die("UniversalString length is not a multiple of 4");
		*i = k + 4;
		c = ((unsigned long)p[k] << 24) | ((unsigned long)p[k + 1] << 16)
		  | ((unsigned long)p[k + 2] << 8) | p[k + 3];
		if (c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff))
			die("UniversalString code point U+%lX is not a character", c);
		return c;
	case 12: { /* UTF8String: decoded and re-encoded, so it must be valid */
		unsigned need;
		unsigned long lo;
		if (p[k] < 0x80)                      { *i = k + 1; return p[k]; }
		else if ((p[k] & 0xe0) == 0xc0) { need = 1; c = p[k] & 0x1fu; lo = 0x80; }
		else if ((p[k] & 0xf0) == 0xe0) { need = 2; c = p[k] & 0x0fu; lo = 0x800; }
		else if ((p[k] & 0xf8) == 0xf0) { need = 3; c = p[k] & 0x07u; lo = 0x10000; }
		else die("UTF8String: byte %02X is not the start of a character", p[k]);
		if (n - k < need + 1) die("UTF8String: truncated character");
		for (unsigned j = 1; j <= need; j++) {
			if ((p[k + j] & 0xc0) != 0x80)
				die("UTF8String: byte %02X is not a continuation", p[k + j]);
			c = (c << 6) | (p[k + j] & 0x3fu);
		}
		/* An overlong encoding is a second spelling of a character
		 * that already has one, and historically the way past a filter
		 * that only checked the short spelling. openssl's decoder
		 * refuses these and so does the whole certificate. */
		if (c < lo) die("UTF8String: overlong encoding of U+%lX", c);
		if (c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff))
			die("UTF8String: U+%lX is not a character", c);
		*i = k + need + 1;
		return c;
	}
	default: /* PrintableString, T61String, IA5String, NumericString */
		*i = k + 1;
		return p[k];
	}
}

static int renderable_string(unsigned tag) {
	switch (tag) {
	case 12: case 18: case 19: case 20: case 22: case 28: case 30: return 1;
	default: return 0;
	}
}

/*
 * RFC 2253 section 2.4 escaping, as openssl implements it under
 * -nameopt RFC2253. Every rule here was read off the oracle's output rather
 * than off the RFC, because the two do not quite agree and the oracle is what
 * the test compares against:
 *
 *   , + " \ < > ;       always backslash-escaped
 *   # and space         backslash-escaped only as the first character
 *   space               backslash-escaped as the last character
 *   below 0x20, or 0x7F escaped as \XX, uppercase, two digits
 *   above 0x7F          the UTF-8 bytes, each as \XX
 *
 * and nothing else: =, *, /, and a non-leading # all travel unescaped.
 */
/* One code point above 0x7F as the UTF-8 bytes it converts to, each written
 * as a backslash and two uppercase hex digits. Shared by the two renderers
 * that use RFC 2253's escaping, which differ in which ASCII characters they
 * escape and agree about this. */
static void put_cp_hex(unsigned long c) {
	uint8_t u[4];
	size_t w;
	if (c < 0x800) {
		u[0] = (uint8_t)(0xc0 | (c >> 6));
		u[1] = (uint8_t)(0x80 | (c & 0x3f));
		w = 2;
	} else if (c < 0x10000) {
		u[0] = (uint8_t)(0xe0 | (c >> 12));
		u[1] = (uint8_t)(0x80 | ((c >> 6) & 0x3f));
		u[2] = (uint8_t)(0x80 | (c & 0x3f));
		w = 3;
	} else {
		u[0] = (uint8_t)(0xf0 | (c >> 18));
		u[1] = (uint8_t)(0x80 | ((c >> 12) & 0x3f));
		u[2] = (uint8_t)(0x80 | ((c >> 6) & 0x3f));
		u[3] = (uint8_t)(0x80 | (c & 0x3f));
		w = 4;
	}
	for (size_t j = 0; j < w; j++) printf("\\%02X", u[j]);
}

static void put_dstring(const uint8_t *p, size_t n, unsigned tag) {
	size_t i = 0, idx = 0;
	while (i < n) {
		unsigned long c = str_cp(p, n, &i, tag);
		int first = idx++ == 0, last = i == n;
		if (c >= 0x80) {
			put_cp_hex(c);
			continue;
		}
		int ch = (int)c;
		if (ch < 0x20 || ch == 0x7f) { printf("\\%02X", ch); continue; }
		if (strchr(",+\"\\<>;", ch) != NULL
		    || (first && (ch == '#' || ch == ' '))
		    || (last && ch == ' '))
			putchar('\\');
		putchar(ch);
	}
}

/* ---------------------------------------------------------------- names */

/* shortcut: a distinguished name with more than 256 attributes is refused by
 * name rather than printed. RFC 5280 puts no bound on it; the certificates on
 * this machine use at most five. MAXATV is only that refusal threshold now:
 * the array itself is sized to the attributes the name actually holds, by the
 * counting pass below, which is the upgrade path this comment used to name as
 * future work. Lifting the refusal means a growable array. */
#define MAXATV 256
typedef struct { int set; Hdr type, val; } Atv;

/*
 * Name ::= RDNSequence ::= SEQUENCE OF SET OF AttributeTypeAndValue.
 *
 * Printed the way -nameopt RFC2253 prints it, which is reverse order
 * throughout: the attributes are flattened in encoding order and then emitted
 * back to front, joined by "+" while they stay inside one SET and by ","
 * when the SET changes. So a subject encoded C, O, CN prints as CN=...,O=...,
 * C=..., and a two-attribute SET encoded CN then O prints as O=b+CN=a.
 *
 * An attribute type the table does not know prints as the dotted OID with
 * the value dumped as "#" plus the hex of the whole DER element, header
 * included -- openssl's XN_FLAG_DUMP_UNKNOWN_FIELDS. The same dump is used
 * for a known type whose value is not one of the seven string types openssl
 * will convert.
 */
/*
 * One walk over the name, used twice. With `a` NULL it counts the attributes
 * and stores nothing; with `a` non-NULL it fills it. The count has to come
 * first because the array is sized to it, and it is sized to it because a
 * fixed array larger than its contents is the one shape no sanitizer can
 * see: a read at a[na] inside `Atv a[256]` never leaves the array, and a
 * planted one produced no diagnostic from ASan or UBSan and exited 0. Sized
 * to the count, the same read is a dynamic-stack-buffer-overflow with a line
 * number, which `make overread` plants and requires.
 *
 * The cost is decoding the same bytes twice. Nothing is cached between the
 * passes on purpose: the second pass has to be able to die exactly where the
 * first one would, and a name is at most a few hundred bytes.
 */
/*
 * The attributes of one relative distinguished name, appended to `a` from
 * index `na` and all marked as belonging to set `set`. Split out of
 * name_walk() for its second caller: a CRL distribution point's
 * nameRelativeToCRLIssuer is one of these on its own, with no Name around it,
 * and openssl renders it with the same code it renders a Name with.
 */
static int atv_walk(const Rd *outer, const Hdr *rdn, const char *what,
                    Atv *a, int na, int set) {
	Rd setr = rd_in(outer, rdn);
	if (!rd_more(&setr)) die("%s: empty relative distinguished name", what);
	while (rd_more(&setr)) {
		Hdr atv = rd_next(&setr, "attribute");
		expect(&atv, CLS_UNIV, 16, 1, "attribute");
		Rd ar = rd_in(&setr, &atv);
		if (na == MAXATV) die("%s: more than %d attributes", what, MAXATV);
		if (a != NULL) {
			a[na].set = set;
			a[na].type = rd_next(&ar, "attribute type");
			a[na].val = rd_next(&ar, "attribute value");
			rd_end(&ar, "attribute");
		}
		na++;
	}
	return na;
}

static int name_walk(const Rd *outer, const Hdr *nh, const char *what, Atv *a) {
	int na = 0, set = 0;
	Rd seqr = rd_in(outer, nh);
	while (rd_more(&seqr)) {
		Hdr rdn = rd_next(&seqr, what);
		expect(&rdn, CLS_UNIV, 17, 1, "relative distinguished name");
		na = atv_walk(&seqr, &rdn, what, a, na, set);
		set++;
	}
	return na;
}

/* Whether every one of these attribute values is a string type derx renders.
 * openssl's X509_NAME template also accepts a BIT STRING and a SEQUENCE and
 * prints their octets, which is a rendering of a value rather than of a name,
 * and derx declines it: print_name() takes the same narrow line and refuses
 * it outright for an issuer or a subject. */
static int atvs_renderable(const Atv *a, int na) {
	for (int i = 0; i < na; i++)
		if (a[i].val.cls != CLS_UNIV || a[i].val.cons
		    || !renderable_string(a[i].val.tag))
			return 0;
	return 1;
}

static void print_name(const Rd *outer, const Hdr *nh, const char *what) {
	expect(nh, CLS_UNIV, 16, 1, what);
	int na = name_walk(outer, nh, what, NULL);
	if (na == 0) die("%s: empty name", what);
	Atv a[na];
	name_walk(outer, nh, what, a);
#ifdef DERX_OVERREAD_ATV
	/* A read one past the attributes that were actually decoded, for the
	 * `make overread` gate. Inside `Atv a[MAXATV]` this was invisible. */
	fprintf(stderr, "derx: atv probe read %d\n", a[na].set);
#endif

	for (int i = na - 1; i >= 0; i--) {
		char txt[oid_len(&a[i].type, outer->b) + 1];
		const char *dotted = oid_of(&a[i].type, outer->b, txt);
		const char *sn = oid_rdn(dotted);
		const Hdr *v = &a[i].val;
		/* openssl's X509_NAME template accepts a handful of value
		 * types beyond the string ones -- BIT STRING and SEQUENCE are
		 * in its ASN1_PRINTABLE mask -- and refuses the rest outright,
		 * declining to build a name at all. derx takes the narrower
		 * line and refuses anything it cannot render as text, so the
		 * only values it dumps as hex are string values under an
		 * attribute type it has no name for. */
		if (v->cls != CLS_UNIV || v->cons || !renderable_string(v->tag))
			die("%s: attribute value at %zu is not a string type "
			    "derx renders", what, v->off);
		if (sn != NULL) {
			printf("%s=", sn);
			put_dstring(content(v, outer->b), v->len, v->tag);
		} else {
			printf("%s=#", dotted);
			put_hex(outer->b + v->off, v->hl + v->len);
		}
		if (i > 0) putchar(a[i - 1].set == a[i].set ? '+' : ',');
	}
}

/* ----------------------------------------------------------------- time */

/*
 * UTCTime is YYMMDDHHMMSSZ and GeneralizedTime is YYYYMMDDHHMMSSZ. RFC 5280
 * 4.1.2.5 requires exactly those two forms -- seconds present, always Zulu --
 * and forbids the fractional-second and offset variants that X.680 allows, so
 * anything else is refused rather than guessed at.
 *
 * The two-digit year rule is also RFC 5280's, not X.680's: 50 and above is
 * 19xx, below 50 is 20xx. Printed in openssl's ASN1_TIME_print layout, where
 * the day is right-aligned in two columns -- "Oct  9", two spaces.
 */
static void print_time(const Hdr *h, const uint8_t *b, const char *what) {
	static const char *mon[12] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
		"Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
	const uint8_t *p = content(h, b);
	size_t ndigit;
	int year;
	if (h->cls == CLS_UNIV && h->tag == 23 && h->len == 13) {
		ndigit = 12;
		year = -1;
	} else if (h->cls == CLS_UNIV && h->tag == 24 && h->len == 15) {
		ndigit = 14;
		year = 0;
	} else {
		die("%s: expected a 13-byte UTCTime or a 15-byte GeneralizedTime "
		    "at %zu", what, h->off);
		return;
	}
	for (size_t i = 0; i < ndigit; i++)
		if (p[i] < '0' || p[i] > '9')
			die("%s: non-digit in the timestamp at %zu", what, h->off);
	if (p[ndigit] != 'Z')
		die("%s: timestamp is not UTC (no trailing Z) at %zu", what, h->off);
	/* Sized to the digits this timestamp has, not to the longer of the two
	 * forms. `int d[14]` held the 12 of a UTCTime and a read at d[ndigit]
	 * stayed inside it, which is the same blindness as the OID text
	 * buffers: measured, no diagnostic from ASan or UBSan. */
	int d[ndigit];
	for (size_t i = 0; i < ndigit; i++) d[i] = p[i] - '0';
#ifdef DERX_OVERREAD_TIME
	/* The witness for the fourth probe in `make overread`. Inside
	 * `int d[14]` this read was two slots short of the end of the array
	 * for every UTCTime, and neither sanitizer had anything to say. */
	fprintf(stderr, "derx: time probe read %d\n", d[ndigit]);
#endif
	size_t o;
	if (year < 0) {
		year = d[0] * 10 + d[1];
		year += year >= 50 ? 1900 : 2000;
		o = 2;
	} else {
		year = d[0] * 1000 + d[1] * 100 + d[2] * 10 + d[3];
		o = 4;
	}
	int mo = d[o] * 10 + d[o + 1];
	int da = d[o + 2] * 10 + d[o + 3];
	int hh = d[o + 4] * 10 + d[o + 5];
	int mi = d[o + 6] * 10 + d[o + 7];
	int ss = d[o + 8] * 10 + d[o + 9];
	if (mo < 1 || mo > 12 || da < 1 || da > 31 || hh > 23 || mi > 59 || ss > 60)
		die("%s: timestamp is not a date at %zu", what, h->off);
	printf("%s %2d %02d:%02d:%02d %d GMT", mon[mo - 1], da, hh, mi, ss, year);
}

/* ------------------------------------------------------------ public key */

/* Bit length of a positive INTEGER's magnitude, which is what openssl means
 * by "Public-Key: (2048 bit)" for RSA. The leading 0x00 that keeps a modulus
 * positive is not part of the magnitude. */
static unsigned long int_bits(const Hdr *h, const uint8_t *b) {
	const uint8_t *p = content(h, b);
	int_check(p, h->len);
	size_t n = h->len, s = 0;
	while (s < n && p[s] == 0) s++;
	if (s == n) return 0;
	unsigned long bits = (unsigned long)(n - s - 1) * 8;
	unsigned top = p[s];
	while (top) { bits++; top >>= 1; }
	return bits;
}

static const struct { const char *oid; unsigned bits; } curvebits[] = {
	{ "1.2.840.10045.3.1.7", 256 },  /* prime256v1 */
	{ "1.3.132.0.34",        384 },  /* secp384r1 */
	{ "1.3.132.0.35",        521 },  /* secp521r1 */
};

/* ------------------------------------------------------------ extensions */

static void put_colon_hex(const uint8_t *p, size_t n) {
	for (size_t i = 0; i < n; i++) printf("%s%02X", i ? ":" : "", p[i]);
}

/*
 * X.690 11.1: DER spells TRUE as a single 0xff octet. X.690 11.5: a component
 * whose value equals its DEFAULT must be omitted. Both of the BOOLEANs in a
 * certificate -- an extension's `critical` and basicConstraints' `cA` -- are
 * DEFAULT FALSE, so an explicit FALSE is a second encoding of the absent case,
 * which is the thing DER exists to rule out. openssl reads both forms.
 *
 * FALSE therefore cannot reach a caller, which is why this returns no value.
 */
static void bool_true_or_die(const Hdr *h, const uint8_t *b, const char *what) {
	if (h->len != 1)
		die("%s: BOOLEAN of length %zu, must be 1", what, h->len);
	unsigned v = content(h, b)[0];
	if (v == 0x00)
		die("%s: DEFAULT FALSE encoded explicitly, which DER omits", what);
	if (v != 0xff)
		die("%s: BOOLEAN %02X, DER allows only 00 or FF", what, v);
}

static const char *ku_name[9] = { "Digital Signature", "Non Repudiation",
	"Key Encipherment", "Data Encipherment", "Key Agreement",
	"Certificate Sign", "CRL Sign", "Encipher Only", "Decipher Only" };

/* ReasonFlags, RFC 5280 4.2.1.13, spelled as openssl's -ext output spells
 * them. Bit 0 is named `unused` in the ASN.1 and openssl still prints a name
 * for it, which a fixture carrying all nine is what established. */
static const char *reason_name[9] = { "Unused", "Key Compromise",
	"CA Compromise", "Affiliation Changed", "Superseded",
	"Cessation Of Operation", "Certificate Hold", "Privilege Withdrawn",
	"AA Compromise" };

/* The set bits of a BIT STRING, as a comma-separated list of names. The
 * keyUsage and the CRL distribution point reasons are the same shape: at most
 * nine named bits, the rest ignored rather than refused, because openssl
 * ignores them too. Returns nothing printed for a BIT STRING with no bits set,
 * which openssl renders as an empty list. */
static void put_bitnames(const Hdr *h, const uint8_t *b, const char *const *name,
                         const char *what) {
	if (h->len == 0) die("%s BIT STRING has no unused-bits octet", what);
	const uint8_t *p = content(h, b);
	unsigned unused = p[0];
	if (unused > 7) die("%s declares %u unused bits", what, unused);
	size_t nbit = (h->len - 1) * 8 - unused;
	int printed = 0;
	for (size_t i = 0; i < nbit && i < 9; i++)
		if (p[1 + i / 8] & (0x80u >> (i % 8))) {
			printf("%s%s", printed ? ", " : "", name[i]);
			printed = 1;
		}
}

/*
 * The continuation line of a multi-line extension value.
 *
 * `ext=NAME:critical|-:VALUE` holds a value openssl renders on one line. It
 * cannot hold the ones openssl spreads over several, and five of the
 * extensions present in /etc/ssl/certs are that shape: CRL distribution
 * points, authority information access, certificate policies, name
 * constraints, and an authority key identifier carrying an issuer name and
 * serial. So the value field is left empty and one `ext+=` line follows per
 * line openssl printed after the extension's name, carrying openssl's own
 * text and openssl's own indentation:
 *
 *     ext=Authority Information Access:-:
 *     ext+=    OCSP - URI:http://ocsp.example/
 *     ext+=    CA Issuers - URI:http://ca.example/x.crt
 *
 * Verbatim, because that is what makes the comparison a diff: the oracle side
 * strips the prefix off openssl's lines 2 onwards and nothing is normalised.
 * It is the same rule the `parse` output already follows, where the column
 * layout and the trailing blanks are openssl's rather than ours.
 *
 * An empty value field cannot be confused with the one-line form: a
 * multi-line value always has at least one `ext+=` line after it, and a
 * decoder that would print none returns 0 instead, which prints `?`. `?`
 * still means derx has no decoder for the extension.
 *
 * Which form a value takes is decided by openssl's rendering of that value,
 * not by the extension, and `Atos_TrustedRoot_2011` is why that distinction
 * is in the code rather than only in the contract: its certificatePolicies is
 * one policy with no qualifiers, so openssl renders the whole thing as
 * `Policy: 1.3.6.1.4.1.6189.3.4.1.1` on a line of its own, where six other
 * certificates in the same store need four lines for the same extension. A
 * decoder that can produce several lines therefore counts them first and sets
 * `ext_inline` when there is one, and `ext_cont()` then keeps that line on the
 * `ext=` line and drops openssl's indentation from it, which is what the
 * oracle does to a one-line value. Found by the trust-store comparison going
 * red on that one certificate out of 148.
 */
static int ext_inline;   /* this value occupies exactly one line */
static int ext_first;    /* no line of it has been started yet */

static void ext_cont(int indent) {
	if (ext_inline && ext_first) { ext_first = 0; return; }
	fputs("\next+=", stdout);
	for (int i = 0; i < indent; i++) putchar(' ');
}

/*
 * A Name as X509_NAME_oneline renders it: /C=FR/O=Dhimyotis/CN=Certigna.
 *
 * openssl has three renderings of a distinguished name and this is the second
 * of them. print_name() above does RFC 2253, for an issuer and a subject. The
 * third puts spaces around the equals signs and quotes a value that needs
 * escaping, `C = GB, O = "Ex Ltd, Inc."`, and is what GENERAL_NAME_print
 * uses; derx does not have it, and the two extensions that need it say so.
 *
 * Four things make this a renderer of its own rather than a flag on the
 * RFC 2253 one. All four are measured from openssl, with the DER built by
 * hand, not read off a specification:
 *
 *   - encoding order, not reverse order. The separator is / between
 *     attributes and + between two attributes of the same SET.
 *   - the value's content octets go out one at a time with no character
 *     decoding at all. openssl writes the three characters of a BMPString
 *     "hie-acute" as \x00h\x00i\x00\xE9.
 *   - only / and + are backslash-escaped. An octet below 0x20 or above 0x7E
 *     becomes \xNN, uppercase. The comma, the equals sign, the backslash, the
 *     quote, the semicolon, the angle brackets, a leading # and a leading or
 *     trailing space all travel unescaped, which is the opposite of the
 *     RFC 2253 rule for every one of them.
 *   - it truncates. openssl renders into a 256-byte buffer on the stack and
 *     stops before the first attribute that would not fit, printing the ones
 *     before it and nothing else. The budget charges 1 for the separator, the
 *     characters of the attribute's short name, 1 for the equals sign, and
 *     the width the value takes after escaping, so control octets run out of
 *     room four times faster than printable ones: measured, a 251-octet
 *     commonName renders and a 252-octet one leaves the value empty, and 60
 *     tab octets fit where 100 do not. The limit is a running total over the
 *     whole name exceeding 255.
 */
#define OLMAX 255

static size_t ol_width(const uint8_t *p, size_t n) {
	size_t w = 0;
	for (size_t i = 0; i < n; i++)
		w += (p[i] < 0x20 || p[i] > 0x7e) ? 4
		   : (p[i] == '/' || p[i] == '+')  ? 2 : 1;
	return w;
}

static void put_oneline(const Rd *outer, const Hdr *nh) {
	int na = name_walk(outer, nh, "directoryName", NULL);
	if (na == 0) return;            /* openssl prints an empty value */
	Atv a[na];
	name_walk(outer, nh, "directoryName", a);
	size_t used = 0;
	for (int i = 0; i < na; i++) {
		char txt[oid_len(&a[i].type, outer->b) + 1];
		const char *dotted = oid_of(&a[i].type, outer->b, txt);
		const char *sn = oid_rdn(dotted);
		const char *label = sn != NULL ? sn : dotted;
		const Hdr *v = &a[i].val;
		const uint8_t *p = content(v, outer->b);
		used += 1 + strlen(label) + 1 + ol_width(p, v->len);
		if (used > OLMAX) return;
		putchar(i > 0 && a[i - 1].set == a[i].set ? '+' : '/');
		printf("%s=", label);
		for (size_t j = 0; j < v->len; j++) {
			if (p[j] < 0x20 || p[j] > 0x7e) {
				printf("\\x%02X", p[j]);
			} else {
				if (p[j] == '/' || p[j] == '+') putchar('\\');
				putchar(p[j]);
			}
		}
	}
}

/*
 * A Name as X509_NAME_print_ex renders it under XN_FLAG_ONELINE:
 * C = GB, O = "Ex, Ltd", CN = "a+b/c".
 *
 * openssl's third rendering of a distinguished name and the last one derx
 * needed. GENERAL_NAME_print writes a directoryName this way, and that is the
 * printer a CRL distribution point and a name constraint go through, where a
 * subjectAltName, an authorityInfoAccess and an authority key identifier's
 * issuer go through i2v_GENERAL_NAME and put_oneline() above.
 *
 * Encoding order like the slash form, not reverse order like RFC 2253. The
 * separators are `, ` between attributes and ` + ` between two attributes of
 * one SET, and the equals sign has a space on each side.
 *
 * The value's escaping is RFC 2253's, so put_dstring()'s character decoding
 * applies unchanged: a BMPString is decoded and re-encoded as UTF-8 with the
 * bytes above 0x7F written as \NN, where the slash form prints the content
 * octets raw. What differs is ESC_QUOTE, which replaces a backslash with
 * quotes around the whole value. Not for every character; measured one at a
 * time against openssl:
 *
 *   , + < > ; and a leading # and a leading or trailing space   quote
 *   " and \                                                     backslash
 *   below 0x20, 0x7F, and the UTF-8 of anything above           \NN
 *   = and /                                                     neither
 *
 * so `a",b` comes out as "a\",b", quoted for the comma with the quote still
 * backslashed inside, and a value of `"` alone comes out as \" with no
 * quotes at all.
 *
 * Two passes over the value because the quotes have to be opened before the
 * character that calls for them is reached, and the same reason print_name()
 * walks a name twice: nothing is cached between them.
 */
static int qs_quoted(unsigned long c, int first, int last) {
	if (c < 0x20 || c > 0x7e) return 0;
	return strchr(",+<>;", (int)c) != NULL
	       || (first && c == '#') || ((first || last) && c == ' ');
}

static void put_qstring(const uint8_t *p, size_t n, unsigned tag) {
	size_t i = 0, idx = 0;
	int quote = 0;
	while (i < n) {
		unsigned long c = str_cp(p, n, &i, tag);
		if (qs_quoted(c, idx++ == 0, i == n)) { quote = 1; break; }
	}
	if (quote) putchar('"');
	i = 0;
	while (i < n) {
		unsigned long c = str_cp(p, n, &i, tag);
		if (c >= 0x80) { put_cp_hex(c); continue; }
		int ch = (int)c;
		if (ch < 0x20 || ch == 0x7f) { printf("\\%02X", ch); continue; }
		if (ch == '"' || ch == '\\') putchar('\\');
		putchar(ch);
	}
	if (quote) putchar('"');
}

static void put_spaced_atvs(const uint8_t *b, const Atv *a, int na) {
	for (int i = 0; i < na; i++) {
		char txt[oid_len(&a[i].type, b) + 1];
		const char *dotted = oid_of(&a[i].type, b, txt);
		const char *sn = oid_rdn(dotted);
		const Hdr *v = &a[i].val;
		if (i > 0)
			fputs(a[i - 1].set == a[i].set ? " + " : ", ", stdout);
		printf("%s = ", sn != NULL ? sn : dotted);
		put_qstring(content(v, b), v->len, v->tag);
	}
}

static void put_spaced(const Rd *outer, const Hdr *nh) {
	int na = name_walk(outer, nh, "directoryName", NULL);
	if (na == 0) return;
	Atv a[na];
	name_walk(outer, nh, "directoryName", a);
	put_spaced_atvs(outer->b, a, na);
}

/*
 * A nameRelativeToCRLIssuer, which is one relative distinguished name and not
 * a Name: openssl builds an X509_NAME whose entries are exactly these
 * attributes and prints it with the same flags, and since they all come out
 * of one SET the separator between them is ` + ` throughout and there is no
 * `DirName:` in front of it. Measured from a fixture with two attributes in
 * it rather than reasoned from the flags.
 */
static int rdn_render(const Rd *outer, const Hdr *h) {
	int na = atv_walk(outer, h, "nameRelativeToCRLIssuer", NULL, 0, 0);
	Atv a[na];
	atv_walk(outer, h, "nameRelativeToCRLIssuer", a, 0, 0);
	return atvs_renderable(a, na);
}

static void put_rdn(const Rd *outer, const Hdr *h) {
	int na = atv_walk(outer, h, "nameRelativeToCRLIssuer", NULL, 0, 0);
	Atv a[na];
	atv_walk(outer, h, "nameRelativeToCRLIssuer", a, 0, 0);
	put_spaced_atvs(outer->b, a, na);
}

/* Whether the next element of a DistributionPoint is the optional field with
 * this context tag. All three are optional and openssl prints a point
 * carrying any subset of them, measured, so each one has to be looked at
 * before it is read. */
static int dp_peek(const Rd *r, unsigned tag, int cons) {
	if (!rd_more(r)) return 0;
	Hdr h = rd_peek(r, "distributionPoint");
	return h.cls == CLS_CONT && h.tag == tag && h.cons == cons;
}

/* The Name inside a [4] directoryName, which is EXPLICIT because Name is
 * itself a CHOICE. Returns the SEQUENCE and a reader over the [4]'s content,
 * so a caller can check the attribute value types before anything is
 * printed. */
static Hdr dirname_of(const Rd *outer, const Hdr *h, Rd *inner) {
	*inner = rd_in(outer, h);
	Hdr nh = rd_next(inner, "directoryName");
	expect(&nh, CLS_UNIV, 16, 1, "directoryName");
	rd_end(inner, "directoryName");
	return nh;
}

/*
 * openssl's DIRECTORYSTRING, which is not the set of string tags derx renders
 * anywhere else and had to be measured tag by tag through an ediPartyName:
 * PrintableString, TeletexString, BMPString, UniversalString and UTF8String
 * are accepted and IA5String, NumericString, VisibleString, GeneralString,
 * OCTET STRING, INTEGER, BIT STRING, NULL and SEQUENCE are not. The length
 * rules arrive with the tag -- an odd-length BMPString and a UniversalString
 * whose length is not a multiple of four both fail openssl's decoder -- and
 * the content of a UTF8String is not checked at all, so a lone FF FE renders.
 */
static int dirstring_tag(const Hdr *h) {
	if (h->cls != CLS_UNIV || h->cons) return 0;
	switch (h->tag) {
	case 12: case 19: case 20: return 1;
	case 30: return h->len % 2 == 0;
	case 28: return h->len % 4 == 0;
	default: return 0;
	}
}

/* One EDIPartyName field: a context tag holding exactly one DirectoryString,
 * EXPLICIT because DirectoryString is a CHOICE and so cannot take an implicit
 * tag. Measured: openssl refuses `81 03 'pty'`, an empty [1] and a [1]
 * holding two strings. */
static int edi_field(const Rd *outer, const Hdr *h) {
	Rd in = rd_in(outer, h);
	if (!rd_more(&in)) return 0;
	Hdr s = rd_next(&in, "ediPartyName");
	if (!dirstring_tag(&s)) return 0;
	return !rd_more(&in);
}

/*
 * [5] ediPartyName. Both of openssl's GeneralName printers write the constant
 * `EdiPartyName:<unsupported>` and say nothing about the contents, but there
 * is a real template behind the constant, so a malformed one is refused and
 * the extension's raw octets are printed instead. The constant is therefore
 * conditional on a shape, and the shape is this one:
 *
 *   EDIPartyName ::= SEQUENCE { [0] EXPLICIT DirectoryString OPTIONAL,
 *                               [1] EXPLICIT DirectoryString }
 *
 * measured one tag at a time rather than read off RFC 5280. openssl refuses an
 * empty SEQUENCE, a nameAssigner with no partyName, the two fields in the
 * other order, a third field, an untagged field, implicit tagging on either
 * field and a primitive [5]. IMPLICIT [5] of a SEQUENCE means the [5] is the
 * SEQUENCE, so there is no inner header to read.
 */
static int edi_render(const Rd *outer, const Hdr *h) {
	Rd in = rd_in(outer, h);
	if (!rd_more(&in)) return 0;
	Hdr f = rd_next(&in, "ediPartyName");
	if (f.cls == CLS_CONT && f.cons && f.tag == 0) {
		if (!edi_field(&in, &f)) return 0;
		if (!rd_more(&in)) return 0;
		f = rd_next(&in, "ediPartyName");
	}
	if (f.cls != CLS_CONT || !f.cons || f.tag != 1) return 0;
	if (!edi_field(&in, &f)) return 0;
	return !rd_more(&in);
}

/*
 * The otherName type-ids openssl has a rendering for, each with the one value
 * type it insists on. Measured: a type-id from this table carrying any other
 * type makes i2v_GENERAL_NAME refuse the whole extension, and makes
 * GENERAL_NAME_print write `othername:<unsupported>`.
 *
 * The names are literals in openssl's printers rather than the OID's name in
 * either column of oidtab above, which `obj_mac.h` settles: 1.3.6.1.5.5.7.8.9
 * prints as `SmtpUTF8Mailbox` where its long name is `Smtp UTF8 Mailbox` with
 * two spaces in it, and 1.3.6.1.4.1.311.20.2.3 prints as `UPN` where its
 * names are `msUPN` and `Microsoft User Principal Name`.
 */
static const struct { const char *dotted, *name; unsigned tag; } othertab[] = {
	{ "1.3.6.1.4.1.311.20.2.3", "UPN",             12 },
	{ "1.3.6.1.5.5.7.8.5",      "XmppAddr",        12 },
	{ "1.3.6.1.5.5.7.8.7",      "SRVName",         22 },
	{ "1.3.6.1.5.5.7.8.8",      "NAIRealm",        12 },
	{ "1.3.6.1.5.5.7.8.9",      "SmtpUTF8Mailbox", 12 },
};
#define NOTHER ((int)(sizeof othertab / sizeof *othertab))

/*
 * An OtherName's type-id and value, or 0 for anything openssl's template
 * refuses: SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY }.
 * Measured, one input each: openssl refuses a type-id with no value, an
 * untagged value, a primitive [0] around it, a [0] holding two elements, an
 * empty [0], a third element after it and a first element that is not an OID.
 */
static int on_parts(const Rd *outer, const Hdr *h, Hdr *id, Hdr *val) {
	Rd in = rd_in(outer, h);
	if (!rd_more(&in)) return 0;
	*id = rd_next(&in, "otherName");
	if (id->cls != CLS_UNIV || id->tag != 6 || id->cons) return 0;
	if (!rd_more(&in)) return 0;
	Hdr w = rd_next(&in, "otherName");
	if (w.cls != CLS_CONT || w.tag != 0 || !w.cons) return 0;
	if (rd_more(&in)) return 0;
	Rd vi = rd_in(&in, &w);
	if (!rd_more(&vi)) return 0;
	*val = rd_next(&vi, "otherName");
	return !rd_more(&vi);
}

/* The othertab row for a type-id, or -1. Decoding the OID here as well as in
 * gn_put() is what makes a malformed arc refuse before any of the list is
 * printed, which is what the registeredID branch below already does. */
static int on_row(const Hdr *id, const uint8_t *b) {
	char txt[oid_len(id, b) + 1];
	const char *d = oid_of(id, b, txt);
	for (int i = 0; i < NOTHER; i++)
		if (strcmp(othertab[i].dotted, d) == 0) return i;
	return -1;
}

/*
 * `dnform` is the caller saying which of openssl's two GeneralName printers
 * renders this extension, because they disagree in two places and agree
 * everywhere else derx decodes. subjectAltName, authorityInfoAccess and an
 * authority key identifier's issuer go through i2v_GENERAL_NAME, which is
 * DN_SLASH here; crlDistributionPoints and nameConstraints go through
 * GENERAL_NAME_print, which is DN_SPACED.
 *
 * They disagree about a directoryName, measured from one hand-built name put
 * through both: `DirName:/C=GB/O=Ex Ltd, Inc./CN=a\+b\/c` against
 * `DirName:C = GB, O = "Ex Ltd, Inc.", CN = "a+b/c"`.
 *
 * And about an rfc822Name, dNSName or uniformResourceIdentifier holding a
 * byte outside 0x20 to 0x7E, which GENERAL_NAME_print passes through
 * ASN1_STRING_print and i2v_GENERAL_NAME does not. Measured with a URI of
 * `a<tab>b<del>c<ff>d`: `URI:a.b.c.d` in a CRL distribution point and the
 * four bytes themselves in a subjectAltName. Nothing in /etc/ssl/certs and no
 * generated fixture carried one until this commit, so this was a wrong answer
 * waiting on an input rather than a decline.
 */
#define DN_SLASH  1
#define DN_SPACED 2

/*
 * One GeneralName, as openssl's `-ext` output renders it (RFC 5280 4.2.1.6).
 * Split out of the subjectAltName branch because an authorityInfoAccess holds
 * one of these too and the kinds derx can render are the same nine, with the
 * one gap inside an otherName described below.
 *
 * gn_render() answers whether this is one of them and prints nothing, so a
 * caller can scan a whole list before printing any of it.
 *
 * It takes `dnform` for the same reason gn_put() does, and it did not until
 * an otherName arrived. Which FORM a directoryName takes is gn_put()'s
 * business, because both printers render one; whether an otherName can be
 * rendered at all depends on the printer, because GENERAL_NAME_print has
 * `othername:<unsupported>` for every well-formed one it does not recognise
 * and i2v_GENERAL_NAME refuses the extension for some of the same inputs.
 */
static int gn_render(const Rd *outer, const Hdr *h, int dnform) {
	if (h->cls != CLS_CONT) return 0;
	if (h->cons) {
		/* [3] x400Address, which openssl prints as a constant without
		 * looking inside it: measured, `X400Name:<unsupported>` for a
		 * [3] holding a SEQUENCE, for one holding a NULL and for an
		 * empty one. What it does check is the form, since a
		 * primitive [3] fails its decoder and prints the extension's
		 * raw octets, so derx requires the constructed form and
		 * reads no further. There is nothing to compare about the
		 * inside of an ORAddress while openssl says nothing about
		 * it. */
		if (h->tag == 3) return 1;
		if (h->tag == 5) return edi_render(outer, h);
		if (h->tag == 0) {
			/* [0] otherName, the table above. */
			Hdr id, val;
			if (!on_parts(outer, h, &id, &val)) return 0;
			/* Decoded here rather than only in gn_put() so a
			 * malformed arc refuses before any of the list is
			 * printed, which is what the registeredID branch
			 * below does for the same reason. */
			int r = on_row(&id, outer->b);
			/* GENERAL_NAME_print renders every OtherName its
			 * template accepts: the five in the table and
			 * `othername:<unsupported>` for the rest, measured
			 * for a type-id it does not know, for one it does
			 * know carrying the wrong value type, and for one
			 * carrying a NUL. */
			if (dnform == DN_SPACED) return 1;
			/* i2v_GENERAL_NAME's own fallback names the type-id
			 * and then either prints the value or says
			 * <unsupported>, so there is always a rendering. The
			 * name is openssl's long one where it has one, so
			 * this inherits the gap in the OID table exactly as
			 * a registeredID does. */
			if (r < 0) return 1;
			if (val.cls != CLS_UNIV || val.cons
			    || val.tag != othertab[r].tag) return 0;
			/* i2v_GENERAL_NAME refuses the whole extension for a
			 * NUL octet anywhere in the value, including a single
			 * trailing one, measured: `ab 00` refuses too. */
			return memchr(content(&val, outer->b), 0,
			              val.len) == NULL;
		}
		if (h->tag != 4) return 0;
		Rd inner;
		Hdr nh = dirname_of(outer, h, &inner);
		int na = name_walk(&inner, &nh, "directoryName", NULL);
		if (na == 0) return 1;
		Atv a[na];
		name_walk(&inner, &nh, "directoryName", a);
		return atvs_renderable(a, na);
	}
	switch (h->tag) {
	case 1: case 2: case 6: return 1;
	case 7:  return h->len == 4 || h->len == 16;
	case 8: {
		/* [8] registeredID, an IMPLICIT OBJECT IDENTIFIER, so the
		 * content octets are an OID's and X.690 8.14.4 applies the
		 * same way it does to the times in a privateKeyUsagePeriod.
		 * Decoded here as well as in gn_put() so a malformed arc
		 * refuses before any of the list is printed. */
		Hdr o = *h;
		o.cls = CLS_UNIV;
		o.tag = 6;
		oid_len(&o, outer->b);
		return 1;
	}
	default: return 0;
	}
}

/* Four octets as dotted decimal, sixteen as eight uppercase hex groups with
 * no :: compression, which is how openssl prints both. Split out because a
 * name constraint renders an address twice, once as the address and once as
 * the mask, and does it under a different label. */
static void put_ip(const uint8_t *p, size_t n) {
	if (n == 4)
		printf("%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
	else
		for (int g = 0; g < 8; g++)
			printf("%s%X", g ? ":" : "",
			       (p[2 * g] << 8) | p[2 * g + 1]);
}

/* ASN1_STRING_print, which is what GENERAL_NAME_print puts an IA5String
 * through: every byte outside 0x20 to 0x7E becomes a full stop. */
static void put_dots(const uint8_t *p, size_t n) {
	for (size_t i = 0; i < n; i++)
		putchar(p[i] < 0x20 || p[i] > 0x7e ? '.' : p[i]);
}

/*
 * A DisplayText, as openssl prints one.
 *
 * openssl writes it with BIO_printf("%.*s"), which stops at the first NUL
 * octet in the content. A BMPString holds 00 before every ASCII character, so
 * openssl prints nothing at all for the explicitText of two certificates
 * here: measured, the line is `Explicit Text: ` and then it ends. The output
 * format is openssl's, so derx stops at the same octet rather than printing
 * the text openssl meant to print.
 */
static void put_displaytext(const Hdr *h, const uint8_t *b) {
	const uint8_t *p = content(h, b);
	size_t n = 0;
	while (n < h->len && p[n] != 0) n++;
	fwrite(p, 1, n, stdout);
}

static void gn_put(const Rd *outer, const Hdr *h, int dnform) {
	const uint8_t *b = outer->b;
	const uint8_t *p = content(h, b);
	if (h->cons) {                  /* [3] or [4], checked above */
		if (h->tag == 3) {
			fputs("X400Name:<unsupported>", stdout);
			return;
		}
		if (h->tag == 5) {
			fputs("EdiPartyName:<unsupported>", stdout);
			return;
		}
		if (h->tag == 0) {
			/* i2v_GENERAL_NAME puts a space after the colon and
			 * GENERAL_NAME_print does not: measured,
			 * `othername: XmppAddr:x@e` in a subjectAltName
			 * against `othername:XmppAddr:x@e` in a CRL
			 * distribution point. The value is the content octets
			 * as they stand; both printers pass a tab and a DEL
			 * straight through, unlike the dNSName above. */
			Hdr id, val;
			on_parts(outer, h, &id, &val);
			int r = on_row(&id, b);
			int known = r >= 0 && val.cls == CLS_UNIV && !val.cons
			            && val.tag == othertab[r].tag;
			if (!known && dnform == DN_SPACED) {
				fputs("othername:<unsupported>", stdout);
				return;
			}
			if (r < 0) {
				/* i2v_GENERAL_NAME's fallback. The type-id
				 * comes out under openssl's LONG name where
				 * it has one, measured: 2.5.4.6 is
				 * `countryName` and 2.5.29.17 is
				 * `X509v3 Subject Alternative Name`, the same
				 * column i2a_ASN1_OBJECT uses for a
				 * registeredID. Then the value, but only for
				 * an IA5String or a UTF8String with no NUL
				 * octet in it; a PrintableString, an INTEGER
				 * and a UTF8String carrying a NUL all print
				 * the constant instead, measured one input
				 * each. An empty string is not one of those
				 * and prints as nothing.
				 *
				 * gn_render() declines a type-id that IS in
				 * the table carrying the wrong value type, so
				 * only r < 0 reaches here under DN_SLASH. */
				char txt[oid_len(&id, b) + 1];
				const char *d = oid_of(&id, b, txt);
				const char *ln = oid_ln(d);
				const uint8_t *q = content(&val, b);
				printf("othername: %s:", ln != NULL ? ln : d);
				if (val.cls == CLS_UNIV && !val.cons
				    && (val.tag == 12 || val.tag == 22)
				    && memchr(q, 0, val.len) == NULL)
					fwrite(q, 1, val.len, stdout);
				else
					fputs("<unsupported>", stdout);
				return;
			}
			fputs(dnform == DN_SLASH ? "othername: " : "othername:",
			      stdout);
			printf("%s:", othertab[r].name);
			/* GENERAL_NAME_print writes the value through a
			 * BIO_printf that stops at the first NUL octet, which
			 * is the same rule as a DisplayText's, and the only
			 * input where the two printers can both render and
			 * disagree. gn_render() lets a NUL through under
			 * DN_SPACED alone. */
			if (dnform == DN_SLASH)
				fwrite(content(&val, b), 1, val.len, stdout);
			else
				put_displaytext(&val, b);
			return;
		}
		Rd inner;
		Hdr nh = dirname_of(outer, h, &inner);
		fputs("DirName:", stdout);
		if (dnform == DN_SLASH) put_oneline(&inner, &nh);
		else                    put_spaced(&inner, &nh);
		return;
	}
	switch (h->tag) {
	case 1: fputs("email:", stdout); break;
	case 2: fputs("DNS:", stdout);   break;
	case 6: fputs("URI:", stdout);   break;
	case 8: {
		/* openssl writes this one through i2a_ASN1_OBJECT, which
		 * names the OID where it knows it and prints the dotted form
		 * where it does not -- and it is the LONG name, not the short
		 * one a relative distinguished name gets: measured,
		 * `Registered ID:commonName` for 2.5.4.3 where an attribute
		 * type of the same OID prints as CN. */
		Hdr o = *h;
		o.cls = CLS_UNIV;
		o.tag = 6;
		char txt[oid_len(&o, b) + 1];
		const char *d = oid_of(&o, b, txt);
		const char *ln = oid_ln(d);
		printf("Registered ID:%s", ln != NULL ? ln : d);
		return;
	}
	default:
		fputs("IP Address:", stdout);
		put_ip(p, h->len);
		return;
	}
	if (dnform == DN_SLASH) fwrite(p, 1, h->len, stdout);
	else                    put_dots(p, h->len);
}

static int is_displaytext(const Hdr *h) {
	/* DisplayText, RFC 5280 4.2.1.4: IA5String, VisibleString, BMPString
	 * or UTF8String. Any other tag is a shape openssl's own decoder
	 * refuses, so there is no rendering of it to agree with. */
	return h->cls == CLS_UNIV && !h->cons &&
	       (h->tag == 22 || h->tag == 26 || h->tag == 30 || h->tag == 12);
}

/*
 * One pass over a certificatePolicies value, either checking it or printing
 * it. Called twice, with `print` 0 and then 1, so that a qualifier derx
 * cannot render declines the whole extension instead of truncating it. One
 * body rather than two loops, because the structure is four levels deep and
 * two copies of it would be two things to keep in step.
 *
 * Returns the number of lines the value takes, or 0 for a shape derx does not
 * render, having printed nothing. A value has at least one line, so 0 is
 * unambiguous.
 *
 * The layout is openssl's, measured from the 7 certificates here and from
 * generated fixtures for the shapes they do not carry: `    Policy: ` and the
 * OID, then each qualifier at six spaces, `CPS: ` with the URI or
 * `User Notice:` with its parts at eight. No blank lines anywhere, which a
 * two-policy fixture established, since openssl does put one between CRL
 * distribution points. Organization and the notice numbers come from a
 * fixture too: `Number: 42` for one and `Numbers: 1, 2, 7` for several.
 */
static int cp_walk(Rd list, const uint8_t *b, int print) {
	int nline = 0;
	while (rd_more(&list)) {
		Hdr pi = rd_next(&list, "policyInformation");
		expect(&pi, CLS_UNIV, 16, 1, "policyInformation");
		Rd p = rd_in(&list, &pi);
		Hdr id = rd_next(&p, "policyIdentifier");
		char txt[oid_len(&id, b) + 1];
		const char *d = oid_of(&id, b, txt);
		if (print) {
			const char *ln = oid_ln(d);
			ext_cont(4);
			printf("Policy: %s", ln ? ln : d);
		}
		nline++;
		if (!rd_more(&p)) continue;
		Hdr qs = rd_next(&p, "policyQualifiers");
		expect(&qs, CLS_UNIV, 16, 1, "policyQualifiers");
		rd_end(&p, "policyInformation");
		Rd q = rd_in(&p, &qs);
		if (!rd_more(&q)) return 0;
		while (rd_more(&q)) {
			Hdr qi = rd_next(&q, "policyQualifierInfo");
			expect(&qi, CLS_UNIV, 16, 1, "policyQualifierInfo");
			Rd qr = rd_in(&q, &qi);
			Hdr qid = rd_next(&qr, "policyQualifierId");
			char qtxt[oid_len(&qid, b) + 1];
			const char *qd = oid_of(&qid, b, qtxt);
			Hdr val = rd_next(&qr, "qualifier");
			rd_end(&qr, "policyQualifierInfo");
			if (strcmp(qd, "1.3.6.1.5.5.7.2.1") == 0) {
				if (val.cls != CLS_UNIV || val.tag != 22 || val.cons)
					return 0;
				if (print) {
					ext_cont(6);
					fputs("CPS: ", stdout);
					fwrite(content(&val, b), 1, val.len, stdout);
				}
				nline++;
				continue;
			}
			if (strcmp(qd, "1.3.6.1.5.5.7.2.2") != 0) return 0;
			expect(&val, CLS_UNIV, 16, 1, "userNotice");
			Rd un = rd_in(&qr, &val);
			if (print) { ext_cont(6); fputs("User Notice:", stdout); }
			nline++;
			if (rd_more(&un)) {
				Hdr nr = rd_peek(&un, "userNotice");
				if (nr.cls == CLS_UNIV && nr.tag == 16 && nr.cons) {
					rd_next(&un, "noticeRef");
					Rd ri = rd_in(&un, &nr);
					Hdr org = rd_next(&ri, "organization");
					if (!is_displaytext(&org)) return 0;
					Hdr nn = rd_next(&ri, "noticeNumbers");
					expect(&nn, CLS_UNIV, 16, 1, "noticeNumbers");
					rd_end(&ri, "noticeRef");
					Rd ni = rd_in(&ri, &nn);
					int cnt = 0;
					Rd cs = ni;
					while (rd_more(&cs)) {
						Hdr n1 = rd_next(&cs, "noticeNumber");
						small_int(&n1, b);
						cnt++;
					}
					nline += 2;
					if (print) {
						ext_cont(8);
						fputs("Organization: ", stdout);
						put_displaytext(&org, b);
						ext_cont(8);
						printf("Number%s: ",
						       cnt > 1 ? "s" : "");
						int first = 1;
						while (rd_more(&ni)) {
							Hdr n1 = rd_next(&ni, "noticeNumber");
							printf("%s%lu", first ? "" : ", ",
							       small_int(&n1, b));
							first = 0;
						}
					}
				}
			}
			if (rd_more(&un)) {
				Hdr et = rd_next(&un, "explicitText");
				if (!is_displaytext(&et)) return 0;
				nline++;
				if (print) {
					ext_cont(8);
					fputs("Explicit Text: ", stdout);
					put_displaytext(&et, b);
				}
			}
			rd_end(&un, "userNotice");
		}
	}
	return nline;
}

/*
 * One pass over an authorityKeyIdentifier value, either counting the lines it
 * takes or printing them. Returns the number of lines, or 0 for a shape derx
 * does not render, having printed nothing. Called twice, with `print` 0 and
 * then 1, the way cp_walk() is, so a GeneralName derx cannot write declines
 * the whole extension rather than truncating it.
 *
 * The layout is openssl's i2v_AUTHORITY_KEYID through X509V3_EXT_val_prn with
 * ml set, which is one line per field at four spaces: `keyid:` and the
 * identifier's octets, then one line per GeneralName of the issuer, then
 * `serial:` and the serial's magnitude.
 *
 * The label on the first line is the part that is not guessable. openssl
 * names the keyIdentifier "keyid" only when an issuer or a serial follows it,
 * and leaves it unnamed when it is alone, which is why the keyid-only form
 * that 29 of the 148 certificates here carry prints as bare hex. derx has
 * printed that one correctly since before this decoder existed, so the new
 * part is the label rather than the value.
 *
 * One line per GeneralName rather than a comma-joined list is measured, from
 * a fixture carrying a directoryName and a dNSName in one issuer: the same
 * i2v output is joined with ", " on a single line inside a subjectAltName,
 * where openssl's extension method is not marked multi-line, and split over
 * two lines here, where it is.
 */
static int akid_walk(Rd i, const uint8_t *b, int print) {
	int nline = 0, haskid = 0;
	Hdr kid = { 0, 0, 0, 0, 0, 0 };
	if (rd_more(&i)) {
		Hdr h = rd_peek(&i, "authorityKeyIdentifier");
		if (h.cls == CLS_CONT && h.tag == 0 && !h.cons) {
			kid = rd_next(&i, "keyIdentifier");
			haskid = 1;
			nline++;
		}
	}
	if (haskid && print) {
		ext_cont(4);
		if (rd_more(&i)) fputs("keyid:", stdout);
		put_colon_hex(content(&kid, b), kid.len);
	}
	if (rd_more(&i)) {
		Hdr h = rd_peek(&i, "authorityKeyIdentifier");
		if (h.cls == CLS_CONT && h.tag == 1 && h.cons) {
			rd_next(&i, "authorityCertIssuer");
			Rd gi = rd_in(&i, &h);
			if (!rd_more(&gi)) return 0;
			Rd scan = gi;
			while (rd_more(&scan)) {
				Hdr g = rd_next(&scan, "general name");
				if (!gn_render(&scan, &g, DN_SLASH)) return 0;
				nline++;
			}
			while (print && rd_more(&gi)) {
				Hdr g = rd_next(&gi, "general name");
				ext_cont(4);
				gn_put(&gi, &g, DN_SLASH);
			}
		}
	}
	if (rd_more(&i)) {
		Hdr h = rd_next(&i, "authorityCertSerialNumber");
		/* Refused rather than declined, which is the line
		 * policyConstraints already takes with its second field. A
		 * third element that is not the [2] serial is not an
		 * AuthorityKeyIdentifier at all, and openssl's own decoder
		 * fails on one and prints the extension's raw octets, so
		 * there is no rendering of it to agree with.
		 *
		 * It was a decline, and that made one input's outcome depend
		 * on a hash. Corrupting the keyIdentifier's length octet to
		 * 00 in the certificate the corruption sweep generates leaves
		 * its twenty octets as trailing bytes of this SEQUENCE, and
		 * those octets are a SHA-1 of the public key, fresh every
		 * run. If the first two happen to form a header that fits in
		 * the remaining eighteen, derx read an element, declined, and
		 * exited 0; otherwise it refused. Measured over twelve freshly
		 * generated certificates: 2 exited 0 and 10 refused, so the
		 * sweep's exact split was right five times in six. Refusing
		 * either way makes it 12 of 12. */
		if (h.cls != CLS_CONT || h.tag != 2 || h.cons)
			die("authorityKeyIdentifier: expected [2] primitive at %zu",
			    h.off);
		nline++;
		if (print) {
			ext_cont(4);
			fputs("serial:", stdout);
			/* X.690 8.14.4 again: the implicit tag replaced the
			 * INTEGER's and left the content octets alone, so the
			 * INTEGER rules apply to them unchanged. */
			put_int_mag(content(&h, b), h.len, ":", 0);
		}
	}
	rd_end(&i, "authorityKeyIdentifier");
	return nline;
}

/* Returns 0 if this extension is one derx does not decode, in which case
 * nothing was printed. */
static int print_ext_value(const char *dotted, const Rd *r, const Hdr *oct) {
	const uint8_t *b = r->b;
	Rd v = rd_in(r, oct);
	ext_inline = 0;
	ext_first = 1;

	if (strcmp(dotted, "2.5.29.19") == 0) {        /* Basic Constraints */
		Hdr s = rd_next(&v, "basicConstraints");
		expect(&s, CLS_UNIV, 16, 1, "basicConstraints");
		rd_end(&v, "basicConstraints");
		Rd i = rd_in(&v, &s);
		int ca = 0;
		unsigned long plen = 0;
		int has_plen = 0;
		if (rd_more(&i)) {
			Hdr h = rd_peek(&i, "basicConstraints");
			if (h.cls == CLS_UNIV && h.tag == 1) {
				rd_next(&i, "cA");
				bool_true_or_die(&h, b, "cA");
				ca = 1;
			}
		}
		if (rd_more(&i)) {
			Hdr h = rd_next(&i, "pathLenConstraint");
			plen = small_int(&h, b);
			has_plen = 1;
		}
		rd_end(&i, "basicConstraints");
		printf("CA:%s", ca ? "TRUE" : "FALSE");
		if (has_plen) printf(", pathlen:%lu", plen);
		return 1;
	}
	if (strcmp(dotted, "2.5.29.15") == 0) {        /* Key Usage */
		Hdr s = rd_next(&v, "keyUsage");
		expect(&s, CLS_UNIV, 3, 0, "keyUsage");
		rd_end(&v, "keyUsage");
		put_bitnames(&s, b, ku_name, "keyUsage");
		return 1;
	}
	if (strcmp(dotted, "2.5.29.37") == 0) {        /* Extended Key Usage */
		Hdr s = rd_next(&v, "extendedKeyUsage");
		expect(&s, CLS_UNIV, 16, 1, "extendedKeyUsage");
		rd_end(&v, "extendedKeyUsage");
		Rd i = rd_in(&v, &s);
		int printed = 0;
		while (rd_more(&i)) {
			Hdr h = rd_next(&i, "key purpose");
			char txt[oid_len(&h, b) + 1];
			const char *d = oid_of(&h, b, txt);
			const char *ln = oid_ln(d);
			printf("%s%s", printed ? ", " : "", ln ? ln : d);
			printed = 1;
		}
		return 1;
	}
	if (strcmp(dotted, "2.5.29.54") == 0) {        /* Inhibit Any Policy */
		/* RFC 5280 4.2.1.14: the whole value is SkipCerts, an INTEGER,
		 * and openssl prints the number on one line under the name.
		 * The shortest of the extensions this format can hold, which
		 * is why it is the one of the four in milestone 2 that landed
		 * first. */
		Hdr s = rd_next(&v, "inhibitAnyPolicy");
		expect(&s, CLS_UNIV, 2, 0, "inhibitAnyPolicy");
		rd_end(&v, "inhibitAnyPolicy");
		printf("%lu", small_int(&s, b));
		return 1;
	}
	if (strcmp(dotted, "2.5.29.36") == 0) {        /* Policy Constraints */
		/* RFC 5280 4.2.1.11: SEQUENCE of two optional IMPLICIT
		 * SkipCerts, [0] requireExplicitPolicy and [1]
		 * inhibitPolicyMapping. openssl keeps both on one line with a
		 * comma between them, measured with each field alone and with
		 * both, so the one-line format holds every shape this
		 * extension has. */
		Hdr s = rd_next(&v, "policyConstraints");
		expect(&s, CLS_UNIV, 16, 1, "policyConstraints");
		rd_end(&v, "policyConstraints");
		Rd i = rd_in(&v, &s);
		int printed = 0;
		if (rd_more(&i)) {
			Hdr h = rd_peek(&i, "policyConstraints");
			if (h.cls == CLS_CONT && h.tag == 0 && !h.cons) {
				rd_next(&i, "requireExplicitPolicy");
				printf("Require Explicit Policy:%lu",
				       int_value(&h, b));
				printed = 1;
			}
		}
		if (rd_more(&i)) {
			Hdr h = rd_next(&i, "inhibitPolicyMapping");
			if (h.cls != CLS_CONT || h.tag != 1 || h.cons)
				die("policyConstraints: expected [1] primitive at %zu",
				    h.off);
			printf("%sInhibit Policy Mapping:%lu",
			       printed ? ", " : "", int_value(&h, b));
			printed = 1;
		}
		rd_end(&i, "policyConstraints");
		/* RFC 5280 forbids an empty one and nothing here can build
		 * one: openssl's generator will not emit it, so there is no
		 * input to measure what openssl prints for it. Declined
		 * rather than refused, since a refusal with no oracle behind
		 * it would be a divergence derx invented. */
		return printed;
	}
	if (strcmp(dotted, "2.5.29.14") == 0) {        /* Subject Key Identifier */
		Hdr s = rd_next(&v, "subjectKeyIdentifier");
		expect(&s, CLS_UNIV, 4, 0, "subjectKeyIdentifier");
		rd_end(&v, "subjectKeyIdentifier");
		put_colon_hex(content(&s, b), s.len);
		return 1;
	}
	if (strcmp(dotted, "2.5.29.35") == 0) {        /* Authority Key Identifier */
		/* RFC 5280 4.2.1.1: SEQUENCE of three optional fields, [0]
		 * keyIdentifier, [1] authorityCertIssuer and [2]
		 * authorityCertSerialNumber. Walked twice by akid_walk(),
		 * once to count its lines and once to print them. */
		Hdr s = rd_next(&v, "authorityKeyIdentifier");
		expect(&s, CLS_UNIV, 16, 1, "authorityKeyIdentifier");
		rd_end(&v, "authorityKeyIdentifier");
		int n = akid_walk(rd_in(&v, &s), b, 0);
		if (n == 0) return 0;
		ext_inline = n == 1;
		return akid_walk(rd_in(&v, &s), b, 1) > 0;
	}
	if (strcmp(dotted, "2.5.29.17") == 0) {        /* Subject Alternative Name */
		Hdr s = rd_next(&v, "subjectAltName");
		expect(&s, CLS_UNIV, 16, 1, "subjectAltName");
		rd_end(&v, "subjectAltName");
		Rd i = rd_in(&v, &s);
		/* One unsupported GeneralName kind makes the whole value
		 * undecoded rather than a partial list, because a partial list
		 * of the names a certificate is valid for is worse than none. */
		Rd scan = i;
		while (rd_more(&scan)) {
			Hdr h = rd_next(&scan, "general name");
			if (!gn_render(&scan, &h, DN_SLASH)) return 0;
		}
		int printed = 0;
		while (rd_more(&i)) {
			Hdr h = rd_next(&i, "general name");
			if (printed) fputs(", ", stdout);
			printed = 1;
			gn_put(&i, &h, DN_SLASH);
		}
		return printed;
	}
	if (strcmp(dotted, "2.5.29.30") == 0) {        /* Name Constraints */
		/* RFC 5280 4.2.1.10: a SEQUENCE of two optional IMPLICIT
		 * GeneralSubtrees, [0] permitted and [1] excluded. openssl
		 * writes "Permitted:" and "Excluded:" at four spaces with
		 * each subtree's base at six, permitted first whatever order
		 * the config asked for, and prints nothing at all for a
		 * subtree's minimum or maximum. That last one is measured
		 * rather than assumed: a hand-built subtree carrying a
		 * minimum of 1 prints just its base and openssl exits 0. derx
		 * reads both fields and prints nothing for them, which is
		 * what it already does with an AlgorithmIdentifier's
		 * parameters, and reading them is what puts them through the
		 * INTEGER rules.
		 *
		 * The iPAddress base is a different rendering from a
		 * subjectAltName's. Here it is eight octets or thirty-two,
		 * printed as "IP:address/mask"; there it is four or sixteen,
		 * printed as "IP Address:address". Measured both ways, and
		 * they are different code in openssl too.
		 *
		 * No one-line form: the shortest value is a "Permitted:" line
		 * and one subtree under it. */
		Hdr s = rd_next(&v, "nameConstraints");
		expect(&s, CLS_UNIV, 16, 1, "nameConstraints");
		rd_end(&v, "nameConstraints");
		for (int pass = 0; pass < 2; pass++) {
			Rd i = rd_in(&v, &s);
			int n = 0;
			for (unsigned which = 0; which < 2; which++) {
				if (!rd_more(&i)) break;
				Hdr gs = rd_peek(&i, "nameConstraints");
				if (gs.cls != CLS_CONT || gs.tag != which || !gs.cons)
					continue;
				rd_next(&i, "generalSubtrees");
				Rd sub = rd_in(&i, &gs);
				if (!rd_more(&sub)) return 0;
				if (pass) {
					ext_cont(4);
					fputs(which == 0 ? "Permitted:" : "Excluded:",
					      stdout);
				}
				n++;
				while (rd_more(&sub)) {
					Hdr st = rd_next(&sub, "generalSubtree");
					expect(&st, CLS_UNIV, 16, 1, "generalSubtree");
					Rd sr = rd_in(&sub, &st);
					Hdr base = rd_next(&sr, "base");
					int isip = base.cls == CLS_CONT &&
						   !base.cons && base.tag == 7 &&
						   (base.len == 8 || base.len == 32);
					if (!isip && !gn_render(&sr, &base, DN_SPACED)) return 0;
					if (rd_more(&sr)) {
						Hdr m = rd_peek(&sr, "minimum");
						if (m.cls == CLS_CONT && m.tag == 0 &&
						    !m.cons) {
							rd_next(&sr, "minimum");
							int_value(&m, b);
						}
					}
					if (rd_more(&sr)) {
						Hdr m = rd_next(&sr, "maximum");
						if (m.cls != CLS_CONT || m.tag != 1 ||
						    m.cons)
							return 0;
						int_value(&m, b);
					}
					rd_end(&sr, "generalSubtree");
					n++;
					if (!pass) continue;
					ext_cont(6);
					if (isip) {
						const uint8_t *p = content(&base, b);
						size_t half = base.len / 2;
						fputs("IP:", stdout);
						put_ip(p, half);
						putchar('/');
						put_ip(p + half, half);
					} else {
						gn_put(&sr, &base, DN_SPACED);
					}
				}
			}
			if (n == 0) return 0;
			rd_end(&i, "nameConstraints");
		}
		return 1;
	}
	if (strcmp(dotted, "2.5.29.16") == 0) {        /* Private Key Usage Period */
		/* RFC 3280 4.2.1.4, dropped from RFC 5280: a SEQUENCE of two
		 * optional IMPLICIT GeneralizedTimes. openssl writes
		 * "Not Before: " and "Not After: " on one line with a comma
		 * between them when both are there, measured with each field
		 * alone and with both.
		 *
		 * PLAN.md had this blocked on there being no way to build the
		 * bytes: `openssl req -addext privateKeyUsagePeriod=...`
		 * refuses the argument and nothing in the trust store carries
		 * one. True of the name form, and not of
		 * `-addext 2.5.29.16=DER:30:22:80:0F:...`, which hands openssl
		 * the content octets directly. `openssl x509 -ext` then names
		 * it `privateKeyUsagePeriod`, so the oracle is the same one
		 * the other ten extensions use. */
		Hdr s = rd_next(&v, "privateKeyUsagePeriod");
		expect(&s, CLS_UNIV, 16, 1, "privateKeyUsagePeriod");
		rd_end(&v, "privateKeyUsagePeriod");
		Rd i = rd_in(&v, &s);
		int printed = 0;
		for (unsigned want = 0; want < 2; want++) {
			if (!rd_more(&i)) break;
			Hdr h = rd_peek(&i, "privateKeyUsagePeriod");
			if (h.cls != CLS_CONT || h.tag != want || h.cons)
				continue;
			rd_next(&i, "privateKeyUsagePeriod");
			/* X.690 8.14.4: an implicit tag replaces the universal
			 * one and leaves the content octets alone, so these
			 * are GeneralizedTimes that do not say so. print_time()
			 * dispatches on the tag, and is handed the one the
			 * base type would have carried, which is also what
			 * keeps its length rule on them. */
			Hdr g = h;
			g.cls = CLS_UNIV;
			g.tag = 24;
			printf("%sNot %s: ", printed ? ", " : "",
			       want == 0 ? "Before" : "After");
			print_time(&g, b, want == 0 ? "notBefore" : "notAfter");
			printed = 1;
		}
		rd_end(&i, "privateKeyUsagePeriod");
		return printed;
	}
	if (strcmp(dotted, "2.5.29.32") == 0) {        /* Certificate Policies */
		/* RFC 5280 4.2.1.4: SEQUENCE OF PolicyInformation. Walked
		 * twice by cp_walk(), once to decide and once to print. */
		Hdr s = rd_next(&v, "certificatePolicies");
		expect(&s, CLS_UNIV, 16, 1, "certificatePolicies");
		rd_end(&v, "certificatePolicies");
		int n = cp_walk(rd_in(&v, &s), b, 0);
		if (n == 0) return 0;
		ext_inline = n == 1;
		return cp_walk(rd_in(&v, &s), b, 1) > 0;
	}
	if (strcmp(dotted, "2.5.29.31") == 0) {        /* CRL Distribution Points */
		/* RFC 5280 4.2.1.13: SEQUENCE OF DistributionPoint, each a
		 * SEQUENCE of three optional fields, [0] distributionPoint,
		 * [1] reasons and [2] cRLIssuer. The first is itself a CHOICE
		 * of [0] fullName and [1] nameRelativeToCRLIssuer.
		 *
		 * openssl prints `    Full Name:` and then each name indented
		 * six, `    Reasons:` and the set bits' names indented six,
		 * and a blank line after every distribution point including
		 * the last. The blank is reproduced as an `ext+=` line with
		 * nothing after it, because the format is openssl's: measured,
		 * `openssl x509 -ext crlDistributionPoints` ends in two
		 * newlines on all 12 of the certificates here and on both
		 * generated fixtures, and no other extension's -ext output
		 * does.
		 *
		 * All three fields are optional, including the first: a point
		 * with a cRLIssuer and nothing else is what openssl's own
		 * decoder accepts and prints, measured.
		 *
		 * The blank line is the part that is not a label. openssl
		 * writes a newline before every point except the first, and
		 * print_distpoint terminates its last name with another, so a
		 * point whose last block is a Full Name or a Reasons ends with
		 * a blank line and one whose last block is a CRL Issuer does
		 * not: GENERAL_NAMES_print leaves its last line unterminated
		 * and the printer's own closing newline finishes it. Measured
		 * five ways, which is also where the old reading of this came
		 * from -- "a blank after every point including the last" is
		 * true of every certificate in the trust store and of a point
		 * ending in a cRLIssuer it is false. */
		Hdr s = rd_next(&v, "crlDistributionPoints");
		expect(&s, CLS_UNIV, 16, 1, "crlDistributionPoints");
		rd_end(&v, "crlDistributionPoints");
		Rd scan = rd_in(&v, &s);
		int ndp = 0;
		while (rd_more(&scan)) {
			Hdr dp = rd_next(&scan, "distributionPoint");
			expect(&dp, CLS_UNIV, 16, 1, "distributionPoint");
			Rd di = rd_in(&scan, &dp);
			if (!rd_more(&di)) return 0;
			if (dp_peek(&di, 0, 1)) {
				Hdr f = rd_next(&di, "distributionPoint");
				Rd ci = rd_in(&di, &f);
				Hdr ch = rd_next(&ci, "distributionPointName");
				if (ch.cls != CLS_CONT || !ch.cons) return 0;
				rd_end(&ci, "distributionPointName");
				Rd gi = rd_in(&ci, &ch);
				if (!rd_more(&gi)) return 0;
				if (ch.tag == 0) {
					while (rd_more(&gi)) {
						Hdr g = rd_next(&gi, "general name");
						if (!gn_render(&gi, &g, DN_SPACED))
							return 0;
					}
				} else if (ch.tag == 1) {
					if (!rdn_render(&ci, &ch)) return 0;
				} else {
					return 0;
				}
			}
			if (dp_peek(&di, 1, 0)) {
				Hdr r = rd_next(&di, "reasons");
				expect(&r, CLS_CONT, 1, 0, "reasons");
			}
			if (dp_peek(&di, 2, 1)) {
				Hdr ci2 = rd_next(&di, "cRLIssuer");
				Rd gi = rd_in(&di, &ci2);
				if (!rd_more(&gi)) return 0;
				while (rd_more(&gi)) {
					Hdr g = rd_next(&gi, "general name");
					if (!gn_render(&gi, &g, DN_SPACED)) return 0;
				}
			}
			rd_end(&di, "distributionPoint");
			ndp++;
		}
		if (ndp == 0) return 0;
		/* Always more than one line: the shortest distribution point
		 * is `Full Name:`, one name, and openssl's blank. */
		Rd i = rd_in(&v, &s);
		while (rd_more(&i)) {
			Hdr dp = rd_next(&i, "distributionPoint");
			Rd di = rd_in(&i, &dp);
			int issuer = 0;
			if (dp_peek(&di, 0, 1)) {
				Hdr f = rd_next(&di, "distributionPoint");
				Rd ci = rd_in(&di, &f);
				Hdr ch = rd_next(&ci, "distributionPointName");
				Rd gi = rd_in(&ci, &ch);
				ext_cont(4);
				fputs(ch.tag == 0 ? "Full Name:" : "Relative Name:",
				      stdout);
				if (ch.tag == 0) {
					while (rd_more(&gi)) {
						Hdr g = rd_next(&gi, "general name");
						ext_cont(6);
						gn_put(&gi, &g, DN_SPACED);
					}
				} else {
					ext_cont(6);
					put_rdn(&ci, &ch);
				}
			}
			if (dp_peek(&di, 1, 0)) {
				Hdr r = rd_next(&di, "reasons");
				ext_cont(4);
				fputs("Reasons:", stdout);
				ext_cont(6);
				put_bitnames(&r, b, reason_name, "reasons");
			}
			if (dp_peek(&di, 2, 1)) {
				Hdr ci2 = rd_next(&di, "cRLIssuer");
				Rd gi = rd_in(&di, &ci2);
				issuer = 1;
				ext_cont(4);
				fputs("CRL Issuer:", stdout);
				while (rd_more(&gi)) {
					Hdr g = rd_next(&gi, "general name");
					ext_cont(6);
					gn_put(&gi, &g, DN_SPACED);
				}
			}
			/* openssl's blank line, which a point ending in a CRL
			 * Issuer does not have. */
			if (!issuer) ext_cont(0);
		}
		return 1;
	}
	if (strcmp(dotted, "1.3.6.1.5.5.7.1.1") == 0) {  /* Authority Info Access */
		/* RFC 5280 4.2.2.1: SEQUENCE OF AccessDescription, each an
		 * accessMethod OID and an accessLocation GeneralName. openssl
		 * prints one line per description, indented four, as
		 * "<method> - <location>", with the method named from the same
		 * table as everything else and left as digits when it has no
		 * name. Every certificate carrying one needs more than one
		 * line, so this is the first user of the ext+= form.
		 *
		 * Scanned before anything is printed, for the reason the
		 * subjectAltName list is: half a list of where to ask about
		 * revocation is worse than none of it. */
		Hdr s = rd_next(&v, "authorityInfoAccess");
		expect(&s, CLS_UNIV, 16, 1, "authorityInfoAccess");
		rd_end(&v, "authorityInfoAccess");
		Rd scan = rd_in(&v, &s);
		int nad = 0;
		while (rd_more(&scan)) {
			Hdr ad = rd_next(&scan, "accessDescription");
			expect(&ad, CLS_UNIV, 16, 1, "accessDescription");
			Rd di = rd_in(&scan, &ad);
			Hdr m = rd_next(&di, "accessMethod");
			char mtxt[oid_len(&m, b) + 1];
			oid_of(&m, b, mtxt);
			Hdr loc = rd_next(&di, "accessLocation");
			rd_end(&di, "accessDescription");
			if (!gn_render(&di, &loc, DN_SLASH)) return 0;
			nad++;
		}
		if (nad == 0) return 0;
		/* One line per access description, so a certificate with a
		 * single one is a value openssl renders on one line. None
		 * here is, which is exactly why the count is taken rather
		 * than assumed. */
		ext_inline = nad == 1;
		Rd i = rd_in(&v, &s);
		int printed = 0;
		while (rd_more(&i)) {
			Hdr ad = rd_next(&i, "accessDescription");
			Rd di = rd_in(&i, &ad);
			Hdr m = rd_next(&di, "accessMethod");
			char mtxt[oid_len(&m, b) + 1];
			const char *md = oid_of(&m, b, mtxt);
			const char *mln = oid_ln(md);
			Hdr loc = rd_next(&di, "accessLocation");
			ext_cont(4);
			printf("%s - ", mln ? mln : md);
			gn_put(&di, &loc, DN_SLASH);
			printed = 1;
		}
		return printed;
	}
	return 0;
}

/* ------------------------------------------------------------- derx cert */

static void cmd_cert(const uint8_t *b, size_t n) {
	if (n == 0) die("empty input: no certificate");
	Rd file;
	file.b = b;
	file.i = 0;
	file.end = n;
	Hdr certh = rd_next(&file, "Certificate");
	expect(&certh, CLS_UNIV, 16, 1, "Certificate");
	rd_end(&file, "Certificate");
	Rd cert = rd_in(&file, &certh);

	Hdr tbsh = rd_next(&cert, "TBSCertificate");
	expect(&tbsh, CLS_UNIV, 16, 1, "TBSCertificate");
	Rd tbs = rd_in(&cert, &tbsh);

	/* version [0] EXPLICIT INTEGER DEFAULT v1. Absent means v1, which is
	 * the only field in the structure whose absence carries a value. */
	unsigned long version = 1;
	Hdr h = rd_peek(&tbs, "version");
	if (h.cls == CLS_CONT && h.tag == 0 && h.cons) {
		rd_next(&tbs, "version");
		Rd vr = rd_in(&tbs, &h);
		Hdr vi = rd_next(&vr, "version");
		rd_end(&vr, "version");
		version = small_int(&vi, b) + 1;
	}
	printf("version=%lu\n", version);

	Hdr serial = rd_next(&tbs, "serialNumber");
	expect(&serial, CLS_UNIV, 2, 0, "serialNumber");
	fputs("serial=", stdout);
	print_int(content(&serial, b), serial.len);
	putchar('\n');

	Hdr sigalg = rd_next(&tbs, "signature");
	expect(&sigalg, CLS_UNIV, 16, 1, "signature");
	{
		Rd ar = rd_in(&tbs, &sigalg);
		Hdr o = rd_next(&ar, "signature algorithm");
		char txt[oid_len(&o, b) + 1];
		const char *d = oid_of(&o, b, txt);
		const char *ln = oid_ln(d);
		printf("sigalg=%s\n", ln ? ln : d);
		alg_params(&ar, "signature algorithm");
	}

	Hdr issuer = rd_next(&tbs, "issuer");
	fputs("issuer=", stdout);
	print_name(&tbs, &issuer, "issuer");
	putchar('\n');

	Hdr val = rd_next(&tbs, "validity");
	expect(&val, CLS_UNIV, 16, 1, "validity");
	{
		Rd vr = rd_in(&tbs, &val);
		Hdr nb = rd_next(&vr, "notBefore");
		Hdr na = rd_next(&vr, "notAfter");
		rd_end(&vr, "validity");
		fputs("notBefore=", stdout);
		print_time(&nb, b, "notBefore");
		fputs("\nnotAfter=", stdout);
		print_time(&na, b, "notAfter");
		putchar('\n');
	}

	Hdr subject = rd_next(&tbs, "subject");
	fputs("subject=", stdout);
	print_name(&tbs, &subject, "subject");
	putchar('\n');

	Hdr spki = rd_next(&tbs, "subjectPublicKeyInfo");
	expect(&spki, CLS_UNIV, 16, 1, "subjectPublicKeyInfo");
	{
		Rd sr = rd_in(&tbs, &spki);
		Hdr algh = rd_next(&sr, "public key algorithm");
		expect(&algh, CLS_UNIV, 16, 1, "public key algorithm");
		Hdr keyh = rd_next(&sr, "subjectPublicKey");
		expect(&keyh, CLS_UNIV, 3, 0, "subjectPublicKey");
		rd_end(&sr, "subjectPublicKeyInfo");

		Rd ar = rd_in(&sr, &algh);
		Hdr o = rd_next(&ar, "public key algorithm");
		char txt[oid_len(&o, b) + 1];
		const char *d = oid_of(&o, b, txt);
		const char *ln = oid_ln(d);
		printf("keyalg=%s\n", ln ? ln : d);

		/* A BIT STRING's first content octet counts the unused bits in
		 * its last. For a key it is always zero, and if it is not then
		 * the bytes below are not what they claim to be. */
		if (keyh.len == 0) die("subjectPublicKey: empty BIT STRING");
		if (content(&keyh, b)[0] != 0)
			die("subjectPublicKey: %u unused bits, expected 0",
			    content(&keyh, b)[0]);

		if (strcmp(d, "1.2.840.113549.1.1.1") == 0) {
			Rd kr;
			kr.b = b;
			kr.i = keyh.off + keyh.hl + 1;
			kr.end = keyh.off + keyh.hl + keyh.len;
			Hdr s = rd_next(&kr, "RSAPublicKey");
			expect(&s, CLS_UNIV, 16, 1, "RSAPublicKey");
			rd_end(&kr, "RSAPublicKey");
			Rd ir = rd_in(&kr, &s);
			Hdr mod = rd_next(&ir, "modulus");
			expect(&mod, CLS_UNIV, 2, 0, "modulus");
			/* The exponent is read, and nothing may follow it.
			 * rd_end() is the rule that a structure holds exactly
			 * the components its definition gives it, and it was
			 * applied to the BIT STRING's content on the line
			 * above and not inside the RSAPublicKey -- so a key
			 * with no publicExponent at all, or with a NULL after
			 * it, had its modulus measured and printed as a key
			 * size. openssl declines to load either key and
			 * states no size, so that was derx answering where
			 * the oracle would not. */
			Hdr pex = rd_next(&ir, "publicExponent");
			expect(&pex, CLS_UNIV, 2, 0, "publicExponent");
			int_check(content(&pex, b), pex.len);
			rd_end(&ir, "RSAPublicKey");
			printf("keybits=%lu\n", int_bits(&mod, b));
		} else if (strcmp(d, "1.2.840.10045.2.1") == 0) {
			Hdr par = rd_next(&ar, "EC parameters");
			char ct[oid_len(&par, b) + 1];
			const char *cd = oid_of(&par, b, ct);
			unsigned bits = 0;
			for (size_t i = 0; i < sizeof curvebits / sizeof *curvebits; i++)
				if (strcmp(curvebits[i].oid, cd) == 0)
					bits = curvebits[i].bits;
			if (bits) printf("keybits=%u\n", bits);
			else fputs("keybits=-\n", stdout);
		} else {
			/* Ed25519 is the live example: openssl prints
			 * "ED25519 Public-Key:" with no bit count, so there is
			 * no number here for the oracle to agree with. */
			fputs("keybits=-\n", stdout);
		}
		/* After the dispatch, because the EC branch reads the curve
		 * OID out of this cursor and the others leave the NULL. */
		alg_params(&ar, "public key algorithm");
	}

	/* issuerUniqueID [1] and subjectUniqueID [2] are both IMPLICIT BIT
	 * STRINGs from X.509 v2 that RFC 5280 tells conforming CAs not to
	 * emit. Skipped rather than printed, and only after v2 or later. */
	while (rd_more(&tbs)) {
		Hdr t = rd_peek(&tbs, "TBSCertificate");
		if (t.cls == CLS_CONT && (t.tag == 1 || t.tag == 2) && !t.cons) {
			/* X.690 8.6.2.2 and 8.6.2.3 again. The rule that the
			 * first content octet counts unused bits, and so
			 * cannot exceed 7 and has to be there at all, reached
			 * keyUsage and then signatureValue; these are the
			 * other two BIT STRINGs in a certificate and the
			 * comment beside that fix named them. Skipping an
			 * element is not a reason to leave it unread: openssl
			 * puts the boundary in the same place here, measured,
			 * 7 unused bits read and 8 does not. */
			const char *w = t.tag == 1 ? "issuerUniqueID"
						   : "subjectUniqueID";
			if (t.len == 0)
				die("%s: BIT STRING with no unused-bits octet", w);
			if (content(&t, b)[0] > 7)
				die("%s: %u unused bits, at most 7 are possible",
				    w, content(&t, b)[0]);
			rd_next(&tbs, "uniqueID");
			continue;
		}
		break;
	}

	if (rd_more(&tbs)) {
		Hdr exts = rd_next(&tbs, "extensions");
		if (exts.cls != CLS_CONT || exts.tag != 3 || !exts.cons)
			die("extensions: expected [3] constructed at %zu", exts.off);
		Rd er = rd_in(&tbs, &exts);
		Hdr es = rd_next(&er, "extensions");
		expect(&es, CLS_UNIV, 16, 1, "extensions");
		rd_end(&er, "extensions");
		Rd lr = rd_in(&er, &es);
		while (rd_more(&lr)) {
			Hdr e = rd_next(&lr, "extension");
			expect(&e, CLS_UNIV, 16, 1, "extension");
			Rd ir = rd_in(&lr, &e);
			Hdr o = rd_next(&ir, "extnID");
			char txt[oid_len(&o, b) + 1];
			const char *d = oid_of(&o, b, txt);
			int crit = 0;
			Hdr next = rd_next(&ir, "extension");
			if (next.cls == CLS_UNIV && next.tag == 1) {
				bool_true_or_die(&next, b, "extension critical flag");
				crit = 1;
				next = rd_next(&ir, "extnValue");
			}
			expect(&next, CLS_UNIV, 4, 0, "extnValue");
			rd_end(&ir, "extension");
			const char *ln = oid_ln(d);
			printf("ext=%s:%s:", ln ? ln : d, crit ? "critical" : "-");
			if (!print_ext_value(d, &ir, &next)) putchar('?');
			putchar('\n');
		}
	}
	rd_end(&tbs, "TBSCertificate");

	/* The outer signatureAlgorithm and signatureValue are read only far
	 * enough to confirm the structure; derx does no cryptography, so
	 * neither one has a meaning it could print. */
	Hdr outer = rd_next(&cert, "signatureAlgorithm");
	expect(&outer, CLS_UNIV, 16, 1, "signatureAlgorithm");
	{
		/* Read, not printed. RFC 5280 4.1.1.2 says this has to equal
		 * the signature field inside the TBSCertificate, and derx
		 * does not check that -- but reading the OID at all is what
		 * puts it through the OID rules, and five of the fifteen
		 * certificates the corruption sweep found derx reading and
		 * openssl refusing were a byte in here. */
		Rd oar = rd_in(&cert, &outer);
		Hdr oalg = rd_next(&oar, "signatureAlgorithm");
		char txt[oid_len(&oalg, b) + 1];
		oid_of(&oalg, b, txt);
		alg_params(&oar, "signatureAlgorithm");
	}
	Hdr sigval = rd_next(&cert, "signatureValue");
	expect(&sigval, CLS_UNIV, 3, 0, "signatureValue");
	/* X.690 8.6.2.2: a BIT STRING's first content octet counts the unused
	 * bits in its last, so it cannot exceed 7, and 8.6.2.3 requires that
	 * octet to be there at all. A certificate holds five BIT STRINGs and
	 * this rule was on one of them: keyUsage has it, subjectPublicKey's
	 * stronger "exactly 0" covers its own case, and the signature had
	 * nothing. openssl draws the line in the same place, measured rather
	 * than assumed: it reads an unused count of 7 and refuses 8.
	 *
	 * Not "exactly 0" here. openssl reads 1 through 7 happily, so
	 * demanding 0 would be a divergence derx invented rather than a rule
	 * the oracle backs. */
	if (sigval.len == 0) die("signatureValue: BIT STRING with no unused-bits octet");
	if (content(&sigval, b)[0] > 7)
		die("signatureValue: %u unused bits, at most 7 are possible",
		    content(&sigval, b)[0]);
	rd_end(&cert, "Certificate");
}

/* ------------------------------------------------------------------- main */

static void usage(void) {
	fputs("usage: derx parse FILE | derx cert FILE   (FILE of - is stdin)\n",
	      stderr);
	exit(2);
}

int main(int argc, char **argv) {
	if (argc != 3) usage();
	/* The subcommand is checked before the file is opened, so a typo in
	 * the subcommand reports the typo rather than complaining about a
	 * file whose name was never meant to be one. */
	int docert = strcmp(argv[1], "cert") == 0;
	if (!docert && strcmp(argv[1], "parse") != 0) usage();
	size_t n;
	uint8_t *b = slurp(argv[2], &n);
#ifdef DERX_OVERREAD
	/* The witness for `make overread`, and never in a real build. slurp()
	 * reallocs the buffer down to the file's exact size, and nothing else
	 * in the suite can tell whether it still does: while it over-allocated
	 * 64 KiB, this read landed inside a live allocation and ASan had
	 * nothing to say, so make test-asan reported a clean run over an area
	 * smaller than it looked. The gate is the only witness to the fix, so
	 * the read is here rather than described in a comment. */
	fprintf(stderr, "derx: overread probe read %02x\n", b[n]);
#endif
	if (docert) cmd_cert(b, n);
	else cmd_parse(b, n);
	if (fflush(stdout) != 0) die("write error");
	free(b);
	return 0;
}
