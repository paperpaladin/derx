#!/usr/bin/env python3
"""Emit derx's OID long-name table from openssl's own obj_mac.h.

The 80 rows that used to be in derx.c were typed by hand against what openssl
printed back, which is correct and does not scale: obj_mac.h on this machine
holds 1,380 OBJ_ definitions, so an OID openssl names and derx does not is a
wrong answer rather than a decline, and the fuzzer counted 3 to 5 of them in
every 600 mutants.

Two things the header gives per object, and which one openssl prints depends
on the printer:

  i2a_ASN1_OBJECT, and so `asn1parse`, the extension names in `x509 -text`,
  an extended key usage, an access method, a registeredID and the type-id of
  an otherName, all go through OBJ_obj2txt with no_name 0, which is the LONG
  name where there is one and the short name where there is not.

  `x509 -nameopt RFC2253`, and so an attribute type inside a distinguished
  name, goes through OBJ_nid2sn, which is the SHORT name. 2.5.4.3 is
  `commonName` under the first and `CN` under the second.

This file emits the first column only. The short names stay in derx.c's
oidtab, where they are checked against RFC2253 output by a generated
certificate carrying every attribute type in the table.

Three names in obj_mac.h are not what the printer prints, which is why the
rule above is worth stating rather than assuming. 1.3.6.1.5.5.7.8.9 has the
long name `Smtp UTF8 Mailbox` and both GeneralName printers write
`SmtpUTF8Mailbox` for it, and 1.3.6.1.4.1.311.20.2.3 is `msUPN` and
`Microsoft User Principal Name` in the header and `UPN` in both printers.
Those are literals in openssl's own switch over five type-ids, not names out
of the object table, and derx carries them in othertab for the same reason.
So the table this emits is right for the fallback and wrong for the five, and
it is not consulted for the five.

Usage: t/oidgen.py [HEADER] > oidnames.h
       t/oidgen.py --short [HEADER]    the other column, as text
       t/oidgen.py --dotted [HEADER]   every dotted value, named or not
"""

import re
import sys

HEADER = "/usr/include/openssl/obj_mac.h"


def read(path):
    sn, ln, obj, nid, order = {}, {}, {}, {}, []
    with open(path) as f:
        for line in f:
            m = re.match(r'#\s*define\s+(SN|LN|NID|OBJ)_(\S+)\s+(.*?)\s*$', line)
            if not m:
                continue
            kind, name, val = m.groups()
            if kind == 'SN':
                sn[name] = val
            elif kind == 'LN':
                ln[name] = val
            elif kind == 'NID':
                nid[name] = val
            else:
                obj[name] = val
                order.append(name)
    return sn, ln, obj, nid, order


def string(sn, ln, table, name):
    """The string a SN_x or LN_x expands to, following macro aliases.

    Six GOST entries define SN_x as another SN_y rather than as a literal,
    so a single strip of the quotes reads the macro name as the name.
    """
    v = table.get(name)
    while v is not None and not v.startswith('"'):
        m = re.fullmatch(r'(SN|LN)_(\S+)', v)
        if m is None:
            return None
        v = (sn if m.group(1) == 'SN' else ln).get(m.group(2))
    return None if v is None else v.strip('"')


def arcs(obj, name, seen=()):
    """OBJ_x gives the arcs under its parent, so a dotted value is a chain."""
    if name in seen:
        raise SystemExit("oidgen: OBJ_%s is defined in terms of itself" % name)
    out = []
    for tok in obj[name].split(','):
        tok = tok.strip()
        if re.fullmatch(r'\d+L?', tok):
            out.append(int(tok.rstrip('L')))
        elif tok.startswith('OBJ_') and tok[4:] in obj:
            out.extend(arcs(obj, tok[4:], seen + (name,)))
        else:
            raise SystemExit("oidgen: %r in OBJ_%s" % (tok, name))
    return out


def rows(path, short=False):
    sn, ln, obj, nid, order = read(path)
    by_dotted = {}
    for name in order:
        a = arcs(obj, name)
        if len(a) < 2:
            # A single arc has no DER encoding: the first two are packed into
            # one octet as 40*X+Y, so openssl will not encode 1 or 2 either.
            continue
        long_ = string(sn, ln, ln, name) or string(sn, ln, sn, name)
        shrt = string(sn, ln, sn, name) or string(sn, ln, ln, name)
        nm = shrt if short else long_
        if nm is None:
            continue
        dotted = '.'.join(str(x) for x in a)
        # Two NIDs can carry the same OID: 1.3 is both identified-organization
        # (676) and org (379), and asn1parse prints `org`. Measured on that
        # one pair only, so if openssl ever disagrees the per-row diff in
        # t/run.sh is what says so.
        n = nid[name]
        while not n.isdigit():
            n = nid[n[4:]]
        old = by_dotted.get(dotted)
        if old is None or int(n) < old[1]:
            by_dotted[dotted] = (nm, int(n), long_, shrt)
    if short:
        return sorted((d, v[0]) for d, v in by_dotted.items())
    return sorted((d, v[2], v[3]) for d, v in by_dotted.items())


def dotted_values(path):
    """Every DER-encodable dotted value obj_mac.h defines, named or not.

    A per-row diff can only check the rows that are there. A row that should
    exist and does not is invisible to it, which is the shape the whole
    80-row table was in. t/run.sh subtracts the committed table from this to
    get the complement and requires openssl to print each of those in dotted
    form, so a name openssl has and derx has not is a failure whether it was
    dropped by the rule here or deleted from the file by hand.

    The subtraction is done against the committed file rather than against
    rows() for exactly that reason: computed here it would compare the
    generator with itself, and deleting a row from oidnames.h left it green.
    """
    sn, ln, obj, nid, order = read(path)
    out = set()
    for name in order:
        a = arcs(obj, name)
        if len(a) >= 2:
            out.add('.'.join(str(x) for x in a))
    return sorted(out)


def main(argv):
    argv = argv[1:]
    short = '--short' in argv
    if short:
        argv.remove('--short')
    every = '--dotted' in argv
    if every:
        argv.remove('--dotted')
    path = argv[0] if argv else HEADER
    try:
        if every:
            for dotted in dotted_values(path):
                sys.stdout.write(dotted + "\n")
            return 0
        table = rows(path, short)
    except OSError as e:
        sys.exit("oidgen: %s" % e)
    out = sys.stdout
    if short:
        # The other column, as plain text rather than C: derx.c holds 24 of
        # these by hand and t/run.sh checks them against this, which is the
        # only thing that would notice one drifting from openssl.
        for dotted, name in table:
            out.write("%s %s\n" % (dotted, name))
        return 0
    out.write("/* Generated by t/oidgen.py from openssl's obj_mac.h."
              " Do not edit by hand.\n *\n"
              " * Two columns, because which of openssl's names it prints"
              " depends on the\n * printer. ln is the long name falling back"
              " to the short one, which is what\n * i2a_ASN1_OBJECT gives and"
              " so what `asn1parse`, an extension name, an\n * extended key"
              " usage, an access method, a registeredID and an otherName's\n"
              " * type-id all take. sn is the short name falling back to the"
              " long one, which\n * is what OBJ_nid2sn gives and so what an"
              " attribute type inside a\n * distinguished name takes under"
              " -nameopt RFC2253. 2.5.4.3 is commonName\n * under the first"
              " and CN under the second. See t/oidgen.py. */\n")
    out.write("static const struct { const char *dotted, *ln, *sn; }"
              " oidln[] = {\n")
    for dotted, long_, shrt in table:
        out.write('\t{ "%s", "%s", "%s" },\n' % (dotted, long_, shrt))
    out.write("};\n#define NOIDLN ((int)(sizeof oidln / sizeof *oidln))\n")
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
