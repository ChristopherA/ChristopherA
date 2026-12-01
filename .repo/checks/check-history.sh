#!/bin/sh
# check-history.sh: check a self-rooted repository's history from its
# inception commit, under the draft spec's core and its role profile.
#
# Usage: check-history.sh [--main] [--old OLD] [--receipt [--known KNOWN]...] REV
#        check-history.sh --parse-signers [--keys] FILE...
#        check-history.sh --check-file KIND PATH...
#
#   REV        the branch, tag or commit to check, in the repository the
#              script is run in. Every commit reachable from REV is checked.
#   --main     REV is (or is to become) refs/heads/main: also apply the Main
#              rule and the Brought-in work rule to REV's first-parent chain.
#              Giving REV as "main" or "refs/heads/main" implies it.
#   --old OLD  OLD is the tip this ref had before (on a carrier, or before a
#              push). REV must descend from OLD, and with --main OLD must be
#              on REV's first-parent chain, so a merge cannot reroute main.
#   --receipt  also verify every commit not reachable from OLD (every commit
#              but the inception commit, without --old) at the current time,
#              not only at its own committer time, against every role file
#              its signature was needed for (commit, and recovery, policy or
#              main), so an expired key or certificate cannot sign a
#              backdated commit (the spec's Forge obligations 4; a client
#              runs it on push).
#   --known KNOWN
#              with --receipt, the receiver already holds the commit KNOWN,
#              so receipt skips it and its ancestors. Repeatable. Unlike
#              --old it does not require REV to descend from it: the
#              pre-push hook passes the remote's tracking refs, so a new
#              branch is checked at receipt only for the commits the remote
#              lacks.
#   --parse-signers FILE...
#              check only that every line of each allowed-signers FILE
#              parses (the signer-lines rule below), outside any history;
#              exit 0 when they all do, 1 naming the first that does not.
#              With --keys, standard output holds only, for each key line in
#              order, "TYPE BASE64 PRINCIPALS": its key and its principals
#              field as OpenSSH reads them (a quoted field without its
#              quotes), so a caller parses no signer line itself.
#   --check-file KIND PATH...
#              apply one file kind's form rule, below, to each PATH outside
#              any history, with history checking's rule text: contract (the
#              pin's form), xid (xid.md's form; its recordsXID and
#              derivedFrom are not compared with any key) or evidence (the
#              content name: PATH's last component, and the SHA-256 of its
#              bytes). Where a file sits, whether it is a regular file, who
#              signed it and when it was added are history's to check. Exit 0
#              when every PATH keeps the rule; 1 with 'check-history: file
#              PATH breaks the rule "RULE": DETAIL' at the first that does
#              not.
#
# It needs only the history and git built with SHA-1 collision detection,
# and it re-hashes every object in the repository with git fsck before it
# reads any, refusing the check on any error fsck reports.
# Signatures are verified by ssh-keygen (Apple's /usr/bin/ssh-keygen is
# enough; CHECK_HISTORY_SSH_KEYGEN names another) against allowed-signers
# files taken from the history itself, never the user's own. Replace refs and
# grafts are ignored, and a shallow clone is refused.
#
# The rules, in the spec's words where it has them:
#
# Core
#   - the repository is SHA-1: this version of the spec defines no SHA-256
#     repository, so one is refused before any commit is read;
#   - exactly one root commit, the inception commit, with the empty tree;
#   - the inception commit carries one SSH signature in the git namespace;
#     its key is the inception key; its committer name is that key's
#     fingerprint, and its author name and email equal its committer's (the
#     inception commit only; a later commit's author may differ); its message is the standard inception text, then a blank
#     line and "Signed-off-by: <fingerprint> <committer email>", byte for
#     byte;
#   - every commit carries no header named gpgsig-* (gpgsig-sha256 and the
#     like), which git leaves out of the signed payload, so one added to a
#     signed commit would make a new object whose signature still verifies;
#   - every later commit is signed, with one gpgsig header holding an
#     armored SSHSIG, version 1, namespace git, hash sha256 or sha512, by a key
#     of an accepted type (ssh-ed25519, sk-ssh-ed25519@openssh.com,
#     sk-ecdsa-sha2-nistp256@openssh.com, ecdsa-sha2-nistp256, or an OpenSSH
#     certificate on one of them); every sk- signature has the user-presence
#     flag (UP=1), with no exception: the allowed-signers format has no
#     no-touch-required option, ssh-keygen skips a line that says it, and
#     the signer-lines rule refuses one;
#   - the parent rule: the key is listed in .repo/config/signers/
#     allowed_commit_signers as that file stands in the commit's first
#     parent; while the first parent has no such file, the inception key is
#     the only allowed signer;
#   - once allowed_commit_signers exists in a commit's first parent, the
#     commit does not remove it or leave it as anything but a regular file,
#     before adoption too: the next commit would otherwise fall back to the
#     inception key, which the inception text says a later commit never
#     extends to. Emptying it is allowed;
#   - signer lines: a commit that adds or changes a file under
#     .repo/config/signers/ named allowed_*_signers leaves every line of it
#     parseable, judged over the whole file as it stands in that commit (an
#     unchanged line is judged again): blank, a # comment, or principals (a
#     word or a double-quoted string), optional comma-separated options
#     (cert-authority, namespaces="...", valid-after="TIME" and
#     valid-before="TIME", names in any case, each at most once), a key type
#     OpenSSH signs with (ssh-ed25519, sk-ssh-ed25519@openssh.com,
#     ecdsa-sha2-nistp256, -nistp384 or -nistp521,
#     sk-ecdsa-sha2-nistp256@openssh.com, ssh-rsa), and canonical base64 key
#     data whose blob's leading string is that key type, then an optional
#     comment. Released OpenSSH (10.5p1, 10.6p2) warns "bad options",
#     ignores such a line and reads on, so a grant would silently not work;
#     refusing it makes every checker agree.
#
# Role profile, from the first commit whose tree holds
# allowed_recovery_signers or allowed_policy_signers (the adopting commit):
#   - the adopting commit creates both files and .repo/config/contract.md;
#   - protected paths: everything under .repo/ except the open directory
#     .repo/endorsements/, plus .githooks/, .github/, .gitlab-ci.yml and
#     .radicle/, where forges look for their CI; agent state belongs outside
#     .repo/, as ordinary paths;
#   - a commit that changes a protected path changes nothing else and is not
#     a merge; a merge changes no protected path against any of its parents;
#   - a change to allowed_recovery_signers or allowed_policy_signers is
#     signed by a recovery signer; any other protected change by a policy
#     signer (each from the first parent; the inception key while the file is
#     absent there), except the succession rules below;
#   - after a protected change, allowed_commit_signers lists every recovery,
#     policy and main signer (a main signer it does not list could sign
#     nothing), every role file is a regular file, and only
#     allowed_commit_signers holds cert-authority lines (in any case);
#   - a recovery or policy signer's signature counts on a commit that changes
#     no protected path only if the key is also a main signer;
#   - role files (the four signer files, .repo/config/xid.md and
#     .repo/config/contract.md) are never removed once they exist in the
#     first parent;
#   - the pin: a commit that adds or changes .repo/config/contract.md (a
#     protected path, so a policy signer's) leaves it a regular file of one
#     or more lines of prose, the first not blank and none starting with #,
#     then a blank line, then exactly one field line as its last line,
#     newline-terminated: "# conformsTo: did:repo:" and a commit hash (40
#     lowercase hex characters, as this version defines SHA-1 repositories
#     only), then optionally ?versionId= and a commit hash. No other line starts with #, and only the field line is read.
#     The report says "not yet pinned" without a versionId, names the
#     version of the rules it checked under (CHECKER_SPEC_VERSION) and calls
#     the result provisional, and names the pin with one, beside the version
#     of the rules it checked under, since it applies only its own (this rule, unlike
#     the removal rule, applies before the role profile is adopted too, as
#     the signer-lines rule does);
#   - the XID: a commit that adds or changes .repo/config/xid.md (a
#     protected path) leaves it a regular file in the same shape, prose and
#     a blank line, then exactly two field lines as its last two lines, in
#     this order: "# recordsXID: " and 64 lowercase hex characters, and
#     "# derivedFrom: " and the inception key's text (key type, one space,
#     base64, no comment) byte for byte; recordsXID must be the XID the
#     checker computes from the inception commit's signing key (SHA-256 of
#     CBOR tag 40022 holding tag 40801 holding the key text, as
#     bc-components 0.31.1 XID::new derives it). The prose, and any ur:xid
#     form in it, is not read. Only commit two, a non-merge whose parent is
#     the inception commit and so signed by the inception key, may add the
#     file; a commit whose first parent lacks it is refused anywhere else,
#     so it cannot be added again after a removal either. Commit two's
#     message contains the XID as 64 lowercase hex characters. Like the pin,
#     this applies before the role profile is adopted too;
#   - succession: .repo/config/successor.md, which names a successor
#     repository, ends this one. The commit that adds it is signed by a
#     recovery signer (from the first parent; the inception key while
#     allowed_recovery_signers is absent there), a policy signature alone
#     not being enough, and changes no other path. No commit has a parent
#     whose tree holds the file, so that commit is the repository's last and
#     no commit descends from it. Like the pin, this applies before the role
#     profile is adopted too. The file's contents are not read;
#     .repo/config/predecessor.md is an ordinary protected path, a policy
#     signer's;
#   - evidence: a file a commit adds or changes under
#     .repo/config/signers/evidence/ sits directly in that directory, is a
#     regular file, and is content-named: 64 lowercase hex characters, the
#     SHA-256 of its bytes, then optionally one dot and an extension (a
#     lowercase ASCII letter, then lowercase letters, digits and hyphens).
#     Removing one is allowed. Like the pin, this applies before the role
#     profile is adopted too;
#   - look-alike paths: a commit adds no path that is not protected but would
#     be after case folding and normalization, and none that folds to the
#     same name as another protected path in its tree;
#   - top-level names: a commit adds no path, other than a protected path
#     itself, whose first component, unless it is .repo, .github,
#     .githooks, .gitlab-ci.yml or .radicle exactly, holds a backslash or a
#     tilde followed by a digit, or is one of those names once every
#     non-ASCII byte (0x80 and above) and then any trailing dots and spaces
#     are dropped and ASCII case is folded (forms that Windows, 8.3 short
#     names or a Unicode-aware file system may read as a protected name).
#     It reads bytes, so it needs no table of the code points git or HFS+
#     ignore, at the cost of over-refusing a few near-protected names: any
#     protected name with non-ASCII characters inserted, such as .rëpo
#     written decomposed (e and a combining diaeresis); .rëpo precomposed,
#     résumé.html and café/ pass;
#   - plain names: a commit adds no path, other than a protected path
#     itself, with a component under .repo/ (so in the open directory) that
#     holds a non-ASCII byte, a backslash, a trailing dot or space, or a
#     tilde followed by a digit;
#   - with --main, while allowed_main_signers exists in the first parent,
#     each commit on main's first-parent chain is signed by a main signer or
#     is a policy commit signed as above; before adoption there are no
#     policy commits, so every one, a change under .repo/ included, needs a
#     main signer;
#   - with --main, every commit a merge on main's first-parent chain brings
#     in is also signed by a key that holds its role in the merge's first
#     parent (Brought-in work).
#
# The rest of the XID profile, beyond xid.md's form, XID and commit, is not
# checked here; a history that adds xid.md is reported as such.
#
# Exit 0 with "check-history: checked N commits of REV ..." when every commit
# passes; 1 with 'check-history: commit SHA breaks the rule "RULE": DETAIL'
# at the first commit that fails, oldest first; 2 for a usage error or a
# history that cannot be read. POSIX sh.
set -u
set -f

prog=check-history
# The version of the spec's rules this checker implements, named in the
# report when a repository is not yet pinned.
CHECKER_SPEC_VERSION='0.2.0'
keygen=${CHECK_HISTORY_SSH_KEYGEN:-ssh-keygen}
sdir=.repo/config/signers
contract=.repo/config/contract.md
xid_file=.repo/config/xid.md
successor=.repo/config/successor.md
# The role files, by name: the four signer files, xid.md and contract.md.
# listed_files: the signer files whose keys allowed_commit_signers must
# list. signer_files: the four signer files, in $sdir, which are the role
# files less the two in .repo/config. kept_files: the files never removed
# once in the first parent, all six role files. adopt_files: what the
# adopting commit creates.
listed_files='allowed_recovery_signers allowed_policy_signers allowed_main_signers'
signer_files="$listed_files allowed_commit_signers"
kept_files="$signer_files xid.md contract.md"
adopt_files='allowed_recovery_signers allowed_policy_signers contract.md'
# role_path NAME: the path of the role file NAME.
role_path() {
	case $1 in (xid.md | contract.md) printf '.repo/config/%s' "$1" ;; (*) printf '%s/%s' "$sdir" "$1" ;; esac
}
# is_signer_role PATH: PATH is one of the four signer files.
is_signer_role() {
	for _rn in $signer_files; do [ "$1" = "$sdir/$_rn" ] && return 0; done
	return 1
}
kept_paths=$(for _rn in $kept_files; do role_path "$_rn"; printf '\n'; done)

work=
cleanup() { [ -n "$work" ] && rm -rf "$work"; }
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

cannot() {
	printf '%s: %s\n' "$prog" "$*" >&2
	exit 2
}
# breaks WHAT RULE DETAIL: the named failure of WHAT ("commit SHA", or "file
# PATH" in --check-file). broken COMMIT RULE DETAIL: a commit's.
breaks() {
	printf '%s: %s breaks the rule "%s": %s\n' "$prog" "$1" "$2" "$3" >&2
	exit 1
}
broken() { breaks "commit $1" "$2" "$3"; }
usage() {
	printf 'usage: check-history.sh [--main] [--old OLD] [--receipt [--known KNOWN]...] REV\n       check-history.sh --parse-signers [--keys] FILE...\n       check-history.sh --check-file contract|xid|evidence PATH...\n' >&2
	exit 2
}

main_mode=0 old= receipt=0 rev= parse_mode=0 known= keys_mode=0 file_kind=
while [ $# -gt 0 ]; do
	case $1 in
	(--main) main_mode=1 ;;
	(--old) [ $# -ge 2 ] && [ -n "$2" ] || usage; old=$2; shift ;;
	(--receipt) receipt=1 ;;
	(--known) [ $# -ge 2 ] && [ -n "$2" ] || usage; known="$known
$2"; shift ;;
	(--parse-signers) parse_mode=1 ;;
	(--keys) keys_mode=1 ;;
	(--check-file) [ $# -ge 2 ] || usage; file_kind=$2; shift ;;
	(--) shift; break ;;
	(-*) usage ;;
	(*) break ;;
	esac
	shift
done
if [ -n "$file_kind" ]; then
	case $file_kind in (contract | xid | evidence) ;; (*) usage ;; esac
	[ $# -ge 1 ] && [ "$main_mode$receipt$parse_mode$keys_mode" = 0000 ] && [ -z "$old$known" ] || usage
elif [ "$parse_mode" -eq 1 ]; then
	[ $# -ge 1 ] && [ "$main_mode$receipt" = 00 ] && [ -z "$old" ] || usage
else
	[ $# -eq 1 ] && [ -n "$1" ] && [ "$keys_mode" -eq 0 ] || usage
	[ -z "$known" ] || [ "$receipt" -eq 1 ] || usage
	rev=$1
	case $rev in (main | refs/heads/main) main_mode=1 ;; esac
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/check-history.XXXXXX") || cannot "cannot make a temporary directory"

# --- signer lines ----------------------------------------------------------------
# The awk program reads an allowed-signers file and prints, for each line that
# is neither blank nor a comment, "KEY N TYPE BASE64" when the line parses
# up to its key data, or "BAD N REASON" when it does not. With -v withca=1,
# each KEY line ends in 1 when the line has the cert-authority option, else 0;
# with -v withpr=1, in the principals field as OpenSSH reads it (a quoted
# field without its quotes). A line is
# principals (a word, or a double-quoted string), optional comma-separated
# options, a key type and base64 key data, then an optional comment. The
# options are cert-authority, namespaces="...", valid-after="TIME" and
# valid-before="TIME" (names in any case, as OpenSSH reads them; each at most
# once; TIME is YYYYMMDD, YYYYMMDDHHMM or YYYYMMDDHHMMSS, then an optional Z).
# A principals word holds no quote and the options hold no backslash: OpenSSH
# reads a quote inside a word as the start of a quoted string, and skips \"
# inside options, where this parser's quote scan would stop, so either would
# let the two readings of a line's key differ.
signer_awk='
function known(t) {
	return t == "ssh-ed25519" || t == "sk-ssh-ed25519@openssh.com" || t == "ecdsa-sha2-nistp256" ||
		t == "ecdsa-sha2-nistp384" || t == "ecdsa-sha2-nistp521" ||
		t == "sk-ecdsa-sha2-nistp256@openssh.com" || t == "ssh-rsa"
}
function ws(c) { return c == " " || c == "\t" }
function skipws() { while (p <= L && ws(substr(s, p, 1))) p++ }
function word(  st) { st = p; while (p <= L && !ws(substr(s, p, 1))) p++; return substr(s, st, p - st) }
function opts_ok(o,   i, c, q, cur, n, a, lo, nm, v, seen) {
	n = 0; cur = ""; q = 0
	for (i = 1; i <= length(o); i++) {
		c = substr(o, i, 1)
		if (c == "\"") q = !q
		if (c == "," && !q) { a[++n] = cur; cur = "" } else cur = cur c
	}
	a[++n] = cur
	for (i = 1; i <= n; i++) {
		lo = tolower(a[i])
		if (a[i] == "") return "its options hold an empty entry (a stray comma)"
		if (lo == "cert-authority") { nm = "cert-authority"; hasca = 1 }
		else if (lo ~ /^namespaces="[^"]*"$/) nm = "namespaces"
		else if (lo ~ /^valid-(after|before)="/) {
			nm = substr(lo, 1, index(lo, "=") - 1)
			v = substr(a[i], index(a[i], "=") + 1)
			if (v !~ /^"[0-9]+Z?"$/) return "its " nm " is not a quoted time"
			gsub(/[^0-9]/, "", v)
			if (length(v) != 8 && length(v) != 12 && length(v) != 14) return "its " nm " is not a quoted time"
		} else return "its option \"" a[i] "\" is not one OpenSSH defines for allowed signers (cert-authority, namespaces, valid-after, valid-before), or is malformed"
		if (nm in seen) return "it gives " nm " twice"
		seen[nm] = 1
	}
	return ""
}
function parse(   q, st, tok, r) {
	L = length(s); p = 1; hasca = 0
	skipws()
	if (p > L || substr(s, p, 1) == "#") return "-"
	if (s ~ /[\001-\010\012-\037\177]/) return "it holds a control character"
	if (substr(s, p, 1) == "\"") {
		q = index(substr(s, p + 1), "\"")
		if (!q) return "its quoted principals have no closing quote"
		pr = substr(s, p + 1, q - 1)
		p += q + 1
		if (p <= L && !ws(substr(s, p, 1))) return "its quoted principals run into the next field"
	} else {
		pr = word()
		if (index(pr, "\"")) return "its principals word holds a quote"
	}
	skipws()
	if (p > L) return "it names principals but no key"
	st = p
	tok = word()
	if (!known(tok)) {
		p = st; q = 0
		while (p <= L) { c = substr(s, p, 1); if (c == "\"") q = !q; else if (!q && ws(c)) break; p++ }
		if (index(substr(s, st, p - st), "\\")) return "its options hold a backslash"
		if (q) return "its options have an unclosed quote"
		r = opts_ok(substr(s, st, p - st))
		if (r != "") return r
		skipws()
		if (p > L) return "it has options but no key"
		tok = word()
		if (!known(tok)) return "its key type \"" tok "\" is not one OpenSSH signs with"
	}
	kt = tok
	skipws()
	if (p > L) return "it has a key type but no key data"
	kd = word()
	return ""
}
{ s = $0; r = parse(); if (r == "-") next; if (r != "") print "BAD", NR, r; else if (withca) print "KEY", NR, kt, kd, hasca; else if (withpr) print "KEY", NR, kt, kd, pr; else print "KEY", NR, kt, kd }'

# key_blob_bad TYPE BASE64: why the key data is not a TYPE key, or nothing
# when it is: BASE64 must be canonical base64 that decodes to a blob whose
# leading string is TYPE, and ssh-keygen must read the key.
key_blob_bad() {
	printf '%s\n' "$2" | LC_ALL=C grep -qE '^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$' &&
		[ -n "$2" ] || { printf 'its key data is not base64'; return 0; }
	printf '%s' "$2" | base64 -d >"$work/blob" 2>/dev/null || { printf 'its key data is not base64'; return 0; }
	_bl=$(od -An -v -tu1 -N4 "$work/blob" | awk '{ if (NF == 4) print $1 * 16777216 + $2 * 65536 + $3 * 256 + $4 }')
	_bn=$(wc -c <"$work/blob" | tr -d ' ')
	if [ -z "$_bl" ] || [ "$((_bl + 4))" -gt "$_bn" ]; then printf 'its key data holds no key type'; return 0; fi
	_bt=$(dd if="$work/blob" bs=1 skip=4 count="$_bl" 2>/dev/null | LC_ALL=C tr -c 'A-Za-z0-9@.-' '?')
	[ "$_bt" = "$1" ] || { printf 'its key data is a %s blob, not %s' "$_bt" "$1"; return 0; }
	printf '%s %s\n' "$1" "$2" | "$keygen" -lf - >/dev/null 2>&1 || printf 'ssh-keygen cannot read its key'
}
# signers_bad FILE: "line N: REASON" for the first line of the allowed-signers
# FILE that cannot be parsed; true when there is one.
signers_bad() {
	LC_ALL=C awk "$signer_awk" "$1" >"$work/parsed" || { printf 'it cannot be read'; return 0; }
	while read -r _kind _ln _a _b; do
		if [ "$_kind" = BAD ]; then printf 'line %s: %s%s' "$_ln" "$_a" "${_b:+ $_b}"; return 0; fi
		_why=$(key_blob_bad "$_a" "$_b")
		[ -z "$_why" ] || { printf 'line %s: %s' "$_ln" "$_why"; return 0; }
	done <"$work/parsed"
	return 1
}

if [ "$parse_mode" -eq 1 ]; then
	for f in "$@"; do
		[ -f "$f" ] || cannot "$f is not a file"
		if _bad=$(signers_bad "$f"); then
			printf '%s: %s cannot be parsed as allowed signers, at %s\n' "$prog" "$f" "$_bad" >&2
			exit 1
		fi
	done
	if [ "$keys_mode" -eq 1 ]; then
		for f in "$@"; do
			LC_ALL=C awk -v withpr=1 "$signer_awk" "$f" | LC_ALL=C awk '$1 == "KEY" { sub(/^KEY [0-9]+ /, ""); print }' ||
				cannot "cannot read $f"
		done
		exit 0
	fi
	printf '%s: every line parses in %s\n' "$prog" "$*"
	exit 0
fi

# --- file forms ------------------------------------------------------------------
# The form rules of three file kinds, which history checking applies to a
# file a commit adds or changes and --check-file applies to a file outside
# any history.
contract_rule='.repo/config/contract.md is prose, a blank line, then the field line "# conformsTo: did:repo:" and a commit hash, optionally ?versionId= and a commit hash, as its last line'
xid_rule='.repo/config/xid.md is prose, a blank line, then the field lines "# recordsXID: <64 lowercase hex>" and "# derivedFrom: <key type> <base64>" as its last two lines'
evidence_rule='a file in .repo/config/signers/evidence/ is a regular file directly in it, named by the SHA-256 of its bytes as 64 lowercase hex characters, then at most one extension'

# sha256_hex: the SHA-256 of standard input, as lowercase hex.
sha256_hex() {
	if command -v shasum >/dev/null 2>&1; then shasum -a 256; else sha256sum; fi | cut -d' ' -f1
}
# field_file_ok FILE N: FILE is lines of prose (the first not blank, none
# starting with #), a blank line, then N field lines as its last N lines,
# newline-terminated. Field line I goes, byte for byte, to $work/field.I.
# The prose is checked for shape alone.
field_file_ok() {
	[ "$(tail -c 1 "$1" | od -An -tx1 | tr -d ' \n')" = 0a ] || return 1
	_cn=$(LC_ALL=C tr -cd '\n' <"$1" | wc -c | tr -d ' ')
	[ "$_cn" -ge $(($2 + 2)) ] || return 1
	_fi=1
	while [ "$_fi" -le "$2" ]; do
		LC_ALL=C sed -n "$((_cn - $2 + _fi))p" "$1" >"$work/field.$_fi"
		_fi=$((_fi + 1))
	done
	# The line before them is empty.
	[ "$(LC_ALL=C sed -n "$((_cn - $2))p" "$1" | wc -c | tr -d ' ')" = 1 ] || return 1
	# The prose: the first line not blank, and no line starting with #.
	LC_ALL=C head -n "$((_cn - $2 - 1))" "$1" >"$work/prose"
	LC_ALL=C sed -n 1p "$work/prose" | LC_ALL=C grep -aq '[^[:space:]]' || return 1
	if LC_ALL=C grep -aq '^#' "$work/prose"; then return 1; fi
}
# field_line I: field line I as text; false when its bytes do not survive
# a shell variable (a NUL would be dropped).
field_line() {
	_fl=$(cat "$work/field.$1")
	printf '%s\n' "$_fl" | cmp -s - "$work/field.$1" || return 1
	printf '%s\n' "$_fl"
}

# contract_ok FILE: FILE is prose, a blank line, then its last line, the
# field line "# conformsTo: did:repo:<hash>" optionally followed by
# ?versionId=<hash> (each hash 40 lowercase hex characters). Sets
# contract_url to the field line's DID URL. Only the field line is read.
contract_ok() {
	field_file_ok "$1" 1 || return 1
	_field=$(field_line 1) || return 1
	printf '%s\n' "$_field" |
		LC_ALL=C grep -qxE '# conformsTo: did:repo:[0-9a-f]{40}(\?versionId=[0-9a-f]{40})?' || return 1
	contract_url=${_field#'# conformsTo: '}
}
# xid_ok FILE: FILE is prose, a blank line, then its last two lines, the
# field lines "# recordsXID: <64 lowercase hex>" and "# derivedFrom: <key
# type> <base64>[ <anything>]", in that order. Sets xid_recorded and
# xid_key to their values. Only the field lines are read.
xid_ok() {
	field_file_ok "$1" 2 || return 1
	_f1=$(field_line 1) && _f2=$(field_line 2) || return 1
	printf '%s\n' "$_f1" | LC_ALL=C grep -qxE '# recordsXID: [0-9a-f]{64}' || return 1
	printf '%s\n' "$_f2" | LC_ALL=C grep -qxE '# derivedFrom: [A-Za-z0-9@.-]+ [A-Za-z0-9+/=]+( .*)?' || return 1
	xid_recorded=${_f1#'# recordsXID: '}
	xid_key=${_f2#'# derivedFrom: '}
}
# evidence_name_ok NAME: NAME, an evidence file's name, is 64 lowercase hex
# characters, then optionally one dot and an extension (a lowercase letter,
# then lowercase letters, digits and hyphens).
evidence_name_ok() {
	case $1 in (*'
'*) return 1 ;; esac
	printf '%s\n' "$1" | LC_ALL=C grep -qxE '[0-9a-f]{64}(\.[a-z][a-z0-9-]*)?'
}

if [ -n "$file_kind" ]; then
	for f in "$@"; do
		[ -f "$f" ] || cannot "$f is not a file"
		case $file_kind in
		(contract)
			contract_ok "$f" ||
				breaks "file $f" "$contract_rule" "it ends \"$(tail -c 200 "$f" | LC_ALL=C tr -c ' -~' '?')\"" ;;
		(xid)
			xid_ok "$f" ||
				breaks "file $f" "$xid_rule" "it ends \"$(tail -c 300 "$f" | LC_ALL=C tr -c ' -~' '?')\"" ;;
		(evidence)
			_en=${f##*/}
			evidence_name_ok "$_en" ||
				breaks "file $f" "$evidence_rule" "its name is not 64 lowercase hex characters and at most one extension"
			_dg=$(sha256_hex <"$f") && [ -n "$_dg" ] || cannot "cannot compute the SHA-256 of $f"
			[ "$_dg" = "${_en%%.*}" ] || breaks "file $f" "$evidence_rule" "its SHA-256 is $_dg" ;;
		esac
	done
	printf '%s: checked the %s form of %s\n' "$prog" "$file_kind" "$*"
	exit 0
fi

# --- the repository ----------------------------------------------------------
GIT_NO_REPLACE_OBJECTS=1
export GIT_NO_REPLACE_OBJECTS
: >"$work/no-grafts"
GIT_GRAFT_FILE="$work/no-grafts"
# The empty graft file disables grafts; its deprecation advice is noise.
GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=advice.graftFileDeprecated GIT_CONFIG_VALUE_0=false
export GIT_GRAFT_FILE GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0

# g ARG...: git with signature checking pinned to ssh and to $keygen, and no
# signature or path decoration in its output.
g() {
	git -c gpg.format=ssh -c gpg.ssh.program="$keygen" -c log.showSignature=false \
		-c core.quotePath=false "$@"
}

git rev-parse --git-dir >/dev/null 2>&1 || cannot "not inside a git repository"
[ "$(git rev-parse --is-shallow-repository)" = false ] || cannot "this is a shallow clone; fetch the whole history first"
format=$(git rev-parse --show-object-format) || cannot "cannot read the object format"
case $format in
(sha1)
	git version --build-options 2>/dev/null | grep -qi 'sha1_dc' ||
		cannot "this git does not compute SHA-1 with collision detection (sha1dc); the spec requires it"
	empty_tree=4b825dc642cb6eb9a060e54bf8d69288fbee4904
	hash_name=SHA-1 ;;
(sha256) ;;
(*) cannot "unknown object format $format" ;;
esac

tip=$(git rev-parse --verify --quiet --end-of-options "$rev^{commit}") || cannot "$rev is not a commit in this repository"
if [ -n "$old" ]; then
	oldc=$(git rev-parse --verify --quiet --end-of-options "$old^{commit}") || cannot "--old $old is not a commit in this repository"
fi
# SHA-256 repositories are left to a later version of the spec (Object IDs),
# so one is refused here, before git's gpgsig-sha256 header reads as an
# unsigned commit.
[ "$format" = sha1 ] || broken "$tip" 'this version of the spec defines SHA-1 repositories only' "its object format is $format"

# Stored objects: git cat-file does not re-hash what it reads, so every
# object in the store is re-hashed first, by git fsck with this git's
# collision detection. Neither fsck.<msg-id> nor fsck.skipList in the
# repository's config can switch off a hash mismatch or a collision. fsck
# reads loose files directly, so a background gc (a commit can start one)
# that packs objects meanwhile makes it fail on files that moved: it waits
# while gc holds its lock (up to 30 s), and runs fsck again once after a
# failure. A bad object fails both runs.
objects_rule='every object in the repository hashes to its name, with SHA-1 collision detection (git fsck)'
gc_pid=$(git rev-parse --git-path gc.pid) || cannot "cannot read the repository's git directory"
gc_wait() {
	_w=0
	while [ -e "$gc_pid" ] && [ "$_w" -lt 30 ]; do sleep 1; _w=$((_w + 1)); done
}
fsck_ok() { gc_wait; g fsck --no-dangling --no-progress >"$work/fsck" 2>&1; }
if ! fsck_ok && ! fsck_ok; then
	broken "$tip" "$objects_rule" "git fsck reports: $(LC_ALL=C grep -av '^notice: ' "$work/fsck" | sed -n 1p | LC_ALL=C tr -c ' -~' '?')"
fi

# The standard inception text (the spec's Inception commit, rule 5).
cat >"$work/inception_text" <<'EOF'
Initialize repository and establish a @HASH@ root of trust

This commit is this repository's root of trust. The key that signs it, its inception key, asserts the origin of each commit it signs, and grants the authority to add commits to this repository through ./.repo/config/signers/allowed_commit_signers. The commit that first creates that file must be signed by the inception key; the keys it lists then hold that authority, including the authority to remove the inception key's. Once the file exists, every later commit must be signed by a key the file already lists, and so must every change to the file. A later commit may limit this authority, but never extend it.
EOF

# --- protected paths -----------------------------------------------------------
# is_protected PATH: PATH, as git names it, is a protected path. Only paths
# inside the open directory are open: a file named .repo/endorsements is
# protected. Agent state belongs outside .repo/, as ordinary paths.
is_protected() {
	case $1 in (.repo/endorsements/*) return 1 ;; esac
	protected_top "${1%%/*}"
}
# protected_top NAME: NAME is exactly one of the protected top-level names,
# the first components of every protected path.
protected_tops='.repo .githooks .github .gitlab-ci.yml .radicle'
protected_top() {
	for _pt in $protected_tops; do [ "$1" = "$_pt" ] && return 0; done
	return 1
}
# fold PATH: PATH as a case-insensitive file system may see it. ASCII is
# lowercased; the characters whose case folding or NFC reaches an ASCII
# letter (KELVIN SIGN, LONG S, dotted and dotless I) become that letter; the
# code points HFS+ ignores (U+200C-200F, U+202A-202E, U+206A-206F, U+FEFF)
# are dropped, as git's own .git protection drops them. Full NFC is not
# computed: no other sequence of non-ASCII characters normalizes to the
# ASCII names that make a path protected.
kelvin=$(printf '\342\204\252') longs=$(printf '\305\277')
idot=$(printf '\304\260') dotless=$(printf '\304\261')
ign1=$(printf '\342\200[\214-\217]') ign2=$(printf '\342\200[\252-\256]')
ign3=$(printf '\342\201[\252-\257]') ign4=$(printf '\357\273\277')
fold() {
	printf '%s\n' "$1" | LC_ALL=C sed -e "s/$kelvin/k/g" -e "s/$longs/s/g" \
		-e "s/$idot/i/g" -e "s/$dotless/i/g" -e "s/$ign1//g" -e "s/$ign2//g" \
		-e "s/$ign3//g" -e "s/$ign4//g" | LC_ALL=C tr 'A-Z' 'a-z'
}

# --- reading commits -------------------------------------------------------------
# u32 FILE OFFSET: the big-endian uint32 at OFFSET in FILE.
u32() {
	od -An -v -tu1 -j"$2" -N4 "$1" | tr -s ' \n' '  ' |
		awk '{ if (NF == 4) print $1 * 16777216 + $2 * 65536 + $3 * 256 + $4 }'
}

# read_commit C [DIR]: the raw object into DIR/raw (DIR is $work by default),
# its header (through the blank line) into DIR/head, its message into
# DIR/msg, its gpgsig armor into DIR/sig.asc and its signed payload (the
# object without the gpgsig header and its continuation lines) into
# DIR/payload. Sets nsig, the number of gpgsig headers, and nsigx, the number
# of headers named gpgsig-* (such as gpgsig-sha256), which git leaves out of
# the signed payload too. False when the object cannot be read.
read_commit() {
	_out=${2:-$work}
	git cat-file commit "$1" >"$_out/raw" 2>/dev/null || return 1
	_hl=$(LC_ALL=C awk '{ n += length($0) + 1 } $0 == "" { print n; f = 1; exit } END { if (!f) print -1 }' "$_out/raw")
	[ "$_hl" -gt 0 ] 2>/dev/null || return 1
	head -c "$_hl" "$_out/raw" >"$_out/head"
	tail -c +"$((_hl + 1))" "$_out/raw" >"$_out/msg"
	nsig=$(LC_ALL=C grep -c '^gpgsig ' "$_out/head")
	nsigx=$(LC_ALL=C grep -c '^gpgsig-' "$_out/head")
	sigx_name=$(LC_ALL=C sed -n 's/^\(gpgsig-[^ ]*\).*/\1/p' "$_out/head" | sed -n 1p)
	LC_ALL=C awk '
		/^gpgsig / { on = 1; sub(/^gpgsig /, ""); print; next }
		on && /^ / { sub(/^ /, ""); print; next }
		{ on = 0 }' "$_out/head" >"$_out/sig.asc"
	LC_ALL=C awk '
		/^gpgsig / { on = 1; next }
		on && /^ / { next }
		{ on = 0; print }' "$_out/head" >"$_out/payload"
	cat "$_out/msg" >>"$_out/payload"
}

# parse_sig: read the SSHSIG in $work/sig.asc. Sets sig_ver, sig_ns,
# sig_hash, key_type, key_b64 (the signing public key as in a signer line),
# sig_type and sig_flags (the FIDO flags byte, or -1 when the signature has
# none). False when it is not an armored SSHSIG.
parse_sig() {
	[ "$(sed -n '1p' "$work/sig.asc")" = '-----BEGIN SSH SIGNATURE-----' ] || return 1
	[ "$(sed -n '$p' "$work/sig.asc")" = '-----END SSH SIGNATURE-----' ] || return 1
	sed '1d;$d' "$work/sig.asc" | tr -d '\n' | base64 -d >"$work/sig.bin" 2>/dev/null || return 1
	_fields=$(od -An -v -tu1 "$work/sig.bin" | LC_ALL=C awk '
		{ for (i = 1; i <= NF; i++) b[n++] = $i }
		function u32(o) { return b[o] * 16777216 + b[o + 1] * 65536 + b[o + 2] * 256 + b[o + 3] }
		function str(o,  l, s, i) { l = u32(o); s = ""; for (i = 0; i < l; i++) s = s sprintf("%c", b[o + 4 + i]); return s }
		function ok(o) { return o + 4 <= n && o + 4 + u32(o) <= n }
		END {
			if (n < 10) exit 1
			if (sprintf("%c%c%c%c%c%c", b[0], b[1], b[2], b[3], b[4], b[5]) != "SSHSIG") exit 1
			ver = u32(6); o = 10
			if (!ok(o)) exit 1; pko = o; pkl = u32(o); o += 4 + pkl
			if (!ok(o)) exit 1; ns = str(o); o += 4 + u32(o)
			if (!ok(o)) exit 1; o += 4 + u32(o)
			if (!ok(o)) exit 1; ha = str(o); o += 4 + u32(o)
			if (!ok(o)) exit 1; so = o + 4; sl = u32(o); o += 4 + sl
			if (o != n) exit 1
			if (!ok(pko + 4)) exit 1; kt = str(pko + 4)
			if (!ok(so)) exit 1; st = str(so); p = so + 4 + u32(so)
			if (!ok(p)) exit 1; p += 4 + u32(p)
			fl = -1
			if (st ~ /^sk-/) { if (p + 5 != so + sl) exit 1; fl = b[p] }
			else if (p != so + sl) exit 1
			printf "%d %d %d %s %s %s %s %d\n", ver, pko + 4, pkl, ns, ha, kt, st, fl
		}') || return 1
	set -- $_fields
	[ $# -eq 8 ] || return 1
	sig_ver=$1 sig_ns=$4 sig_hash=$5 key_type=$6 sig_type=$7 sig_flags=$8
	dd if="$work/sig.bin" bs=1 skip="$2" count="$3" 2>/dev/null >"$work/key.bin"
	key_b64=$(base64 <"$work/key.bin" | tr -d '\n')
	[ -n "$key_b64" ]
}

# fingerprint "TYPE BASE64": the key's SHA256 fingerprint.
fingerprint() {
	_fp=$(printf '%s\n' "$1" | "$keygen" -lf - 2>/dev/null) || return 1
	set -- $_fp
	[ $# -ge 2 ] && [ -n "$2" ] || return 1
	printf '%s\n' "$2"
}

# xid_of "TYPE BASE64": the XID of an SSH key text, as bc-components 0.31.1
# XID::new derives it: SHA-256 of the CBOR encoding of the key as a
# SigningPublicKey, tag 40022 (d9 9c 56) holding tag 40801 (d9 9f 61)
# holding the text as a text string.
xid_of() {
	_xn=$(printf '%s' "$1" | wc -c | tr -d ' ')
	{
		printf '\331\234\126\331\237\141'
		if [ "$_xn" -lt 24 ]; then printf "\\$(printf %o $((96 + _xn)))"
		elif [ "$_xn" -lt 256 ]; then printf '\170'; printf "\\$(printf %o "$_xn")"
		else printf '\171'; printf "\\$(printf %o $((_xn / 256)))"; printf "\\$(printf %o $((_xn % 256)))"
		fi
		printf '%s' "$1"
	} | sha256_hex
}

# keys_of FILE: "TYPE BASE64" of every key line in an allowed-signers FILE,
# read by the signer-line parser above as OpenSSH reads it, so a key text
# inside quoted principals or a quoted option is never taken for the key.
keys_of() {
	LC_ALL=C awk "$signer_awk" "$1" | awk '$1 == "KEY" { print $3, $4 }'
}
# has_ca FILE: a line of the allowed-signers FILE has the cert-authority
# option, as the signer-line parser reads its options.
has_ca() {
	LC_ALL=C awk -v withca=1 "$signer_awk" "$1" | awk '$1 == "KEY" && $5 == 1 { f = 1 } END { exit !f }'
}

# --- signer files -------------------------------------------------------------------
# load_roles REV DIR: REV's role files into DIR, one file per role REV holds
# as a regular file. A role path that REV holds as anything else (a symlink,
# a directory, a submodule) is recorded in DIR/.irregular.
load_roles() {
	command rm -rf "$2" && mkdir "$2" || cannot "cannot write $2"
	: >"$2/.irregular"
	git ls-tree --full-tree -z "$1" -- $kept_paths >"$work/lstree" || cannot "cannot list the tree of $1"
	tr '\0' '\n' <"$work/lstree" | while IFS= read -r _l; do
		_meta=${_l%%	*} _path=${_l#*	}
		set -- $_meta
		_name=${_path##*/}
		case "$1 $2" in
		("100644 blob" | "100755 blob") git cat-file blob "$3" >"$DIR_/$_name" || exit 3 ;;
		(*) printf '%s\n' "$_path" >>"$DIR_/.irregular" ;;
		esac
	done
}
# Called with DIR_ set, since the while loop runs in a subshell.
roles_of() {
	DIR_=$2
	load_roles "$1" "$2"
	[ $? -eq 0 ] || cannot "cannot read the role files of $1"
}

# role_signers DIR ROLE: the allowed-signers file that fills ROLE (recovery,
# policy, main or commit) in the role directory DIR: the role's own file, or
# the inception key for recovery, policy and commit while the file is absent.
# Empty for main when allowed_main_signers is absent.
role_signers() {
	if [ -f "$1/allowed_$2_signers" ]; then
		printf '%s\n' "$1/allowed_$2_signers"
	elif [ "$2" != main ]; then
		printf '%s\n' "$work/inception_signers"
	fi
}

# status_of C FILE: %G? of C against the allowed-signers FILE alone.
status_of() {
	g -c gpg.ssh.allowedSignersFile="$2" log -1 --format=%G? "$1" 2>/dev/null || cannot "cannot check the signature of $1"
}
# signed_in C FILE: C's signature verifies (G) against FILE.
signed_in() {
	[ -n "$2" ] && [ -s "$2" ] && [ "$(status_of "$1" "$2")" = G ]
}
# why C FILE WHOSE: why C does not verify against FILE.
why() {
	_s=$(status_of "$1" "$2")
	case $_s in
	(N) printf 'it is unsigned' ;;
	(B) printf 'its signature is bad' ;;
	(*) printf 'it is signed by %s, which %s does not list (%%G? = %s)' "$cfp" "$3" "$_s" ;;
	esac
}

# signature_form C RULE UNSIGNED_RULE [inception]: the core's signature form
# for one commit, read into $work by read_commit: one gpgsig header and no
# gpgsig-* header, an armored SSHSIG of version 1 in the git namespace, hash
# sha256 or sha512, by a key of an accepted type. A failure breaks RULE, or
# UNSIGNED_RULE when C is unsigned. With "inception", the inception commit's
# form: no certificate key types, and its own detail for the version and
# namespace. Sets cfp, the signing key's fingerprint.
signature_form() {
	read_commit "$1" || cannot "cannot read commit $1"
	[ "$nsig" -ge 1 ] || broken "$1" "$3" "it is unsigned"
	[ "$nsig" -eq 1 ] || broken "$1" "$2" "it has $nsig gpgsig headers"
	[ "$nsigx" -eq 0 ] || broken "$1" "$2" "it has a $sigx_name header, which git leaves out of the signed payload"
	parse_sig || broken "$1" "$2" "its signature is not an armored SSHSIG"
	if [ "${4:-}" = inception ]; then
		[ "$sig_ver" = 1 ] && [ "$sig_ns" = git ] || broken "$1" "$2" "its SSHSIG is version $sig_ver in namespace $sig_ns"
	else
		[ "$sig_ver" = 1 ] || broken "$1" "$2" "its SSHSIG version is $sig_ver"
		[ "$sig_ns" = git ] || broken "$1" "$2" "its namespace is $sig_ns"
	fi
	case $sig_hash in (sha256 | sha512) ;; (*) broken "$1" "$2" "its hash algorithm is $sig_hash" ;; esac
	case $key_type in
	(ssh-ed25519 | sk-ssh-ed25519@openssh.com | sk-ecdsa-sha2-nistp256@openssh.com | ecdsa-sha2-nistp256) ;;
	(ssh-ed25519-cert-v01@openssh.com | sk-ssh-ed25519-cert-v01@openssh.com | \
		sk-ecdsa-sha2-nistp256-cert-v01@openssh.com | ecdsa-sha2-nistp256-cert-v01@openssh.com)
		[ "${4:-}" != inception ] ||
			broken "$1" "$2" "its key type $key_type is not one the spec accepts for an inception key" ;;
	(*) broken "$1" "$2" "its key type $key_type is not one the spec accepts${4:+ for an inception key}" ;;
	esac
	cfp=$(fingerprint "$key_type $key_b64") || broken "$1" "$2" "the key in its signature cannot be read"
}
# check_signature C: the core's signature form for a commit after inception.
form_rule='a commit carries one SSH signature in the git namespace, by an accepted key type'
check_signature() {
	signature_form "$1" "$form_rule" "every commit after inception is signed"
}
# check_presence C: an sk- signature has the user-presence flag (UP=1).
presence_rule='an sk- signature has the user-presence flag'
check_presence() {
	[ "$sig_flags" -ge 0 ] || return 0
	[ $((sig_flags % 2)) -eq 1 ] && return 0
	broken "$1" "$presence_rule" "its FIDO flags are $sig_flags (no user presence)"
}

# changes A B OUT_PROTECTED OUT_OTHER [OUT_ADDED [OUT_REMOVED]]: the paths B
# changes against A, split into protected and other paths, with the paths
# added and removed. A path holding a newline cannot be split reliably and
# stops the check.
changes() {
	g diff-tree -r -z --no-renames --name-only "$1" "$2" >"$work/names" || cannot "cannot diff $2 against $1"
	if [ "$(LC_ALL=C tr -cd '\n' <"$work/names" | wc -c)" -gt 0 ]; then
		cannot "commit $2 has a path holding a newline, which this checker cannot read"
	fi
	tr '\0' '\n' <"$work/names" | while IFS= read -r _p; do
		if is_protected "$_p"; then printf '%s\n' "$_p"; else printf '%s\n' "$_p" >&4; fi
	done >"$3" 4>"$4"
	if [ $# -ge 5 ]; then
		g diff-tree -r -z --no-renames --name-only --diff-filter=A "$1" "$2" | tr '\0' '\n' >"$5" ||
			cannot "cannot diff $2 against $1"
	fi
	if [ $# -ge 6 ]; then
		g diff-tree -r -z --no-renames --name-only --diff-filter=D "$1" "$2" | tr '\0' '\n' >"$6" ||
			cannot "cannot diff $2 against $1"
	fi
}

# read_blob C PATH OUT: PATH as it stands in C. 0 when it is a regular file,
# whose bytes go to OUT; 1 when C has no PATH; 2 when PATH is anything else
# (a symlink, a directory, a submodule).
read_blob() {
	_ent=$(g ls-tree --full-tree "$1" -- "$2") || cannot "cannot list the tree of $1"
	[ -n "$_ent" ] || return 1
	set -- "$1" "$2" "$3" $_ent
	case "$4 $5" in
	("100644 blob" | "100755 blob") ;;
	(*) return 2 ;;
	esac
	git cat-file blob "$6" >"$3" || cannot "cannot read $2 in $1"
}

# --- the inception commit ------------------------------------------------------------
inception=$(git rev-list --first-parent --max-parents=0 "$tip") && [ -n "$inception" ] ||
	cannot "cannot read the history of $rev"
roots=$(git rev-list --max-parents=0 "$tip") || cannot "cannot read the history of $rev"
for r in $roots; do
	[ "$r" = "$inception" ] || broken "$r" "the history has exactly one root commit, the inception commit" \
		"it is a root commit other than the inception commit $inception"
done
inc_rule='the inception commit is signed by the inception key, named by fingerprint as committer'
[ "$(git rev-parse "$inception^{tree}")" = "$empty_tree" ] ||
	broken "$inception" 'the inception commit has the empty tree' "its tree is not empty"
signature_form "$inception" "$inc_rule" "$inc_rule" inception
inc_key="$key_type $key_b64"
fp=$cfp
inc_xid=$(xid_of "$inc_key") && [ -n "$inc_xid" ] || cannot "cannot compute the XID of the inception key"
printf 'inception namespaces="git" %s\n' "$inc_key" >"$work/inception_signers"
signed_in "$inception" "$work/inception_signers" ||
	broken "$inception" "$inc_rule" "$(why "$inception" "$work/inception_signers" "the key in its own signature")"
check_presence "$inception"
# The committer line: "committer NAME <EMAIL> TIME ZONE".
cline=$(LC_ALL=C grep '^committer ' "$work/head" | sed -n 1p)
cname=${cline#committer }
cname=${cname%% <*}
cemail=${cline#*<}
cemail=${cemail%%>*}
[ "$cname" = "$fp" ] || broken "$inception" 'the inception commit names its key by fingerprint as committer' \
	"its committer name is \"$cname\", not $fp"
# The author line: "author NAME <EMAIL> TIME ZONE". Only the inception commit
# must name no one but its key.
aline=$(LC_ALL=C grep '^author ' "$work/head" | sed -n 1p)
aname=${aline#author }
aname=${aname%% <*}
aemail=${aline#*<}
aemail=${aemail%%>*}
[ "$aname" = "$cname" ] && [ "$aemail" = "$cemail" ] ||
	broken "$inception" "the inception commit's author fields equal its committer fields" \
		"its author is \"$aname <$aemail>\" and its committer \"$cname <$cemail>\""
sed "s/@HASH@/$hash_name/" "$work/inception_text" >"$work/expected_msg"
printf '\nSigned-off-by: %s <%s>\n' "$fp" "$cemail" >>"$work/expected_msg"
# When one is a prefix of the other, cmp names the file that ended; say
# which side ended first rather than pass on a path from $work.
if ! cmp -s "$work/msg" "$work/expected_msg"; then
	msg_diff=$(cmp "$work/msg" "$work/expected_msg" 2>&1 | sed -n 1p)
	case $msg_diff in
	(*"EOF on $work/msg"*)
		msg_diff="ends after $(wc -c <"$work/msg" | tr -d ' ') bytes, where the standard text and sign-off run on" ;;
	(*"EOF on $work/expected_msg"*)
		msg_diff="runs on past the standard text and sign-off, at byte $(($(wc -c <"$work/expected_msg") + 1))" ;;
	(*)
		msg_diff="differs at $(printf '%s\n' "$msg_diff" | sed -e 's/^.* differ: //' -e 's/^cmp: //')" ;;
	esac
	broken "$inception" 'the inception message is the standard inception text and its sign-off, byte for byte' \
		"the message $msg_diff (expected Signed-off-by: $fp <$cemail>)"
fi

# --- every later commit -----------------------------------------------------------------
commit_rule='every later commit is signed by a commit signer listed in its first parent'
merge_rule='a merge changes no protected path'
alone_rule='a commit that changes a protected path changes nothing else'
lists_rule='a change to allowed_recovery_signers or allowed_policy_signers is signed by a recovery signer listed in the first parent'
policy_rule='a change to any other protected path is signed by a policy signer listed in the first parent'
adopt_rule='the commit that adopts the role profile creates allowed_recovery_signers, allowed_policy_signers and .repo/config/contract.md'
listed_rule='allowed_commit_signers lists every recovery, policy and main signer'
regular_rule='role files are regular files'
ca_rule='cert-authority lines appear only in allowed_commit_signers'
toptier_rule='a recovery or policy signer signs a commit that changes no protected path only if it is also a main signer'
removed_rule='role files are never removed'
xidkey_rule='in .repo/config/xid.md, derivedFrom is the inception key'"'"'s text, its type and base64 with no comment'
xidval_rule='in .repo/config/xid.md, recordsXID is the XID of the inception key'
xidadd_rule='.repo/config/xid.md is added only by commit two, the commit after inception'
xidmsg_rule='the commit that adds .repo/config/xid.md names the XID in its message as 64 lowercase hex characters'
alike_rule='a commit adds no path that folds to a protected path'
top_rule='a top-level name is no look-alike of a protected name: it holds no backslash or tilde and digit, and is no protected name once non-ASCII, trailing dots and spaces, and case are dropped'
plain_rule='a path'"'"'s components under .repo/ are plain ASCII, with no backslash, trailing dot or space, or tilde and digit'
signer_rule='every line of an allowed-signers file parses'
main_rule='each commit on main'"'"'s first-parent chain is signed by a main signer, or is a policy commit'
succ_rule='.repo/config/successor.md is added by a recovery signer listed in the first parent'
succ_alone_rule='the commit that adds .repo/config/successor.md changes nothing else'
ended_rule='no commit descends from the commit that adds .repo/config/successor.md'

# adopted DIR: the role directory holds the role profile's adopting files.
adopted() { [ -f "$1/allowed_recovery_signers" ] || [ -f "$1/allowed_policy_signers" ]; }

# need C FILE RULE WHOSE [DETAIL]: C's signature verifies against the role
# file FILE, or C breaks RULE. The failure's detail is why's text naming
# WHOSE, after DETAIL when it is given; when WHOSE is empty, DETAIL is the
# whole detail. On success, FILE is added to C's ledger, $work/needed.C: the
# role files C's signature was needed for, one per line, which --receipt
# verifies again at the current time.
need() {
	if signed_in "$1" "$2"; then
		printf '%s\n' "$2" >>"$work/needed.$1"
	elif [ -n "$4" ]; then
		broken "$1" "$3" "${5:-}$(why "$1" "$2" "$4")"
	else
		broken "$1" "$3" "${5:-}"
	fi
}

# role_check C ROLES RULE_PREFIX: C's signature against the role files in
# ROLES, given C's changes against its first parent ($work/protected): commit
# signer always; recovery or policy signer for a protected change; the
# top-tier rule otherwise. Each file it was needed for goes to C's ledger.
# Used for each commit against its own first parent, and for brought-in work
# against the first parent of the merge it lands in.
role_check() {
	_c=$1 _r=$2 _pre=$3
	need "$_c" "$(role_signers "$_r" commit)" "$_pre$commit_rule" allowed_commit_signers
	check_presence "$_c"
	# Succession: a commit that changes successor.md adds it, since one whose
	# parent holds it is refused before this. A recovery signer's alone,
	# changing nothing else, before or after adoption.
	if grep -qxF "$successor" "$work/protected"; then
		_else=$({ grep -vxF "$successor" "$work/protected"; cat "$work/other"; } | sed -n 1p)
		[ -z "$_else" ] || broken "$_c" "$_pre$succ_alone_rule" "it also changes $_else"
		need "$_c" "$(role_signers "$_r" recovery)" "$_pre$succ_rule" allowed_recovery_signers
		return 0
	fi
	adopted "$_r" || [ "$profile" = 1 ] || return 0
	if [ -s "$work/protected" ]; then
		if grep -qxE "$sdir/allowed_(recovery|policy)_signers" "$work/protected"; then
			need "$_c" "$(role_signers "$_r" recovery)" "$_pre$lists_rule" allowed_recovery_signers
		else
			need "$_c" "$(role_signers "$_r" policy)" "$_pre$policy_rule" allowed_policy_signers \
				"it changes $(sed -n 1p "$work/protected"), and "
		fi
	else
		_top=
		[ -f "$_r/allowed_recovery_signers" ] && signed_in "$_c" "$_r/allowed_recovery_signers" && _top=recovery
		[ -z "$_top" ] && [ -f "$_r/allowed_policy_signers" ] && signed_in "$_c" "$_r/allowed_policy_signers" && _top=policy
		if [ -n "$_top" ]; then
			need "$_c" "$(role_signers "$_r" main)" "$_pre$toptier_rule" '' \
				"it changes no protected path and is signed by $cfp, a $_top signer that allowed_main_signers does not list"
		fi
	fi
}

# tree_rules C: after a protected change, C's own role files are regular,
# hold cert-authority lines only in allowed_commit_signers, and
# allowed_commit_signers lists every recovery, policy and main signer.
tree_rules() {
	roles_of "$1" "$work/own"
	[ ! -s "$work/own/.irregular" ] || broken "$1" "$regular_rule" "$(sed -n 1p "$work/own/.irregular") is not a regular file"
	for _f in $listed_files; do
		[ -f "$work/own/$_f" ] || continue
		has_ca "$work/own/$_f" && broken "$1" "$ca_rule" "$(role_path "$_f") has a cert-authority line"
	done
	[ -f "$work/own/allowed_commit_signers" ] || {
		for _f in $listed_files; do
			[ -f "$work/own/$_f" ] &&
				broken "$1" "$listed_rule" "it has recovery, policy or main signers but no $sdir/allowed_commit_signers"
		done
		return 0
	}
	keys_of "$work/own/allowed_commit_signers" | sort -u >"$work/own_commit_keys"
	for _f in $listed_files; do
		[ -f "$work/own/$_f" ] || continue
		keys_of "$work/own/$_f" | sort -u | comm -23 - "$work/own_commit_keys" >"$work/missing"
		if [ -s "$work/missing" ]; then
			_m=$(sed -n 1p "$work/missing")
			broken "$1" "$listed_rule" "$(role_path "$_f") lists $(fingerprint "$_m" || printf '%s' "$_m"), which allowed_commit_signers does not"
		fi
	done
}

# signer_syntax C: every file under the signer directory named
# allowed_*_signers that C adds or changes ($work/protected, less
# $work/removed) parses, judged whole as it stands in C. A role file that is
# not a regular file is left to the role-file rules; any other such path
# must be a regular file.
signer_syntax() {
	LC_ALL=C grep "^$sdir/" "$work/protected" >"$work/sigpaths" || return 0
	while IFS= read -r _sp; do
		case ${_sp##*/} in (allowed_*_signers) ;; (*) continue ;; esac
		grep -qxF -- "$_sp" "$work/removed" && continue
		read_blob "$1" "$_sp" "$work/sigfile"
		case $? in
		(1) cannot "cannot read $_sp in $1" ;;
		(2)
			is_signer_role "$_sp" && continue
			broken "$1" "$signer_rule" "it leaves $_sp as something other than a regular file" ;;
		esac
		if _bad=$(signers_bad "$work/sigfile"); then
			broken "$1" "$signer_rule" "it leaves $_sp with a line that cannot be parsed, at $_bad"
		fi
	done <"$work/sigpaths"
}

# contract_check C: when C adds or changes .repo/config/contract.md, it is a
# regular file in the form contract_ok reads.
contract_check() {
	grep -qxF "$contract" "$work/protected" || return 0
	grep -qxF "$contract" "$work/removed" && return 0
	read_blob "$1" "$contract" "$work/contract"
	case $? in
	(1) cannot "cannot read $contract in $1" ;;
	(2) broken "$1" "$contract_rule" "it leaves $contract as something other than a regular file" ;;
	esac
	contract_ok "$work/contract" ||
		broken "$1" "$contract_rule" "it writes $contract ending \"$(tail -c 200 "$work/contract" | LC_ALL=C tr -c ' -~' '?')\""
}

# xid_check C MSG P1DIR PARENT...: when C adds or changes
# .repo/config/xid.md, it is a regular file in the form xid_ok reads, its
# derivedFrom is the inception key's text byte for byte, and its recordsXID
# is that key's XID. When C adds it (P1DIR, the role files of its first
# parent, holds no xid.md), C is commit two: its one PARENT is the inception
# commit, and its message, in the file MSG, contains the XID.
xid_check() {
	grep -qxF "$xid_file" "$work/protected" || return 0
	grep -qxF "$xid_file" "$work/removed" && return 0
	if [ ! -f "$3/xid.md" ] && ! grep -qx "[^	]*/xid.md" "$3/.irregular"; then
		[ $# -eq 4 ] && [ "$4" = "$inception" ] ||
			broken "$1" "$xidadd_rule" "it adds $xid_file, and its first parent $4 is not the inception commit"
		LC_ALL=C grep -aqF -- "$inc_xid" "$2" ||
			broken "$1" "$xidmsg_rule" "its message does not contain $inc_xid"
	fi
	read_blob "$1" "$xid_file" "$work/xid"
	case $? in
	(1) cannot "cannot read $xid_file in $1" ;;
	(2) broken "$1" "$xid_rule" "it leaves $xid_file as something other than a regular file" ;;
	esac
	xid_ok "$work/xid" ||
		broken "$1" "$xid_rule" "it writes $xid_file ending \"$(tail -c 300 "$work/xid" | LC_ALL=C tr -c ' -~' '?')\""
	[ "$xid_key" = "$inc_key" ] ||
		broken "$1" "$xidkey_rule" "its derivedFrom is \"$(printf '%s' "$xid_key" | head -c 200 | LC_ALL=C tr -c ' -~' '?')\", not the inception key's text $inc_key"
	[ "$xid_recorded" = "$inc_xid" ] ||
		broken "$1" "$xidval_rule" "it records $xid_recorded, but the inception key's XID is $inc_xid"
}

# evidence_check C: every file C adds or changes under the evidence
# directory ($work/protected, less $work/removed) is a regular file directly
# in it, content-named.
evidence_check() {
	LC_ALL=C grep "^$sdir/evidence/" "$work/protected" >"$work/evpaths" || return 0
	while IFS= read -r _ep; do
		grep -qxF -- "$_ep" "$work/removed" && continue
		_en=${_ep#"$sdir/evidence/"}
		case $_en in (*/*) broken "$1" "$evidence_rule" "it adds $_ep, in a subdirectory of $sdir/evidence/" ;; esac
		evidence_name_ok "$_en" ||
			broken "$1" "$evidence_rule" "it adds or changes $_ep, whose name is not 64 lowercase hex characters and at most one extension"
		read_blob "$1" "$_ep" "$work/evfile"
		case $? in
		(1) cannot "cannot read $_ep in $1" ;;
		(2) broken "$1" "$evidence_rule" "it leaves $_ep as something other than a regular file" ;;
		esac
		_dg=$(sha256_hex <"$work/evfile") && [ -n "$_dg" ] || cannot "cannot compute the SHA-256 of $_ep"
		[ "$_dg" = "${_en%%.*}" ] || broken "$1" "$evidence_rule" "the SHA-256 of $_ep is $_dg"
	done <"$work/evpaths"
}

# lookalikes C ADDED: no path in ADDED folds to a protected path unless it is
# protected itself, and none folds to the same name as another protected
# path in C's tree.
lookalikes() {
	[ -s "$2" ] || return 0
	g ls-tree -r -z --full-tree --name-only "$1" | tr '\0' '\n' | while IFS= read -r _p; do
		is_protected "$_p" && printf '%s\t%s\n' "$(fold "$_p")" "$_p"
	done >"$work/protected_folded"
	while IFS= read -r _a; do
		_fa=$(fold "$_a")
		if ! is_protected "$_a" && is_protected "$_fa"; then
			broken "$1" "$alike_rule" "it adds $_a, which folds to the protected path $_fa"
		fi
		awk -F '\t' -v f="$_fa" -v a="$_a" '$1 == f && $2 != a { print $2; exit }' "$work/protected_folded" >"$work/twin"
		[ ! -s "$work/twin" ] || broken "$1" "$alike_rule" "it adds $_a, which folds to the same name as the protected path $(command cat "$work/twin")"
	done <"$2"
}

# plain_names C ADDED: for each path in ADDED that is not itself protected,
# its first component, unless it is a protected first component exactly,
# holds no backslash and no tilde followed by a digit, and is not a
# protected first component once every non-ASCII byte and then any trailing
# dots and spaces are dropped and ASCII case is folded; and under .repo/, no
# component holds a non-ASCII byte, a backslash, a trailing dot or space, or
# a tilde followed by a digit. All of it reads bytes, so no table of code
# points is needed.
high=$(printf '[\200-\377]')
plain_names() {
	[ -s "$2" ] || return 0
	while IFS= read -r _a; do
		is_protected "$_a" && continue
		_first=${_a%%/*}
		if ! protected_top "$_first"; then
			printf '%s\n' "$_first" >"$work/components"
			if LC_ALL=C grep -aq -e '\\' -e '~[0-9]' "$work/components"; then
				broken "$1" "$top_rule" "it adds $_a, whose top-level name \"$_first\" holds a backslash or a tilde and digit"
			fi
			_bare=$(LC_ALL=C tr -d '\200-\377' <"$work/components" | LC_ALL=C sed 's/[. ]*$//' | LC_ALL=C tr 'A-Z' 'a-z')
			if protected_top "$_bare"; then
				broken "$1" "$top_rule" "it adds $_a, whose top-level name \"$_first\" is $_bare once non-ASCII, trailing dots and spaces, and case are dropped"
			fi
		fi
		case $_a in
		(.repo/*)
			printf '%s\n' "${_a#.repo/}" | tr '/' '\n' >"$work/components"
			_bad=$(LC_ALL=C grep -a -e "$high" -e '\\' -e '[. ]$' -e '~[0-9]' "$work/components" | sed -n 1p)
			[ -z "$_bad" ] || broken "$1" "$plain_rule" "it adds $_a, whose component \"$_bad\" under .repo/ is not a plain name" ;;
		esac
	done <"$2"
}

g rev-list --reverse --topo-order "$tip" >"$work/commits" || cannot "cannot read the history of $rev"
: >"$work/mainchain"
[ "$main_mode" -eq 1 ] && { g rev-list --first-parent "$tip" >"$work/mainchain" || cannot "cannot read the history of $rev"; }
if [ -n "$old" ]; then
	git merge-base --is-ancestor "$oldc" "$tip" ||
		broken "$tip" 'a push only adds to what the ref held before' "it does not descend from the previous tip $oldc"
	if [ "$main_mode" -eq 1 ] && ! grep -qx "$oldc" "$work/mainchain"; then
		broken "$tip" 'main'"'"'s previous tip stays on its first-parent chain' \
			"the previous tip $oldc is not on its first-parent chain, so main would be rerouted"
	fi
fi
: >"$work/receipt"
if [ "$receipt" -eq 1 ]; then
	mkdir "$work/r" || cannot "cannot make a temporary directory"
	# Commits the receiver holds already: OLD and every --known commit.
	excl=
	[ -n "$old" ] && excl="^$oldc"
	for k in $known; do
		kc=$(git rev-parse --verify --quiet --end-of-options "$k^{commit}") || cannot "--known $k is not a commit in this repository"
		excl="$excl ^$kc"
	done
	if [ -n "$excl" ]; then g rev-list "$tip" $excl >"$work/receipt"; else cp "$work/commits" "$work/receipt"; fi ||
		cannot "cannot read the history of $rev"
	now=$(date -u +%Y%m%d%H%M%SZ)
fi

# receipt_check C: C's signature verifies at the current time as well as at
# its own, against every role file in C's ledger, $work/needed.C. Those are
# role files in $work/p1, or the inception key's. It reads C's signature and
# payload into $work/r itself, so it does not depend on which commit was
# read last.
receipt_rule='a commit'"'"'s signing key has not expired when the commit is received'
receipt_check() {
	read_commit "$1" "$work/r" || cannot "cannot read commit $1"
	LC_ALL=C sort -u "$work/needed.$1" >"$work/r/needed"
	while IFS= read -r _f; do
		if [ -n "$_f" ]; then receipt_verify "$1" "$_f"; fi
	done <"$work/r/needed"
}
# receipt_landing B M: B, brought into main by the merge M, verifies at the
# current time against the landing roles it needed: the entries of B's ledger
# that role_check added from $work/landing, the copy of M's first parent's
# role files. B's own receipt, in its own iteration, read only its own
# first parent's, which may never have recorded a later expiry.
receipt_landing() {
	read_commit "$1" "$work/r" || cannot "cannot read commit $1"
	LC_ALL=C awk -v p="$work/landing/" 'index($0, p) == 1' "$work/needed.$1" | LC_ALL=C sort -u >"$work/r/needed"
	while IFS= read -r _f; do
		if [ -n "$_f" ]; then receipt_verify "$1" "$_f" "brought into main by $2: "; fi
	done <"$work/r/needed"
}
# receipt_verify C FILE [DETAIL]: C's signature, as read into $work/r,
# verifies against FILE at the current time. DETAIL, when given, starts the
# failure's detail.
receipt_verify() {
	_pr=$("$keygen" -Y find-principals -s "$work/r/sig.asc" -f "$2" -Overify-time="$now" 2>"$work/r/err") ||
		broken "$1" "$receipt_rule" "${3:-}at $now, $(sed -n 1p "$work/r/err" | sed 's|^.*: ||')"
	printf '%s\n' "$_pr" | while IFS= read -r _p; do
		"$keygen" -Y verify -f "$2" -I "$_p" -n git -s "$work/r/sig.asc" -Overify-time="$now" <"$work/r/payload" >/dev/null 2>&1 && exit 0
	done || broken "$1" "$receipt_rule" "${3:-}at $now its signature does not verify against $(rfile_name "$2")"
}
# rfile_name FILE: how a report names the role FILE.
rfile_name() {
	case ${1##*/} in (inception_signers) printf 'the inception key' ;; (*) printf '%s/%s' "$sdir" "${1##*/}" ;; esac
}

# adopt_check C OWN: C adopts the role profile, so OWN, the directory of C's
# own role files, holds every file the adopting commit creates.
adopt_check() {
	for _af in $adopt_files; do
		[ -f "$2/$_af" ] || broken "$1" "$adopt_rule" "it does not create $(role_path "$_af")"
	done
}
# ended_check C PARENT...: no PARENT of C holds successor.md, since the
# commit that adds it is the repository's last.
ended_check() {
	_ec=$1
	shift
	for _ecp in "$@"; do
		_st=$(g ls-tree --full-tree "$_ecp" -- "$successor") || cannot "cannot list the tree of $_ecp"
		[ -z "$_st" ] || broken "$_ec" "$ended_rule" "its parent $_ecp holds $successor, so the repository ended there"
	done
}
# merge_alone_check C PROTECTED OTHER PARENT...: given C's changes against
# its first parent, the protected paths in the file PROTECTED and the rest in
# OTHER, and C's parents, the first parent first: a merge changes no
# protected path against any parent, and a commit that changes a protected
# path changes nothing else.
merge_alone_check() {
	_mc=$1 _mprot=$2 _moth=$3 _mp1=$4
	shift 3
	for _mp in "$@"; do
		[ "$_mp" = "$_mp1" ] && continue
		changes "$_mp" "$_mc" "$work/mprot" "$work/mother"
		[ ! -s "$work/mprot" ] || broken "$_mc" "$merge_rule" "it changes $(sed -n 1p "$work/mprot") against its parent $_mp"
	done
	if [ -s "$_mprot" ] && [ $# -gt 1 ]; then
		broken "$_mc" "$merge_rule" "it changes $(sed -n 1p "$_mprot") against its first parent $_mp1"
	fi
	[ ! -s "$_mprot" ] || [ ! -s "$_moth" ] ||
		broken "$_mc" "$alone_rule" "it changes $(sed -n 1p "$_mprot"), and also $(sed -n 1p "$_moth")"
}
# removed_check C P1DIR OWN PROFILE: no role file in P1DIR, the role files of
# C's first parent, is gone from OWN, C's own. allowed_commit_signers is
# never removed or made irregular, before adoption too; with PROFILE 1, no
# kept file is removed.
removed_check() {
	if [ -f "$2/allowed_commit_signers" ] && [ ! -f "$3/allowed_commit_signers" ]; then
		if grep -qx "[^	]*/allowed_commit_signers" "$3/.irregular"; then
			broken "$1" "$regular_rule" "$sdir/allowed_commit_signers is not a regular file"
		fi
		broken "$1" "$removed_rule" "it removes $sdir/allowed_commit_signers"
	fi
	[ "$4" -eq 1 ] || return 0
	for _kf in $kept_files; do
		[ -f "$2/$_kf" ] || continue
		[ -f "$3/$_kf" ] || grep -qx "[^	]*/$_kf" "$3/.irregular" ||
			broken "$1" "$removed_rule" "it removes $(role_path "$_kf")"
	done
}

profile=0 adopted_at= xid_at= count=1
while read -r c; do
	[ "$c" = "$inception" ] && continue
	count=$((count + 1))
	line=$(git rev-list --parents -n 1 "$c") || cannot "cannot read the parents of $c"
	set -- $line
	[ "${1:-}" = "$c" ] && [ $# -ge 2 ] || cannot "cannot read the parents of $c"
	shift
	parents=$* p1=$1 nparents=$#
	roles_of "$p1" "$work/p1"
	roles_of "$c" "$work/own"
	profile=0
	if adopted "$work/p1" || adopted "$work/own"; then profile=1; fi
	if [ "$profile" -eq 1 ] && ! adopted "$work/p1"; then
		[ -z "$adopted_at" ] && adopted_at=$c
		adopt_check "$c" "$work/own"
	fi
	[ -z "$xid_at" ] && [ -f "$work/own/xid.md" ] && xid_at=$c

	check_signature "$c"
	ended_check "$c" $parents
	changes "$p1" "$c" "$work/protected" "$work/other" "$work/added" "$work/removed"
	[ "$profile" -eq 0 ] || merge_alone_check "$c" "$work/protected" "$work/other" $parents
	: >"$work/needed.$c"
	role_check "$c" "$work/p1" ""
	signer_syntax "$c"
	contract_check "$c"
	xid_check "$c" "$work/msg" "$work/p1" $parents
	evidence_check "$c"
	removed_check "$c" "$work/p1" "$work/own" "$profile"
	if [ "$profile" -eq 1 ]; then
		[ ! -s "$work/protected" ] || tree_rules "$c"
		lookalikes "$c" "$work/added"
		plain_names "$c" "$work/added"
	fi
	# Main: the first-parent chain of REV, when REV is main.
	on_main=0
	[ "$main_mode" -eq 1 ] && grep -qx "$c" "$work/mainchain" && on_main=1
	if [ "$on_main" -eq 1 ]; then
		ms=$(role_signers "$work/p1" main)
		if [ -n "$ms" ] && { [ "$profile" -eq 0 ] || [ ! -s "$work/protected" ]; }; then
			need "$c" "$ms" "$main_rule" allowed_main_signers
		fi
	fi
	# Receipt: every role file C's signature was needed for, at the current
	# time.
	if [ "$receipt" -eq 1 ] && grep -qx "$c" "$work/receipt"; then
		receipt_check "$c"
	fi
	# Brought-in work: role_check adds the landing roles each brought-in
	# commit needed to that commit's own ledger. Its receipt ran in its own
	# iteration, against its own roles only, so with --receipt each brought-in
	# commit the receiver lacks is also verified at the current time against
	# the landing roles it needed, here, while $work/landing holds them.
	if [ "$on_main" -eq 1 ]; then
		if [ "$nparents" -gt 1 ] && [ "$profile" -eq 1 ]; then
			command rm -rf "$work/landing" && cp -R "$work/p1" "$work/landing" || cannot "cannot copy role files"
			g rev-list "$c" "^$p1" >"$work/brought" || cannot "cannot list the work $c brings in"
			while read -r b; do
				[ "$b" = "$c" ] && continue
				bp=$(git rev-list --parents -n 1 "$b") || cannot "cannot read the parents of $b"
				set -- $bp
				[ $# -ge 2 ] || cannot "cannot read the parents of $b"
				check_signature "$b"
				changes "$2" "$b" "$work/protected" "$work/other"
				role_check "$b" "$work/landing" "brought into main by $c: "
				if [ "$receipt" -eq 1 ] && grep -qx "$b" "$work/receipt"; then
					receipt_landing "$b" "$c"
				fi
			done <"$work/brought"
		fi
	fi
done <"$work/commits"

note=
[ -n "$adopted_at" ] && note="; role profile from $adopted_at"
[ -z "$adopted_at" ] && note="; role profile not adopted"
[ "$main_mode" -eq 1 ] && note="$note; main rules applied"
if [ -n "$xid_at" ]; then
	if g cat-file blob "$tip:$xid_file" >"$work/xid" 2>/dev/null && xid_ok "$work/xid"; then
		note="$note; xid.md (from $xid_at) records the XID $xid_recorded, derived from the inception key; the rest of the XID profile is not checked"
	else
		note="$note; XID profile (xid.md from $xid_at) not checked"
	fi
fi
# The pin, as REV's tree holds it.
if g cat-file blob "$tip:$contract" >"$work/contract" 2>/dev/null && contract_ok "$work/contract"; then
	case $contract_url in
	(*'?versionId='*) note="$note; pinned to $contract_url; checked under this checker's rules ($CHECKER_SPEC_VERSION)" ;;
	(*) note="$note; contract.md names $contract_url, not yet pinned; checked under this checker's rules ($CHECKER_SPEC_VERSION), provisional" ;;
	esac
fi
printf '%s: checked %s commits of %s from the inception commit %s (did:repo:%s), inception key %s%s\n' \
	"$prog" "$count" "$rev" "$inception" "$inception" "$fp" "$note"
