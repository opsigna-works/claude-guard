#!/usr/bin/env python3
"""claude-guard: a PreToolUse hook for Claude Code that blocks the careless, irreversible things.

Three rules, checked before a tool runs:

  R1  irrecoverable deletion   rm, unlink, shred, find -delete, git clean -f, git reset --hard on a dirty tree,
                               force-push, Python rmtree/os.remove ... of anything git cannot give back.
  R2  unversioned writes       Write/Edit and shell redirections/tee/cp/mv/sed -i ... into a directory that is
                               not inside any git repository (nothing to undo a mistake with).
  R4  third parties            mail clients, curl/wget sending data to a non-local host, `gh` commands that
                               publish, `git push`, MCP tools whose name says send/post/publish.

(There is no R3: the numbering is kept so a team can add its own rule.)

When a rule fires the call is denied and the model gets a six-character code bound to the session and to the
exact call. The code only counts if the human types `OK <code>` at the start of a line in their own last
message. It is spent on use. For R2 alone the code is per folder and lasts for the session.

Honest limit: this protects against carelessness, not against a model that wants to get around it
(same user, same uid: it could split a code, write its own binary, or edit this file). It reads what a
command says; it does not run it. See the README for what is and is not seen.

Pure standard library, Python >= 3.8. Fail-open: if the guard itself crashes it stays silent (exit 0).
Switch off for a session with CLAUDE_GUARD=0.
"""
import ast
import glob
import hashlib
import ipaddress
import json
import os
import re
import shlex
import signal
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from itertools import islice
from urllib.parse import urlsplit

__version__ = "0.1.0"

HOME = os.path.expanduser("~")
UID = os.getuid()
MKTEMP = "/tmp/.claude-guard-mktemp"      # stand-in for "a directory this very command created with mktemp"
MAX_TAIL = 6_000_000                       # bytes of the transcript's end that are read
MAX_DEPTH = 4                              # nesting of bash -c / eval / $( )
GLOB_SECONDS = 5                           # a glob that takes longer to expand is "cannot see" too
MAX_EXPAND = 500                           # globs/braces that expand to more than this are "cannot see"
EDIT_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
JUNK = re.compile(r"(^|/)(__pycache__|\.pytest_cache|\.mypy_cache)(/|$)|\.pyc$")
MAIL = {"mail", "mailx", "s-nail", "mutt", "neomutt", "msmtp", "sendmail", "swaks", "ssmtp"}
HTTP = {"curl", "wget", "http", "https", "xh"}
MCP_SEND = re.compile(r"(^|_)(send|reply|forward|post|publish|tweet|submit)(_|$)", re.I)
DELETERS = {"rm", "unlink", "shred"}
FORMATTERS = re.compile(r"^(mkfs(\..+)?|mke2fs|mkswap|wipefs|blkdiscard)$")
DISK = re.compile(r"^/dev/(sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d|mmcblk\d|r?disk\d|mapper/(?!control$)|dm-\d|md\d)")
PUBLISH = {"npm": "publish", "pnpm": "publish", "yarn": "publish", "bun": "publish", "cargo": "publish",
           "poetry": "publish", "uv": "publish", "flit": "publish", "hatch": "publish", "twine": "upload",
           "gem": "push", "docker": "push", "podman": "push", "helm": "push"}
UNKNOWN = "$CLAUDE_GUARD_UNKNOWN"              # a word only known at run time (what find/xargs fill in)
PENDING_DAYS = 7
DELETE_FUNCS = {"shutil.rmtree", "os.remove", "os.unlink", "os.removedirs"}
TEMP_FUNCS = {"tempfile." + f for f in ("mkstemp", "mkdtemp", "NamedTemporaryFile", "TemporaryDirectory")}
KEYWORDS = {"then", "do", "else", "elif", "if", "while", "until", "!", "{", "}"}
OPENERS, CLOSERS = {"if", "while", "until", "for", "select", "case"}, {"fi", "done", "esac"}
WRAPPERS = {"sudo", "doas", "env", "nice", "ionice", "timeout", "stdbuf", "nohup", "setsid", "command", "exec",
            "builtin", "busybox", "time", "flock"}
WRAPPER_VALUE_FLAGS = {"sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U", "--user", "--group", "--host",
                                "--prompt", "--chdir", "--chroot", "--other-user"},
                       "doas": {"-u", "-C"}, "env": {"-u", "-C", "--unset", "--chdir"},
                       "nice": {"-n", "--adjustment"}, "ionice": {"-c", "-n", "-p", "--class", "--classdata"},
                       "timeout": {"-k", "-s", "--kill-after", "--signal"}, "stdbuf": {"-i", "-o", "-e"},
                       "time": {"-f", "-o", "--format", "--output"}, "flock": {"-w", "-E", "--timeout"}}
SSH_VALUE_FLAGS = {"-p", "-i", "-l", "-o", "-F", "-J", "-L", "-R", "-D", "-b", "-c", "-e", "-m", "-O", "-Q",
                   "-S", "-W", "-w", "-E", "-B", "-I"}
PY_DELETE = re.compile(r"\brmtree\s*\(|\bos\.(?:remove|unlink|removedirs)\s*\(|\.unlink\s*\(")
OTHER_DELETE = re.compile(r"\bunlink\b|\brmtree\b|\brmSync\b|\bunlinkSync\b|\bFile\.delete\b|\brm_rf\b|\bFileUtils\.rm"
                          r"|\.rm(dir)?\s*\(|\brm\s+-")
INJECT = re.compile(r"\btmux\b[^\n;&|]*\bsend(?:-keys)?\b|\bclaude\b[^\n;&|]*\s(?:-r|--resume|-c|--continue)\b")
OK_TEXT = re.compile(r"(?mi)^\s*OK[ :]+`?[0-9a-f]{6}\b")
FOREIGN_BLOCKS = "pasted_content|system-reminder|cross-session-message|task-notification"

RULE_TEXT = {
    "R1": "Hard rule: nothing destructive without an explicit OK.",
    "R2": "Hard rule: version before writing (this folder is not in a git repository).",
    "R4": "Sending to third parties: it leaves this machine and does not come back.",
}


# ---------------------------------------------------------------- configuration

def default_config():
    return {
        # R2: writing here never needs an OK (also: anything inside a git repository)
        "free_write_dirs": ["/tmp", "/var/tmp", "/dev", "/proc", os.path.join(HOME, ".claude"),
                            os.path.join(HOME, ".cache")],
        # R1: deleting something the current user owns directly under these is fine (scratch space)
        "free_delete_dirs": ["/tmp", "/var/tmp"],
        # R4: hosts (and their subdomains) that curl/wget may send data to. Loopback and private
        # network ranges are always allowed.
        "allowed_hosts": [],
        # R4: treat a plain `git push` as publishing
        "guard_git_push": True,
        "state_dir": os.path.join(HOME, ".cache", "claude-guard"),
    }


def load_config(path=None):
    cfg = default_config()
    path = path or os.environ.get("CLAUDE_GUARD_CONFIG") or os.path.join(
        os.environ.get("XDG_CONFIG_HOME") or os.path.join(HOME, ".config"), "claude-guard", "config.json")
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    if isinstance(data, dict):
        for key, default in default_config().items():
            if key in data and isinstance(data[key], type(default)):
                cfg[key] = data[key]
    for key in ("free_write_dirs", "free_delete_dirs"):
        cfg[key] = [os.path.realpath(os.path.expanduser(d)) for d in cfg[key] if isinstance(d, str)]
    cfg["allowed_hosts"] = [h.lower() for h in cfg["allowed_hosts"] if isinstance(h, str)]
    cfg["state_dir"] = os.environ.get("CLAUDE_GUARD_STATE") or os.path.expanduser(cfg["state_dir"])
    return cfg


class Violation:
    """rule: R1/R2/R4. what: human text. bind: what an OK code is tied to ('order', or the folder for R2)."""

    def __init__(self, rule, what, bind="order"):
        self.rule, self.what, self.bind = rule, what, bind

    def __repr__(self):
        return "Violation(%s: %s)" % (self.rule, self.what)


# ---------------------------------------------------------------- git helpers

def git(d, *args, timeout=4):
    try:
        r = subprocess.run(["git", "-C", d, *args], capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError):
        return None
    return r.stdout if r.returncode == 0 else None


def existing_dir(p):
    while p and not os.path.isdir(p):
        parent = os.path.dirname(p)
        if parent == p:
            break
        p = parent
    return p


def repo_of(p):
    out = git(existing_dir(p), "rev-parse", "--show-toplevel")
    return out.strip() if out else None


def missing(p):
    """True only if p certainly does not exist. A folder we may not look into (sudo rm /root/x) is not "missing"."""
    try:
        os.lstat(p)
    except (FileNotFoundError, NotADirectoryError):
        return True
    except OSError:
        return False
    return False


def in_dot_git(p):
    return "/.git/" in p + "/"


def recoverable(p):
    """True if p is tracked by git and unchanged, so `git checkout` gives it back."""
    top = repo_of(os.path.dirname(p))
    if not top or in_dot_git(p):
        return False
    rtop, rp = os.path.realpath(top), os.path.realpath(os.path.dirname(p))
    full = os.path.join(rp, os.path.basename(p))
    if full == rtop or rtop.startswith(full + "/"):
        return False
    rel = os.path.relpath(full, rtop)
    if rel.startswith(".."):
        return False
    lit = ":(literal)" + rel
    return bool(git(top, "ls-files", "--", lit)) and git(top, "status", "--porcelain", "--ignored",
                                                                  "--untracked-files=all", "--", lit) == ""


def dirty(top, args=()):
    out = git(top, "status", "--porcelain", "--untracked-files=no", *args)
    return out is None or out != ""


# ---------------------------------------------------------------- reading a shell command
#
# Not a full shell parser: enough to see what a one-liner or a short script does. Anything that cannot be
# resolved (an unset variable, a command substitution, a huge glob) counts as "cannot see" and, for a
# deletion, is denied rather than guessed.

OPS = ["&>>", "<<<", ">>", "&>", ">&", ">|", "<&", "<>", "&&", "||", "|&", ";;", ";", "|", "&", "(", ")", ">", "<"]
REDIRECTS = {">", ">>", ">&", "&>", "&>>", ">|", "<", "<<<", "<&", "<>"}
ASSIGN = re.compile(r"^[A-Za-z_]\w*=")
HEREDOC = re.compile(r"(?<!<)<<(-?)[ \t]*(['\"]?)([A-Za-z_]\w*)\2")
SUB_RE = re.compile(r"__CG_SUB(\d+)__")
HD_RE = re.compile(r"^__CG_HD(\d+)__$")
VAR_RE = re.compile(r"\$\{(\w+)\}|\$(\w+)")


class Word(str):
    """A shell word, quotes removed. .glob: it has unquoted glob or brace characters. A literal `$` is stored as
    \\x01 until variables are expanded, so '$HOME' in single quotes is never expanded."""
    glob = False
    pattern = ""                               # the same text with the quoted glob characters masked
    start = end = 0


GLOB_CHARS = "*?[{"
MASK = {ord(c): chr(0xE000 + i) for i, c in enumerate(GLOB_CHARS)}
UNMASK = {0xE000 + i: c for i, c in enumerate(GLOB_CHARS)}
TO_GLOB = {0xE000 + i: (c if c == "{" else "[%s]" % c) for i, c in enumerate(GLOB_CHARS)}


def split_heredocs(text):
    """Take heredoc bodies out of the text. Returns (text, bodies); each `<<EOF` becomes `< __CG_HDn__`."""
    lines, out, bodies, i = text.split("\n"), [], [], 0
    while i < len(lines):
        line, pending = lines[i], []

        def swap(m):
            pending.append((m.group(3), bool(m.group(1))))
            return "< __CG_HD%d__" % (len(bodies) + len(pending) - 1)

        new = HEREDOC.sub(swap, line)
        out.append(new)
        i += 1
        if not pending:
            continue
        rest, taken = lines[i:], []
        for delim, strip in pending:
            body, found = [], False
            while rest:
                row = rest.pop(0)
                if (row.lstrip("\t") if strip else row) == delim:
                    found = True
                    break
                body.append(row)
            if not found:                       # no terminator: it was not a heredoc, leave the text alone
                return text, []
            taken.append("\n".join(body))
        bodies += taken
        i = len(lines) - len(rest)
    return "\n".join(out), bodies


def match_paren(t, i):
    depth, q, j = 0, None, i
    while j < len(t):
        c = t[j]
        if q:
            if c == "\\" and q == '"':
                j += 1
            elif c == q:
                q = None
        elif c in "'\"":
            q = c
        elif c == "\\":
            j += 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return None


def prepare(text, subs):
    """Newlines outside quotes become `;`, comments go, and $( ) / backticks are replaced by placeholders
    whose inner text is appended to subs."""
    out, i, n, q, word_start = [], 0, len(text), None, True
    while i < n:
        c = text[i]
        if q == "'":
            out.append(c)
            if c == "'":
                q = None
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            if text[i + 1] == "\n" and q is None:
                out.append(" ")
            else:
                out.append(text[i:i + 2])
                word_start = False
            i += 2
            continue
        if c == "$" and text.startswith("$(", i) and not text.startswith("$((", i):
            j = match_paren(text, i + 1)
            if j is not None:
                subs.append(text[i + 2:j])
                out.append("__CG_SUB%d__" % (len(subs) - 1))
                i = j + 1
                word_start = False
                continue
        if c == "`":
            j = text.find("`", i + 1)
            if j > 0:
                subs.append(text[i + 1:j])
                out.append("__CG_SUB%d__" % (len(subs) - 1))
                i = j + 1
                word_start = False
                continue
        if q == '"':
            out.append(c)
            if c == '"':
                q = None
            i += 1
            continue
        if c in "'\"":
            q = c
            out.append(c)
            i += 1
            word_start = False
            continue
        if c == "\n":
            out.append(" ; ")
            i += 1
            word_start = True
            continue
        if c == "#" and word_start:
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(c)
        word_start = c in " \t;&|("
        i += 1
    return "".join(out)


def lex(text):
    """Tokens (kind, value, start, end): kind is 'op' or 'word'."""
    toks, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in " \t":
            i += 1
            continue
        op = next((o for o in OPS if text.startswith(o, i)), None)
        if op:
            toks.append(("op", op, i, i + len(op)))
            i += len(op)
            continue
        start, buf, glob_chars = i, [], False
        if c == "~" and (i + 1 == n or text[i + 1] in "/ \t;&|)"):
            buf.append(HOME)
            i += 1
        while i < n:
            c = text[i]
            if c in " \t" or any(text.startswith(o, i) for o in OPS):
                break
            if c == "\\" and i + 1 < n:
                buf.append("\x01" if text[i + 1] == "$" else text[i + 1].translate(MASK))
                i += 2
            elif c == "'":
                j = text.find("'", i + 1)
                j = n if j < 0 else j
                buf.append(text[i + 1:j].replace("$", "\x01").translate(MASK))
                i = j + 1
            elif c == '"':
                i += 1
                while i < n and text[i] != '"':
                    if text[i] == "\\" and i + 1 < n and text[i + 1] in '"\\$`':
                        buf.append("\x01" if text[i + 1] == "$" else text[i + 1])
                        i += 2
                    else:
                        buf.append(text[i].translate(MASK))
                        i += 1
                i += 1
            else:
                if c in "*?[{":
                    glob_chars = True
                buf.append(c)
                i += 1
        w = Word("".join(buf).translate(UNMASK))
        w.pattern, w.glob, w.start, w.end = "".join(buf), glob_chars, start, i
        toks.append(("word", w, start, i))
    return toks


class Cmd:
    def __init__(self):
        self.argv, self.redirs, self.last_end = [], [], -1
        self.after = ""                        # the operator in front: && || | ; ...
        self.paren = None                      # "(" or ")": not a command, a subshell opens or closes here


def split_commands(toks):
    cmds, cur, i = [], Cmd(), 0

    def flush():
        nonlocal cur
        if cur.argv or cur.redirs:
            cmds.append(cur)
        cur = Cmd()

    while i < len(toks):
        kind, val, start, end = toks[i]
        if kind == "word":
            cur.argv.append(val)
            cur.last_end = end
        elif val in REDIRECTS:
            if cur.argv and cur.last_end == start and cur.argv[-1].isdigit():
                cur.argv.pop()                               # `2>file`: the 2 is a file descriptor
            if i + 1 < len(toks) and toks[i + 1][0] == "word":
                cur.redirs.append((val, toks[i + 1][1]))
                i += 1
        else:
            flush()
            if val in "()":
                cur.paren = val
                cmds.append(cur)
                cur = Cmd()
            cur.after = val
        i += 1
    flush()
    return cmds


def brace_expand(s):
    m = re.search(r"\{([^{}]*,[^{}]*)\}", s)
    if m:
        out = []
        for part in m.group(1).split(","):
            out += brace_expand(s[:m.start()] + part + s[m.end():])
            if len(out) > MAX_EXPAND:
                break
        return out[:MAX_EXPAND + 1]
    m = re.search(r"\{(-?\d+)\.\.(-?\d+)\}", s)
    if m:
        a, b = int(m.group(1)), int(m.group(2))
        if abs(b - a) > MAX_EXPAND:
            return [s] * (MAX_EXPAND + 1)
        step = 1 if b >= a else -1
        out = []
        for k in range(a, b + step, step):
            out += brace_expand(s[:m.start()] + str(k) + s[m.end():])
        return out
    return [s]


def unwrap(argv):
    """Drop sudo/env/nice/timeout/... and shell keywords in front of the real command."""
    argv = list(argv)
    while argv:
        base = os.path.basename(argv[0])
        if base in KEYWORDS:
            argv.pop(0)
            continue
        if base not in WRAPPERS:
            break
        argv.pop(0)
        valued = WRAPPER_VALUE_FLAGS.get(base, ())
        while argv and (argv[0].startswith("-") or (base == "env" and "=" in argv[0] and not argv[0].startswith("="))):
            flag = argv.pop(0)
            if flag in valued and argv:
                argv.pop(0)
        if base in ("timeout", "flock") and argv:
            argv.pop(0)                                       # the duration, the lock file
            if base == "flock" and argv[:1] == ["-c"]:
                argv.insert(0, "sh")
    return argv


def positionals(args):
    out, rest = [], False
    for a in args:
        if rest or not a.startswith("-") or a == "-":
            out.append(a)
        elif a == "--":
            rest = True
    return out


def short_flags(args):
    return "".join(a[1:] for a in args if re.match(r"^-[A-Za-z]+$", a))


def drop_values(args, flags):
    """args without these flags and the value that follows each."""
    out, i = [], 0
    while i < len(args):
        if args[i] in flags:
            i += 2
            continue
        out.append(args[i])
        i += 1
    return out


class TooSlow(Exception):
    pass


@contextmanager
def time_limit(seconds):
    def stop(*_):
        raise TooSlow()

    try:
        old = signal.signal(signal.SIGALRM, stop)
    except ValueError:                                        # not in the main thread: no limit
        yield
        return
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def restore(s):
    return str(s).replace("\x01", "$")


# ---------------------------------------------------------------- the analyzer

class Frame:
    def __init__(self, subs, bodies):
        self.subs, self.bodies = subs, bodies


class Analyzer:
    def __init__(self, cfg, cwd, remote=False, depth=0):
        self.cfg, self.cwd, self.remote, self.depth = cfg, cwd, remote, depth
        self.cwd_known = True
        self.others = []                       # where we may still be if an earlier `cd` failed
        self.stack = []                        # `pushd`
        self.vars = {}
        self.found = []
        self.new_repos = []                    # folders this command turns into repositories (git init / clone)
        # `[ -d x ] && cd x; rm ...`, `if ...; then D=a; fi`: it may not have happened. Once that part ends, the
        # variable is not known and the old folder is still a possible one.
        self.conditional, self.maybe_vars, self.maybe_dirs = False, set(), []

    # -- bookkeeping

    def add(self, rule, what, bind="order"):
        self.found.append(Violation(rule, what, bind))

    def child(self, remote=None):
        c = Analyzer(self.cfg, self.cwd, self.remote if remote is None else remote, self.depth + 1)
        c.cwd_known, c.vars, c.found = self.cwd_known, dict(self.vars), self.found
        c.others, c.stack, c.new_repos = list(self.others), list(self.stack), self.new_repos
        return c

    def settle(self):
        for name in self.maybe_vars:
            self.vars.pop(name, None)
        self.others += [d for d in self.maybe_dirs if d != self.cwd and d not in self.others]
        self.maybe_vars, self.maybe_dirs = set(), []

    def abs(self, p):
        if os.path.isabs(p):
            return os.path.normpath(p)
        if not self.cwd_known:
            return None
        return os.path.normpath(os.path.join(self.cwd, p))

    # -- words to values and paths

    def expand(self, w):
        def rep(m):
            name = m.group(1) or m.group(2)
            if name in self.vars:
                return self.vars[name]
            return HOME if name == "HOME" else m.group(0)

        s = VAR_RE.sub(rep, str(w))
        if "$" in s or "__CG_SUB" in s:
            return None
        return s.replace("\x01", "$")

    def paths(self, w):
        """Absolute paths a word names (globs and braces expanded), or None when they cannot be known."""
        globbing = getattr(w, "glob", False)
        s = self.expand(w.pattern if globbing else w)
        if s is None:
            return None
        found = []
        for item in (brace_expand(s) if globbing else [s]):
            p = self.abs(item.translate(UNMASK))
            if p is None:
                return None
            if globbing and re.search(r"[*?\[]", item):
                pattern = item.translate(TO_GLOB)
                if not os.path.isabs(pattern):
                    pattern = os.path.join(glob.escape(self.cwd), pattern)
                # recursive: zsh always, and bash with globstar, go down through `**`
                try:
                    with time_limit(GLOB_SECONDS):
                        hits = list(islice(glob.iglob(pattern, recursive=True), MAX_EXPAND + 1))
                except TooSlow:
                    return None
                if len(hits) > MAX_EXPAND:
                    return None
                found += [os.path.normpath(h) for h in hits] or [p]
            else:
                found.append(p)
        return None if len(found) > MAX_EXPAND else found

    # -- entry points

    def scan_shell(self, text):
        if self.depth > MAX_DEPTH:
            return
        text, bodies = split_heredocs(text)
        subs = []
        clean = prepare(text, subs)
        frame = Frame(subs, bodies)
        seen, saved, depth, last, array = set(), [], 0, None, None

        def scan_sub(k):
            if k < len(subs) and k not in seen:
                seen.add(k)
                self.child().scan_shell(restore(subs[k]))

        for cmd in split_commands(lex(clean)):
            if cmd.paren == "(":
                if last and last.argv and re.match(r"^\w+\+?=$", last.argv[-1]) and not cmd.after:
                    array = last.argv[-1].rstrip("+=")        # a=(x y): not a subshell
                saved.append((self.cwd, self.cwd_known, list(self.others), list(self.stack), dict(self.vars)))
                continue
            if cmd.paren == ")":
                if saved:
                    self.cwd, self.cwd_known, self.others, self.stack, self.vars = saved.pop()
                if array:
                    self.vars.pop(array, None)
                    array = None
                continue
            chained, closed = cmd.after in ("&&", "||"), False
            for w in cmd.argv:
                if w in OPENERS:
                    depth += 1
                elif w in CLOSERS:
                    depth, closed = max(0, depth - 1), True
                elif w not in KEYWORDS:
                    break
                if w in ("else", "elif"):
                    self.settle()
                if w in ("for", "select", "case"):
                    break
            if depth == 0 and (closed or not chained):
                self.settle()
            self.conditional = depth > 0 or chained
            for w in cmd.argv + [t for _, t in cmd.redirs]:
                for m in SUB_RE.finditer(w):
                    scan_sub(int(m.group(1)))
            self.run(cmd, frame, last if cmd.after in ("|", "|&") else None)
            last = cmd
        for k in range(len(subs)):                            # the ones inside a heredoc or a comment-like spot
            scan_sub(k)

    @staticmethod
    def heredoc_of(cmd, frame):
        body = None
        for op, target in cmd.redirs:
            m = HD_RE.match(target)
            if op == "<" and m and int(m.group(1)) < len(frame.bodies):
                body = frame.bodies[int(m.group(1))]
            elif op == "<<<":
                body = restore(target)
        return body

    def run(self, cmd, frame, feeder=None):
        argv = list(cmd.argv)
        assigns = []
        while argv:                                           # `while IFS= read ...`, `time A=1 rm ...`
            before = len(argv)
            while argv and ASSIGN.match(argv[0]):
                assigns.append(argv.pop(0))
            argv = unwrap(argv)
            if len(argv) == before or not (argv and ASSIGN.match(argv[0])):
                break
        if not argv:
            for a in assigns:
                self.assign(a, frame)
            self.check_redirects(cmd)
            return
        self.check_redirects(cmd)
        name, args = os.path.basename(argv[0]), argv[1:]
        body = self.heredoc_of(cmd, frame)
        if body is None and feeder and feeder.argv:           # echo '...' | bash, cat <<EOF | bash
            if feeder.argv[0] in ("echo", "printf"):
                body = restore(" ".join(feeder.argv[1:]))
            elif feeder.argv[0] == "cat":
                body = self.heredoc_of(feeder, frame)

        if re.match(r"^\w+\+=", argv[0]):                      # D+=x
            self.vars.pop(argv[0].split("+=", 1)[0], None)
        elif name in ("export", "declare", "local", "readonly", "typeset"):
            for a in args:
                if ASSIGN.match(a):
                    self.assign(a, frame)
        elif name in ("for", "select", "read", "mapfile", "readarray", "unset"):
            for a in (args[:1] if name in ("for", "select") else positionals(args)):
                self.vars.pop(str(a), None)                   # from here on the value is not known
        elif name == "cd":
            self.change_dir(args)
        elif name == "pushd":
            self.stack.append((self.cwd, self.cwd_known))
            self.change_dir(args or ["-"])
        elif name == "popd":
            self.cwd, self.cwd_known = self.stack.pop() if self.stack else (self.cwd, False)
        elif name in DELETERS:
            self.check_delete(name, positionals(args))
        elif name == "find":
            self.check_find(args, frame)
        elif name == "xargs":
            self.check_xargs(args, frame)
        elif name == "git":
            self.check_git(args)
        elif name in SHELLS or name == "eval":
            self.check_shell(name, args, body)
        elif name == "ssh":
            self.check_ssh(args, body)
        elif re.match(r"^python[\d.]*$", name):
            self.check_python(args, body)
        elif FORMATTERS.match(name):
            self.add("R1", "`%s` wipes a disk or an image" % name)
        elif name == "bun" and args[:1] == ["publish"]:
            self.check_send(name, args)
        elif name in ("node", "nodejs", "deno", "bun", "perl", "ruby", "php"):
            if any(a in ("-e", "-E", "-p", "--eval", "-r") for a in args) and OTHER_DELETE.search(" ".join(args)):
                self.add("R1", "`%s` runs inline code that deletes; this guard cannot see what" % name)
        else:
            self.check_writes(name, args)
            self.check_send(name, args)

    def assign(self, a, frame):
        name, value = a.split("=", 1)
        old = self.vars.get(name)
        self.assign_value(name, value, frame)
        if self.conditional and old is not None and self.vars.get(name) != old:
            self.maybe_vars.add(name)

    def assign_value(self, name, value, frame):
        m = SUB_RE.fullmatch(value.strip("\"'"))
        if m and int(m.group(1)) < len(frame.subs):
            inner = frame.subs[int(m.group(1))].split()
            if inner and os.path.basename(inner[0]) == "mktemp":
                self.vars[name] = MKTEMP
                return
        v = self.expand(Word(value))
        if v is None:
            self.vars.pop(name, None)
        else:
            self.vars[name] = v

    def change_dir(self, args):
        if self.conditional and self.cwd_known:
            self.maybe_dirs += [self.cwd] + self.others
        target = positionals(args)
        if not target:
            self.cwd, self.cwd_known, self.others = HOME, True, []
            return
        ps = self.paths(target[0]) if target[0] != "-" else None
        if ps and len(ps) == 1:
            if ps[0] != MKTEMP and not ps[0].startswith(MKTEMP + "/") and not os.path.isdir(ps[0]):
                # `cd nope; rm -rf *`: the cd fails and the rm runs right here
                if self.cwd_known:
                    self.others.append(self.cwd)
            elif os.path.isabs(str(target[0])):
                self.others = []
            self.cwd, self.cwd_known = ps[0], True
        else:
            self.cwd_known = False

    # -- R1

    def deletable(self, p):
        if p == MKTEMP or p.startswith(MKTEMP + "/"):
            return True
        rp = os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p))
        if missing(rp):
            return True
        for d in self.cfg["free_delete_dirs"]:
            try:
                if rp.startswith(d + "/") and os.lstat(rp).st_uid == UID:
                    return True
            except OSError:
                return False
        if JUNK.search(rp) and not in_dot_git(rp):
            return True
        return recoverable(rp)

    def check_delete(self, name, targets):
        here, before = self.cwd, len(self.found)
        for where in [here] + self.others:
            self.cwd = where
            self.check_delete_here(name, targets)
            if len(self.found) > before:
                break
        self.cwd = here

    def check_delete_here(self, name, targets):
        for t in targets:
            ps = None if self.remote else self.paths(t)
            if ps is None:
                self.add("R1", "`%s` on `%s`: %s" % (name, restore(t), "it runs on another machine" if self.remote
                         else "cannot tell which path that is here (write the full path)"))
                return
            for p in ps:
                if not self.deletable(p):
                    self.add("R1", "`%s` deletes `%s`, which git cannot give back" % (name, p))
                    return

    def run_inner(self, argv, token, frame):
        """The command find -exec or xargs runs, with what they fill in marked as unknown."""
        cmd = Cmd()
        for a in argv:
            new = a.replace(token, UNKNOWN) if token else str(a)
            cmd.argv.append(a if new == a else Word(new))
        self.child().run(cmd, frame)

    def check_find(self, args, frame):
        roots = []
        args = list(args)
        while args and re.match(r"^-([HLP]|O\d*|D)$", args[0]):
            args = args[2 if args[0] == "-D" else 1:]
        for a in args:
            if a.startswith("-") or a in ("(", ")", "!"):
                break
            roots.append(a)
        deletes = "-delete" in args
        for i, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok", "-okdir"):
                inner = args[i + 1:]
                end = next((k for k, x in enumerate(inner) if x == ";" or (x == "+" and k and inner[k - 1] == "{}")),
                           len(inner))
                inner = unwrap(inner[:end])
                if inner and os.path.basename(inner[0]) in DELETERS:
                    deletes = True
                elif inner:
                    self.run_inner(inner, "{}", frame)
        names = [args[i + 1] for i, a in enumerate(args[:-1]) if a == "-name"]
        if names and all(JUNK.search(n) for n in names) and not any(a in ("-o", "-or", "!", "-not", ",") for a in args):
            deletes = False                                   # find . -name __pycache__ -exec rm -rf {} +
        if deletes:
            self.check_delete("find -delete", roots or ["."])

    def check_xargs(self, args, frame):
        valued, i, token = {"-I", "-n", "-P", "-d", "-L", "-s", "-E", "-a"}, 0, None
        while i < len(args) and args[i].startswith("-"):
            if args[i].startswith("-I"):
                token = args[i][2:] or (args[i + 1] if i + 1 < len(args) else None)
            i += 2 if args[i] in valued else 1
        inner = unwrap(args[i:])
        if inner and os.path.basename(inner[0]) in DELETERS:
            self.add("R1", "`xargs %s` deletes paths that come from a pipe; this guard cannot see which" % inner[0])
        elif inner:
            self.run_inner(inner if token else inner + [Word(UNKNOWN)], token, frame)

    def check_git(self, a):
        repo, i = self.cwd, 0
        while i < len(a) and a[i].startswith("-"):
            if a[i] in ("-C", "-c", "--git-dir", "--work-tree"):
                if a[i] == "-C" and i + 1 < len(a):
                    ps = self.paths(a[i + 1])
                    repo = ps[0] if ps else repo
                i += 1
            i += 1
        if i >= len(a):
            return
        verb, args = a[i], a[i + 1:]
        short, pos = short_flags(args), [x for x in args if not x.startswith("-")]
        top = None if self.remote else repo_of(repo)
        bad = None
        if verb == "clean" and ("f" in short or "--force" in args) and "n" not in short and "--dry-run" not in args:
            bad = "deletes untracked files"
        elif verb == "reset" and "--hard" in args and (not top or dirty(top)):
            bad = "throws away uncommitted changes (of every session working there)"
        elif verb in ("checkout", "restore", "switch"):
            force = "f" in short or "--force" in args or "--discard-changes" in args
            index_only = (verb == "restore" and ("--staged" in args or "S" in short)
                          and "--worktree" not in args and "W" not in short)
            if "--" in args:
                objs = args[args.index("--") + 1:]
            elif verb == "restore":
                objs = pos
            else:
                objs = [x for x in pos if x == "." or os.path.lexists(os.path.join(repo, x))]
            if force and (not top or dirty(top)):
                bad = "throws away uncommitted changes"
            elif objs and not index_only and (not top or dirty(repo, ("--", *objs))):
                bad = "throws away the uncommitted changes of " + " ".join(objs[:3])
        elif verb == "stash" and pos[:1] in (["drop"], ["clear"]):
            bad = "drops stashed work"
        elif verb == "branch" and ("D" in short or ("--force" in args and "d" in short)):
            bad = "deletes a branch that may not be merged"
        elif verb == "push" and ("f" in short or "--force" in args or "--force-with-lease" in args or
                                 "--delete" in args or "--mirror" in args or any(x.startswith(("+", ":")) for x in pos)):
            bad = "rewrites or deletes history on the remote"
        elif verb == "worktree" and pos[:1] == ["remove"] and ("f" in short or "--force" in args):
            bad = "deletes a worktree with its uncommitted changes"
        elif (verb == "reflog" and pos[:1] in (["expire"], ["delete"])) or (
                verb == "gc" and any(x in ("--prune=now", "--prune=all") for x in args)):
            bad = "throws away the history git keeps to undo mistakes"
        elif verb == "rm" and "--cached" not in args and ("f" in short or "--force" in args):
            here, self.cwd = self.cwd, repo
            self.check_delete("git rm -f", pos)
            self.cwd = here
        elif verb in ("init", "clone") and not self.remote:
            pos = positionals(drop_values(args, {"-b", "--initial-branch", "--template", "--separate-git-dir", "--depth",
                                                 "-o", "--origin", "--branch", "-c", "--config", "--reference", "-j"}))
            if verb == "clone":
                pos = pos[1:2] or [Word(re.sub(r"\.git/?$", "", p).rstrip("/").split("/")[-1].split(":")[-1]) for p in pos]
            for p in (self.paths(pos[0]) or [] if pos else [repo] if verb == "init" else []):
                self.new_repos.append(os.path.realpath(p))
        if bad:
            self.add("R1", "`git %s` %s" % (verb, bad))
        if verb == "push" and self.cfg["guard_git_push"] and "--dry-run" not in args and "n" not in short:
            self.add("R4", "`git push` publishes commits to a remote")

    def check_shell(self, name, args, body):
        if name == "eval":
            self.child().scan_shell(restore(" ".join(args)))
            return
        for i, a in enumerate(args):
            if re.match(r"^-[a-zA-Z]*c$", a) and i + 1 < len(args):
                self.child().scan_shell(restore(args[i + 1]))
                return
        if body:
            self.child().scan_shell(body)

    def check_ssh(self, args, body):
        i, host_seen, rest = 0, False, []
        while i < len(args):
            a = args[i]
            if not host_seen and a.startswith("-"):
                i += 2 if a in SSH_VALUE_FLAGS else 1
                continue
            if not host_seen:
                host_seen = True
            else:
                rest = args[i:]
                break
            i += 1
        text = " ".join(restore(x) for x in rest)
        if text:
            self.child(remote=True).scan_shell(text)
        elif body:
            self.child(remote=True).scan_shell(body)

    # -- R2

    def check_redirects(self, cmd):
        for op, target in cmd.redirs:
            if op in (">", ">>", ">|", "&>", "&>>", ">&", "<>"):
                if op == ">&" and (target.isdigit() or target == "-"):
                    continue
                for p in self.paths(target) or []:
                    self.check_write(p, "redirection `%s`" % op)

    def check_write(self, p, how):
        if self.remote:
            return
        rp = os.path.realpath(p)
        if rp == MKTEMP or rp.startswith(MKTEMP + "/"):
            return
        try:
            disk = stat.S_ISBLK(os.stat(rp).st_mode)
        except OSError:
            disk = False
        if disk or DISK.match(rp):
            self.add("R1", "%s overwrites the disk `%s`" % (how, rp))
            return
        for d in self.cfg["free_write_dirs"] + self.new_repos:
            if rp == d or rp.startswith(d + "/"):
                return
        folder = existing_dir(os.path.dirname(rp))
        if repo_of(folder) is None:
            self.add("R2", "%s writes into `%s`, which is not inside any git repository" % (how, folder), folder)

    def check_writes(self, name, args):
        pos = positionals(args)
        flags = short_flags(args)
        targets = []
        if name in ("cp", "mv", "install", "ln"):
            if "-t" in args and args.index("-t") + 1 < len(args):
                targets = [args[args.index("-t") + 1]]
            elif any(a.startswith("--target-directory=") for a in args):
                targets = [a.split("=", 1)[1] for a in args if a.startswith("--target-directory=")]
            elif len(pos) >= 2:
                targets = [pos[-1]]
        elif name in ("touch", "truncate"):
            targets = pos
        elif name == "tee":
            targets = pos
        elif name == "sed" and ("i" in flags or any(a.startswith(("-i", "--in-place")) for a in args)):
            scripted = any(a in ("-e", "-f", "--expression", "--file") for a in args)
            targets = pos if scripted else pos[1:]
        elif name == "dd":
            targets = [a[3:] for a in args if a.startswith("of=")]
        elif name == "curl":
            targets = [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-o", "--output")]
        elif name == "wget":
            targets = [args[i + 1] for i, a in enumerate(args[:-1]) if a == "-O"]
        for t in targets:
            for p in self.paths(Word(t) if not hasattr(t, "glob") else t) or []:
                self.check_write(p, "`%s`" % name)

    # -- R4

    def host_ok(self, host):
        host = host.strip("[]").lower()
        if not host or host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
            return True
        try:
            ip = ipaddress.ip_address(host)
            return ip.is_loopback or ip.is_private or ip.is_unspecified
        except ValueError:
            pass
        return any(host == h or host.endswith("." + h) for h in self.cfg["allowed_hosts"])

    def check_send(self, name, args):
        if name in MAIL:
            self.add("R4", "`%s` sends a message" % name)
        if name == "kdeconnect-cli" and any(a.startswith("--send-sms") or a == "--reply" for a in args):
            self.add("R4", "`kdeconnect-cli` sends an SMS")
        if name == "gh":
            args = drop_values(args, {"-R", "--repo", "--hostname"})
            v = [x for x in args if not x.startswith("-")][:2]
            verbs = ("create", "comment", "edit", "review", "merge", "close", "reopen", "delete", "upload", "rename")
            if (len(v) == 2 and v[0] in ("pr", "issue", "release", "gist", "discussion", "repo") and v[1] in verbs) or \
               (v[:1] == ["api"] and self.gh_api_writes(args)):
                self.add("R4", "`gh %s` publishes on GitHub" % " ".join(v))
        words = [x for x in drop_values(args, {"-w", "--workspace", "--prefix", "-C", "--filter", "--registry", "--config",
                                               "--context", "-H", "--host", "-l", "--log-level"}) if not x.startswith("-")]
        if name in PUBLISH and "--dry-run" not in args and PUBLISH[name] in (
                words[:1] + (words[1:2] if words[:1] in (["npm"], ["image"], ["manifest"]) else [])):
            self.add("R4", "`%s %s` publishes to a registry" % (name, PUBLISH[name]))
        if name in HTTP:
            self.check_http(name, args)

    @staticmethod
    def gh_api_writes(args):
        for i, a in enumerate(args):
            m = re.match(r"^(?:-X|--method)(?:=?(\w+))?$", a)
            if m:
                return (m.group(1) or "".join(args[i + 1:i + 2])).upper() != "GET"
        return any(re.match(r"^(-[fF]|--(raw-)?field|--input)", a) for a in args)

    def check_http(self, name, args):
        verbs = ("POST", "PUT", "PATCH", "DELETE")
        methods = [a.split("=", 1)[1] for a in args if a.startswith(("--request=", "--method="))]
        methods += [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("--request", "--method")]
        if name == "curl":
            for i, a in enumerate(args):
                m = re.match(r"^-[a-zA-Z#0-9]*X([A-Za-z]*)$", a)       # -X POST, -XPOST, -sXPOST, -sX POST
                if m:
                    methods.append(m.group(1) or "".join(args[i + 1:i + 2]))
            sends = any(re.match(r"^(-[sSfLkvigINjnpqRlaB#0-9]*[dFT]|--data|--form|--upload-file|--json)", a) for a in args)
            if "--get" in args or any(re.match(r"^-[a-zA-Z#]*G[a-zA-Z#]*$", a) for a in args):
                sends = False
            valued = {"-A", "--user-agent", "-H", "--header", "-o", "--output", "-u", "--user", "-b", "--cookie", "-e",
                      "--referer", "-w", "--write-out", "-m", "--max-time", "-U", "-X", "--request"}
        elif name == "wget":
            sends = any(a.startswith(("--post-data", "--post-file", "--body-data", "--body-file")) for a in args)
            valued = {"-O", "-o", "-U", "-T", "-t", "-P", "-e", "--header", "--user-agent", "--method"}
        else:
            sends = any(a in verbs or re.match(r"^[\w.\[\]-]+(:=|=(?!=)|@)", a) for a in args)
            valued = {"-a", "--auth", "-o", "--output"}
        if not sends and not any(m.upper() in verbs for m in methods):
            return
        skip = {i + 1 for i, a in enumerate(args) if a in valued}
        for i, a in enumerate(args):
            if a.startswith("--url="):
                a = a[6:]
            elif i in skip or a.startswith(("-", "@", "/")) or a in verbs or a == "GET":
                continue
            url = self.expand(a)
            if url is None:
                self.add("R4", "`%s` sends data to a destination this guard cannot resolve (%s)" % (name, restore(a)[:60]))
                return
            if not (re.match(r"(?i)^[a-z][a-z0-9+.-]*://", url) or re.match(
                    r"(?i)^([\w.-]+\.[a-z]{2,}(?=[:/?]|$)|localhost|\d+\.\d+\.\d+\.\d+)", url)):
                continue
            try:
                host = urlsplit(url if "://" in url else "//" + url).hostname or ""
            except ValueError:
                host = "?"
            if not self.host_ok(host):
                self.add("R4", "`%s` sends data to %s" % (name, host[:80]))
                return

    # -- Python

    def check_python(self, args, body):
        code, i = None, 0
        while i < len(args):
            a = args[i]
            if a == "-c" and i + 1 < len(args):
                code = restore(args[i + 1])
                break
            if a == "-m":
                if args[i + 1:i + 3] == ["twine", "upload"]:
                    self.check_send("twine", args[i + 2:])
                return
            if a in ("-W", "-X", "-Q"):
                i += 2
                continue
            if a == "-" and body is not None:
                code = body
                break
            if not a.startswith("-"):
                ps = self.paths(a)
                if ps and os.path.isfile(ps[0]) and os.path.getsize(ps[0]) < 500_000:
                    try:
                        with open(ps[0], encoding="utf-8", errors="ignore") as f:
                            code = f.read()
                    except OSError:
                        pass
                break
            i += 1
        if code is None and body is not None:
            code = body
        if code is not None:
            self.scan_python(code)

    def scan_python(self, code):
        try:
            tree = ast.parse(code)
        except (SyntaxError, ValueError, RecursionError):
            if PY_DELETE.search(code):
                self.add("R1", "Python code that deletes and cannot be parsed, so not checked")
            return
        alias = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    alias[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    alias[a.asname or a.name] = node.module + "." + a.name
                if node.module == "smtplib":
                    self.add("R4", "Python sends mail (smtplib)")
        if "smtplib" in alias.values():
            self.add("R4", "Python sends mail (smtplib)")
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
        known = self.cwd_known
        if any(self.dotted(n.func, alias) == "os.chdir" for n in calls):
            self.cwd_known = False                            # relative paths: cannot see
        shared = {n for s in ast.walk(tree) if isinstance(s, (ast.Global, ast.Nonlocal)) for n in s.names}
        self.python_scope(tree, alias, set(), shared)
        self.cwd_known = known

    def python_scope(self, scope, alias, outer, shared):
        """Check the calls of one module or function body, and then those of the functions inside it."""
        nodes, inner, todo = [], [], list(ast.iter_child_nodes(scope))
        while todo:
            n = todo.pop()
            nodes.append(n)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                inner.append(n)
            else:
                todo += ast.iter_child_nodes(n)
        good, bad = self.python_temps(nodes, alias)
        temps = ((outer - bad) | (good - bad)) - shared
        for n in sorted((n for n in nodes if isinstance(n, ast.Call)), key=lambda n: (n.lineno, n.col_offset)):
            self.python_call(n, alias, temps)
        for f in inner:
            self.python_scope(f, alias, temps, shared)

    def python_temps(self, nodes, alias):
        """Names bound to something tempfile made (the code may delete those), and names bound to anything else."""
        good, bad = set(), set()

        def bind(target, value):
            made = isinstance(value, ast.Call) and self.dotted(value.func, alias) in TEMP_FUNCS
            if made and isinstance(target, ast.Tuple) and len(target.elts) == 2:         # fd, tmp = mkstemp()
                target = target.elts[1]
            for n in ast.walk(target):
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                    (good if made else bad).add(n.id)

        for n in nodes:
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    bind(t, n.value)
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                bind(n.target, None if isinstance(n, ast.AugAssign) else n.value)
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                bind(n.target, None)
            elif isinstance(n, ast.withitem) and n.optional_vars is not None:
                bind(n.optional_vars, n.context_expr)
            elif isinstance(n, ast.arg):
                bad.add(n.arg)
        return good, bad

    def is_temp(self, node, alias, temps):
        if isinstance(node, ast.Attribute) and node.attr == "name":                      # NamedTemporaryFile().name
            node = node.value
        if isinstance(node, ast.Call) and self.dotted(node.func, alias) == "os.path.join" and node.args:
            rest = [self.literal(a) for a in node.args[1:]]
            if any(x is None or x.startswith("/") or ".." in x for x in rest):
                return False
            node = node.args[0]
        return isinstance(node, ast.Name) and node.id in temps

    @staticmethod
    def dotted(node, alias):
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(alias.get(node.id, node.id))
            return ".".join(reversed(parts))
        return None

    @staticmethod
    def literal(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        return None

    def template(self, node):
        """A string expression with the parts only known at run time marked as UNKNOWN; None if it is all unknown."""
        if isinstance(node, ast.JoinedStr):
            return "".join(self.literal(v) or UNKNOWN for v in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            left, right = self.template(node.left), self.template(node.right)
            if isinstance(node.op, ast.Mod):
                return None if left is None else re.sub(r"%[a-z]", lambda _: UNKNOWN, left)
            return None if left is None and right is None else (left or UNKNOWN) + (right or UNKNOWN)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            left = self.literal(node.func.value)
            return None if left is None else re.sub(r"\{[^{}]*\}", lambda _: UNKNOWN, left)
        return self.literal(node)

    def python_call(self, node, alias, temps=()):
        name = self.dotted(node.func, alias) or ""
        first = node.args[0] if node.args else None
        method = node.func.attr if isinstance(node.func, ast.Attribute) else None
        if name in DELETE_FUNCS or method == "unlink":
            target = None
            if name in DELETE_FUNCS:
                target = self.literal(first)
            else:                                            # Path("x").unlink()
                recv = node.func.value
                if isinstance(recv, ast.Call) and recv.args and (self.dotted(recv.func, alias) or "").endswith("Path"):
                    target = self.literal(recv.args[0])
            subject = first if name in DELETE_FUNCS else node.func.value
            if target is None and self.is_temp(subject, alias, temps):
                pass
            elif target is None:
                self.add("R1", "Python deletes a path decided at run time (`%s`)" % (name or "unlink"))
            else:
                p = self.abs(os.path.expanduser(target))
                if p is None or not self.deletable(p):
                    self.add("R1", "Python deletes `%s`, which git cannot give back" % (p or target))
        elif name in ("requests.post", "requests.put", "requests.patch", "requests.delete",
                      "httpx.post", "httpx.put", "httpx.patch", "httpx.delete"):
            self.add("R4", "Python sends data with `%s`" % name)
        elif name in ("open", "io.open") and first is not None:
            mode = self.literal(node.args[1]) if len(node.args) > 1 else None
            for kw in node.keywords:
                if kw.arg == "mode":
                    mode = self.literal(kw.value)
            target = self.literal(first)
            if mode and target and any(c in mode for c in "wax+"):
                p = self.abs(os.path.expanduser(target))
                if p:
                    self.check_write(p, "Python `open(..., %r)`" % mode)
        elif name in ("os.system", "subprocess.run", "subprocess.call", "subprocess.check_call",
                      "subprocess.check_output", "subprocess.Popen") and first is not None:
            text = self.template(first)
            if isinstance(first, (ast.List, ast.Tuple)):
                items = [self.template(e) or UNKNOWN for e in first.elts]
                text = " ".join('"%s"' % x.replace('"', '\\"') if UNKNOWN in x else shlex.quote(x) for x in items)
            if text:
                c = self.child()
                for kw in node.keywords:
                    if kw.arg == "cwd" and not (isinstance(kw.value, ast.Constant) and kw.value.value is None):
                        p = self.literal(kw.value)
                        p = self.abs(os.path.expanduser(p)) if p else None
                        c.cwd, c.cwd_known, c.others = p or c.cwd, p is not None, []
                c.scan_shell(text)


# ---------------------------------------------------------------- the call

def analyze(tool, tool_input, cwd, cfg):
    """All R1/R2/R4 violations of one tool call."""
    an = Analyzer(cfg, cwd)
    try:
        if tool == "Bash":
            an.scan_shell((tool_input or {}).get("command") or "")
        elif tool in EDIT_TOOLS:
            p = (tool_input or {}).get("file_path") or (tool_input or {}).get("notebook_path")
            if p:
                p = os.path.expanduser(p)
                an.check_write(os.path.normpath(p if os.path.isabs(p) else os.path.join(cwd, p)), tool)
        elif tool.startswith("mcp__") and MCP_SEND.search(tool.split("__")[-1]):
            an.add("R4", "`%s` sends or publishes" % tool)
    except Exception:
        if not an.found:
            raise
    seen, out = set(), []
    for v in an.found:
        if (v.rule, v.what) not in seen:
            seen.add((v.rule, v.what))
            out.append(v)
    return out


# ---------------------------------------------------------------- the OK

def code_for(session, rules, bind):
    return hashlib.sha256(("%s\0%s\0%s" % (session, rules, bind)).encode()).hexdigest()[:6]


def is_human(d):
    return isinstance(d.get("origin"), dict) and d["origin"].get("kind") == "human"


def last_human_turn(transcript):
    """(uuid, text) of the human's last typed message, or (None, '') if their last turn was not typed."""
    try:
        with open(transcript, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - MAX_TAIL))
            lines = f.read().split(b"\n")
    except OSError:
        return None, ""
    for ln in reversed(lines):
        if b'"human"' not in ln:
            continue
        try:
            d = json.loads(ln)
        except ValueError:
            continue
        if not isinstance(d, dict) or d.get("isMeta") or d.get("isSidechain") or d.get("isCompactSummary"):
            continue
        att = d.get("attachment")
        if d.get("type") == "attachment" and isinstance(att, dict) and att.get("type") == "queued_command":
            # typed while the model was working
            if att.get("isMeta") or not is_human(att):
                continue
            text = att.get("prompt")
            typed = att.get("humanTurn") is True and att.get("commandMode") == "prompt"
        elif d.get("type") == "user" and is_human(d):
            text = (d.get("message") or {}).get("content")
            if isinstance(text, list) and any(isinstance(b, dict) and b.get("type") == "tool_result" for b in text):
                continue
            typed = d.get("promptSource") in ("typed", "queued")
        else:
            continue
        if not typed:
            return None, ""
        if isinstance(text, list):
            text = "\n".join(b.get("text", "") for b in text if isinstance(b, dict) and b.get("type") == "text")
        text = re.sub(r"(?s)<(%s)\b.*?(</\1>|\Z)" % FOREIGN_BLOCKS, "", text or "")
        return d.get("uuid"), text
    return None, ""


def marker(cfg, *parts):
    return os.path.join(cfg["state_dir"], re.sub(r"[^\w.-]", "_", "_".join(parts)))


def create(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        return True
    except FileExistsError:
        return False


def has_ok(cfg, payload, code, per_session):
    """Did the human type `OK <code>`? Per-session codes are remembered; the others are spent on use."""
    sid = payload.get("session_id") or "-"
    if per_session and os.path.exists(marker(cfg, "dir", sid, code)):
        return True
    uuid, text = last_human_turn(payload.get("transcript_path") or "")
    if not uuid or not re.search(r"(?mi)^\s*OK[ :]+`?%s\b" % code, text):
        return False
    if per_session:
        create(marker(cfg, "dir", sid, code))
        return True
    return create(marker(cfg, "used", sid, code, uuid))


def names_pending_code(cfg, text):
    """The model writing, in a tool call, a code the guard handed out: the human types it, nobody else."""
    try:
        oldest = time.time() - PENDING_DAYS * 86400
        with os.scandir(cfg["state_dir"]) as entries:
            pending = {e.name.split("_")[-1] for e in entries
                       if e.name.startswith("pend_") and e.stat().st_mtime > oldest}
    except OSError:
        return None
    for m in re.finditer(r"(?<![0-9A-Za-z])[0-9a-fA-F]{6}(?![0-9A-Za-z])", text):
        if m.group(0).lower() in pending:
            return m.group(0)
    return None


def injects_ok(command):
    """tmux send-keys / claude --resume together with an `OK <code>`: would pose as the human typing it."""
    return bool(INJECT.search(command) and re.search(r"(?i)\bOK[ :]+`?[0-9a-f]{6}\b", command))


def list_what(found, limit=8):
    firsts = list({v.rule: v for v in reversed(found)}.values())[::-1]
    shown = firsts + [v for v in found if v not in firsts][:max(0, limit - len(firsts))]
    more = len(found) - len(shown)
    return "; ".join(v.what for v in sorted(shown, key=found.index)) + ("; and %d more" % more if more else "")


def decide(payload, cfg):
    """None to allow, or the reason to deny."""
    tool, ti = payload.get("tool_name") or "", payload.get("tool_input") or {}
    cwd = payload.get("cwd") or os.getcwd()
    everything = json.dumps(ti, ensure_ascii=False)
    pending = names_pending_code(cfg, everything)
    if pending and tool != "Read":
        return ("[claude-guard] Denied: the call contains the code %s of a pending OK. The human types that OK in "
                "their own message; it is not written, passed to another session or saved in a file." % pending)
    if tool == "Bash" and injects_ok((ti or {}).get("command") or ""):
        return ("[claude-guard] Denied: the command types an OK into a Claude session (tmux send-keys or "
                "claude --resume/--continue) and would count as typed by the human. They type it themselves.")
    found = analyze(tool, ti, cwd, cfg)
    sid = payload.get("session_id") or "-"
    found = [v for v in found if not (v.rule == "R2" and os.path.exists(
        marker(cfg, "dir", sid, code_for(sid, "R2", v.bind))))]
    if not found:
        return None
    # the description is not executed and the model rewrites it on retry: it is not part of what the code binds
    order = tool + "\0" + cwd + "\0" + json.dumps({k: v for k, v in ti.items() if k != "description"}
                                                  if isinstance(ti, dict) else ti, ensure_ascii=False)
    rules = sorted({v.rule for v in found})
    if rules == ["R2"]:
        codes = [code_for(sid, "R2", b) for b in dict.fromkeys(v.bind for v in found)]
        codes = [c for c in codes if not has_ok(cfg, payload, c, True)]
        found = [v for v in found if code_for(sid, "R2", v.bind) in codes]
        valid = "valid for that folder for the rest of this session" if len(codes) == 1 else \
            "one per folder, valid for the rest of this session"
    else:
        codes = [code_for(sid, "+".join(rules), order)]
        codes = [c for c in codes if not has_ok(cfg, payload, c, False)]
        valid = "valid once, only for this exact command, without changing a single character"
    if not codes:
        return None
    for c in codes:
        create(marker(cfg, "pend", sid, c))
    shown = (ti.get("command") if tool == "Bash" else everything) or ""
    ok_text = " and, in another, ".join("`OK %s`" % c for c in codes)
    return ("[claude-guard %s] Denied: %s. %s If the action is needed, show the human the exact %s and ask them to "
            "type %s at the start of a line in their next message (%s); then repeat the call. If it is not "
            "needed, do not do it another way. Call: %s" % (
                "+".join(rules), list_what(found), " ".join(RULE_TEXT[r] for r in rules),
                "command" if tool == "Bash" else "call", ok_text, valid, shown[:160]))


# ---------------------------------------------------------------- command line

SETTINGS_SNIPPET = {"hooks": {"PreToolUse": [{
    "matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit|mcp__.*",
    "hooks": [{"type": "command", "command": None}]}]}}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--version"]:
        print("claude-guard", __version__)
        return 0
    if argv[:1] == ["--print-settings"]:
        snippet = json.loads(json.dumps(SETTINGS_SNIPPET))
        snippet["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = "python3 " + shlex.quote(os.path.realpath(__file__))
        print(json.dumps(snippet, indent=2))
        return 0
    if argv[:1] == ["--check"]:
        if len(argv) < 2:
            print("usage: claude_guard.py --check '<shell command>' [--cwd DIR]", file=sys.stderr)
            return 2
        cwd = argv[argv.index("--cwd") + 1] if "--cwd" in argv else os.getcwd()
        found = analyze("Bash", {"command": argv[1]}, cwd, load_config())
        for v in found:
            print("%s: %s" % (v.rule, v.what))
        return 1 if found else 0
    if argv:
        print("usage: claude_guard.py [--version | --print-settings | --check CMD [--cwd DIR]]; "
              "as a hook it reads the tool call as JSON on stdin", file=sys.stderr)
        return 2
    try:
        if os.environ.get("CLAUDE_GUARD") == "0":
            return 0
        reason = decide(json.loads(sys.stdin.read() or "{}"), load_config())
        if reason:
            print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                     "permissionDecisionReason": reason}}, ensure_ascii=False))
    except Exception:
        pass                                  # the guard's own failure never blocks the work
    return 0


if __name__ == "__main__":
    sys.exit(main())
