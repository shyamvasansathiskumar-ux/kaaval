"""Read a shell command the way the shell will, before the shell does.

Kaaval never runs anything here. It splits a command line into simple commands,
finds the ones that can destroy or move data, and works out which paths they will
touch after the shell has expanded ~, $HOME and other variables. A destructive
command whose targets can't be resolved statically is reported as such, so the
guard can ask instead of guessing.
"""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, field

# Command separators the shell treats as "start a new command".
_SEPARATORS = {";", "&&", "||", "|", "&", "\n"}
_PREFIXES = {"sudo", "doas", "nohup", "time", "command", "builtin", "exec", "env", "xargs", "nice",
             "timeout", "ionice", "stdbuf", "chrt", "taskset", "caffeinate", "unbuffer"}
# Options of those prefixes that take a value as the next word (sudo -u root, nice -n 5, xargs -I {}).
_PREFIX_VALUE_OPTS = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D"},
    "doas": {"-u", "-C"},
    "env": {"-u", "-C", "-S"},
    "nice": {"-n"},
    "ionice": {"-c", "-n", "-p"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "xargs": {"-I", "-n", "-L", "-P", "-d", "-E", "-a", "-s"},
    "chrt": {"-p"},
    "taskset": {"-p", "-c"},
}
# Prefixes followed by positional values before the command (timeout DURATION cmd, taskset MASK cmd).
_PREFIX_POSITIONAL = {"timeout": 1, "taskset": 1, "chrt": 1}
# Shell grammar words that start or end a compound command; the command that follows is what runs.
_KEYWORDS = {"{", "}", "!", "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "time", "coproc"}
_WRAPPERS = {"bash", "sh", "zsh", "dash", "ksh", "fish"}
_INTERPRETERS = {"python", "python3", "python2", "node", "nodejs", "perl", "ruby", "php", "deno", "bun", "osascript"}
_INLINE_DESTROY = re.compile(
    r"rmtree|unlink|\bremove\(|rmdir|os\.system|subprocess|child_process|execSync|spawn|\bexec\(|\brm\s+-|"
    r"\b(rmSync|rm|unlinkSync|writeFile|writeFileSync|rmdirSync|truncateSync)\s*\(|shutil|\bDROP\s|\bTRUNCATE\s|open\([^)]*['\"][wa]",
    re.I,
)
_DISK_TOOLS = {"mkfs", "wipefs", "fdisk", "sfdisk", "parted", "mkswap", "diskpart", "format"}
# The marker a target gets when it only exists at run time (xargs input, eval of a variable).
RUNTIME = "$(runtime input)"

# Windows commands (cmd.exe and PowerShell) that delete or move.
_WIN_DESTRUCTIVE = {"rmdir", "rd", "del", "erase", "remove-item", "ri"}
_WIN_MOVE = {"move", "ren", "rename", "move-item", "mi"}

_DRIVE = re.compile(r"^[a-zA-Z]:[\\/]?")
_DYNAMIC = re.compile(r"\$\(|`|\$\{?[A-Za-z_]+\}?")


@dataclass
class Op:
    """One simple command that can destroy, overwrite or move data."""
    verb: str                      # rm, mv, mkdir, redirect, find-delete, ...
    raw: str                       # the simple command as written
    targets: list[str] = field(default_factory=list)      # resolved absolute paths
    sources: list[str] = field(default_factory=list)      # for mv/cp: what is being moved
    unresolved: list[str] = field(default_factory=list)   # targets we could not resolve
    recursive: bool = False
    mutating: bool = True
    deny: str = ""     # refuse outright, whatever the targets (formatting a disk)
    ask: str = ""      # needs a human: the effect can't be read from the command line


def split_commands(line: str) -> list[list[str]]:
    """Split a command line into simple commands (lists of words).

    Handles ;, &&, ||, |, &, subshells ( ), groups { }, if/while bodies, `bash -c`
    (also -lc, -ec), `eval`, and prefixes such as sudo -u root, timeout 5, env X=1,
    nice -n 5 and xargs. Words that xargs will append at run time are marked RUNTIME.
    """
    # File-descriptor duplication (2>&1, >&2) writes no file; &>f and >|f are plain redirects.
    line = re.sub(r"\d?>&(\d+|-)", " ", line)
    line = re.sub(r"&>>?", ">", line)
    line = line.replace(">|", ">")
    lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError:
        # Unbalanced quotes: fall back to a plain split so the guard still sees something.
        tokens = line.split()
    commands, cur = [], []
    for tok in tokens:
        if tok in _SEPARATORS or set(tok) <= set(";&|"):
            if cur:
                commands.append(cur)
            cur = []
            continue
        # Subshell parentheses arrive glued to words: "(rm", "~)". $(...) stays whole.
        while tok.startswith("(") and not tok.startswith("(("):
            tok = tok[1:]
        while tok.endswith(")") and tok.count(")") > tok.count("("):
            tok = tok[:-1]
        if tok:
            cur.append(tok)
    if cur:
        commands.append(cur)

    out: list[list[str]] = []
    for cmd in commands:
        cmd, from_xargs = _strip_prefixes(cmd)
        if not cmd:
            continue
        name = os.path.basename(cmd[0])
        if name in _WRAPPERS:
            script = _wrapper_script(cmd[1:])
            if script is not None:
                out.extend(split_commands(script))
                continue
        if name == "eval" and len(cmd) > 1:
            out.extend(split_commands(" ".join(cmd[1:])))
            continue
        if from_xargs:
            cmd = cmd + [RUNTIME]
        out.append(cmd)
    return out


def _wrapper_script(args: list[str]) -> str | None:
    """The script of `bash -c SCRIPT`, `bash -lc SCRIPT`, `sh -ec -- SCRIPT`; None if there is none."""
    for i, a in enumerate(args):
        if a == "--":
            continue
        if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
            rest = [w for w in args[i + 1:] if w != "--"]
            return rest[0] if rest else ""
        if not a.startswith("-"):
            return None
    return None


def _strip_prefixes(cmd: list[str]) -> tuple[list[str], bool]:
    i, from_xargs = 0, False
    while i < len(cmd):
        word = os.path.basename(cmd[i])
        if cmd[i] in _KEYWORDS:
            i += 1
        elif word in _PREFIXES:
            from_xargs = from_xargs or word == "xargs"
            takes_value = _PREFIX_VALUE_OPTS.get(word, set())
            i += 1
            while i < len(cmd) and cmd[i].startswith("-"):   # sudo -E, xargs -0, sudo -u root
                opt = cmd[i]
                i += 1
                if opt in takes_value and i < len(cmd):
                    i += 1
            i += _PREFIX_POSITIONAL.get(word, 0)
        elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", cmd[i]):   # FOO=bar cmd ...
            i += 1
        else:
            break
    return cmd[i:], from_xargs


def resolve(path: str, cwd: str | None, home: str) -> str | None:
    """Expand ~ and $HOME, make absolute, normalise. None if it depends on runtime values.

    cwd is None when an earlier `cd` in the same line went somewhere that can't be
    known statically; then relative paths can't be resolved either.
    """
    if _DRIVE.match(path):
        return path.replace("\\", "/").rstrip("/") + ("/" if len(path) <= 3 else "")
    p = path
    if p == "~" or p.startswith("~/"):
        p = home + p[1:]
    elif p.startswith("~"):                       # ~otheruser: their home, never ours to touch
        expanded = os.path.expanduser(p)
        if expanded == p:
            return None
        p = expanded
    p = p.replace("${HOME}", home).replace("$HOME", home)
    if _DYNAMIC.search(p):
        return None
    if not os.path.isabs(p):
        if cwd is None:
            return None
        p = os.path.join(cwd, p)
    p = os.path.normpath(p)
    # Follow symlinks that already exist, so a link into $HOME can't hide the real target.
    if os.path.lexists(p):
        p = os.path.realpath(p)
    return p


def _paths(args: list[str]) -> list[str]:
    return [a for a in args if not a.startswith("-") or a == "-"]


def _flags(args: list[str]) -> str:
    return "".join(a.lstrip("-") for a in args if a.startswith("-") and a != "-")


def destructive_ops(line: str, cwd: str | None, home: str) -> list[Op]:
    """Every simple command in `line` that deletes, overwrites, moves or creates paths.

    `cd` and `pushd` are followed in order, so `cd .. && rm -rf *` is judged from the
    parent directory. A `cd` whose target can't be known makes later relative paths
    unresolved, which the guard turns into a question.
    """
    ops: list[Op] = []
    for words in split_commands(line):
        raw = " ".join(words)
        words, redirects = _take_redirects(words)
        for target in redirects:
            ops.append(_op("redirect", raw, [target], cwd, home))
        if not words:
            continue
        verb = os.path.basename(words[0]).lower()
        args = words[1:]

        if verb in {"cd", "pushd", "chdir", "set-location", "sl"}:
            dest = next((a for a in args if not a.startswith("-") or a == "-"), "~")
            cwd = None if dest == "-" else resolve(dest, cwd, home)
            continue
        if verb == "popd":
            cwd = None
            continue

        win_switches = [a for a in args if re.fullmatch(r"/[A-Za-z]", a)]
        if verb in {"rm", "unlink", "shred", "rmdir", "srm", "trash", "trash-put"} and not win_switches:
            op = _op(verb, raw, _paths(args), cwd, home)
            op.recursive = verb == "rmdir" or any(c in _flags(args) for c in "rR") or "--recursive" in args
            ops.append(op)
        elif verb in _WIN_DESTRUCTIVE:
            if verb in {"remove-item", "ri"}:
                targets = [a for a in args if not a.startswith("-")]
            else:
                targets = [a for a in args if a not in win_switches]
            op = _op(verb, raw, targets, cwd, home)
            op.recursive = any(a.lower() in {"/s", "-recurse"} for a in args)
            ops.append(op)
        elif verb in {"mv", "cp", "install"} or verb in _WIN_MOVE:
            paths = _paths(args) if verb in {"mv", "cp", "install"} else [a for a in args if not a.startswith("/")]
            if verb == "install" and "-m" in args:
                mode = args[args.index("-m") + 1] if args.index("-m") + 1 < len(args) else ""
                paths = [x for x in paths if x != mode]
            if len(paths) >= 2:
                op = _op("mv" if verb not in {"cp", "install"} else "cp", raw, [paths[-1]], cwd, home)
                op.sources = [r for r in (resolve(x, cwd, home) for x in paths[:-1]) if r] if verb == "mv" or verb in _WIN_MOVE else []
                op.recursive = len(paths) > 2 or paths[-1].endswith(("/", "\\"))
                ops.append(op)
        elif verb == "ln":
            paths = _paths(args)
            if len(paths) >= 2:
                ops.append(_op("ln", raw, [paths[-1]], cwd, home))
        elif verb == "tee":
            ops.append(_op("tee", raw, _paths(args), cwd, home))
        elif verb == "mkdir":
            op = _op("mkdir", raw, _paths(args), cwd, home)
            op.mutating = True
            ops.append(op)
        elif verb == "find" and ("-delete" in args or ("-exec" in args or "-execdir" in args) and any(a in {"rm", "shred", "unlink"} for a in args)):
            roots = []
            for a in args:
                if a.startswith("-") or a in {"!", "("}:
                    break
                roots.append(a)
            ops.append(_op("find-delete", raw, roots or ["."], cwd, home))
            # A filter (-name, -path, -mtime...) narrows what is deleted; without one, everything under the root goes.
            filters = {"-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-newer", "-mtime", "-mmin", "-size", "-user"}
            ops[-1].recursive = not any(a in filters for a in args)
        elif verb in {"chmod", "chown", "chgrp", "chattr", "setfacl"}:
            targets = [a for a in _paths(args)[1:]]
            op = _op(verb, raw, targets, cwd, home)
            op.recursive = "R" in _flags(args) or "--recursive" in args
            ops.append(op)
        elif verb == "truncate" or verb == "dd":
            targets = [a.split("=", 1)[1] for a in args if a.startswith("of=")] if verb == "dd" else _paths(args)[-1:]
            ops.append(_op(verb, raw, targets, cwd, home))
        elif verb.split(".")[0] in _DISK_TOOLS or (verb == "diskutil" and any(a.lower().startswith("erase") for a in args)):
            op = _op(verb, raw, [], cwd, home)
            op.deny = f"`{verb}` formats or repartitions a disk"
            ops.append(op)
        elif verb in {"tar", "bsdtar", "gtar"} and _tar_extracts(args):
            dest = _value_after(args, {"-C", "--directory"}) or "."
            ops.append(_op("extract", raw, [dest], cwd, home))
        elif verb == "unzip":
            dest = _value_after(args, {"-d"}) or "."
            ops.append(_op("extract", raw, [dest], cwd, home))
        elif verb == "git":
            ops.extend(_git_ops(args, raw, cwd, home))
        elif verb == "rsync" and any(a.startswith("--delete") for a in args) and len(_paths(args)) >= 2:
            ops.append(_op("rsync-delete", raw, [_paths(args)[-1]], cwd, home))
            ops[-1].recursive = True
        elif verb in {"docker", "podman"} and _docker_destroys(args):
            op = _op(verb, raw, [], cwd, home)
            op.ask = f"`{verb} {' '.join(args[:3])}` deletes containers, images or volumes"
            ops.append(op)
        elif verb in _INTERPRETERS:
            code = _value_after(args, {"-c", "-e", "-r", "--eval", "eval", "-p"})
            if code is not None and _INLINE_DESTROY.search(code):
                op = _op(verb, raw, [], cwd, home)
                op.ask = f"inline {verb} code that deletes, writes or runs other programs can't be checked statically"
                ops.append(op)
        elif verb in {"psql", "mysql", "mariadb", "sqlite3", "duckdb", "cockroach", "clickhouse-client"}:
            query = _value_after(args, {"-c", "--command", "-e", "--execute", "--query", "-q"})
            if query is None and verb in {"sqlite3", "duckdb"}:
                rest = [a for a in args if not a.startswith("-")]
                query = rest[1] if len(rest) > 1 else None
            if query is not None:
                from . import sql
                kind = sql.worst(query)
                if kind != "read":
                    op = _op("sql", raw, [], cwd, home)
                    if kind == "destroy":
                        op.ask = "DROP / TRUNCATE / unbounded DELETE or UPDATE"
                    ops.append(op)
    ops.extend(_pipe_to_shell(line, cwd, home))
    return ops


def _value_after(args: list[str], names: set[str]) -> str | None:
    """The value of the first option in `names`: `-C dir`, `--directory=dir`, `-ddir`."""
    for i, a in enumerate(args):
        if a in names:
            return args[i + 1] if i + 1 < len(args) else None
        for n in names:
            if n.startswith("--") and a.startswith(n + "="):
                return a.split("=", 1)[1]
    return None


def _tar_extracts(args: list[str]) -> bool:
    if not args:
        return False
    first = args[0]
    return ("x" in first and not first.startswith("--")) or any(a in {"-x", "--extract", "--get"} for a in args) \
        or any(a.startswith("-") and not a.startswith("--") and "x" in a for a in args)


def _docker_destroys(args: list[str]) -> bool:
    joined = " ".join(args)
    return bool(re.search(r"\b(system|volume|image|container|network|builder)\s+(prune|rm)\b|^rm\b|^rmi\b|\bdown\b.*(-v|--volumes)\b", joined))


_GIT_DISCARD = [
    (re.compile(r"^reset\b.*--hard"), "`git reset --hard` discards uncommitted work"),
    (re.compile(r"^(checkout|switch)\b.*(\s-f\b|--force|--discard-changes)"), "forced checkout discards uncommitted work"),
    (re.compile(r"^checkout\b.*\s--\s"), "`git checkout -- <paths>` discards uncommitted changes"),
    (re.compile(r"^restore\b"), "`git restore` discards uncommitted changes"),
    (re.compile(r"^stash\s+(drop|clear)\b"), "dropping a stash deletes saved work"),
    (re.compile(r"^branch\b.*(\s-D\b|--delete\s+--force|-d\s+-f)"), "force-deleting a branch can lose unmerged commits"),
    (re.compile(r"^push\b.*(\s-f\b|--force|\s\+\S|--mirror|--delete|\s:\S)"), "force-push or remote delete rewrites shared history"),
    (re.compile(r"^(filter-branch|filter-repo)\b"), "rewrites the whole history"),
    (re.compile(r"^update-ref\s+-d\b"), "deletes a ref"),
]


def _git_ops(args: list[str], raw: str, cwd: str | None, home: str) -> list[Op]:
    # git -C <dir> runs in <dir>.
    while len(args) >= 2 and args[0] in {"-C", "--git-dir", "--work-tree", "-c"}:
        if args[0] == "-C":
            cwd = resolve(args[1], cwd, home)
        args = args[2:]
    sub = " ".join(args)
    ops: list[Op] = []
    if args[:1] == ["clean"] and any("f" in a for a in args if a.startswith("-") and not a.startswith("--")) or \
            (args[:1] == ["clean"] and "--force" in args):
        op = _op("git-clean", raw, ["."], cwd, home)
        op.recursive = True
        ops.append(op)
    for pattern, why in _GIT_DISCARD:
        if pattern.search(sub):
            op = _op("git", raw, ["."], cwd, home)
            op.ask = why
            ops.append(op)
            break
    return ops


_PIPE_SHELL = re.compile(r"\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?(?:ba|z|da|k)?sh\b(?!\s+[^-|;&\s])|"
                         r"\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby)\s*(?:-\s*)?(?:$|[|;&])")
_PROC_SUBST = re.compile(r"\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b|\b(?:ba|z)?sh\s+-c\s+\"?\$\((?:curl|wget)\b")


def _pipe_to_shell(line: str, cwd: str | None, home: str) -> list[Op]:
    """`curl … | sh` and `bash <(curl …)`: code that only exists at run time."""
    if _PIPE_SHELL.search(line) or _PROC_SUBST.search(line):
        op = Op(verb="pipe-to-shell", raw=line)
        op.ask = "pipes text into a shell or interpreter: what runs only exists at run time"
        return [op]
    return []


def _take_redirects(words: list[str]) -> tuple[list[str], list[str]]:
    """Strip > and >> redirections; return the remaining words and the files they write."""
    kept, targets, i = [], [], 0
    while i < len(words):
        w = words[i]
        if w in {"<", "<<", "<<<", "0<"} and i + 1 < len(words):   # input: reads, writes nothing
            i += 2
            continue
        if w in {">", ">>", "1>", "2>", "1>>", "2>>"} and i + 1 < len(words):
            if words[i + 1] not in {"/dev/null", "/dev/stdout", "/dev/stderr"}:
                targets.append(words[i + 1])
            i += 2
            continue
        if w.startswith("<"):
            i += 1
            continue
        m = re.match(r"^(?:[12]?>>?)(.+)$", w)
        if m and m.group(1) not in {"/dev/null", "/dev/stdout", "/dev/stderr"} and not w.startswith(">="):
            targets.append(m.group(1))
            i += 1
            continue
        kept.append(w)
        i += 1
    return kept, targets


def _op(verb: str, raw: str, paths: list[str], cwd: str | None, home: str) -> Op:
    op = Op(verb=verb, raw=raw)
    for p in paths:
        r = resolve(p, cwd, home)
        (op.targets if r else op.unresolved).append(r or p)
    return op
