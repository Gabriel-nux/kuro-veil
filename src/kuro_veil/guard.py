"""Decide whether a prompt, a file, or a shell command may go on. Nothing here is ever executed."""

from __future__ import annotations

import os
import re
import stat
import unicodedata
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from itertools import islice
from pathlib import Path

from . import io_safety, powershell, validators
from .detectors import BUILTIN
from .errors import Blocked, KuroVeilError, Sensitive
from .sanitizer import PLACEHOLDER, Sanitizer, Span
from .strict_pii import STRICT

MAX_FILE_BYTES = 1024 * 1024
MAX_COMMAND = 16 * 1024
MAX_MENTIONS = 200
MAX_PATH = 4096
MAX_SEARCH_FILES = 500
MAX_SEARCH_BYTES = 2 * 1024 * 1024
MAX_SEARCH_ENTRIES = 20_000
_TOKEN = 48  # no placeholder is longer
MAP_SUFFIX = ".map.json"

_WINDOWS = os.name == "nt"

_SEQUENCE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\^_])")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_CODED = re.compile(
    r"\\u\{?(?P<u>[0-9A-Fa-f]{4,6})\}?|\\x(?P<x>[0-9A-Fa-f]{2})|%(?P<p>[0-9A-Fa-f]{2})"
    r"|&\#x(?P<h>[0-9A-Fa-f]{1,6});|&\#(?P<d>[0-9]{1,7});"
)
# Two literals put together, such as "529.982" + ".247-25", or a line that goes on.
_SEAM = re.compile(
    r"(?<=[\w.@/=+-])[\"'`](?:\s{0,80}(?:[+.&]\s{0,80})?[\"'`])?(?=[\w.@/=+-])|\\\r?\n[ \t]{0,80}"
)
_SEP = r"[\W_]{1,3}"
_GROUPED = re.compile(
    rf"(?<![0-9])(?:[0-9]{{3}}{_SEP}[0-9]{{3}}{_SEP}[0-9]{{3}}{_SEP}[0-9]{{2}}"
    rf"|[0-9]{{2}}{_SEP}[0-9]{{3}}{_SEP}[0-9]{{3}}{_SEP}[0-9]{{4}}{_SEP}[0-9]{{2}}"
    rf"|[0-9]{{4}}(?:{_SEP}[0-9]{{4}}){{3}}|[0-9](?:{_SEP}[0-9]){{10,18}})(?![0-9])"
)
_SPREAD = re.compile(r"(?<!\S)(?:\S ){11,}\S(?!\S)")

_MAP_ENTRY = re.compile(r'"\[[A-Z][A-Z0-9_]{0,31}_[0-9]{1,12}\]"\s{0,20}:')
_MENTION = re.compile(r"(?<![^\s(\[{<\"'`,;:])@(?:\"([^\"\n]{1,4096})\"|([^\s\"]{1,4096}))")
_RESOURCE = re.compile(r"[\w.-]{1,64}:[A-Za-z][\w+.-]{0,30}://")
_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,30}://[^\s\"'`<>]*")
_LOCAL_URL = re.compile(r"(?i)\bfile:")
_CLOSING = ".,;:!?)]}>'\"`"

# Git Bash gives these a meaning of its own, so the path seen here would be another one.
_MOUNTED = re.compile(
    r"/(?:bin|cmd|cygdrive|dev|etc|home|mingw\d+|mnt|opt|proc|root|tmp|usr|var)\b"
)
_DRIVE = re.compile(r"/([A-Za-z])(/.*)?", re.DOTALL)
_SINKS = ("/dev/null", "/dev/stdout", "/dev/stderr")
# Any other glob is taken as "every file".
_NAME_GLOB = re.compile(r"\*?[A-Za-z0-9_.-]+")


def _plain(text: str) -> str:
    text = _CONTROL.sub("", _SEQUENCE.sub("", text))
    if text.isascii():
        return text
    out = []
    for char in unicodedata.normalize("NFKC", text):
        category = unicodedata.category(char)
        if category == "Nd":
            out.append(str(unicodedata.decimal(char)))
        elif category != "Cf" and not "\ufe00" <= char <= "\ufe0f" and char != "\u034f":
            out.append(char)
    return "".join(out)


def _character(match: re.Match[str]) -> str:
    code = int(match["d"]) if match["d"] else int(match[match.lastgroup or 0], 16)
    return chr(code) if 0 < code < 0x110000 and not 0xD800 <= code < 0xE000 else match[0]


def _views(text: str) -> Iterator[str]:
    """The text, and what it says once the usual ways to break a value apart are undone."""
    plain = _plain(text)
    decoded = _plain(_CODED.sub(_character, plain))
    seamless = _SEAM.sub("", decoded)
    spread = "\n".join(match[0].replace(" ", "") for match in _SPREAD.finditer(seamless))
    yield from dict.fromkeys((text, plain, decoded, seamless, spread))


def _is_document(raw: str) -> bool:
    digits = re.sub(r"[^0-9]", "", raw)
    return (
        validators.is_cpf(digits) or validators.is_bare_cnpj(digits) or validators.is_card(digits)
    )


@dataclass
class _Word:
    text: str = ""
    glob: bool = False
    redirect: str = ""


_REDIRECT = re.compile(r"[<>]&(?:[0-9]+|-)(?![^\s;|&()<>])|&?>>|&>|>\||>&|[<>]")
_BRACES = re.compile(r"\{[^\s}]*(?:,|\.\.)")


def _commands(line: str) -> list[list[_Word]]:
    """Split a Bash line into commands. Whatever only a shell could resolve is refused."""
    commands: list[list[_Word]] = [[]]
    word: _Word | None = None
    operator, position = "", 0
    while position < len(line):
        char = line[position]
        redirect = None
        if char in "<>" or line.startswith("&>", position):
            if line.startswith(("<<", "<(", ">(", "<>"), position):
                raise Blocked
            redirect = _REDIRECT.match(line, position)
        if redirect or char in " \t\n;|&()":
            if word and not (redirect and char != "&" and word.text.isdigit()):
                commands[-1].append(word)
            word = None
            if redirect:
                if operator:
                    raise Blocked
                operator = "" if redirect[0][1:2] == "&" and redirect[0][2:] else redirect[0]
                position = redirect.end()
                continue
            if char not in " \t":
                if operator:
                    raise Blocked
                commands.append([])
            position += 1
            continue
        if char == "#" and word is None:
            end = line.find("\n", position)
            position = len(line) if end < 0 else end
            continue
        if word is None:
            word = _Word(redirect=operator)
            operator = ""
        if char == "'":
            end = line.find("'", position + 1)
            if end < 0:
                raise Blocked
            word.text += line[position + 1 : end]
            position = end + 1
        elif char == '"':
            text, position = _quoted(line, position + 1)
            word.text += text
        elif char == "\\":
            if position + 1 >= len(line):
                raise Blocked
            word.text += line[position + 1].replace("\n", "")
            position += 2
        elif (
            char in "$`"
            or (char == "~" and word.text[-1:] in ("", "=", ":"))
            or (char == "{" and _BRACES.match(line, position))
        ):
            raise Blocked
        else:
            word.glob = word.glob or char in "*?["
            word.text += char
            position += 1
    if word:
        commands[-1].append(word)
    if operator:
        raise Blocked
    return [command for command in commands if command]


def _quoted(line: str, position: int) -> tuple[str, int]:
    text = []
    while position < len(line):
        char = line[position]
        if char == '"':
            return "".join(text), position + 1
        if char in "$`":
            raise Blocked
        if char == "\\" and line[position + 1 : position + 2] in ("$", "`", '"', "\\", "\n"):
            position += 1
            char = line[position].replace("\n", "")
        text.append(char)
        position += 1
    raise Blocked


def _names(pattern: str) -> re.Pattern[str]:
    return re.compile(rf"(?:{pattern})", re.VERBOSE)


# Shells, wrappers, dumps of the environment, stores of secrets, whole-tree readers, and Kuro Veil
# itself, which can restore the originals: none of them says up front what it is going to show.
_OPAQUE = _names(r"""
    (?:a|ba|c|da|fi|k|tc|z)?sh | cmd | powershell | pwsh | wsl | busybox | ssh | tmux | screen
    | if | then | else | elif | fi | for | while | until | do | done | case | esac | select
    | function | coproc | \[\[ | \{ | \} | !
    | eval | exec | source | \. | command | builtin | trap | env | xargs | parallel | nohup | sudo
    | doas | su | runas | start | time | timeout | nice | setsid | stdbuf | watch | script | expect
    | printenv | set | declare | typeset | local | readonly | compgen | complete | history | fc
    | alias | read | mapfile | readarray | [gmn]?awk | ed | ex | n?vim? | emacs | gdb | osascript
    | rg | ag | ack | tar | zip | 7za? | rar | cpio | rsync | scp | sftp | robocopy | xcopy
    | clip | pbpaste | xclip | xsel | wl-paste | pass | op | vault | security | secret-tool
    | cmdkey | reg | kuro-veil.* | kuro_veil.*
""")
_INTERPRETER = _names(r"""
    pythonw? [0-9.]* | py | pypy [0-9.]* | ipython | node | nodejs | deno | bun | tsx | ts-node
    | perl | ruby | irb | php | lua | julia | rscript
""")
_INTERPRETER_OPTION = re.compile(r"-(?:[uIBO]+|[0-9.]+)|--(?:test|check)")
_INTERPRETER_ABOUT = ("-V", "-v", "-h", "--version", "--help")
_READER = _names(r"""
    cat | tac | head | tail | less | more | nl | od | hexdump | xxd | strings | sort | uniq | cut
    | paste | fold | rev | jq | yq | bat | base64 | base32 | [efz]?grep | findstr | zcat | diff
    | cmp | comm | column | wc | sed | tee | tr
""")
_NAMES_ONLY = _names(r"""
    ls | dir | tree | rm | rmdir | mv | cp | ln | mkdir | touch | chmod | chown | stat | test | \[
    | echo | printf | git | basename | dirname | realpath | readlink | file | du | df | which
    | type | pwd | cd | pushd | popd | true | false | sleep | date | find | whoami | uname | export
""")
_CHANGES_FILES = _names(r"rm | rmdir | mv | cp | ln | tee | git")
_GIT_STILL = ("status", "log", "branch", "ls-files", "rev-parse", "describe", "remote", "tag")
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*\+?=")
_RECURSIVE = re.compile(r"-[A-Za-z]*[rR]|--(?:rec|der|dir)|/s", re.IGNORECASE)
_FIND_ACTION = re.compile(r"-(?:exec|ok|delete|f|files)")
_SED_SCRIPT = re.compile(
    r"(?:[0-9]+|\$)?(?:,(?:[0-9]+|\$))?[pdq=]|s([/|#,])(?:(?!\1)[^\\\n]|\\.)*\1(?:(?!\1)[^\\\n]|\\.)*\1"
    r"[gpI0-9]*"
)
_GIT_COMMAND = _names(r"""
    add | branch | checkout | cherry-pick | clean | clone | commit | describe | fetch | gc | init
    | log | ls-files | ls-tree | merge | merge-base | mv | pull | push | rebase | remote | reset
    | restore | rev-list | rev-parse | revert | rm | shortlog | show-ref | stash | status | switch
    | symbolic-ref | tag | version | worktree
""")
_GIT_LOG_OPTION = re.compile(
    r"-n?[0-9]*|--(?:oneline|stat|shortstat|numstat|graph|all|reverse|merges|no-merges|follow"
    r"|first-parent|name-only|name-status|abbrev-commit|no-color|no-decorate|decorate|"
    r"(?:decorate|format|pretty|since|until|after|before|author|grep|max-count|date)=.*)?"
)
_GIT_OPAQUE = re.compile(r"-[A-Za-z]*[px]|--(?:pat|int|exe|upl|rec|con)")
# A colon separates, except the one of a drive letter.
_PIECE = re.compile(r"(?:(?<!\w)[A-Za-z]:(?=[\\/]))?[^\s=@,:;|&<>()\[\]{}\"'`]+")
_CUT = re.compile(r"[=@,]|(?<!\b[A-Za-z]):|:(?![\\/])")


class Guard:
    """A policy for one event, bound to its folder and to the directories that may be read."""

    def __init__(
        self, folder: Path, roots: Iterable[Path], strict: bool = False, private: Path | None = None
    ) -> None:
        self._engine = Sanitizer((*BUILTIN, *(STRICT if strict else ())))
        self._folders = [folder]
        self._opens = _native
        self._evaluated: set[tuple[str, bool, int]] = set()
        self._private = private and private.resolve()
        self._roots = []
        for given in roots:
            real = given.resolve()
            # A whole drive is no boundary, and another machine is out of reach on purpose.
            if given.is_absolute() and real != real.parent and not _is_remote(str(real)):
                self._roots.append((Path(os.path.normpath(given)), real))

    def text(self, text: str) -> None:
        for view in _views(text):
            if any(self._is_raw(view, span) for span in self._engine.scan(view)):
                raise Sensitive
            if any(_is_document(match[0]) for match in _GROUPED.finditer(view)):
                raise Sensitive

    def _is_raw(self, view: str, span: Span) -> bool:
        """Whether a finding is more than the placeholders of a clean copy and what is by them."""
        start, end = span.start, span.end
        first = PLACEHOLDER.match(view, max(0, view.rfind("[", max(0, start - _TOKEN), start + 1)))
        if first and first.end() > start:
            start = min(start, first.start())
        last = PLACEHOLDER.match(view, max(0, view.rfind("[", max(0, end - _TOKEN), end)))
        if last:
            end = max(end, last.end())
        pieces = PLACEHOLDER.split(view[start:end])
        glued = any(p[:1].isalnum() for p in pieces[1:]) or any(
            p[-1:].isalnum() for p in pieces[:-1]
        )
        return len(pieces) == 1 or glued or any(self._engine.scan(piece) for piece in pieces)

    def prompt(self, text: str) -> None:
        self.text(text)
        names = {match[1] or match[2] for match in _MENTION.finditer(text)}
        if len(names) > MAX_MENTIONS:
            raise Blocked
        for name in names:
            if _RESOURCE.match(name):
                raise Blocked
            for form in (name, name.partition("#")[0]):
                for candidate in dict.fromkeys((form, form.rstrip(_CLOSING))):
                    self._evaluate(os.path.expanduser(candidate))

    def file(self, name: str) -> None:
        self.text(name)
        self._read(self._named(name))

    def _named(self, name: str) -> Path:
        if name.startswith("~"):
            raise Blocked  # the client takes it for the folder of the user
        return self._locate(name, self._folders[0])

    def search(self, name: str, glob: str | None, content: bool) -> None:
        """Judge every file whose lines a search could show. Names and counts show none."""
        top = self._named(name)
        if not content:
            return
        if not top.is_dir():
            self._read(top)  # a file named outright is searched whatever the glob says
            return
        size = 0
        for count, path in enumerate(_searched(top, glob), 1):
            size += self._read(self._locate(str(path), top))
            if count > MAX_SEARCH_FILES or size > MAX_SEARCH_BYTES:
                raise Blocked

    def command(self, line: str) -> None:
        self.text(line)
        if len(line) > MAX_COMMAND or _CONTROL.search(line):
            raise Blocked
        commands = _commands(line)
        self.text("\n".join(" ".join(word.text for word in words) for words in commands))
        changed = False
        for words in commands:
            changed = self._run(words, changed)

    def powershell(self, line: str) -> None:
        self.text(line)
        if len(line) > MAX_COMMAND or _CONTROL.search(line):
            raise Blocked
        self._opens = str  # what looks like a path of Git Bash is none here
        steps = [step for pipeline in powershell.plan(line) for step in pipeline]
        self.text("\n".join(" ".join(step.words) for step in steps))
        changed = False
        for step in steps:
            changed = self._step(step, changed)

    def _step(self, step: powershell.Step, changed: bool) -> bool:
        """Evaluate one command. Returns whether files may differ from now on."""
        if step.does == powershell.RUNS:
            self._inspect(step.name, step.words)
            for word in step.words:
                self._pieces(word, content=step.name != "git")
            return changed or step.name != "git" or step.words[0] not in _GIT_STILL
        for path in step.paths:
            inside = self._locate(path, *self._folders)
            if step.does == powershell.MOVES:
                self._folders.append(inside)
            elif step.does == powershell.READS:
                there = [f for f in self._folders if os.path.lexists(f / path)]
                if changed or not there:
                    raise Blocked  # what will be read is not what is there now
                for folder in there:
                    self._read(self._locate(path, folder))
        return changed or step.does == powershell.CHANGES

    def _run(self, words: list[_Word], changed: bool) -> bool:
        """Evaluate one command. Returns whether files may differ from now on."""
        for word in words:
            if word.redirect and word.text not in _SINKS:
                if word.glob:
                    raise Blocked
                self._locate(_native(word.text), *self._folders)
                self._evaluate(word.text, content="<" in word.redirect)
                changed = changed or ">" in word.redirect
        plain = [word for word in words if not word.redirect]
        while plain and _ASSIGNMENT.match(plain[0].text):
            self._pieces(plain.pop(0).text)
        if not plain:
            return changed
        name = re.split(r"[\\/]", plain[0].text)[-1].lower()
        name = re.sub(r"\.(?:exe|cmd|bat|com|ps1|sh)$", "", name)
        arguments = plain[1:]
        texts = [word.text for word in arguments]
        names_only = bool(_NAMES_ONLY.fullmatch(name))
        if not name or _OPAQUE.fullmatch(name) or (plain[0].glob and name != "["):
            raise Blocked
        if not names_only and any(w.glob and not _URL.fullmatch(w.text) for w in arguments):
            raise Blocked
        if name in ("cd", "pushd"):
            if len(texts) != 1 or texts[0].startswith("-") or arguments[0].glob:
                raise Blocked
            self._folders.append(self._locate(_native(texts[0]), *self._folders))
            return changed
        self._inspect(name, texts)
        reads = [t for t in texts if re.search(r"[^\W\d_]", t) and not t.startswith("-")]
        if re.fullmatch(r"[efz]?grep|findstr|sed|jq|yq|tr", name):
            reads = reads[1:]  # the first one is the pattern
        if changed and reads and _READER.fullmatch(name):
            raise Blocked  # what is there now may not be what will be read
        if name not in ("echo", "printf"):
            for text in texts:
                self._pieces(text, content=not names_only)
        if _CHANGES_FILES.fullmatch(name):
            return changed or name != "git" or texts[0] not in _GIT_STILL
        return changed or not (names_only or _READER.fullmatch(name))

    def _inspect(self, name: str, arguments: list[str]) -> None:
        if _INTERPRETER.fullmatch(name):
            rest = list(arguments)
            while rest and _INTERPRETER_OPTION.fullmatch(rest[0]):
                rest.pop(0)
            if rest and rest[0] in _INTERPRETER_ABOUT:
                return
            # Without a script the program comes from the line itself or from standard input.
            if not rest or rest[0] == "eval" or (rest[0].startswith("-") and rest[0] != "-m"):
                raise Blocked
            if any("kuro_veil" in argument for argument in rest):
                raise Blocked
        elif name == "export":
            if not arguments or not all(map(_ASSIGNMENT.match, arguments)):
                raise Blocked
        elif name == "find":
            if any(map(_FIND_ACTION.match, arguments)):
                raise Blocked
        elif re.fullmatch(r"[efz]?grep|findstr|diff", name):
            if any(map(_RECURSIVE.match, arguments)) or "recurse" in arguments:
                raise Blocked
        elif name == "sed":
            rest = [a for a in arguments if not re.fullmatch(r"-[nErsu]+", a)]
            if not rest or not _SED_SCRIPT.fullmatch(rest[0]) or any(a[:1] == "-" for a in rest):
                raise Blocked
        elif name == "git":
            self._git(arguments)

    def _git(self, arguments: list[str]) -> None:
        rest = list(arguments)
        while rest and rest[0] in ("-C", "--no-pager"):
            if rest.pop(0) == "-C":
                if not rest:
                    raise Blocked
                self._folders.append(self._locate(self._opens(rest.pop(0)), *self._folders))
        if not rest or not _GIT_COMMAND.fullmatch(rest[0]):
            raise Blocked
        command, options = rest[0], [a for a in rest[1:] if a.startswith("-")]
        if command in ("log", "shortlog"):
            if not all(map(_GIT_LOG_OPTION.fullmatch, options)):
                raise Blocked
        elif (command == "stash" and rest[1:2] == ["show"]) or (
            command != "fetch" and any(map(_GIT_OPAQUE.match, options))
        ):
            raise Blocked

    def _pieces(self, word: str, content: bool = True) -> None:
        """Every part of a word that names something there is evaluated as a path."""
        if word in _SINKS:
            return
        if _LOCAL_URL.search(word):
            raise Blocked
        word = _URL.sub("", word)
        parts = [word, word.partition("=")[2]]
        if content:
            parts += [p for p in _PIECE.findall(word) if p.strip("./\\")]
            parts += [word[cut.end() :] for cut in islice(_CUT.finditer(word), 16)]
            if word[:1] == "-" and word[1:2] != "-":
                parts.append(word[2:])  # an option with its value attached
        for part in dict.fromkeys(parts):
            if part not in ("", *_SINKS):
                self._evaluate(part, content)

    def _evaluate(self, name: str, content: bool = True) -> None:
        known = (name, content, len(self._folders))
        if known in self._evaluated:
            return
        self._evaluated.add(known)
        name = self._opens(name)
        if _is_remote(name):
            raise Blocked
        for folder in tuple(self._folders):
            try:
                there = os.path.lexists(folder / name)
            except ValueError:
                there = False
            if there:
                path = self._locate(name, folder)
                if content and path.is_dir():
                    self._list(path)
                elif content:
                    self._read(path)

    def _locate(self, name: str, *folders: Path) -> Path:
        """Resolve a name inside the allowed directories, without a link anywhere on the way."""
        if not name or len(name) > MAX_PATH or not name.isprintable() or _is_remote(name):
            raise Blocked
        path = None
        for folder in folders:
            path = self._locate_from(folder, name)
        if path is None:
            raise Blocked
        return path

    def _locate_from(self, folder: Path, name: str) -> Path:
        path = Path(name)
        if _WINDOWS:
            try:
                io_safety.check_path(path)
            except KuroVeilError:
                raise Blocked from None
            if path.drive and not path.root:
                raise Blocked
            # Windows opens "name. " as "name".
            path = Path(*(part if set(part) == {"."} else part.rstrip(". ") for part in path.parts))
        joined = folder / path
        target = Path(os.path.normpath(joined))
        real = os.path.realpath(joined)
        if self._private and Path(real).is_relative_to(self._private):
            raise Blocked
        for given, root in self._roots:
            for base in (given, root):
                if target.is_relative_to(base):
                    expected = root / target.relative_to(base)
                    if os.path.normcase(real) == os.path.normcase(expected):
                        return expected
        raise Blocked

    def _list(self, path: Path) -> None:
        # A directory named in a prompt is attached as a list of names.
        try:
            with os.scandir(path) as entries:
                names = [entry.name for entry in islice(entries, 2000)]
        except OSError:
            raise Blocked from None
        self.text("\n".join(names))

    def _read(self, path: Path) -> int:
        """Judge a file. Returns its size."""
        if path.name.lower().endswith(MAP_SUFFIX):
            raise Sensitive
        flags = os.O_RDONLY
        for extra in ("O_BINARY", "O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC"):
            flags |= getattr(os, extra, 0)
        try:
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_FILE_BYTES:
                raise Blocked
            with os.fdopen(os.open(path, flags), "rb") as stream:
                opened = os.fstat(stream.fileno())
                data = io_safety.read_limited(stream, MAX_FILE_BYTES)
            if not _identity(before) == _identity(opened) == _identity(path.lstat()):
                raise Blocked
            if os.path.normcase(os.path.realpath(path)) != os.path.normcase(path):
                raise Blocked
            text = io_safety.decode(data).text
            text.encode("utf-8")  # bytes that are not text cannot be judged
        except (OSError, ValueError, KuroVeilError):
            raise Blocked from None
        if b"%PDF-" in data[:1024]:
            raise Blocked  # the client shows its pages, not this text
        if _MAP_ENTRY.search(text):
            raise Sensitive
        self.text(text)
        return len(data)


def _searched(top: Path, glob: str | None) -> Iterator[Path]:
    """At least the files that a search below a folder can open, ignored and hidden ones included.

    The client leaves .git out, unless a glob brings it back.
    """
    named = glob.lower() if glob and _NAME_GLOB.fullmatch(glob) else ""
    pending, seen = [(top, not named)], 0
    while pending:
        folder, every = pending.pop()
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    seen += 1
                    if seen > MAX_SEARCH_ENTRIES or io_safety.is_link(entry):
                        raise Blocked
                    name = entry.name.lower()
                    wanted = every or (
                        name.endswith(named[1:]) if named[0] == "*" else name == named
                    )
                    if not entry.is_dir(follow_symlinks=False):
                        if wanted:
                            yield Path(entry.path)
                    elif entry.name != ".git" or (glob and wanted):
                        pending.append((Path(entry.path), wanted))
        except OSError:
            raise Blocked from None


def _identity(status: os.stat_result) -> tuple[int, int, int, int]:
    return status.st_dev, status.st_ino, status.st_size, status.st_mtime_ns


def _is_remote(name: str) -> bool:
    return _WINDOWS and name.replace("/", "\\").startswith("\\\\")


def _native(name: str) -> str:
    """The path Git Bash would open."""
    if not _WINDOWS or name in _SINKS:
        return name
    if _MOUNTED.match(name):
        raise Blocked
    drive = _DRIVE.fullmatch(name)
    return f"{drive[1]}:{drive[2] or '/'}" if drive else name
