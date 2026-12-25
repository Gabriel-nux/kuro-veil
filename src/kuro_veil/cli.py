from __future__ import annotations

import argparse
import io
import math
import os
import re
import sys
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

from . import __version__, clipboard, guard_setup, io_safety, keyboard, mascot, private_state
from .config import CONFIG_NAME, MAX_CONFIG_BYTES, Config, parse_config
from .errors import KuroVeilError
from .io_safety import BinaryInputError, Document
from .sanitizer import Sanitizer, dump_mapping, load_mapping, restore
from .strict_pii import STRICT

EXIT_OK, EXIT_FOUND, EXIT_ERROR, EXIT_INTERRUPTED = 0, 1, 2, 130

DESCRIPTION = """\
Mask PII and secrets in text, 100% offline. Reads stdin when no file is given.
On a terminal, run it with no arguments to open the interactive console."""
EPILOG = """\
commands:
  kuro-veil menu [--no-anim]             open the interactive console
  kuro-veil restore --map FILE [input]   put the original values back
  kuro-veil guard [on|off|status]        block sensitive data before a session sends it
  kuro-veil vault [--delete NAME]        list or delete the private maps of --vault
  kuro-veil mascot                       watch Kuro in the terminal

examples:
  cat app.log | kuro-veil > clean.log
  kuro-veil prompt.txt -o clean.txt --map prompt.map.json
  kuro-veil --check .env config.yaml

exit status: 0 clean or done, 1 sensitive data found by --check, 2 error
"""


@dataclass
class Masked:
    path: Path | None
    document: Document
    text: str
    counts: Counter[str]


def redact(message: object) -> str:
    """Make text safe for the terminal: no sensitive values and no control characters."""
    masked, _ = Sanitizer().sanitize(str(message))
    return "".join(c if c.isprintable() else "?" for c in masked)


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse repeats the offending argument, which may be pasted sensitive text, and its
        # wording can be translated. Only option names this parser knows are safe to show.
        known = [o for o in re.findall(r"--?[a-z-]+", message) if o in self._option_string_actions]
        about = f" near {', '.join(dict.fromkeys(known))}" if known else ""
        raise KuroVeilError(f"invalid or missing arguments{about} (see --help)")

    def print_help(self, file=None) -> None:  # type: ignore[no-untyped-def]
        _greet()
        super().print_help(file)


class _Version(argparse.Action):
    def __call__(self, *_: object) -> NoReturn:
        _greet()
        print(f"kuro-veil {__version__}")
        raise SystemExit(EXIT_OK)


def _greet() -> None:
    arguments = sys.argv[1:]
    if "-q" in arguments or "--quiet" in arguments or not mascot.is_interactive(sys.stderr):
        return
    mascot.show(sys.stderr, color=_use_color("--no-color" in arguments))


def _use_color(disabled: bool) -> bool:
    return not disabled and mascot.supports_color(sys.stderr)


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise ValueError
    return number


def _fps(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or not 1 <= number <= 60:
        raise ValueError
    return number


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-q", "--quiet", action="store_true", help="no summary, notes, or mascot")
    parser.add_argument("--no-color", action="store_true", help="same as setting NO_COLOR=1")


def _io_options(parser: argparse.ArgumentParser) -> None:
    parser.set_defaults(replace=True)
    parser.add_argument("-o", "--output", type=Path, metavar="FILE", help="write here, not stdout")
    parser.add_argument("--clip", action="store_true", help="transform the clipboard in place")
    parser.add_argument(
        "--max-bytes",
        type=_positive_int,
        default=io_safety.DEFAULT_MAX_BYTES,
        metavar="N",
        help="refuse a larger file, directory, or stream (default: %(default)s)",
    )


def _sanitize_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="kuro-veil",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("inputs", nargs="*", type=Path, metavar="input", help="file to sanitize")
    _io_options(parser)
    parser.add_argument("--in-dir", type=Path, metavar="DIR", help="sanitize a whole directory")
    parser.add_argument("--out-dir", type=Path, metavar="DIR", help="where --in-dir results go")
    parser.add_argument("--map", type=Path, metavar="FILE", help="save originals for restore")
    parser.add_argument("--force", action="store_true", help="overwrite an existing --map file")
    parser.add_argument(
        "--vault",
        metavar="NAME",
        help="keep the originals in a private map of this user, shared by every text of a task",
    )
    parser.add_argument("--check", action="store_true", help="report only; exit 1 on any finding")
    parser.add_argument(
        "--strict-pii",
        action="store_true",
        help="also mask phones, Pix keys, RG, CNH, CEP, addresses, and names, found by context",
    )
    parser.add_argument("--stats", action="store_true", help="always print the counts on stderr")
    parser.add_argument("--animate", action="store_true", help="animate the mascot when done")
    parser.add_argument("--config", type=Path, metavar="FILE", help=f"default: ./{CONFIG_NAME}")
    parser.add_argument("--no-config", action="store_true", help=f"ignore {CONFIG_NAME}")
    parser.add_argument("--version", action=_Version, nargs=0, help="show the version and exit")
    _common(parser)
    return parser


def _restore_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="kuro-veil restore",
        description="Put the original values back, using a map saved by --map.",
        allow_abbrev=False,
    )
    parser.add_argument("input", nargs="?", type=Path, help="sanitized file (default: stdin)")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--map", type=Path, metavar="FILE")
    source.add_argument("--vault", metavar="NAME", help="a private map filled by --vault")
    _io_options(parser)
    _common(parser)
    return parser


def _mascot_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="kuro-veil mascot",
        description="Animate Kuro on stderr until Ctrl+C.",
        allow_abbrev=False,
    )
    parser.add_argument("--fps", type=_fps, default=float(mascot.art.FPS), help="1 to 60")
    parser.add_argument("--seconds", type=_positive_int, metavar="N", help="stop after N seconds")
    _common(parser)
    return parser


def _console_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="kuro-veil menu",
        description="Open the interactive console.",
        allow_abbrev=False,
    )
    parser.add_argument("--no-anim", action="store_true", help="keep the screen still")
    parser.add_argument("--no-color", action="store_true", help="same as setting NO_COLOR=1")
    return parser


def _vault_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="kuro-veil vault",
        description="List the private maps of this user, or delete one.",
        allow_abbrev=False,
    )
    parser.add_argument("--delete", metavar="NAME", help="forget the originals for good")
    _common(parser)
    return parser


def _guard_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="kuro-veil guard",
        description="Block prompts, file reads, and shell commands that carry sensitive data.",
        allow_abbrev=False,
    )
    parser.add_argument("action", nargs="?", choices=("status", "on", "off"), default="status")
    parser.add_argument(
        "--scope",
        choices=guard_setup.SCOPES,
        default="folder",
        help="the current folder (default) or every project of this user",
    )
    parser.add_argument(
        "--root",
        type=Path,
        action="append",
        default=[],
        metavar="DIR",
        help="with on: one more directory that may be read",
    )
    parser.add_argument(
        "--strict-pii", action="store_true", help="with on: use the wider detectors"
    )
    _common(parser)
    return parser


def sanitize_options(**values: object) -> argparse.Namespace:
    """The defaults of the command line, for callers that do not have one."""
    options = _sanitize_parser().parse_args([])
    vars(options).update(values)
    return options


def restore_options(map: Path, **values: object) -> argparse.Namespace:
    options = _restore_parser().parse_args(["--map", "-"])
    vars(options).update(values, map=map)
    return options


def _warn(message: object) -> None:
    try:
        safe = redact(message)
    except Exception:
        safe = "error: details withheld, they could not be redacted"
    print(f"kuro-veil: {safe}", file=sys.stderr)


def _name(path: Path) -> str:
    return redact(path)


def _located(path: Path, error: KuroVeilError) -> KuroVeilError:
    # A path that does not exist may be text pasted by mistake, so it is not repeated.
    where = _name(path) if os.path.lexists(path) else "the given path"
    return type(error)(f"{where}: {error}")


def _load(path: Path, limit: int) -> Document:
    try:
        return io_safety.decode(io_safety.read_file(path, limit))
    except KuroVeilError as error:
        raise _located(path, error) from None


def _store(path: Path, data: bytes, private: bool = False, overwrite: bool = True) -> None:
    try:
        io_safety.write_atomic(path, data, private, overwrite)
    except KuroVeilError as error:
        raise _located(path, error) from None


def _read_input(path: Path | None, options: argparse.Namespace) -> Document:
    if options.clip:
        try:
            text = clipboard.read()
        except OSError:
            raise KuroVeilError("cannot read the clipboard") from None
        if not text:
            raise KuroVeilError("the clipboard holds no text")
        if "\0" in text:
            raise BinaryInputError("the clipboard looks binary")
        if len(text.encode("utf-8", "surrogatepass")) > options.max_bytes:
            raise KuroVeilError("the clipboard holds more than --max-bytes")
        return Document(text)
    if path is not None and str(path) != "-":
        return _load(path, options.max_bytes)
    if sys.stdin.isatty() and not options.quiet:
        _warn("reading from the terminal; finish with Ctrl+D (Ctrl+Z then Enter on Windows)")
    return io_safety.decode(io_safety.read_limited(sys.stdin.buffer, options.max_bytes))


def _write_output(
    document: Document, text: str, options: argparse.Namespace, private: bool = False
) -> None:
    if options.clip:
        try:
            clipboard.write(text)
        except OSError:
            raise KuroVeilError("cannot write the clipboard") from None
    elif options.output:
        _store(options.output, document.encode(text), private, options.replace)
    else:
        # With python -u this is a raw stream, which may take only part of the data at a time.
        pending = memoryview(document.encode(text))
        while pending:
            written = sys.stdout.buffer.write(pending)
            if not written:
                raise KuroVeilError("cannot write to stdout")
            pending = pending[written:]
        sys.stdout.buffer.flush()


def _same_file(first: Path, second: Path) -> bool:
    return os.path.normcase(first.resolve()) == os.path.normcase(second.resolve())


def load_config(options: argparse.Namespace) -> Config:
    path = options.config or Path(CONFIG_NAME)
    if options.no_config or (options.config is None and not path.exists()):
        return Config()
    config = parse_config(_load(path, MAX_CONFIG_BYTES).text)
    # A cloned project can bring its own config, so a weaker scan is never silent.
    if config.disabled:
        _warn(f"warning: {path.name} disables {', '.join(config.disabled)}")
    if config.allow:
        _warn(f"warning: {path.name} lets {len(config.allow)} allowed value(s) through")
    return config


def new_sanitizer(options: argparse.Namespace, config: Config) -> Sanitizer:
    strict = STRICT if options.strict_pii and not config.strict_pii else ()
    return Sanitizer((*config.detectors, *strict), config.allow)


def open_vault(options: argparse.Namespace, sanitizer: Sanitizer) -> None:
    """Continue the private map of a vault. It is written back by the same steps as --map."""
    if options.vault is None:
        return
    if options.map or options.force or options.check:
        raise KuroVeilError("--vault cannot be combined with --map, --force, or --check")
    path = private_state.vault(options.vault)
    private_state.ensure()
    options.vault_data = None
    if os.path.lexists(path):
        options.vault_data = _read_vault(path)
        sanitizer.resume(load_mapping(options.vault_data.decode("utf-8", "replace")))
    options.map, options.force = path, True


def _read_vault(path: Path) -> bytes:
    if io_safety.is_link(path):
        raise KuroVeilError("the vault must not be a link")
    return io_safety.read_file(path, 8 * io_safety.DEFAULT_MAX_BYTES)


def validate(options: argparse.Namespace) -> None:
    if bool(options.in_dir) != bool(options.out_dir) and not (options.check and options.in_dir):
        raise KuroVeilError("--in-dir and --out-dir go together")
    if options.in_dir and (options.inputs or options.output or options.clip):
        raise KuroVeilError("--in-dir cannot be combined with input files, --output, or --clip")
    if options.clip and (options.inputs or options.output):
        raise KuroVeilError("--clip cannot be combined with input files or --output")
    if options.check and (options.output or options.out_dir or options.map):
        raise KuroVeilError("--check does not write anything; drop --output, --out-dir, and --map")
    if len(options.inputs) > 1 and not options.check:
        raise KuroVeilError("pass one input file, or use --in-dir and --out-dir")
    if options.in_dir and options.out_dir:
        source, target = options.in_dir.resolve(), options.out_dir.resolve()
        if source.is_relative_to(target) or target.is_relative_to(source):
            raise KuroVeilError("--in-dir and --out-dir must not contain each other")
    if options.map:
        io_safety.check_path(options.map)
        if options.map.is_symlink():
            raise KuroVeilError("--map must not be a link")
        others = [*options.inputs, *([options.output] if options.output else [])]
        if any(_same_file(options.map, other) for other in others):
            raise KuroVeilError("--map must not point to the input or output file")
        for directory in filter(None, (options.in_dir, options.out_dir)):
            if options.map.resolve().is_relative_to(directory.resolve()):
                raise KuroVeilError("--map must stay out of --in-dir and --out-dir")
        if os.path.lexists(options.map) and not options.force:
            raise KuroVeilError(f"{_name(options.map)} already exists; use --force to replace it")
    if options.output and options.inputs and _same_file(options.output, options.inputs[0]):
        raise KuroVeilError("--output must not overwrite the input file")


def _load_directory(options: argparse.Namespace) -> list[tuple[Path, Document]]:
    documents, budget = [], options.max_bytes
    for relative in io_safety.walk(options.in_dir):
        path = options.in_dir / relative
        try:
            data = io_safety.read_file(path, budget)
            documents.append((Path(relative), io_safety.decode(data)))
        except BinaryInputError as error:
            _warn(f"skipped {_name(path)}: {error}")
            continue
        except KuroVeilError as error:
            raise _located(path, error) from None
        budget -= len(data)
    return documents


@contextmanager
def saved_map(sanitizer: Sanitizer, options: argparse.Namespace) -> Iterator[None]:
    if not options.map:
        yield
        return
    previous = None
    if os.path.lexists(options.map):
        try:
            previous = options.map.read_bytes()
        except OSError:
            raise KuroVeilError(f"{_name(options.map)}: cannot read the previous map") from None
    if options.vault and previous != options.vault_data:
        raise KuroVeilError("the vault changed meanwhile and was left alone; run it again")
    data = dump_mapping(sanitizer.mapping).encode("ascii")
    _store(options.map, data, private=True, overwrite=options.force)
    try:
        yield
    except KuroVeilError:
        # The replaced map may be the only way to restore an earlier document.
        if previous is not None:
            _store(options.map, previous, private=True)
        raise
    if not options.quiet and not options.vault:
        _warn(f"{_name(options.map)} holds the original values; keep it private")


def _targets(base: Path, names: Iterable[Path]) -> Iterator[Path]:
    taken = set()
    for relative in names:
        try:
            target = io_safety.contained(base, relative)
            real = os.path.normcase(target.resolve())
        except (OSError, KuroVeilError):
            raise KuroVeilError(f"{_name(relative)}: cannot create the output file") from None
        if real in taken:
            raise KuroVeilError(f"{_name(relative)}: another file has the same output path")
        taken.add(real)
        yield target


def _summary(verb: str, counts: Counter[str]) -> str:
    found = [f"{count} {label}" for label, count in counts.most_common()]
    return " | ".join([f"{verb}: {found[0]}", *found[1:]]) if found else "nothing to mask"


def _report(verb: str, counts: Counter[str], options: argparse.Namespace) -> None:
    interactive = mascot.is_interactive(sys.stderr)
    if options.quiet or not (interactive or options.stats):
        return
    caption = [f"kuro-veil {__version__}", _summary(verb, counts), "100% offline"]
    if not interactive:
        print(" | ".join(caption[1:]), file=sys.stderr)
        return
    color = _use_color(options.no_color)
    if options.animate and mascot.supports_escapes(sys.stderr):
        with mascot.utf8_terminal(sys.stderr):
            mascot.play(sys.stderr, caption, color, seconds=3)
    else:
        mascot.show(sys.stderr, caption, color)


def findings(options: argparse.Namespace, sanitizer: Sanitizer) -> Iterator[tuple[Path, int, str]]:
    documents: Iterable[tuple[Path, Document]]
    if options.in_dir:
        documents = ((options.in_dir / p, d) for p, d in _load_directory(options))
    elif options.inputs:
        documents = ((path, _read_input(path, options)) for path in options.inputs)
    else:
        name = "<clipboard>" if options.clip else "<stdin>"
        documents = [(Path(name), _read_input(None, options))]
    for path, document in documents:
        line, position = 1, 0
        for span in sanitizer.scan(document.text):
            line += document.text.count("\n", position, span.start)
            position = span.start
            yield path, line, span.label


def _check(options: argparse.Namespace, sanitizer: Sanitizer) -> int:
    counts: Counter[str] = Counter()
    for path, line, label in findings(options, sanitizer):
        counts[label] += 1
        if not options.quiet:
            print(f"{_name(path)}:{line}: {label}", file=sys.stderr)
    _report("found", counts, options)
    return EXIT_FOUND if counts else EXIT_OK


def mask(options: argparse.Namespace, sanitizer: Sanitizer) -> list[Masked]:
    """Read and sanitize everything the options point to, without writing anything."""
    documents: list[tuple[Path | None, Document]]
    if options.in_dir:
        documents = [*_load_directory(options)]
        for _, document in documents:
            sanitizer.reserve(document.text)
    else:
        path = options.inputs[0] if options.inputs else None
        documents = [(path, _read_input(path, options))]
    return [Masked(path, doc, *sanitizer.sanitize(doc.text)) for path, doc in documents]


def commit(results: list[Masked], options: argparse.Namespace, sanitizer: Sanitizer) -> None:
    if not options.in_dir:
        with saved_map(sanitizer, options):
            _write_output(results[0].document, results[0].text, options)
        return
    names = [result.path or Path() for result in results]
    data = [result.document.encode(result.text) for result in results]
    targets = list(_targets(options.out_dir, names))
    with saved_map(sanitizer, options):
        for target, name, content in zip(targets, names, data, strict=True):
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                raise KuroVeilError(f"{_name(name)}: cannot create the output file") from None
            _store(target, content, overwrite=options.replace)


def _run_sanitize(arguments: Sequence[str]) -> int:
    options = _sanitize_parser().parse_args(arguments)
    validate(options)
    config = load_config(options)
    sanitizer = new_sanitizer(options, config)
    open_vault(options, sanitizer)
    if options.check:
        return _check(options, sanitizer)
    # Outputs are written last: a failure anywhere before leaves nothing half sanitized.
    results = mask(options, sanitizer)
    commit(results, options, sanitizer)
    _report("masked", sum((result.counts for result in results), Counter()), options)
    return EXIT_OK


def unmask(options: argparse.Namespace) -> tuple[Document, str, int]:
    if options.clip and (options.input or options.output):
        raise KuroVeilError("--clip cannot be combined with an input file or --output")
    if options.vault is not None:
        options.map = private_state.vault(options.vault)
        if not os.path.lexists(options.map):
            raise KuroVeilError("there is no vault with that name")
    if options.output and _same_file(options.output, options.map):
        raise KuroVeilError("--output must not overwrite the map file")
    try:
        # JSON can take six bytes for one, so the map gets more room than the text.
        limit = 8 * max(options.max_bytes, io_safety.DEFAULT_MAX_BYTES)
        mapping = load_mapping(_load(options.map, limit).text)
    except KuroVeilError as error:
        raise _located(options.map, error) from None
    document = _read_input(options.input, options)
    return document, *restore(document.text, mapping)


def commit_unmasked(document: Document, text: str, options: argparse.Namespace) -> None:
    _write_output(document, text, options, private=True)


def _run_restore(arguments: Sequence[str]) -> int:
    options = _restore_parser().parse_args(arguments)
    document, text, replaced = unmask(options)
    commit_unmasked(document, text, options)
    if mascot.is_interactive(sys.stderr) and not options.quiet:
        _warn(f"restored {replaced} placeholder(s)")
    return EXIT_OK


def _run_vault(arguments: Sequence[str]) -> int:
    options = _vault_parser().parse_args(arguments)
    if options.delete is not None:
        path = private_state.vault(options.delete)
        try:
            for left in private_state.unfinished(options.delete):
                left.unlink(missing_ok=True)
            path.unlink()
        except FileNotFoundError:
            raise KuroVeilError("there is no vault with that name") from None
        except OSError:
            raise KuroVeilError("cannot delete the vault") from None
    if not options.quiet:
        for name in private_state.vaults():
            print(name)
    return EXIT_OK


def _run_guard(arguments: Sequence[str]) -> int:
    options = _guard_parser().parse_args(arguments)
    path = guard_setup.settings_path(options.scope)
    if options.action != "on" and (options.root or options.strict_pii):
        raise KuroVeilError("--root and --strict-pii only go with 'guard on'")
    if options.action == "on":
        guard_setup.turn_on(path, options.strict_pii, options.root)
    elif options.action == "off":
        guard_setup.turn_off(path)
    found = guard_setup.status(path)
    if not options.quiet:
        print(f"Guard: {found.state} ({found.detail})\nSettings: {_name(path)}")
        if options.action == "on":
            print("Start a new session of the client, then run 'kuro-veil guard' to verify it.")
    return EXIT_ERROR if found.state == guard_setup.FAILED else EXIT_OK


def _console_ready() -> bool:
    if not keyboard.is_terminal(sys.stdin) or sys.stdout is None:
        return False
    with mascot.utf8_terminal(sys.stdout):
        return mascot.supports_escapes(sys.stdout) and mascot.supports_blocks(
            sys.stdout, mascot.SCREEN
        )


def _run_console(arguments: Sequence[str]) -> int:
    options = _console_parser().parse_args(arguments)
    if not _console_ready():
        raise KuroVeilError("the console needs an interactive terminal")
    from . import tui

    color = not options.no_color and mascot.supports_color(sys.stdout)
    tui.run(sys.stdin, sys.stdout, color=color, animate=not options.no_anim)
    return EXIT_OK


def _run_mascot(arguments: Sequence[str]) -> int:
    options = _mascot_parser().parse_args(arguments)
    if options.quiet:
        return EXIT_OK
    color = _use_color(options.no_color)
    if mascot.supports_escapes(sys.stderr):
        try:
            with mascot.utf8_terminal(sys.stderr):
                mascot.play(
                    sys.stderr,
                    color=color,
                    fps=options.fps,
                    seconds=options.seconds,
                    presets=mascot.PRESETS,
                )
        except KeyboardInterrupt:
            return EXIT_OK
    else:
        mascot.show(sys.stderr, color=False)
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    if sys.stderr is None:  # closed by the caller; print() would fall back to stdout
        sys.stderr = io.StringIO()
    try:
        return _dispatch(list(sys.argv[1:] if argv is None else argv))
    except BrokenPipeError:
        # Point both elsewhere, or the interpreter fails again while flushing at exit.
        null = os.open(os.devnull, os.O_WRONLY)
        for stream in (sys.stdout, sys.stderr):
            with suppress(OSError, ValueError, AttributeError):
                os.dup2(null, stream.fileno())
        return EXIT_ERROR


def _dispatch(arguments: list[str]) -> int:
    if arguments[:1] == ["hook"]:
        from . import guard_hook

        return guard_hook.run(arguments[1:])
    commands = {
        "restore": _run_restore,
        "guard": _run_guard,
        "vault": _run_vault,
        "mascot": _run_mascot,
        "menu": _run_console,
        "console": _run_console,
    }
    try:
        # --no-anim belongs to the console alone. Any other option keeps meaning a pipe.
        if (not arguments and _console_ready()) or (
            "--no-anim" in arguments and set(arguments) <= {"--no-anim", "--no-color"}
        ):
            return _run_console(arguments)
        if arguments and arguments[0] in commands:
            return commands[arguments[0]](arguments[1:])
        return _run_sanitize(arguments)
    except KuroVeilError as error:
        _warn(f"error: {error}")
        return EXIT_ERROR
    except KeyboardInterrupt:
        return EXIT_INTERRUPTED
    except BrokenPipeError:
        raise
    except Exception as error:
        # A traceback could print the text being processed.
        _warn(f"internal error ({type(error).__name__})")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
