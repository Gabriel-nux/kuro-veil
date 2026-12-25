"""Interactive console. Every read and write goes through the same steps as the command line."""

from __future__ import annotations

import io
import os
import re
import shutil
import sys
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Iterable, Sequence
from contextlib import redirect_stderr, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple, NoReturn, TextIO

from . import __version__, cli, duo, guard_setup, io_safety, keyboard, mascot, theme
from .config import CONFIG_NAME, Config, Settings, save_config
from .detectors import BUILTIN, LABELS
from .errors import KuroVeilError
from .sanitizer import Sanitizer
from .strict_pii import STRICT, STRICT_LABELS

ENTER = "\x1b[?1049h" + mascot.HIDE_CURSOR + "\x1b[?7l"
LEAVE = mascot.SYNC_OFF + theme.RESET + "\x1b[?7h" + mascot.SHOW_CURSOR + "\x1b[?1049l"
TITLE = "kuro-veil \u2014 Offline Sanitizer"

TICK = 0.06
POLL = 0.015
SWEEP = 0.25
FULL_COLS, FULL_LINES = 80, 24
HOME_CATS = (mascot.HEADER, mascot.COMPACT, mascot.TINY)
GUARD_EVERY = 1.0
VAULT = "session"
MAX_COLS = 120
PASTE_KEYS = 3
QUIET = 0.4
SETTLE = 0.045
SILENCE = 0.15
MAX_PATH = 4096
PREVIEW_CHARS, PREVIEW_LINES, PREVIEW_MARGIN = 20_000, 200, 4_096

WORDMARK = (
    "█ ▄▀  █  █  █▀▀▄  ▄▀▀▄       █   █  █▀▀▀  █  █   ",
    "█▀▄   █  █  █▀▀▄  █  █  ▀▀▀  ▀▄ ▄▀  █▀▀   █  █   ",
    "▀  ▀   ▀▀   ▀  ▀   ▀▀          ▀    ▀▀▀▀  ▀  ▀▀▀▀",
)

DETECTORS = {
    "CPF": ("Brazilian individual ID", "both check digits"),
    "CNPJ": ("Brazilian company ID", "both check digits"),
    "CREDIT_CARD": ("Payment cards", "network prefix, length, Luhn"),
    "IBAN": ("International bank accounts", "country, length, modulo 97"),
    "EMAIL": ("E-mail addresses", "structure"),
    "IP": ("IPv4 and IPv6", "address parser"),
    "AWS_KEY": ("AWS access key IDs", "prefix and length"),
    "GITHUB_TOKEN": ("GitHub tokens", "prefix and length"),
    "API_KEY": ("Provider and SaaS keys", "prefix and length"),
    "JWT": ("JSON Web Tokens", "header shape"),
    "AUTH_TOKEN": ("Authorization and Bearer", "header context"),
    "PRIVATE_KEY": ("PEM and PGP keys", "block markers"),
    "DB_URL": ("Database URLs", "scheme"),
    "URL_CREDENTIAL": ("user:password in URLs", "structure"),
    "SECRET": ("Values beside a telling key", "key name"),
}
STRICT_DETECTORS = {
    "PIX_KEY": ("Pix keys", "field name and shape"),
    "PHONE": ("Phone numbers", "area or country code"),
    "RG": ("Brazilian ID cards", "field name and shape"),
    "CNH": ("Brazilian driving licenses", "field name, check digits"),
    "CEP": ("Brazilian postal codes", "field name and shape"),
    "US_SSN": ("US Social Security numbers", "field name, assigned ranges"),
    "UK_NINO": ("UK National Insurance", "field name, HMRC prefixes"),
    "ADDRESS": ("Street addresses", "street type or field name"),
    "NAME": ("Full names", "field name"),
}

# What each switch of the CONFIG screen changes in practice, in two short lines.
OPTIONS = {
    "STRICT PII": (
        "Also mask names, phones, addresses, and IDs",
        "found by context, such as US_SSN and UK_NINO.",
    ),
    "ANIMATION": (
        "Move Kuro and the light effects. Off keeps",
        "the screen still, and uses less CPU.",
    ),
    "PRIVATE_KEY": ("Mask PEM and PGP private keys, even when", "the block is cut in half."),
    "DB_URL": ("Mask database URLs whole: user, password,", "host, and name."),
    "JWT": ("Mask JSON Web Tokens, which often carry a", "live session."),
    "AWS_KEY": ("Mask AWS access key IDs, such as the ones", "that start with AKIA or ASIA."),
    "GITHUB_TOKEN": ("Mask GitHub tokens of every kind, classic", "and fine-grained."),
    "API_KEY": ("Mask keys of known services, found by", "their prefix and length."),
    "AUTH_TOKEN": ("Mask what follows Authorization and Bearer", "in headers and commands."),
    "CPF": ("Mask Brazilian individual IDs whose two", "check digits match."),
    "CNPJ": ("Mask Brazilian company IDs, numeric or", "not, whose check digits match."),
    "CREDIT_CARD": (
        "Mask card numbers with a known prefix, the",
        "right length, and a valid Luhn digit.",
    ),
    "IBAN": (
        "Mask bank accounts of the 89 countries in",
        "the IBAN registry, checked by modulo 97.",
    ),
    "EMAIL": ("Mask e-mail addresses. To let one through,", "list it under 'allow' in the file."),
    "IP": ("Mask IPv4 and IPv6 addresses. Loopback and", "0.0.0.0 always stay."),
    "URL_CREDENTIAL": ("Mask user:password in any URL, and keep", "the rest of the address."),
    "SECRET": ("Mask values beside a telling key, such as", "password=, token:, or --api-key."),
}


class Module(NamedTuple):
    title: str
    summary: tuple[str, str]
    command: str


MODULES = (
    Module(
        "CLIPBOARD VEIL",
        (
            "Mask the text you just copied. The clean copy",
            "takes its place, ready to paste in a prompt.",
        ),
        "kuro-veil --clip",
    ),
    Module(
        "LIVE SANITIZER",
        (
            "Paste a log, a query, or any text right here",
            "and see it masked. Nothing goes to disk.",
        ),
        "kuro-veil - < input.log",
    ),
    Module(
        "FILE / DIR SWEEP",
        (
            "Write a clean copy of a file or a directory.",
            "A map lets you restore the originals later.",
        ),
        "kuro-veil in.log -o out.log --map m.map.json",
    ),
    Module(
        "UNVEIL / RESTORE",
        (
            "Put the original values back in an answer,",
            "using the map saved when it was masked.",
        ),
        "kuro-veil restore --map m.map.json --clip",
    ),
    Module(
        "AUDIT SCAN",
        (
            "Look for secrets without changing anything.",
            "Shows files, types, and counts, no values.",
        ),
        "kuro-veil --check --in-dir src",
    ),
    Module(
        "MASCOT & DETECTORS",
        (
            "Watch Kuro up close, or press Tab to list all",
            "detectors and how each match is confirmed.",
        ),
        "kuro-veil mascot",
    ),
    Module(
        "CONFIG",
        (
            "Choose what is masked, for this session or in",
            f"a {CONFIG_NAME} file. Press c from here.",
        ),
        f"kuro-veil --config {CONFIG_NAME} in.log",
    ),
)
CONFIG = len(MODULES) - 1

GUARD_COLORS = {
    guard_setup.OFF: theme.MUTED,
    guard_setup.READY: theme.AMBER,
    guard_setup.PARTIAL: theme.AMBER,
    guard_setup.VERIFIED: theme.GREEN,
    guard_setup.FAILED: theme.CORAL,
}
GUARD_SCOPES = (("1", "folder", "THIS FOLDER"), ("2", "user", "ALL PROJECTS"))

KNOWN = frozenset((*LABELS, *STRICT_LABELS))
_HINT = re.compile(r"\[[^\]]+\]")


_TAG = re.compile(r"\[[A-Z][A-Z0-9_]*\]")


class _Back(Exception):
    """Return to the home screen."""


@dataclass
class Job:
    sanitizer: Sanitizer
    results: list[cli.Masked]
    counts: Counter[str]
    elapsed: float


def _enabled(settings: Settings, name: str) -> bool:
    if name == "STRICT PII":
        return settings.strict_pii
    return settings.animation if name == "ANIMATION" else name not in settings.disabled


def _toggled(settings: Settings, name: str) -> Settings:
    if name == "STRICT PII":
        return settings._replace(strict_pii=not settings.strict_pii)
    if name == "ANIMATION":
        return settings._replace(animation=not settings.animation)
    off = {name}.symmetric_difference(settings.disabled)
    return settings._replace(disabled=tuple(label for label in LABELS if label in off))


def summarize(counts: Counter[str]) -> str:
    return ", ".join(f"{n} {label}" for label, n in counts.most_common()) or "nothing found"


class Console:
    def __init__(
        self,
        out: TextIO,
        keys: keyboard.Keyboard,
        color: bool = True,
        animate: bool = True,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        size: Callable[[], os.terminal_size] = shutil.get_terminal_size,
    ) -> None:
        self.out, self.keys, self.theme, self.animate = out, keys, theme.Theme(color), animate
        self.clock, self.sleep, self.size = clock, sleep, size
        self.selected = 0
        self.history: deque[str] = deque(maxlen=50)
        self.config: Config | None = Config()
        self.config_name = "DEFAULT"
        self.override: Settings | None = None
        self._started = clock()
        self._shown: list[str] = []
        self._shown_size: tuple[int, int] = (0, 0)
        self._guards: dict[str, guard_setup.Status] = {}
        self._guards_read = 0.0
        self._actions = (
            self.clipboard,
            self.live,
            self.sweep,
            self.unveil,
            self.audit,
            self.gallery,
            self.configure,
        )

    @property
    def tick(self) -> int:
        return int((self.clock() - self._started) / TICK) if self.animate else 0

    @property
    def cols(self) -> int:
        # The last column stays free: erasing to the end of a full line would eat its last cell.
        return max(1, min(self.size().columns - 1, MAX_COLS))

    @property
    def rows(self) -> int:
        return max(1, self.size().lines)

    def draw(self, lines: Sequence[str]) -> None:
        """Send only the rows that changed, in a single write."""
        size = (self.cols, self.rows)
        frame = [theme.clip(line, self.cols) for line in lines[: self.rows]]
        out = []
        if size != self._shown_size:
            out.append("\x1b[H\x1b[J")
            self._shown = []
        old = self._shown
        for row in range(max(len(frame), len(old))):
            new = frame[row] if row < len(frame) else ""
            if row >= len(old) or old[row] != new:
                out.append(f"\x1b[{row + 1};1H{new}\x1b[K")
        if out:
            self.out.write(f"{mascot.SYNC_ON}\x1b[H{''.join(out)}{mascot.SYNC_OFF}")
            self.out.flush()
        self._shown, self._shown_size = frame, size

    def _veil(self, text: str) -> str:
        """Mask text for the screen alone: 'allow' and 'disable' do not apply here."""
        active = (self.config or Config()).detectors
        extra = [d for d in active if d not in BUILTIN and d not in STRICT]
        strict = STRICT if STRICT[0] in active else ()
        return Sanitizer([*extra, *BUILTIN, *strict]).sanitize(text)[0]

    def display(self, text: object) -> str:
        # Escapes go first: they could split a secret in two and hide it from the detectors.
        return self._veil(theme.safe_text(str(text)))

    def _pause(self, deadline: float) -> str | None:
        """Wait for the next frame, answering a key within milliseconds."""
        while True:
            key = self.keys.poll()
            if key:
                return key
            left = deadline - self.clock()
            if left <= 0:
                return None
            self.sleep(min(POLL, left))

    def key(
        self, render: Callable[[], Sequence[str]], typing: bool = False, frame: float = TICK
    ) -> str:
        while True:
            started = self.clock()
            self.draw(render())
            key = self._pause(started + frame)
            if key is None:
                continue
            if typing:
                return key
            if self.keys.backlog() > PASTE_KEYS:
                # A log pasted here would press one shortcut after another.
                self._drain()
                self.log("INPUT", "pasted text ignored, use [02]")
                continue
            key = key.lower()
            if key != "a":
                return key
            self.animate = not self.animate

    def _drain(self) -> None:
        """Forget what is still arriving, so the rest of a paste answers no question."""
        waited = 0.0
        while waited < SILENCE:
            waited = 0.0 if self.keys.text() else waited + POLL
            self.sleep(POLL)
        self.keys.clear()

    def log(self, source: str, message: str) -> None:
        self.history.append(f"[{time.strftime('%H:%M:%S')}] {source} :: {message}")

    def _hints(self, text: str) -> str:
        paint, out, position = self.theme.paint, [], 0
        for match in _HINT.finditer(text):
            out += [
                paint(text[position : match.start()], theme.MUTED),
                paint(match[0], theme.PURPLE),
            ]
            position = match.end()
        return "".join(out) + paint(text[position:], theme.MUTED)

    def _status(self, hints: str) -> str:
        left = self._hints(hints)
        seal = self.theme.paint("AIR-GAPPED ", theme.GREEN) + self.theme.meter(self.tick)
        gap = self.cols - theme.width(left) - theme.width(seal)
        return left + " " * gap + seal if gap > 0 else left

    def _command(self, text: str) -> str:
        colors = {"kuro-veil": theme.PURPLE, "restore": theme.ORCHID, "mascot": theme.ORCHID}
        words = [
            self.theme.paint(w, theme.CYAN if w.startswith("-") else colors.get(w, theme.TEXT))
            for w in text.split(" ")
        ]
        return self.theme.paint("$ ", theme.SLATE) + " ".join(words)

    def _frame(self, title: str, cells: int, corners: str = "╭╮") -> str:
        paint = self.theme.paint
        line = "─" * max(0, cells - len(title) - 5)
        return (
            paint(f"{corners[0]}─ ", theme.SLATE)
            + paint(title, theme.LILAC)
            + paint(f" {line}{corners[1]}", theme.SLATE)
        )

    def _entry(self, index: int, cells: int) -> str:
        """One line of the module list, with a pulsing pointer on the selected one."""
        chosen = index == self.selected
        glow = theme.pulse(self.tick)
        pointer = self.theme.paint("▸", glow) if chosen else " "
        number = self.theme.paint(f"[{index + 1:02}]", theme.PURPLE if chosen else theme.SLATE)
        title = self.theme.paint(MODULES[index].title, theme.TEXT if chosen else theme.MUTED)
        return theme.fit(f"{pointer} {number} {title}", cells)

    def _history(self, count: int) -> list[str]:
        if count < 1:
            return []
        lines = []
        for entry in list(self.history)[-count:]:
            stamp, _, rest = entry.partition(" ")
            source, mark, message = rest.partition(" :: ")
            words = [self.theme.label(w) if w in KNOWN else w for w in re.split(r"(\W+)", message)]
            body = self.theme.paint(source, theme.LILAC) + mark + "".join(words)
            lines.append(self.theme.paint(stamp, theme.SLATE) + " " + body)
        return lines or [self.theme.paint("no actions yet", theme.SLATE)]

    def _telemetry(self) -> list[str]:
        paint = self.theme.paint
        config = self.config
        count = f"{len(config.detectors)} ACTIVE" if config else "UNAVAILABLE"
        count += ", STRICT PII ON" if config and config.strict_pii else ""
        color = theme.CORAL if config is None else theme.AMBER if config.disabled else theme.CYAN
        python = f"PYTHON {sys.version_info.major}.{sys.version_info.minor}, NO DEPENDENCIES"
        rows = (
            ("ENGINE", python, theme.LILAC),
            ("NETWORK", "ZERO EGRESS (AST-VERIFIED)", theme.GREEN),
            ("DETECTORS", count, color),
            ("CONFIG", self.config_name, color),
        )
        return [
            paint(f"{name:<9} :: ", theme.SLATE) + paint(value, shade)
            for name, value, shade in rows
        ]

    def guards(self) -> dict[str, guard_setup.Status]:
        """The state of every scope, read again each second: a session changes it from outside."""
        now = self.clock()
        if not self._guards or now - self._guards_read >= GUARD_EVERY:
            self._guards = {scope: self._look(scope) for _, scope, _ in GUARD_SCOPES}
            self._guards_read = now
        return self._guards

    def _look(self, scope: str) -> guard_setup.Status:
        try:
            return guard_setup.status(guard_setup.settings_path(scope))
        except (OSError, ValueError, KuroVeilError):
            return guard_setup.Status(guard_setup.FAILED, "the settings cannot be read")

    def guard_state(self) -> str:
        return guard_setup.overall(self.guards().values()).state

    def _cornered(self, line: str, key: str = "") -> str:
        """The line with the state of the Guard at the right end, if there is room for both."""
        state = self.guard_state()
        badge = f"{key}GUARD {state}"
        room = self.cols - len(badge) - 1
        if room < theme.width(line.rstrip()):
            return line
        return f"{theme.fit(line, room)} {self.theme.paint(badge, GUARD_COLORS[state])}"

    def _partners(self, preset: mascot.Preset) -> list[str]:
        """Still poses in turn. Without animation, the one where both sit together."""
        pose = duo.pose(self.tick * TICK) if self.animate else len(preset.frames) - 1
        return preset.frame(pose, self.theme.color)

    def home(self) -> list[str]:
        size = self.size()
        full = size.columns >= FULL_COLS and size.lines >= FULL_LINES
        first, *rest = self._full() if full else self._compact()
        return [self._cornered(first, "[g] "), *rest]

    def _full(self) -> list[str]:
        cols, tick, paint = self.cols, self.tick, self.theme.paint
        room = self.rows - len(MODULES) - 5
        beside = cols - len(WORDMARK[0]) - 5
        preset = mascot.largest(HOME_CATS, beside, room) or mascot.TINY
        cat = preset.frame(int(tick * TICK * mascot.art.FPS), self.theme.color)
        tagline = paint(f"v{__version__}", theme.CYAN) + paint(
            "  MASK SECRETS BEFORE THEY LEAVE THIS MACHINE", theme.MUTED
        )
        side = ["", *(self.theme.wave(row, tick) for row in WORDMARK), "", tagline, "",
                *self._telemetry(), ""]  # fmt: skip
        above = (preset.rows - len(side)) // 2
        side = [*[""] * above, *side, *[""] * (preset.rows - len(side) - above)]
        header = [
            theme.fit(line, preset.cols + 3) + text for line, text in zip(cat, side, strict=True)
        ]
        beside = preset.cols + 3 + len(WORDMARK[0])
        on = self.guard_state() not in (guard_setup.OFF, guard_setup.FAILED)
        if on and cols - beside > duo.SMALL.cols and len(header) > duo.SMALL.rows + 2:
            place = cols - duo.SMALL.cols
            for row, line in enumerate(self._partners(duo.SMALL), start=2):
                header[row] = theme.fit(header[row], place) + line

        left, inner = 28, min(self.rows - len(header) - 5, 12)
        right = cols - left - 1
        edge = paint("│", theme.SLATE)
        menu = [self._entry(i, left - 3) for i in range(len(MODULES))]
        menu += [" " * (left - 3)] * (inner - len(menu))
        module = MODULES[self.selected]
        info = [
            *(paint(line, theme.TEXT) for line in module.summary),
            self._command(module.command),
            None,
            *self._history(inner - 4),
        ]
        info += [""] * (inner - len(info))

        body = [self._frame("MODULES", left) + " " + self._frame(module.title, right)]
        for row in range(inner):
            bar = paint("│", theme.pulse(tick)) if row == self.selected else edge
            text = info[row]
            panel = (
                self._frame("SESSION LOG", right, "├┤")
                if text is None
                else f"{edge} {theme.fit(text, right - 4)} {edge}"
            )
            body.append(f"{bar} {menu[row]}{edge} {panel}")
        bottom = f"╰{'─' * (left - 2)}╯ ╰{'─' * (right - 2)}╯"
        body.append(paint(bottom, theme.SLATE))
        state = "Off" if self.animate else "On"
        config = "  [c] Config" if cols > 90 else ""
        hints = f"[↑↓/jk] Move  [Enter] Run  [1-7] Quick{config}  [a] Anim {state}  [q] Quit"
        return [
            *header,
            self.theme.scanner(cols, 2 * tick),
            *body,
            self.theme.scanner(cols, 2 * tick + cols),
            self._status(hints),
        ]

    def _compact(self) -> list[str]:
        cols, tick = self.cols, self.tick
        module = MODULES[self.selected]
        head = [
            self.theme.wave(f"KURO-VEIL v{__version__}", tick),
            self.theme.scanner(cols, 2 * tick),
            *(self._entry(i, cols) for i in range(len(MODULES))),
        ]
        extra = [
            self.theme.paint("─" * cols, theme.SLATE),
            *(self.theme.paint(line, theme.TEXT) for line in module.summary),
            self._command(module.command),
        ]
        extra += self._history(min(5, self.rows - len(head) - len(extra) - 1))
        status = self._status("[Enter] Run  [1-7] Quick  [c] Config  [a] Anim  [q] Quit")
        return [*[*head, *extra][: max(0, self.rows - 1)], status]

    def _page(self, title: str, body: Sequence[str], hints: str) -> list[str]:
        """A title, a window of body lines, and the key hints on the last row."""
        room = max(0, self.rows - 5)
        lines = [
            self._cornered(self.theme.wave(f"KURO-VEIL :: {title}", self.tick)),
            self.theme.scanner(self.cols, 2 * self.tick),
            "",
            *body[:room],
        ]
        return [
            *lines,
            *[""] * (self.rows - 2 - len(lines)),
            self.theme.paint("─" * self.cols, theme.SLATE),
            self._status(hints),
        ]

    def show(self, title: str, body: Sequence[str], hints: str, accept: Sequence[str] = ()) -> str:
        """Scroll a page until a key in accept is pressed. Enter, b, q, and Esc go back."""
        offset = 0
        while True:
            last = max(0, len(body) - max(1, self.rows - 5))
            offset = min(offset, last)
            shown, scroll = body[offset:], "[↑↓] Scroll  " if last else ""
            key = self.key(lambda s=shown, h=scroll: self._page(title, s, h + hints))
            if key in tuple(accept):
                return key
            if key in ("enter", "b", "q", "esc"):
                raise _Back
            offset += {"down": 1, "j": 1, "up": -1, "k": -1}.get(key, 0)
            offset = max(0, offset)

    def ask(
        self,
        title: str,
        label: str,
        note: str = "",
        default: str = "",
        optional: bool = False,
        check: Callable[[Path], None] = lambda path: None,
    ) -> Path | None:
        """Read a path. What is typed is shown redacted, in case it is a secret by mistake."""
        paint, typed, problem = self.theme.paint, "", ""

        def render() -> list[str]:
            cursor = paint("▌", theme.pulse(self.tick))
            hint = paint(self.display(default), theme.SLATE) if default and not typed else ""
            body = [
                paint(label, theme.TEXT),
                paint(note, theme.MUTED),
                "",
                paint("▸ ", theme.PURPLE) + self.display(keyboard.join(typed)) + cursor + hint,
                "",
                paint(problem, theme.CORAL),
            ]
            return self._page(title, body, "[Enter] Confirm  [Esc] Cancel")

        while True:
            key = self.key(render, typing=True)
            if key == "esc":
                raise _Back
            if key == "backspace":
                typed = typed[:-1]
            elif key == "clear":
                typed = ""
            elif len(key) == 1:
                typed += key + self._burst()
                if len(typed) > MAX_PATH:
                    self._drain()
                    typed, problem = "", "the path is too long"
            elif key == "enter":
                text = keyboard.join(typed) or default
                if not text and optional:
                    return None
                try:
                    path = io_safety.typed_path(text)
                    check(path)
                except KuroVeilError as error:
                    problem = self.display(error)
                except (OSError, ValueError):
                    problem = "the path cannot be used"
                else:
                    self._drain()
                    return path

    def _burst(self) -> str:
        """The rest of a paste. Drawing it bit by bit would show a secret before it matches."""
        text, waited = "", 0.0
        while waited < SETTLE and len(text) <= MAX_PATH:
            self.sleep(POLL)
            more = self.keys.typed()
            if not more and self.keys.backlog():
                break
            text += more
            waited = 0.0 if more else waited + POLL
        return text

    def _confirm_replace(self, title: str, path: Path) -> bool:
        """Say whether files may be replaced. A file that shows up later is never overwritten."""
        if not os.path.lexists(path):
            return False
        body = [
            self.theme.paint(self.display(path), theme.AMBER),
            "",
            "It already exists. Files with the same name will be replaced.",
        ]
        return self.show(title, body, "[y] Replace  [Esc] Cancel", accept="y") == "y"

    def _fail(self, title: str, source: str, message: str) -> NoReturn:
        self.log(source, "BLOCKED")
        body = [self.theme.paint(" BLOCKED ", theme.CORAL), "", message]
        self.show(title, body, "[Enter] Back")
        raise _Back

    def attempt(self, title: str, source: str, work: Callable[[], Any], sweep: bool = True) -> Any:
        """Run work behind the veil sweep. Any failure becomes a page without raw values."""
        outcome: dict[str, Any] = {}

        def target() -> None:
            try:
                outcome["value"] = work()
            except KuroVeilError as error:
                outcome["error"] = self.display(error)
            except Exception as error:
                outcome["error"] = f"internal error ({type(error).__name__})"

        notes = io.StringIO()
        with redirect_stderr(notes):
            if sweep:
                self._sweep(title, target)
            else:
                target()
        for note in notes.getvalue().splitlines():
            self.log(source, self.display(note.removeprefix("kuro-veil: ")))
        if "error" in outcome:
            self._fail(title, source, outcome["error"])
        return outcome["value"]

    def _sweep(self, title: str, target: Callable[[], None]) -> None:
        # Only reads and computes. Being a daemon, it cannot hold the exit after Ctrl+C.
        worker = threading.Thread(target=target, daemon=True)
        started = self.clock()
        worker.start()
        while worker.is_alive() or (self.animate and self.clock() - started < SWEEP):
            cells = max(1, min(self.cols, 60))
            body = [
                self.theme.wave("VEIL SWEEP", self.tick),
                "",
                self.theme.scanner(cells, 4 * self.tick, tail=24),
            ]
            self.draw(self._page(title, body, "[a] Skip animation"))
            if self._pause(self.clock() + TICK) in ("a", "A"):
                self.animate = False
        worker.join()

    def _table(self, headers: Sequence[str], rows: Iterable[Sequence[str]]) -> list[str]:
        rows = [tuple(row) for row in rows]
        sizes = [
            max(theme.width(row[i]) for row in [tuple(headers), *rows]) for i in range(len(headers))
        ]
        # The first column gives way when the terminal is narrow.
        sizes[0] = max(6, min(sizes[0], self.cols - sum(sizes[1:]) - 3 * (len(sizes) - 1)))
        bar = self.theme.paint(" │ ", theme.SLATE)
        head = bar.join(
            self.theme.paint(theme.fit(h, s), theme.LILAC)
            for h, s in zip(headers, sizes, strict=True)
        )
        rule = self.theme.paint("─┼─".join("─" * s for s in sizes), theme.SLATE)
        return [
            head,
            rule,
            *(bar.join(theme.fit(c, s) for c, s in zip(r, sizes, strict=True)) for r in rows),
        ]

    def _entities(self, job: Job) -> list[str]:
        samples: dict[str, str] = {}
        issued = {tag for result in job.results for tag in _TAG.findall(result.text)}
        for tag in filter(issued.__contains__, job.sanitizer.mapping):
            samples.setdefault(tag[1:-1].rpartition("_")[0], tag)
        rows = [
            (self.theme.label(label), str(hits), self.theme.tags(samples[label]))
            for label, hits in job.counts.most_common()
        ]
        done = self.theme.paint(f"{sum(job.counts.values())} masked", theme.GREEN)
        lines = [f"{done} in {job.elapsed:.1f} ms", ""]
        return lines + (self._table(("ENTITY", "HITS", "SAMPLE TAG"), rows) if rows else [])

    def _preview(self, text: str) -> list[str]:
        """Masked text, scanned again: without escapes, a secret they had split is whole."""
        head = text[: PREVIEW_CHARS + PREVIEW_MARGIN].splitlines()
        masked = self._veil("\n".join(map(theme.safe_text, head)))
        cut = len(text) > PREVIEW_CHARS + PREVIEW_MARGIN
        if cut:
            masked = masked[:-PREVIEW_MARGIN]  # a value sliced at the end is not recognized
        lines = masked.split("\n")
        shown = [self.theme.tags(line) for line in lines[:PREVIEW_LINES]]
        if cut or len(lines) > PREVIEW_LINES:
            shown.append(self.theme.paint("... the preview ends here", theme.SLATE))
        return ["", self.theme.paint("PREVIEW", theme.LILAC), *shown]

    def _refresh_config(self, options: Any) -> Config:
        try:
            config = cli.load_config(options)
        except KuroVeilError:
            self.config, self.config_name = None, "INVALID"
            raise
        self.config_name = CONFIG_NAME if os.path.lexists(CONFIG_NAME) else "DEFAULT"
        if self.override == config.settings:
            self.override = None
        if self.override is not None:
            config, self.config_name = config.adjusted(self.override), "THIS SESSION, NOT SAVED"
        self.config = config
        return config

    def _mask(self, options: Any, text: str | None = None) -> Job:
        cli.validate(options)
        config = self._refresh_config(options)
        sanitizer = cli.new_sanitizer(options, config)
        cli.open_vault(options, sanitizer)
        started = time.perf_counter()
        if text is None:
            results = cli.mask(options, sanitizer)
        else:
            document = io_safety.Document(text)
            results = [cli.Masked(None, document, *sanitizer.sanitize(text))]
        elapsed = (time.perf_counter() - started) * 1000
        counts = sum((result.counts for result in results), Counter())
        return Job(sanitizer, results, counts, elapsed)

    def _save_map(self, title: str, job: Job) -> None:
        def unused(path: Path) -> None:
            if os.path.lexists(path):
                raise KuroVeilError("the file already exists; choose another name")

        default = f"kuro-veil-{time.strftime('%Y%m%d-%H%M%S')}.map.json"
        note = "It holds the original values in plain text. Keep it private."
        path = self.ask(title, "Save the map as", note, default, check=unused)
        options = cli.sanitize_options(map=path)

        def save() -> None:
            cli.validate(options)
            with cli.saved_map(job.sanitizer, options):
                pass

        self.attempt(title, "MAP", save, sweep=False)

    def _finish(self, title: str, job: Job, note: str, copy: bool = False) -> None:
        """Show the result until the user leaves, offering what still can be done with it."""
        body = [note, *self._entities(job), *self._preview(job.results[0].text)]
        accept = "s" if job.counts else ""
        while True:
            hints = "[c] Copy clean  " if copy else ""
            hints += "[s] Save map  " if "s" in accept else ""
            key = self.show(title, body, hints + "[Enter/b] Back", accept + "c" * copy)
            # The job may hold the only copy of the originals, so a failure must not drop it.
            try:
                if key == "s":
                    self._save_map(title, job)
                    body[0], accept = self.theme.paint("The map was saved.", theme.GREEN), ""
                else:
                    self._to_clipboard(title, job)
                    body[0] = self.theme.paint("The clean text is on the clipboard.", theme.GREEN)
            except _Back:
                what = "The map was not saved." if key == "s" else "The text was not copied."
                body[0] = self.theme.paint(what, theme.AMBER)

    def _to_clipboard(self, title: str, job: Job, expected: str | None = None) -> None:
        options = cli.sanitize_options(clip=True)

        def copy() -> None:
            self._unchanged(expected)
            cli.commit(job.results, options, job.sanitizer)

        self.attempt(title, "COPY", copy, sweep=False)

    def _unchanged(self, expected: str | None) -> None:
        if expected is not None and cli.clipboard.read() != expected:
            raise KuroVeilError("the clipboard changed meanwhile and was left alone; run it again")

    def clipboard(self) -> None:
        title = MODULES[0].title
        job = self.attempt(title, "CLIP", lambda: self._mask(cli.sanitize_options(clip=True)))
        note = "Nothing to mask. The clipboard was left as it was."
        if job.counts:
            self._to_clipboard(title, job, expected=job.results[0].document.text)
            note = "The clean text is on the clipboard. Save the map now if you need to restore it."
        self.log("CLIP", summarize(job.counts))
        self._finish(title, job, self.theme.paint(note, theme.GREEN))

    def live(self) -> None:
        title = MODULES[1].title
        text = self._paste(title)
        job = self.attempt(title, "LIVE", lambda: self._mask(cli.sanitize_options(), text))
        self.log("LIVE", summarize(job.counts))
        self._finish(title, job, "Masked in memory. Nothing was written.", copy=True)

    def _paste(self, title: str) -> str:
        """Collect pasted text without echoing it."""
        text, count, quiet = "", 0, 0

        def render() -> list[str]:
            body = [
                self.theme.paint("Paste or type your text now.", theme.TEXT),
                self.theme.paint("It stays hidden: only its size is shown here.", theme.MUTED),
                "",
                self.theme.paint(f"{len(text)} characters, {count} lines", theme.CYAN),
                "",
                self._hints("Finish with [END] on its own line, or [Ctrl+Z] / [Ctrl+D]."),
            ]
            return self._page(title, body, "[END] Finish  [Esc] Cancel")

        while True:
            self.draw(render())
            chunk = self.keys.text()
            if not chunk:
                self.sleep(POLL)
            if chunk == "\x1b":
                raise _Back
            if chunk in ("\x08", "\x7f"):
                count -= text.endswith("\n")
                text = text[:-1]
                continue
            text += chunk
            count += chunk.count("\n")
            if len(text) > io_safety.DEFAULT_MAX_BYTES:
                self._fail(title, "LIVE", "the text is too large; use FILE / DIR SWEEP instead")
            # END may also be a line of the pasted text, so it only counts once input stops.
            quiet = 0 if chunk else quiet + 1
            if quiet * POLL >= QUIET:
                self.keys.clear()
                if text.endswith(("\x1a", "\x04")):
                    return keyboard.join(text[:-1])
                if text == "END\n" or text.endswith("\nEND\n"):
                    return keyboard.join(text[:-4])

    def _existing(self, path: Path) -> None:
        if not path.exists():
            raise KuroVeilError("the given path does not exist")

    def sweep(self) -> None:
        title = MODULES[2].title
        source = self.ask(title, "File or directory to clean", check=self._existing)
        folder = source.is_dir()
        named = source if source.name else source.resolve()
        name = f"{named.name}-clean" if folder else f"{source.stem}.clean{source.suffix}"
        target = self.ask(title, "Write the clean copy to", default=str(named.with_name(name)))
        saved = self.ask(
            title,
            "Save a map to restore the originals later",
            "Optional. It holds the original values. Leave it empty to skip.",
            optional=True,
        )
        paths = {"in_dir": source, "out_dir": target} if folder else {
            "inputs": [source], "output": target}  # fmt: skip
        options = cli.sanitize_options(map=saved, **paths)
        options.replace = self._confirm_replace(title, target)
        job = self.attempt(title, "SWEEP", lambda: self._mask(options))
        self.attempt(
            title, "SWEEP", lambda: cli.commit(job.results, options, job.sanitizer), sweep=False
        )
        self.log("SWEEP", summarize(job.counts))
        rows = [
            (self.display(result.path), self.theme.label(label), str(hits))
            for result in job.results
            for label, hits in result.counts.most_common()
        ]
        body = [
            self.theme.paint(f"{len(job.results)} file(s) written to ", theme.GREEN)
            + self.display(target),
            *self._entities(job),
            "",
            *(self._table(("FILE", "ENTITY TYPE", "COUNT"), rows) if rows else []),
        ]
        self.show(title, body, "[Enter/b] Back")

    def unveil(self) -> None:
        title = MODULES[3].title
        saved = self.ask(title, "Map saved when the text was masked", check=self._existing)
        body = ["Where is the text with the placeholders?", "", self._hints("[1] Clipboard"),
                self._hints("[2] File")]  # fmt: skip
        if self.show(title, body, "[1] Clipboard  [2] File  [Esc] Cancel", accept="12") == "1":
            options = cli.restore_options(saved, clip=True)
            where = "the clipboard"
        else:
            source = self.ask(title, "File with the placeholders", check=self._existing)
            name = f"{source.stem}.restored{source.suffix}"
            target = self.ask(title, "Write the text to", default=str(source.with_name(name)))
            replace = self._confirm_replace(title, target)
            options = cli.restore_options(saved, input=source, output=target, replace=replace)
            where = self.display(target)
        document, text, replaced = self.attempt(title, "UNVEIL", lambda: cli.unmask(options))

        def write() -> None:
            self._unchanged(document.text if options.clip else None)
            cli.commit_unmasked(document, text, options)

        self.attempt(title, "UNVEIL", write, sweep=False)
        self.log("UNVEIL", f"{replaced} restored")
        body = [
            self.theme.paint(f"{replaced} value(s) restored to ", theme.GREEN) + where,
            "",
            "They are the originals, so the text is sensitive again and is not shown here.",
        ]
        self.show(title, body, "[Enter/b] Back")

    def audit(self) -> None:
        title = MODULES[4].title
        path = self.ask(title, "File or directory to scan", check=self._existing)
        options = cli.sanitize_options(
            check=True, **({"in_dir": path} if path.is_dir() else {"inputs": [path]})
        )

        def scan() -> Counter[tuple[Path, str]]:
            cli.validate(options)
            config = self._refresh_config(options)
            sanitizer = cli.new_sanitizer(options, config)
            return Counter((p, label) for p, _, label in cli.findings(options, sanitizer))

        noted = len(self.history)
        found = self.attempt(title, "AUDIT", scan)
        notes = list(self.history)[noted:]
        totals: Counter[str] = Counter()
        for (_, label), hits in found.items():
            totals[label] += hits
        self.log("AUDIT", summarize(totals) if totals else "CLEAN")
        if totals:
            banner = self.theme.paint(f" LEAKS DETECTED ({sum(totals.values())}) ", theme.CORAL)
        else:
            banner = self.theme.paint(" CLEAN (0 LEAKS) ", theme.GREEN)
        rows = [
            (self.display(file), self.theme.label(label), str(hits))
            for (file, label), hits in found.items()
        ]
        body = [
            banner,
            "",
            *(self._table(("FILE", "ENTITY TYPE", "COUNT"), rows) if rows else []),
            *(self.theme.paint(note, theme.AMBER) for note in notes),
        ]
        self.show(title, body, "[Enter/b] Back")

    def _wrapped(self, value: object, color: theme.RGB) -> list[str]:
        shown, room = self.display(value), max(20, self.cols - 6)
        return [
            "    " + self.theme.paint(shown[at : at + room], color)
            for at in range(0, len(shown), room)
        ]

    def guard(self) -> None:
        title = "GUARD"

        def render() -> list[str]:
            body = []
            for key, scope, name in GUARD_SCOPES:
                found = self.guards()[scope]
                state = self.theme.paint(found.state, GUARD_COLORS[found.state])
                body += [
                    f"{self._hints(f'[{key}]')} {name:<12}  {state}",
                    f"    {found.detail}",
                    *self._wrapped(guard_setup.settings_path(scope), theme.SLATE),
                ]
            body += [
                "",
                "While it is on, a prompt, a file to read, a search, or a shell command is",
                "blocked if a detector finds something in it, or if it cannot be checked.",
                "Coverage is partial: what commands print, pasted images, and any other tool",
                "of the client go through.",
                "",
                self._hints("[v] Veil the clipboard for a session. The originals stay here."),
                "",
            ]
            preset = mascot.largest(duo.PRESETS, self.cols, self.rows - 5 - len(body))
            if preset:
                body += self._partners(preset)
            return self._page(title, body, "[1/2] Turn on or off  [v] Veil clipboard  [q] Back")

        while True:
            key = self.key(render)
            if key in ("enter", "b", "q", "esc"):
                return
            if key == "v":
                self._veil_for_session()
            for choice, scope, name in GUARD_SCOPES:
                if key == choice:
                    self._switch(title, scope, name)

    def _switch(self, title: str, scope: str, name: str) -> None:
        """Turn the Guard on or off, after showing exactly which file changes."""
        path, found = guard_setup.settings_path(scope), self._look(scope)
        state = self.theme.paint(found.state, GUARD_COLORS[found.state])
        body = [f"{name}: {state}", *self._wrapped(path, theme.AMBER), ""]
        if found.state == guard_setup.OFF:
            hints, accept = "[y] Turn on  ", "y"
            body += [
                "Two entries are added to this file: one for prompts, and one for the",
                "tools Read, Bash, Grep, and PowerShell. Nothing else changes in it. A",
                "private backup is kept until the Guard is turned off, and the change is",
                "undone if the Guard does not pass its test.",
            ]
        elif found.state == guard_setup.FAILED:
            hints, accept = "[y] Turn on again  [r] Remove  ", "yr"
            body += [found.detail]
        else:
            hints, accept = "[r] Turn off  ", "r"
            body += ["Only the entries added by Kuro Veil are removed."]
        with suppress(_Back):
            key = self.show(title, body, f"{hints}[Esc] Cancel", accept)
            work = guard_setup.turn_on if key == "y" else guard_setup.turn_off
            self.draw(self._page(title, [*body, "", "Working..."], ""))
            # Not in a daemon thread: Ctrl+C has to undo a change that is halfway.
            self.attempt(title, "GUARD", lambda: work(path), sweep=False)
            self.log("GUARD", f"{name.lower()} {'on' if key == 'y' else 'off'}")
        self._guards = {}

    def _veil_for_session(self) -> None:
        """Mask the clipboard, keeping the originals where a session cannot read them."""
        title, options = "GUARD", cli.sanitize_options(clip=True, vault=VAULT, quiet=True)
        with suppress(_Back):
            job = self.attempt(title, "VEIL", lambda: self._mask(options))

            def commit() -> None:
                self._unchanged(job.results[0].document.text)
                cli.commit(job.results, options, job.sanitizer)

            note = "Nothing to mask. The clipboard was left as it was."
            if job.counts:
                self.attempt(title, "VEIL", commit, sweep=False)
                note = "The clean text is on the clipboard, ready to paste into the session."
            self.log("VEIL", summarize(job.counts))
            body = [
                self.theme.paint(note, theme.GREEN),
                "To restore an answer on this machine, copy it and run:",
                self._command(f"kuro-veil restore --vault {VAULT} --clip"),
                "",
                *self._entities(job),
                *self._preview(job.results[0].text),
            ]
            self.show(title, body, "[Enter/b] Back")

    def gallery(self) -> None:
        title, matrix, speed, paused, phase, last = MODULES[5].title, False, 1.0, False, 0.0, 0.0

        def render() -> list[str]:
            nonlocal phase, last
            now = self.clock()
            if self.animate and not paused and last:
                phase += (now - last) * speed * mascot.art.FPS
            last = now
            state = "Play" if paused else "Pause"
            hints = f"[Tab] Detectors  [Space] {state}  [+/-] Speed {speed:g}x  [q] Back"
            return self._portrait(title, int(phase), hints)

        while True:
            if matrix:
                key = self.show(title, self._matrix(), "[Tab] Mascot  [q] Back", accept=("tab",))
            else:
                key = self.key(render, frame=1 / mascot.art.FPS)
            if key in ("enter", "b", "q", "esc"):
                return
            if key == "tab":
                matrix = not matrix
            elif key == " ":
                paused = not paused
            elif key in ("+", "="):
                speed = min(4.0, speed * 2)
            elif key == "-":
                speed = max(0.25, speed / 2)

    def _portrait(self, title: str, frame: int, hints: str) -> list[str]:
        """The largest Kuro there is room for. The border goes before the cat gets smaller."""
        preset, step = mascot.largest(mascot.PRESETS, self.cols, self.rows - 2), self.tick
        if not preset:
            return self._page(title, ["Enlarge the window to see Kuro."], hints)
        cat = preset.frame(frame, self.theme.color)
        if preset.rows + 7 > self.rows or preset.cols + 4 > self.cols:
            margin = " " * ((self.cols - preset.cols) // 2)
            head = self._cornered(self.theme.wave(f"KURO-VEIL :: {title}", step))
            blank = [""] * (self.rows - 2 - preset.rows)
            return [head, *(margin + line for line in cat), *blank, self._status(hints)]
        cells = preset.cols + 4
        margin = " " * ((self.cols - cells) // 2)
        edge = [self.theme.wave("│", step - 2 * row) for row in range(preset.rows)]
        body = [
            margin + self.theme.wave(f"╭{'─' * (cells - 2)}╮", step),
            *(
                f"{margin}{side} {theme.fit(line, preset.cols)} {side}"
                for side, line in zip(edge, cat, strict=True)
            ),
            margin + self.theme.wave(f"╰{'─' * (cells - 2)}╯", step - 2 * preset.rows),
        ]
        return self._page(title, body, hints)

    def _matrix(self) -> list[str]:
        config = self.config or Config()
        active = Counter(d.label for d in config.detectors)
        on, off = self.theme.paint("ON", theme.GREEN), self.theme.paint("OFF", theme.CORAL)
        rows = [
            (self.theme.label(label), on if active[label] else off, *DETECTORS[label])
            for label in LABELS
        ]
        rows += [
            (self.theme.label(rule.name), on, "Custom rule", CONFIG_NAME) for rule in config.rules
        ]
        strict = on if config.strict_pii else self.theme.paint("OFF", theme.MUTED)
        rows += [
            (self.theme.label(label), strict, *STRICT_DETECTORS[label]) for label in STRICT_LABELS
        ]
        return self._table(("ENTITY", "STATE", "COVERS", "CONFIRMED BY"), rows)

    def configure(self) -> None:
        """Edit a draft of the settings. Nothing changes until it is applied or saved."""
        title, names = MODULES[CONFIG].title, tuple(OPTIONS)
        load = lambda: self._refresh_config(cli.sanitize_options())  # noqa: E731
        config = self.attempt(title, "CONFIG", load, sweep=False)
        before = draft = config.settings._replace(animation=self.animate)
        chosen, note = 0, ""

        def render() -> list[str]:
            nonlocal before, draft
            if self.animate != before.animation:  # the key [a] works here too
                before, draft = (s._replace(animation=self.animate) for s in (before, draft))
            return self._config_page(title, chosen, before, draft, note)

        while True:
            key = self.key(render)
            if key in ("up", "k", "down", "j"):
                chosen = (chosen + (1 if key in ("down", "j") else -1)) % len(names)
            elif key in (" ", "enter"):
                draft, note = _toggled(draft, names[chosen]), ""
            elif key == "r":
                draft, note = Settings(), "Defaults are selected. Apply or save them."
            elif key == "p" or (key == "s" and self._save_settings(title, draft)):
                self.override = draft if key == "p" else None
                self.animate = draft.animation
                config = self.attempt(title, "CONFIG", load, sweep=False)
                before = draft = config.settings
                note = "Applied to this session." if key == "p" else f"Saved to {CONFIG_NAME}."
                what = "applied" if key == "p" else "saved"
                self.log("CONFIG", f"{what}, {len(config.detectors)} detectors active")
            elif key in ("b", "q", "esc"):
                if draft == before:
                    return
                body = ["The changes were neither applied nor saved."]
                hints = "[y] Apply to this session  [n] Discard  [Esc] Keep editing"
                with suppress(_Back):
                    if self.show(title, body, hints, accept="yn") == "n":
                        return
                    self.override, self.animate = draft, draft.animation
                    config = self.attempt(title, "CONFIG", load, sweep=False)
                    self.log("CONFIG", f"applied, {len(config.detectors)} detectors active")
                    return

    def _save_settings(self, title: str, draft: Settings) -> bool:
        """Write the file with the allowed values and the rules it has now."""

        def current() -> Config:
            with redirect_stderr(io.StringIO()):
                return cli.load_config(cli.sanitize_options())

        with suppress(_Back):
            config = self.attempt(title, "CONFIG", current, sweep=False)
            if os.path.lexists(CONFIG_NAME):
                kept = f"{len(config.allow)} allowed value(s) and {len(config.rules)} rule(s) stay."
                body = [
                    self.theme.paint(CONFIG_NAME, theme.AMBER),
                    "",
                    f"It already exists and will be replaced. {kept}",
                    "Comments in it are not kept.",
                ]
                if self.show(title, body, "[y] Replace  [Esc] Cancel", accept="y") != "y":
                    return False
            save = lambda: save_config(config.adjusted(draft), Path())  # noqa: E731
            self.attempt(title, "CONFIG", save, sweep=False)
            return True
        return False

    def _config_page(
        self, title: str, chosen: int, before: Settings, draft: Settings, note: str
    ) -> list[str]:
        paint, names = self.theme.paint, tuple(OPTIONS)
        room = max(1, self.rows - 5)
        first = min(max(0, chosen - room // 2), max(0, len(names) - room))
        menu = []
        for index, name in enumerate(names[first : first + room], start=first):
            here, on = index == chosen, _enabled(draft, name)
            weaker = theme.AMBER if _enabled(Settings(), name) else theme.MUTED
            state = paint("[ON] ", theme.GREEN) if on else paint("[OFF]", weaker)
            edited = "*" if on != _enabled(before, name) else " "
            pointer = paint("▸", theme.pulse(self.tick)) if here else " "
            label = paint(f"{name:<15}", theme.TEXT if here else theme.MUTED)
            menu.append(f"{pointer} {state} {label}{paint(edited, theme.CYAN)}")
        name = names[chosen]
        config = (self.config or Config()).adjusted(draft)
        exists = os.path.lexists(CONFIG_NAME)
        info = [
            paint(name, theme.LILAC),
            "",
            *(paint(line, theme.TEXT) for line in OPTIONS[name]),
            "",
            f"{paint('STATE     ::', theme.SLATE)} {'ON' if _enabled(draft, name) else 'OFF'}"
            f" (default {'ON' if _enabled(Settings(), name) else 'OFF'})",
            f"{paint('DETECTORS ::', theme.SLATE)} {len(config.detectors)} active",
            f"{paint('FILE      ::', theme.SLATE)} {CONFIG_NAME}{'' if exists else ' (none yet)'}",
            f"{paint('CHANGES   ::', theme.SLATE)} "
            f"{'not applied (*)' if draft != before else 'none'}",
            "",
            self._hints("[p] Apply to this session only"),
            self._hints(f"[s] Save to {CONFIG_NAME} in this folder"),
            self._hints("[r] Restore the defaults"),
            "",
            paint(note, theme.GREEN),
        ]
        hints = "[↑↓/jk] Move  [Space] Toggle  [p] Apply  [s] Save  [r] Defaults  [q] Back"
        left = 28
        if self.cols < left + 46:
            short = [paint(line, theme.TEXT) for line in OPTIONS[name]]
            keep = max(1, room - 3)
            start = min(max(0, chosen - first - keep // 2), max(0, len(menu) - keep))
            return self._page(title, [*short, "", *menu[start : start + keep]], hints)
        edge = paint("│", theme.SLATE)
        info += [""] * (len(menu) - len(info))
        body = [
            f"{theme.fit(entry, left)}{edge} {text}"
            for entry, text in zip(menu, info[: len(menu)], strict=True)
        ]
        return self._page(title, body, hints)

    def run(self) -> None:
        notes = io.StringIO()
        with redirect_stderr(notes):
            try:
                self.animate &= self._refresh_config(cli.sanitize_options()).animation
            except KuroVeilError as error:
                self.log("CONFIG", self.display(error))
        for note in notes.getvalue().splitlines():
            self.log("CONFIG", self.display(note.removeprefix("kuro-veil: ")))
        while True:
            key = self.key(self.home)
            if key in ("q", "esc"):
                return
            if key == "g":
                self.guard()
                continue
            if key in ("up", "k", "down", "j"):
                self.selected += 1 if key in ("down", "j") else -1
                self.selected %= len(MODULES)
                continue
            if key == "c":
                self.selected = CONFIG
            elif key in "1234567":
                self.selected = int(key) - 1
            elif key != "enter":
                continue
            with suppress(_Back):
                self._actions[self.selected]()


def run(stdin: TextIO, stdout: TextIO, color: bool, animate: bool) -> None:
    with (
        mascot.utf8_terminal(stdout, TITLE),
        mascot.guarded(stdout, ENTER, LEAVE),
        keyboard.session(stdin) as keys,
    ):
        Console(stdout, keys, color, animate).run()
