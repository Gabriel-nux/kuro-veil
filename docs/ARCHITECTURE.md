# Architecture

```mermaid
flowchart LR
    I[stdin, file, directory, clipboard] --> D[io_safety<br/>size limit, path checks, decoding]
    C[.kuroveil.yaml] --> G[config<br/>strict schema, cost-bounded regex]
    D --> S[detectors<br/>candidate spans]
    G --> S
    V[validators<br/>Luhn, CPF, CNPJ, IP] --> S
    S --> M[merge_spans<br/>union of overlaps]
    M --> P[placeholders<br/>one per distinct value]
    P --> O[stdout or file]
    P --> F[--map<br/>owner-only, atomic]
    F --> R[restore<br/>single pass]
    P -. counts .-> E[stderr<br/>summary and mascot]
    T[tui<br/>interactive console] --> D
    P -. masked preview .-> T
```

| Module | Role | Touches the system |
|---|---|---|
| `validators.py` | Checksums and address parsing | No |
| `detectors.py` | Patterns and scanners that yield `(start, end)` | No |
| `sanitizer.py` | Span merging, placeholders, `restore`, map format | No |
| `config.py` | Schema validation and regex cost analysis | No |
| `io_safety.py` | Paths, limits, decoding, atomic writes | Files |
| `win32.py` | Console, clipboard, and file security through `ctypes` | Windows API |
| `clipboard.py` | Clipboard access; the only module that starts a process | Yes |
| `theme.py` | Gradients, motion, cell widths, and `safe_text` | No |
| `mascot.py` | Frame layout, playback, and terminal restoration | `stderr` |
| `keyboard.py` | Non-blocking keys and pasted text | Terminal input |
| `tui.py` | Console screens; reads and writes through `cli.py` | Terminal |
| `cli.py` | Arguments, orchestration, error boundary | Yes |

## Span pipeline

1. Each detector yields candidate spans on the **original** text. Numeric detectors use an
   overlapping lookahead, so `1234 4111 1111 1111 1111` still finds the card after the
   first alignment fails its checksum.
2. Spans are sorted by start, then by length, then by detector rank. The order does not depend
   on how detectors ran.
3. Overlapping spans collapse into their **union**, labelled after the longest one. Picking a
   winner and dropping the loser would leave the part they do not share in clear text.
4. Each distinct raw value gets one placeholder. Numbers that already appear in the input are
   reserved first. In directory mode, every file is reserved before any is sanitized.

`restore` replaces placeholders with one `re.sub` call. A restored value is never scanned
again, so a secret that happens to contain `[EMAIL_1]` comes back intact.

Identity is the raw text. `529.982.247-25` and `52998224725` get different placeholders because
`restore` has to return exactly what was there.

## Linear matching

Python's `re` backtracks, so linearity comes from how the patterns are written:

- A left boundary lets each run of characters start a match only once.
- Quantifiers never compete for the same characters.
- Key/value pairs and PEM blocks use a cursor that only moves forward.

Tests run every built-in detector over dozens of hostile 50 KB inputs with a 50 ms budget.
Shared CI runners get 250 ms, so a second test compares 50 KB with 200 KB and fails when a
detector that takes over 10 ms grows faster than its input.

Custom patterns are parsed before they are compiled. The analyzer multiplies backtracking
paths through the pattern and rejects anything above 2,000 steps per start offset, along with
unbounded quantifiers, backreferences, and patterns that match nothing. Total work is
therefore proportional to the input size.

## Failing closed

| Situation | Behavior |
|---|---|
| Any error before output | Exit code 2 and nothing on `stdout` |
| Map cannot be written | No output, because it could not be reversed |
| Unexpected exception | Only the exception type is printed, never a traceback |
| Sensitive text passed as an argument | Error messages go through the sanitizer first |
| Input with NUL bytes or over the size limit | Refused; in directory mode a binary file is skipped, reported, and not copied |
| UTF-16 with a byte order mark | Decoded, scanned, and written back as UTF-16 |
| `.kuroveil.yaml` present without PyYAML | Refused, instead of scanning without the rules |
| Truncated private key | Header and remaining body are masked |
| `restore -o` | The file is created owner-only, since it holds original values again |

## Files and paths

- Directory entries must resolve inside `--in-dir`, and outputs inside `--out-dir`. Symlinks
  and junctions in the input abort the run before anything is written.
- On Windows, `:` in a file name (NTFS alternate data streams) and device paths are refused.
- Writes go to a unique temporary file in the target directory, are flushed to disk, and
  replace the target with `os.replace`. The temporary file is removed in `finally`. Without
  `--force`, a map is published with an operation that fails if the target appeared meanwhile.
- The map is created with mode `0600`, or on Windows with a protected ACL that has a single
  entry for the current user. Both are set at creation, so there is no window with wider access.

Between checking a path and opening it, another process running as the same user could swap a
directory for a link. That process could already read the same files, so this is out of scope.

- Paths typed in the console follow stricter rules (`typed_path`): no `..`, and no link that
  leads out of the working directory. An absolute path elsewhere is a deliberate choice, so only
  its last component is checked.
- The console asks before replacing a file. Without that consent, writes use the operation that
  fails if the target appeared meanwhile. The clipboard is compared again right before it changes.

## Terminal output

Outside the console, `stdout` is reserved for sanitized text. The player writes to `stderr`,
redraws only the rows that changed, sends nothing when none did, and restores the cursor and colors in `finally`. `SIGTERM`,
`SIGHUP`, and `SIGBREAK` are turned into the same exit path as Ctrl+C while an animation is running.

## Console

`cli.py` opens the console for `menu`, `console`, `--no-anim`, or no arguments at all, and only when
`stdin` and `stdout` are real terminals. On Windows that means a console handle, because
`isatty()` also accepts `NUL`.

- **Same path as the command line.** Each module fills in the options a command would, then calls
  `validate`, `mask`, `commit`, `unmask`, or `findings` from `cli.py`. Reading and scanning run in a
  daemon thread behind the sweep animation; writing happens on the main thread, after it.
- **Frames.** A frame is a list of rows. Rows that changed go out in one write, between
  the markers of synchronized update mode, so nothing flickers and a still screen costs nothing. The
  frame lasts 75 ms and the keyboard is polled every 15 ms inside it.
- **Outside text.** File names, paths, notes, and errors go through `safe_text`, which drops escape
  sequences and control characters, and then through the detectors. The order matters: an
  escape sequence can split a secret in two. The preview is scanned a second time for that reason.
- **Input.** On Windows, keys come from `ReadConsoleInputW` in batches. `msvcrt.kbhit` copies the
  whole queue on each call, which makes a long paste quadratic, and `getwch` cannot tell an arrow
  key from the letter `à`. On POSIX, the terminal is in cbreak mode with suspend turned off.
- **Pasted text** is never echoed. On a menu, a burst of keys is taken as a paste and
  discarded, so a log cannot press shortcuts.
- **Restoration.** The alternate screen, cursor, line wrapping, colors, and `termios` mode are put
  back in `finally`, whatever ends the console.

## Mascot pipeline

`tools/bake_mascot.py` runs offline, at development time, and needs Pillow and numpy. Every step works
on whole arrays:

1. Flood-fill the dark backdrop (`--black-threshold`) from the border. Black fur inside the body is
   not connected to it, so it stays.
2. Blend neighboring frames to reach 24 per second without changing the speed.
3. Average the area under each cell. A cell is twice as tall as it is wide, and the cat keeps its
   proportions inside the canvas of the preset. A cubic mean of the brightness keeps the thin rim.
4. Map the Rec. 601 luma to a ramp of 70 characters, from `.` to `$`.
5. Run a 3x3 Sobel filter. Above `--edge-threshold`, the cell gets the stroke that follows the edge:
   `-`, `|`, `/`, or `\`.
6. Raise the dark colors (`--lift`, `--saturation`) without changing their hue, and snap the eyes to
   the brand purples.
7. Hold a cell until it changes enough to matter. Otherwise the shading would shimmer.
8. Reduce the colors to a palette of 52, and store each unique row once, as text plus runs such as
   `12a3b`. The player paints a row the first time it is shown.

| Preset | Characters | Where |
|---|---|---|
| `COMPACT` | 24 x 12 | Summaries, and the console in small windows |
| `HEADER` | 34 x 16 | The console from 96 x 28, and `--animate` |
| `STAGE` | 48 x 23 | `mascot` and module `[06]` in a 120 x 30 window |
| `SHOWCASE` | 84 x 40 | `mascot` and module `[06]` in a large window |

```sh
pip install -e ".[tools]"
python tools/bake_mascot.py path/to/mascot.gif --export-gif --export-ico
```

`--export-gif` draws the animation of the README off screen, and `--export-ico` makes the icon.

## Windows installer

`installer/build_windows.py` packs `kuro-veil.exe`, puts it in an archive with the uninstaller, the
icon, the licenses, and a SHA-256 manifest, and packs that with `install_kuro_veil.py` into
`kuro-veil-setup.exe`. The same commit and tools give the same bytes.

- **Transaction.** Files go to `.staging-<id>` inside the destination and are hashed there. The old
  ones move to `.backup-<id>`, next to a journal of what existed, and the new ones take their place.
  Any failure or Ctrl+C undoes every step in reverse. Deleting the journal is what completes the
  setup, so after a power cut the next run finds it and puts the old version back as a whole.
- **Destination.** `..`, `:` in a name, reserved names, links, and network drives are refused. So is a
  folder with files that did not come from this installer, even if they have the same names.
- **PATH.** Only `HKCU\Environment` is written. The type of the value and every other entry stay as
  they were, and an entry that is already there is not repeated.
- **Shortcuts** are written through `IShellLinkW`, without a script host or a command line. They start in
  the user profile, so a map saved by name does not land in the program folder. A shortcut with the
  same name that was already there is left alone.
- **Uninstalling** removes only what the setup recorded as added, in its entry in the list of apps.
  Anything else found in the folder is kept and reported. The uninstaller cannot delete itself while it
  runs, so it moves to the temporary folder, where the next setup removes it.
- No network module is packed into any of the executables.

Someone who can already write to the profile of the user can replace the installed program. That is true
for any per-user installation, and out of scope here.
