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
| `strict_pii.py` | Detectors that need context, only for `--strict-pii` | No |
| `sanitizer.py` | Span merging, placeholders, `restore`, map format | No |
| `config.py` | Schema validation, regex cost analysis, and saving the settings of the console | `.kuroveil.yaml` |
| `io_safety.py` | Paths, limits, decoding, atomic writes | Files |
| `win32.py` | Console, clipboard, and file security through `ctypes` | Windows API |
| `processes.py` | The only module that starts a process | Yes |
| `clipboard.py` | Clipboard access | Yes |
| `private_state.py` | Vaults and Guard records, in a folder of the user | Files |
| `guard.py` | Decides whether a prompt, a read, a search, or a command may go on | Reads files |
| `powershell.py` | Reads plain PowerShell lines and refuses the rest | No |
| `guard_hook.py` | One hook event from `stdin` to an exit code | `stdin`, `stderr` |
| `guard_setup.py` | Adds, tests, and removes the hook entries | Settings file |
| `theme.py` | Gradients, motion, cell widths, and `safe_text` | No |
| `mascot.py` | Frame layout, playback, and terminal restoration | `stderr` |
| `duo.py` | Half-block animation shown while the Guard is on | No |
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
- What many starts share, such as the end of a long word, is looked up once and not from each of them.

Tests run every built-in detector over dozens of hostile 50 KB inputs with a 50 ms budget.
Shared CI runners get 250 ms, so a second test compares 50 KB with 200 KB and fails when a
detector that takes over 10 ms grows faster than its input.

Two habits keep the cost low without changing a result:

- Before a costly scan, a cheap search looks for something the pattern cannot do without, such as `@`
  or a field name.
- A pattern starts with the characters it needs and only then looks at what precedes them, because the
  engine jumps to a literal but tries a lookbehind at every offset. Case is folded once per text.

The criterion for the whole engine, for each of those inputs and in both modes, is a 95th percentile
under 40 ms on a developer machine, and no detector whose time grows with the square of the size. A
single run can go over 40 ms when the machine is busy, so a report of these times always shows the
maximum as well. The test in the suite uses the fastest of up to ten runs, because other programs can
only slow a run down. It takes the inputs as they are and after a line with every clue, which leaves
nothing to skip.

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
| `.kuroveil.yaml` written by hand, without PyYAML | Refused, instead of scanning without the rules |
| `.kuroveil.yaml` that is a link, read-only, or invalid | Never replaced by the Config screen |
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

## Guard

The hook reads one JSON event of at most 2 MiB from `stdin`. It exits with `0` only if the event is
known, complete, and clean. Findings, malformed events, missing fields, limits, its own 8-second
deadline, and any exception all exit with `2`. `stdout` stays empty, and `stderr` gets one of two
fixed sentences, for a finding or for what could not be checked, so neither the input nor a path can
leak through it.

- **Views.** A text is scanned as it is, without control and format characters, with escapes decoded,
  with quotes and line breaks joined, and with spaced characters joined. Placeholders of a clean copy
  pass, and anything glued to them is still judged.
- **Reads.** The path is resolved and has to stay inside the project or a `--root`. Links, junctions,
  devices, network paths, and alternate data streams are refused. The identity of the file is compared
  before and after reading. A private map is refused by name, by folder, and by content.
- **Searches.** Names and counts show no line of a file, so only the pattern and the path are checked.
  For lines, every file below the path is checked first, ignored and hidden ones included, because a
  glob brings those back. Only a glob that is a plain name, such as `*.py`, narrows that down. `.git`
  is left out as the client does, unless the glob matches it. Too many files, too many bytes, a link,
  or a binary refuse the search.
- **Commands.** The line is split by a small lexer that knows quotes, pipes, and redirections, and is
  never run. Expansions, substitutions, interpreters with inline code, and unknown options that take
  a file are refused. Files named in the command are checked like a `Read`.
- **PowerShell.** The other way around: a fixed list of commands, their usual aliases in any case, and
  parameters spelled in full. Every word is given to the parameter the shell would give it to, and
  what a parameter takes as a path is checked. Variables, expressions, blocks, wildcards for a file
  that is read, and drives such as `Env:` are refused.
- **Setup.** `turn_on` merges two entries into the settings, compares the file with what it read, writes
  it atomically, reads it back, and runs the hook with a clean and a blocked event. Any failure puts
  the original bytes back. `turn_off` and the uninstaller remove only those entries.
- **State.** `READY` comes from the entries and the test. `PARTIAL` and `VERIFIED` need a receipt from
  a real session, one for prompts and one for each tool. The test uses its own session name and leaves
  no receipt. Entries of an earlier version cover fewer tools and show as `FAILED` until turned on again.

A hook of this kind decides before a tool runs. The contract has no way to hold back what a tool has
already returned, so the output of programs is out of reach.

The entries start `kuro-veil hook guard`. They use `args`, so no shell parses them, and
`onFailure: "block"`, so a missing program or a timeout blocks too. The settings of the project
(`.kuroveil.yaml`) are ignored: a repository must not be able to weaken the check.

A vault is a map in a private folder of the user. `--vault` loads it, goes on with the same numbers,
and saves it before the output. If either fails, the previous vault comes back and nothing is sent.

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

1. Undo an exact enlargement of the pixel art, and flood-fill the dark backdrop (`--black-threshold`)
   from the border. Black fur inside the body is not connected to it, so it stays.
2. Crop to the cat, with no margin, and fit him to a grid of square pixels, two in each character.
3. Average the hue under each pixel, with more weight on the bright ones, so the thin rim is not lost
   beside the dark fur. Take the brightness from a Lanczos filter (`--sharpness`). Applied to each
   channel, that filter would leave halos of other hues.
4. Raise the dark tones (`--lift`, `--gamma`). Vivid areas inside the body (eyes, ears, and gem) keep
   their own color.
5. Hold a pixel until it changes enough to matter. Otherwise the shading would shimmer.
6. Reduce the colors to a palette of 62, one ASCII letter or digit each. XOR every frame with the one
   before, which leaves mostly zeros, and store the result with zlib and base 85.

The program undoes the last step the first time a size is shown, which takes about 5 ms for the largest
one. Rows that repeat between frames are kept once, and each is painted once.

| Preset | Characters | Pixels | Where |
|---|---|---|---|
| `TINY` | 20 x 12 | 20 x 24 | The console in windows of 24 or 25 lines |
| `COMPACT` | 23 x 14 | 23 x 28 | Summaries, and the console from 26 lines |
| `HEADER` | 30 x 18 | 30 x 36 | The console from 87 x 30, and `--animate` |
| `STAGE` | 46 x 28 | 46 x 56 | `mascot` and module `[06]` in a 120 x 30 window |
| `SHOWCASE` | 53 x 32 | 53 x 64 | `mascot` and module `[06]` from 34 lines |

```sh
pip install -e ".[tools]"
python tools/bake_mascot.py path/to/mascot.gif --export-gif --export-ico
```

`--export-gif` draws the animation of the README off screen, and `--export-ico` makes the icon.

## Duo pipeline

`tools/draw_duo.py` draws Kuro and the fox from shapes written in the file. It reads no picture:

1. Each part (tail, body, legs, head) is painted on a canvas 12 times finer than the pixels.
2. A pixel takes the ink that covers most of it. Colors are never mixed, so the edges stay sharp.
3. The part gets a rim one pixel wide: light above, darker below, and a softer line over other parts.
4. Eyes, noses, and the padlock are set pixel by pixel, with a version for each size.

`mascot.py` paints both the same way, with two pixels in each character: `▀` in the color of the upper one
over the color of the lower one. Without color, the bright inks alone pick between a space, `▀`, `▄`, and `█`, which every console
code page has. There are 16 frames of 0.15 seconds, in 30 x 10, 48 x 16, and 80 x 26 characters.

```sh
python tools/draw_duo.py --export-gif duo.gif
```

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
  Whatever may be refused is read first. After the first removal a failure becomes a note and the rest
  goes on, so running it again finishes the job, or finds nothing to do and ends with status 0.
  Anything else found in the folder is kept and reported. The uninstaller cannot delete itself while it
  runs, so it moves to the temporary folder, where the next setup removes it.
- No network module is packed into any of the executables.

Someone who can already write to the profile of the user can replace the installed program. That is true
for any per-user installation, and out of scope here.
