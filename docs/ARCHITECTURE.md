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
| `mascot.py` | Frame layout and playback | `stderr` |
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

## Terminal output

`stdout` is reserved for sanitized text. The player writes to `stderr`, redraws only the rows
that changed, and restores the cursor and colors in `finally`. `SIGTERM`, `SIGHUP`, and
`SIGBREAK` are turned into the same exit path as Ctrl+C while an animation is running.

## Mascot pipeline

`tools/bake_mascot.py` runs offline, at development time, and needs Pillow:

1. Composite every frame over black and crop all frames to the same content box.
2. Average each cell. A character is twice as tall as it is wide, so rows are half the columns.
3. Compute luma as `0.299 R + 0.587 G + 0.114 B` and the 3x3 Sobel gradient of the cell grid.
4. Draw strong gradients as `-`, `|`, `/`, or `\`, perpendicular to the gradient. Everything
   else maps contrast-stretched, sharpened luma to a 21-glyph ramp.
5. Lift dark colors with a gamma curve that keeps the hue. Cells with enough of the accent color
   take it unmixed, so the eyes survive the downscale.
6. Store each unique row once, in color and in plain text, and each frame as a tuple of row
   indexes.

```sh
pip install "kuro-veil[tools]"
python tools/bake_mascot.py path/to/mascot.gif
```
