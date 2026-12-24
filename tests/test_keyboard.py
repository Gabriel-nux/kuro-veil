import io
import os

import pytest

from kuro_veil import keyboard


def keys(*chunks):
    waiting = list(chunks)
    board = keyboard.Keyboard(lambda: waiting.pop(0) if waiting else "")
    found, idle = [], 0
    while idle < 2:
        key = board.poll()
        idle = 0 if key or waiting else idle + 1
        found.append(key)
    return [key for key in found if key]


def test_names_and_arrows():
    assert keys("a\r\n\t\x7f\x08\x15") == [
        "a", "enter", "enter", "tab", "backspace", "backspace", "clear",
    ]  # fmt: skip
    assert keys("\x1b[A", "\x1bOB", "\x1b[C\x1b[D") == ["up", "down", "right", "left"]
    assert keys(["up", "x"]) == ["up", "x"]
    assert keys("\x1b") == ["esc"]


def test_unknown_sequences_and_controls_are_swallowed():
    assert keys("\x1b[1;5Hz", "\x01\x02\x00", "\x1b[200") == ["z"]


def test_arrow_split_between_reads_is_not_esc():
    assert keys("\x1b", "[A", "\x1b[", "B") == ["up", "down"]
    assert keys("\x1b", "[", "A") == ["up"]


def test_line_ending_split_between_reads_is_one_line():
    waiting = ["a\r", "\nb\r", "", "\n\n", "\n"]
    board = keyboard.Keyboard(lambda: waiting.pop(0))
    assert "".join(board.text() for _ in range(5)) == "a\nb\n\n\n"


def test_new_input_does_not_inherit_a_line_ending():
    waiting = ["END\r", "\nfirst"]
    board = keyboard.Keyboard(lambda: waiting.pop(0) if waiting else "")
    assert board.text() == "END\n"
    board.clear()
    assert board.text() == "\nfirst"


def test_backlog_counts_characters_but_not_arrows():
    waiting = ["\x1b[A" * 9 + "xy"]
    board = keyboard.Keyboard(lambda: waiting.pop(0) if waiting else "")
    assert board.poll() == "up"
    assert board.backlog() == 2


def test_text_is_untouched_except_for_line_endings():
    waiting = ["\u00e0 \x1b[31mred\r\nb\rc"]
    board = keyboard.Keyboard(lambda: waiting.pop(0) if waiting else "")
    assert board.text() == "\u00e0 \x1b[31mred\nb\nc"
    assert board.text() == ""


def test_surrogate_pairs_are_joined():
    assert keyboard.join("\ud83d\ude00 a\udcff") == "\U0001f600 a\udcff"


def test_streams_that_are_not_terminals():
    assert not keyboard.is_terminal(None)
    assert not keyboard.is_terminal(io.StringIO())
    with open(os.devnull) as null:
        assert not keyboard.is_terminal(null)


if os.name == "posix":

    @pytest.mark.parametrize("error", [KeyboardInterrupt, RuntimeError, None])
    def test_terminal_mode_is_restored(error):
        import pty
        import termios

        leader, follower = pty.openpty()
        before = termios.tcgetattr(follower)
        with open(follower) as stream:
            try:
                with keyboard.session(stream) as board:
                    mode = termios.tcgetattr(follower)
                    assert not mode[3] & (termios.ECHO | termios.ICANON)
                    assert not mode[0] & (termios.IXON | termios.ICRNL)
                    os.write(leader, b"k\x1a")
                    assert board.poll() == "k"
                    if error:
                        raise error
            except (KeyboardInterrupt, RuntimeError):
                pass
            assert termios.tcgetattr(follower) == before
        os.close(leader)
