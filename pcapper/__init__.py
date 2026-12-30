"""Pcapper package."""

from __future__ import annotations

import os
import sys


# "python -m pcapper" puts the current folder first in the places that modules
# come from. That is often a folder of evidence, whose files an attacker named:
# nothing in it is imported, unless pcapper itself stands there. (The command
# "pcapper" never looks there. Python 3.9 doesn't say what -m was given, so
# there __main__ does this, a little later.)
def _leave_the_current_folder() -> None:
    home = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if sys.path and os.path.abspath(sys.path[0]) == os.getcwd() != home:
        del sys.path[0]


_started = getattr(sys, "orig_argv", [])
if "-mpcapper" in _started or "-m" in _started and _started[_started.index("-m") + 1 :][:1] == ["pcapper"]:
    _leave_the_current_folder()

import heapq  # noqa: E402
import logging  # noqa: E402
import numbers  # noqa: E402
from collections import Counter  # noqa: E402
from typing import Any  # noqa: E402

__all__ = ["__version__"]

# The single source of truth for the version. pyproject.toml reads it from here
# via `[tool.setuptools.dynamic] version = {attr = "pcapper.__version__"}`,
# rather than carrying its own copy.
#
# It used to carry one, and the two drifted: `pip install` reported 2.2.0 while
# the banner still said 2.1.0, because the banner reads this attribute and the
# wheel metadata read pyproject. tests/test_packaging.py fails if a second copy
# is ever reintroduced.
__version__ = "4.1.0"


# --- Scapy/cryptography deprecation noise (always on) ------------------------
# scapy's TLS layer imports FFDH primitives (scapy/layers/tls/crypto/groups.py)
# and cryptography >= 46 flags those with a CryptographyDeprecationWarning at
# import time. It is about scapy's code, not the user's capture, so it is not
# actionable. Scoped to that category AND to warnings attributed to scapy
# modules, so cryptography deprecations raised by pcapper's own code still show.
def _silence_scapy_crypto_deprecations() -> None:
    import warnings

    try:
        from cryptography.utils import CryptographyDeprecationWarning
    except ImportError:
        return
    warnings.filterwarnings(
        "ignore", category=CryptographyDeprecationWarning, module=r"scapy(\..*)?"
    )


_silence_scapy_crypto_deprecations()


# --- scapy's EtherCAT layer (always on) ---------------------------------------
# scapy.all loads it, and it takes the padding behind a frame's last datagram for
# one more datagram: an error line for nearly every short frame of an ordinary
# EtherCAT network. pcapper reads these frames itself.
logging.getLogger("scapy.runtime").addFilter(
    lambda record: not str(record.msg).endswith("unknown or invalid DLPDU type"))


# --- Early quiet-mode hook ---------------------------------------------------
# Scapy emits cryptography-version-mismatch errors and other module-loading
# warnings on stderr at IMPORT time (i.e., before any pcapper code runs).
# When the user passes --quiet/-q (or PCAPPER_QUIET=1), suppress that noise
# at the logging-and-stderr level before scapy gets imported transitively
# through cli.py. Default behavior is unchanged.
#
# The check is purely on sys.argv / env so it doesn't drag in argparse here.
def _early_quiet_requested() -> bool:
    if os.environ.get("PCAPPER_QUIET", "").lower() in ("1", "true", "yes"):
        return True
    return any(a in ("--quiet", "-q") for a in sys.argv[1:])


if _early_quiet_requested():
    # 1. Silence scapy's own logger ("scapy", "scapy.loading", "scapy.runtime").
    for _name in ("scapy", "scapy.loading", "scapy.runtime"):
        logging.getLogger(_name).setLevel(logging.CRITICAL + 1)
    # 2. Suppress scapy-emitted Python warnings (filterwarnings here so they
    #    don't print during the cli import chain).
    import warnings as _warnings
    _warnings.filterwarnings("ignore", module=r"scapy(\..*)?")
    _warnings.filterwarnings("ignore", message=r".*cryptography.*")
    # 3. Belt-and-braces: scapy.main._load() can print directly to sys.stderr.
    #    Replace stderr with a buffer for the duration of the import chain;
    #    the buffer is dropped (the messages are not actionable to the user
    #    who explicitly asked for quiet output). Restored automatically on
    #    interpreter exit; the cli explicitly restores at end of main() too.
    import io as _io
    _PCAPPER_REAL_STDERR = sys.stderr
    sys.stderr = _io.StringIO()


def _restore_stderr_if_suppressed() -> None:
    """Called by cli.main() once arg parsing is done so any post-import
    stderr writes go to the real stderr again."""
    real = globals().get("_PCAPPER_REAL_STDERR")
    if real is not None and sys.stderr is not real:
        sys.stderr = real


def _stable_key(value: Any) -> tuple[int, Any]:
    if isinstance(value, (int, float)):
        try:
            return (0, float(value))
        except OverflowError:  # an attacker-sized int as a Counter key
            return (0, float("inf") if value > 0 else float("-inf"))
    return (1, str(value))


def _count_value(value: Any) -> float:
    if isinstance(value, numbers.Number):
        return float(value)
    try:
        return float(value)
    except Exception:
        return 0.0


def _stable_most_common(self: Counter, n: int | None = None):  # type: ignore[override]
    items = list(self.items())

    def _sort_key(item: tuple[Any, Any]) -> tuple[float, tuple[int, Any]]:
        key, count = item
        return (_count_value(count), _stable_key(key))

    if n is None:
        items.sort(key=lambda item: (-_sort_key(item)[0], _sort_key(item)[1]))
        return items
    try:
        n = int(n)
    except Exception:
        items.sort(key=lambda item: (-_sort_key(item)[0], _sort_key(item)[1]))
        return items
    if n <= 0:
        return []
    if n >= len(items):
        items.sort(key=lambda item: (-_sort_key(item)[0], _sort_key(item)[1]))
        return items[:n]
    # The same order as the sort above -- most first, ties by key ascending.
    # nlargest on (count, key) ranked ties by key *descending*, so a top-N cut
    # from a larger counter ordered (and chose) its ties unlike the same
    # entries ranked whole: a capture's top strings and a rollup of them
    # disagreed.
    return heapq.nsmallest(n, items, key=lambda item: (-_sort_key(item)[0], _sort_key(item)[1]))


if os.environ.get("PCAPPER_DETERMINISTIC", "1") != "0":
    Counter.most_common = _stable_most_common  # type: ignore[assignment]
