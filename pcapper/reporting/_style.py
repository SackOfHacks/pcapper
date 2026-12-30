"""One visual language for every pcapper report.

A report reads from conclusion to evidence::

    MODBUS · Electron_SUC1_S4_Modbus_Attack_Traffic.pcapng
    ════════════════════════════════════════════════════════════════════════════════
      HIGH  2 findings · writes from 1 master to 1 server
            568 packets · 36.46 KB · 11m 27s · 2024-05-20T08:45:48Z → 08:57:15Z

    Findings ───────────────────────────────────────────────────────────────────────
      HIGH  Modbus Write Operation  192.168.20.54 -> 192.168.20.59  T0836 Modify Parameter
            Write Multiple Registers to unit 1 (x34) holding_register[8-9] …

      -v adds  traffic statistics · polling cadence · response times

Rules every renderer follows:

* The default view is what an analyst acts on: the verdict, the findings, the
  evidence behind them (who, what, when) and the protocol's key facts.
  ``-v`` prints every section and every row.
* A section with nothing to say is not printed, and nothing is padded with
  "none" lines.
* Severity is a fixed-width word (CRITICAL, HIGH, MEDIUM, LOW, INFO). Colour adds
  emphasis but is never the only signal, so a report survives --no-color, grep
  and copy-paste unchanged.
* Flows are written ``src -> dst``; timestamps are ISO-8601 UTC; counts carry
  thousands separators; sizes and durations are human-readable.
* Tables align on two spaces with numbers right-aligned and no borders; long
  cells are cut with "…" in the default view and printed whole with -v.
"""

from __future__ import annotations

import re
import textwrap
from collections import Counter
from typing import Callable, Iterable, Mapping, Optional, Sequence

from ..attack import label as attack_label
from ..coloring import (
    ANSI_BOLD,
    ANSI_CYAN,
    ANSI_GREEN,
    ANSI_MAGENTA,
    ANSI_RED,
    ANSI_RED_BG,
    ANSI_RESET,
    ANSI_WHITE,
    ANSI_YELLOW,
    colorize,
    severity_rank,
    use_color,
)
from ..findings import Finding, first, host_of, read
from ..findings import plain as _plain
from ..hypothesis import ADJACENT, RELEVANT, get_active_lens, relevance
from ..utils import format_bytes_as_mb, format_duration, format_ts, noun_for, plural

WIDTH = 80
LINE_WIDTH = 120  # default-view lines are cut to fit this terminal width
DEFAULT_ROWS = 10  # table rows in the default view; -v prints all
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


# ---------------------------------------------------------------------------
# Output mode
# ---------------------------------------------------------------------------


ROLLUP_NAME = "ALL_PCAPS"


def is_rollup(summary: object) -> bool:
    """A -summarize rollup: the merge of several captures' summaries (named
    ALL_PCAPS, or ALL_PCAPS_<n> by the dedicated merges)."""
    return str(getattr(getattr(summary, "path", None), "name", "") or "").startswith(ROLLUP_NAME)


def path_field(summary: object) -> tuple[str, str]:
    """The ("Path", path) line of a report's file section, or ("Captures",
    n) for a -summarize rollup -- whose path is an internal name."""
    path = getattr(summary, "path", None)
    name = str(getattr(path, "name", path) or "")
    if name.startswith(ROLLUP_NAME):
        count = name[len(ROLLUP_NAME):].lstrip("_")
        return ("Captures", count if count.isdigit() else "several")
    return ("Path", str(path))


def verbose() -> bool:
    """True when the user asked for everything (-v)."""
    from . import _common

    return _common._verbose_output()


def quiet() -> bool:
    from . import _common

    return _common._quiet_mode()


def limit(default: int) -> Optional[int]:
    """Rows to show: ``default`` normally, all of them with -v."""
    return None if verbose() else default


# ---------------------------------------------------------------------------
# Colour roles (never the only signal: every coloured token is also a word)
# ---------------------------------------------------------------------------


def accent(text: str) -> str:
    return colorize(text, ANSI_CYAN, bold=True)


def strong(text: str) -> str:
    return colorize(text, ANSI_WHITE, bold=True)


def dim(text: str) -> str:
    return colorize(text, ANSI_WHITE, dim=True)


def good(text: str) -> str:
    return colorize(text, ANSI_GREEN, bold=True)


def bad(text: str) -> str:
    return colorize(text, ANSI_RED, bold=True)


def caution(text: str) -> str:
    return colorize(text, ANSI_YELLOW, bold=True)


def external(text: str) -> str:
    """A public (internet-routable) address: notable, not a severity."""
    return colorize(text, ANSI_MAGENTA)


def visible_len(text: str) -> int:
    return len(_ANSI_RE.sub("", text))


def cut(text: object, width: Optional[int]) -> str:
    """``text`` shortened to ``width`` visible characters with "…" (default
    view only; -v prints it whole)."""
    value = "" if text is None else str(text)
    if width is None or verbose() or visible_len(value) <= width:
        return value
    if "\x1b" in value:
        return _cut_styled(value, width)
    if width <= 1:
        return value[:width]
    head = value[: width - 1]
    # Prefer a nearby word boundary: "for hunt leads…" reads better than
    # "for hun…". Tokens without spaces (IPs, hashes) still cut mid-token.
    if head[-1:].isalnum() and value[width - 1 : width].isalnum():
        space = head.rfind(" ")
        if space >= max(1, width - 16):
            head = head[:space]
    return head.rstrip(" ,;:-|/…") + "…"


def _cut_styled(value: str, width: int) -> str:
    """:func:`cut` for coloured text: the same visible characters go, the
    colour codes stay, so a report reads the same with and without colour."""
    # A stray ESC from packet text is not a colour code: drop it here, or the
    # plain text would come straight back as "coloured".
    kept = cut(_ANSI_RE.sub("", value).replace("\x1b", ""), width)
    left = len(kept) - kept.endswith("…")
    out: list[str] = []
    pos = 0
    for code in _ANSI_RE.finditer(value):
        chunk = value[pos:code.start()].replace("\x1b", "")[:left]
        out.append(chunk)
        left -= len(chunk)
        if left <= 0:
            break
        out.append(code.group(0))
        pos = code.end()
    else:
        out.append(value[pos:].replace("\x1b", "")[:left])
    return "".join(out) + "…" + ANSI_RESET


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------

_SEV_CODE = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW", 0: "INFO"}
BADGE_W = 8  # widest severity word
INDENT = " " * (2 + BADGE_W + 2)  # text under a badge


def sev_rank(value: object) -> int:
    return severity_rank(value)


def sev_code(value: object) -> str:
    return _SEV_CODE[max(0, min(4, sev_rank(value)))]


def badge(value: object) -> str:
    """Severity as a word padded to the widest one: CRITICAL, HIGH, MEDIUM,
    LOW or INFO (the vocabulary of CVSS and Sigma, so it greps as expected)."""
    rank = max(0, min(4, sev_rank(value)))
    code = _SEV_CODE[rank]
    pad = " " * (BADGE_W - len(code))
    if not use_color():
        return code + pad
    if rank >= 4:
        return f"{ANSI_RED_BG}{ANSI_WHITE}{ANSI_BOLD}{code}{ANSI_RESET}{pad}"
    if rank == 3:
        return bad(code) + pad
    if rank == 2:
        return caution(code) + pad
    if rank == 1:
        return colorize(code, ANSI_CYAN) + pad
    return dim(code) + pad


def ok_badge(text: str = "OK") -> str:
    return good(text) + " " * max(0, BADGE_W - len(text))


# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------


def count(value: object) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return str(value)


def size(value: object) -> str:
    try:
        return format_bytes_as_mb(int(value or 0))
    except (TypeError, ValueError):
        return str(value)


def duration(seconds: object) -> str:
    """``5.2 s``, ``11m 27s``, ``3h 05m``, ``2d 04h``."""
    try:
        return format_duration(max(0.0, float(seconds or 0.0)))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return str(seconds)


def share(part: float, total: float) -> str:
    """``12.5%``; what is there but rounds to nothing is ``<0.1%``."""
    if not total:
        return "-"
    return "<0.1%" if 0 < part / total < 0.0005 else f"{part / total:.1%}"


_FRACTION_RE = re.compile(r"\.\d+(?=Z$)")


def stat(stats: object, key: str, fmt: str = ".0f") -> str:
    """One value of a sample-statistics dict ({min, max, avg, p50, p95}),
    "≈"-prefixed when it is an estimate: -summarize merges percentiles and
    averages of several captures by weighting (min and max stay exact)."""
    values = stats if isinstance(stats, dict) else {}
    number = float(values.get(key, 0) or 0)
    estimated = bool(values.get("approx")) and key not in ("min", "max", "count")
    return f"{'≈' if estimated else ''}{number:{fmt}}"


def ts(value: object) -> str:
    """ISO-8601 UTC, or "-" when unknown: whole seconds in the default view,
    microseconds with -v."""
    if value in (None, "", 0, 0.0):
        return "-"
    try:
        text = format_ts(float(value))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return str(value)
    return text if verbose() else _FRACTION_RE.sub("", text)


def ts_range(first: object, last: object) -> str:
    """``2024-05-20T08:45:48Z → 08:57:15Z`` (the date is not repeated)."""
    start, end = ts(first), ts(last)
    if start == "-" and end == "-":
        return "-"
    if end in ("-", start):
        return start
    if start != "-" and start[:11] == end[:11]:
        return f"{start} → {end[11:]}"
    return f"{start} → {end}"


def sparkline_of(values: Sequence[int]) -> str:
    from ..utils import sparkline

    return sparkline(list(values))


def flow(src: object, dst: object) -> str:
    return f"{src or '?'} -> {dst or '?'}"


def _flow_text(f: "Finding", *, whole: bool = True) -> str:
    """``src -> dst``, or the one end a finding names. An end that stands for
    several hosts says so ("10.0.0.5 +2") unless ``whole`` is off: which of
    them talked to which is the detail's to tell."""
    src, dst = str(f.src or "").strip(), str(f.dst or "").strip()
    blank = ("", "*", "?", "-")
    one, other = src, dst
    if whole and f.more_sources:
        one += f" +{len({host for host, _n in f.sources} - {src})}"
    if whole and f.more_destinations:
        other += f" +{len({host for host, _n in f.destinations} - {src, dst})}"
    if src not in blank and dst not in blank:
        return flow(one, other)
    return other if dst not in blank else one


def _has_flow(f: "Finding") -> bool:
    """A finding names a flow unless both ends are blank or wildcards."""
    return any(str(x).strip() not in ("", "*", "?", "-") for x in (f.src, f.dst))


def folded(text: str) -> str:
    """Prose broken into lines between its words, for ``table(beneath=)``."""
    return "\n".join(textwrap.wrap(text, LINE_WIDTH - 4, break_long_words=False, break_on_hyphens=False))


def join(parts: Iterable[object], sep: str = " · ") -> str:
    return sep.join(str(p) for p in parts if p not in (None, ""))


def top(counter: object, n: Optional[int] = 5, fmt: Callable[[object, object], str] | None = None) -> str:
    """``a (12), b (3), +4 more`` from a Counter or dict; all items with -v."""
    if not counter:
        return ""
    items = (
        counter.most_common()  # type: ignore[attr-defined]
        if hasattr(counter, "most_common")
        else sorted(dict(counter).items(), key=lambda kv: (-kv[1], str(kv[0])))  # type: ignore[arg-type]
    )
    render = fmt or (lambda k, v: f"{k} ({count(v)})")
    if verbose():
        return ", ".join(render(k, v) for k, v in items)
    return _fit((render(cut(str(k), TOP_ITEM_WIDTH) if len(str(k)) > TOP_ITEM_WIDTH else k, v)
                 for k, v in (items if n is None else items[:n])), len(items))


def several(counter: object, n: int = 1) -> str:
    """The commonest of a Counter's keys, and how many others it has."""
    names = [str(name) for name, _count in counter.most_common(n)] if counter else []  # type: ignore[attr-defined]
    rest = len(counter) - n if counter else 0  # type: ignore[arg-type]
    return (", ".join(names) + (f" +{rest:,}" if rest > 0 else "")) or "-"


def listing(items: Iterable[object], n: Optional[int] = 8, width: Optional[int] = None) -> str:
    """``a, b, c, +4 more`` from a plain list (the ``top`` of lists without
    counts); all items with -v. ``width`` fits the list to a table column, so
    it says "+N more" rather than being cut mid-item."""
    values = [str(i) for i in items if str(i)]
    if verbose():
        return ", ".join(values)
    return _fit((cut(v, TOP_ITEM_WIDTH) if len(v) > TOP_ITEM_WIDTH else v
                 for v in (values if n is None else values[:n])), len(values), width)


def _fit(parts_in: Iterable[str], total: int, width: Optional[int] = None) -> str:
    """Default view: each item at most TOP_ITEM_WIDTH wide (cut by the
    caller) and the line within ``width`` (TOP_LINE_WIDTH), the rest folded
    into "+N more"."""
    parts_in = list(parts_in)
    if width and len(parts_in) == total and visible_len(", ".join(parts_in)) <= width:
        return ", ".join(parts_in)
    limit = (width - len(", +99 more")) if width else TOP_LINE_WIDTH
    parts: list[str] = []
    used = 0
    for part in parts_in:
        if parts and used + 2 + visible_len(part) > limit:
            break
        parts.append(part)
        used += (2 if used else 0) + visible_len(part)
    hidden = total - len(parts)
    return ", ".join(parts) + (dim(f", +{hidden} more") if hidden > 0 else "")


TOP_ITEM_WIDTH = 48
TOP_LINE_WIDTH = 96


# ---------------------------------------------------------------------------
# Building blocks (each returns lines)
# ---------------------------------------------------------------------------


_LIMIT = ""


def set_report_limit(text: str) -> None:
    """What the reports to come are limited to ("only 10.0.0.5"): their
    titles say it. Empty for a whole capture."""
    global _LIMIT
    _LIMIT = text


def limited() -> bool:
    """Whether the reports are about a part of the capture."""
    return bool(_LIMIT)


def title(name: str, capture: str) -> list[str]:
    from ..capture_parts import apply_display_names

    capture = apply_display_names(capture)
    return ["", f"{accent(name.upper())} {dim('·')} {strong(capture)}" + (f" {dim('·')} {caution(_LIMIT)}" if _LIMIT else ""), dim("═" * WIDTH)]


def section_title(name: str) -> str:
    fill = max(3, WIDTH - len(name) - 1)
    return f"{accent(name)} {dim('─' * fill)}"


def kv(pairs: Sequence[tuple[str, object]], indent: int = 2) -> list[str]:
    """``Key:  value`` lines with the values aligned; empty values skipped."""
    pairs = [(k, v) for k, v in pairs if v not in (None, "")]
    if not pairs:
        return []
    width = max(len(k) for k, _ in pairs) + 1
    pad = " " * indent
    # A value takes what the line has left (whole with -v, as cut() is).
    room = max(20, LINE_WIDTH - indent - width - 2)
    return [f"{pad}{dim((k + ':').ljust(width))}  {cut(str(v), room)}" for k, v in pairs]


def more(hidden: int, noun: str = "row") -> str:
    """``… 1 more row (-v shows all)`` / ``… 12 more rows (-v shows all)``."""
    return dim(f"  … {count(hidden)} more {noun_for(hidden, noun)} (-v shows all)")


def gap(hidden: int, tail: int, noun: str = "row", *, kept: bool = True, reveal: Optional[int] = None) -> str:
    """The line between the top and the bottom of a ranked table:
    ``┄ 37 more domains · bottom 10 below (-v shows all)``. When the analyzer
    kept only part of the ranking: ``(-v shows 14 of them)`` by default and
    ``┄ 466 more hosts not kept · bottom 10 below`` with -v."""
    if not kept:
        return dim(f"  ┄ {count(hidden)} more {noun_for(hidden, noun)} not kept · bottom {tail} below")
    hint = " (-v shows all)" if reveal is None else (f" (-v shows {count(reveal)} of them)" if reveal else "")
    return dim(f"  ┄ {count(hidden)} more {noun_for(hidden, noun)} · bottom {tail} below{hint}")


TOP_ROWS = 10  # a ranked table's default view: the top and the bottom this many
# A column is padded no wider than this; a longer cell is still shown whole and
# only its own row leaves the grid. Padded to a 54 KB option value, the -v
# table of a 7 MB CoAP capture was 474 MB of spaces.
_MAX_PAD_WIDTH = 300
NEXT_STEPS = 3  # chained commands a report's default view suggests (-v: all)
MOST_ERRORS = 6  # errors it lists


class _Rows(list):  # type: ignore[type-arg]
    """A table's lines, with the day its times had in common (see
    _drop_shared_date) for the section title to give."""

    day = ""

    def __add__(self, other: list) -> "_Rows":  # type: ignore[type-arg,override]
        joined = _Rows([*self, *other])
        joined.day = self.day
        return joined


def table(
    header: Sequence[str],
    rows: Sequence[Sequence[object]],
    *,
    align: str = "",
    max_rows: Optional[int] = DEFAULT_ROWS,
    widths: Sequence[Optional[int]] = (),
    indent: int = 2,
    noun: str = "row",
    tail: Optional[int] = None,
    total: Optional[int] = None,
    beneath: Sequence[str] = (),
    below: Optional[Mapping[str, Sequence[str]]] = None,
    spare: Sequence[str] = (),
    keep: Sequence[str] = (),
) -> list[str]:
    """An aligned, borderless table. ``align`` holds one of ``l``/``r`` per
    column (default left); ``widths`` caps a column in the default view;
    ``max_rows`` applies to the default view only. With ``tail`` (rows ranked
    most to least frequent) the default view also keeps the last ``tail``
    rows -- the rarest, where the long tail of an investigation lives.
    ``total`` is how many rows ``rows`` stands for when the analyzer kept
    only its top and its bottom ``tail``. ``beneath`` has what to print whole
    under each row ("" for nothing), such as a file's hash; it may have
    several lines. ``below`` names columns that say little when they are cut,
    with a text for each row: when the default view has no room for such a
    column, it is left out and the texts are printed beneath the rows (no
    texts: it is just left out).
    ``spare`` names the columns to leave out when no row has anything in them,
    ``keep`` those that are cut only when cutting the others isn't enough."""
    from ..utils import terminal_safe

    rows = list(rows)
    if not rows:
        return []
    empty = {i for i, name in enumerate(header) if name in spare and all(_ANSI_RE.sub("", str(row[i])) in ("", "-") for row in rows)}
    if empty:
        header, widths, *rows = ([item for i, item in enumerate(line) if i not in empty] for line in (header, widths, *rows))
        align = "".join(side for i, side in enumerate(align) if i not in empty)
    total = max(len(rows), int(total or 0))
    split_at: Optional[int] = None  # where the bottom rows start in ``shown``
    kept = True
    if max_rows is None or verbose():
        shown = rows
        if tail and total > len(rows) and len(rows) > tail:
            split_at, kept = len(rows) - tail, False  # the middle was never kept
    elif tail and total > max_rows + tail:
        shown = rows[:max_rows] + rows[-tail:]
        split_at = max_rows
    else:
        shown = rows[:max_rows] if not tail else rows[: max_rows + tail]
    places = list(range(len(rows)))  # of the rows that are shown, among all
    if split_at is not None:
        places = places[:split_at] + places[len(rows) - (len(shown) - split_at):]
    under = [[text] if (text := beneath[at] if at < len(beneath) else "") else [] for at in places[:len(shown)]]
    ncols = max(len(header), max(len(r) for r in shown))
    cells: list[list[str]] = []
    for r in shown:
        # Captured text can carry line breaks; show them, do not break the row.
        # Control bytes are escaped here, before the cut: "\x14" is four wide.
        row = [terminal_safe("" if c is None else str(c)).replace("\r", "\\r").replace("\n", "\\n") for c in r]
        row += [""] * (ncols - len(r))
        for i, cap in enumerate(widths):
            if i < ncols and cap and not _WHOLE_CELL_RE.match(_ANSI_RE.sub("", row[i])):
                row[i] = cut(row[i], cap)
        cells.append(row)
    head = list(header) + [""] * (ncols - len(header))
    col_w = [
        min(max([visible_len(head[i])] + [visible_len(row[i]) for row in cells]), _MAX_PAD_WIDTH)
        for i in range(ncols)
    ]
    day = ""
    if not verbose():
        if sum(col_w) + 2 * (ncols - 1) > LINE_WIDTH - indent:
            day = _drop_shared_date(cells, col_w, head)
        for name, texts in (below or {}).items():
            if name not in head or sum(col_w) + 2 * (ncols - 1) <= LINE_WIDTH - indent:
                continue
            at, ncols = head.index(name), ncols - 1
            align = align[:at] + align[at + 1:]
            for line in (head, col_w, *cells):
                del line[at]
            for number, place in enumerate(places[:len(shown)]):
                if texts and texts[place] not in ("", "-"):
                    under[number].append(cut(terminal_safe(texts[place]), LINE_WIDTH - indent - 2))
        for i, width in enumerate(_fit_columns(head, cells, col_w, LINE_WIDTH - indent, align, keep)):
            if width < col_w[i]:
                col_w[i] = width
                for row in cells:
                    row[i] = cut(row[i], width)
    pad = " " * indent
    lines = _Rows()
    lines.day = day

    def fmt(row: Sequence[str], style: Callable[[str], str] | None = None) -> str:
        out = []
        for i, cell in enumerate(row):
            gap = col_w[i] - visible_len(cell)
            right = i < len(align) and align[i] == "r"
            text = style(cell) if style else cell
            if i == ncols - 1 and not right:
                out.append(text)
            else:
                out.append(" " * gap + text if right else text + " " * gap)
        return (pad + "  ".join(out)).rstrip()

    lines.append(fmt([h.upper() for h in head], dim))
    hidden = total - len(shown)
    for number, row in enumerate(cells):
        if number == split_at:
            lines.append(gap(hidden, len(cells) - split_at, noun, kept=kept, reveal=None if total == len(rows) else len(rows) - len(shown)))
        lines.append(fmt(row))
        lines += [pad + "  " + dim(line) for text in under[number] for line in text.split("\n")]
    if hidden > 0 and split_at is None:
        lines.append(more(hidden, noun))
    return lines


# What an analyst copies out of a table -- an address, a flow, a time, a hash
# -- is worth nothing cut in half.
_WHOLE_CELL_RE = re.compile(
    r"^(?:-|[0-9a-f]{32,128}(?: \+[\d,]+)?|[tqd][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}|\d{4}-\d\d-\d\dT[\d:.]+Z(?: → [\dT:.-]+Z)?"
    r"|(?:[A-Z0-9]{2,6} )?[\[\]0-9a-fA-F:.]{0,60}[:.][\[\]0-9a-fA-F:.]{0,60}(?:/\d+)?(?: -> [\[\]0-9a-fA-F:.]{1,60}(?:, …)?)?(?: \+[\d,]+)?)$"
)
_MIN_CUT_WIDTH = 12


def _fit_columns(
    head: Sequence[str], cells: Sequence[Sequence[str]], widths: Sequence[int], room: int, align: str, keep: Sequence[str] = ()
) -> list[int]:
    """Column widths that bring a row within ``room``: the widest column of
    text gives way first, those of ``keep`` last; numbers and whole addresses
    are never cut."""
    fitted = list(widths)
    texts = [i for i in range(len(fitted)) if not (i < len(align) and align[i] == "r")]
    group = [i for i in texts if not all(_WHOLE_CELL_RE.match(_ANSI_RE.sub("", row[i])) for row in cells if row[i])]
    floor = {i: max(_MIN_CUT_WIDTH, visible_len(head[i])) for i in group}
    while (over := sum(fitted) + 2 * (len(fitted) - 1) - room) > 0:
        loose = [i for i in group if fitted[i] > floor[i]]
        if not loose:
            break
        loose = [i for i in loose if head[i] not in keep] or loose
        # Down to the next widest, so that long columns share the loss.
        top = max(fitted[i] for i in loose)
        widest = [i for i in loose if fitted[i] == top]
        rest = max((fitted[i] for i in loose if fitted[i] < top), default=0)
        share, extra = divmod(over, len(widest))
        for number, i in enumerate(widest):
            fitted[i] = max(floor[i], rest, top - share - (number < extra))
    return fitted


_STAMP_RE = re.compile(r"^(\d{4}-\d\d-\d\dT)([\d:.]+Z)$")


def records(items: Optional[Sequence[dict]], *, noun: str = "row") -> list[str]:
    """A table of analyzer records (dicts of one shape): ``src``/``dst`` and
    their ports become one Flow column, the other keys a column each."""
    items = [i for i in (items or []) if isinstance(i, dict)]
    if not items:
        return []
    keys = list(dict.fromkeys(k for i in items for k in i if k not in ("src", "dst", "sport", "dport")))
    rows = []
    for i in items:
        ends = [f"{i.get(a, '-')}:{i[p]}" if i.get(p) else str(i.get(a, "-")) for a, p in (("src", "sport"), ("dst", "dport"))]
        rows.append([flow(*ends)] + [
            count(i[k]) if isinstance(i.get(k), int) and not isinstance(i.get(k), bool) else plain(i.get(k, "-")) for k in keys
        ])
    numeric = [all(isinstance(i.get(k), (int, float)) for i in items) for k in keys]
    heads = [{"dscp": "DSCP", "ecn": "ECN", "pcp": "PCP", "tid": "TID"}.get(k, k.replace("_", " ").capitalize()) for k in keys]
    return table(["Flow"] + heads, rows, align="l" + "".join("r" if n else "l" for n in numeric), max_rows=None, noun=noun)


def _drop_shared_date(cells: list[list[str]], widths: list[int], header: Sequence[str]) -> str:
    """Time columns as 19:28:21Z where every time in the table falls on one
    day, which is returned for the section title: the row needs the space for
    its evidence."""
    marks = [m for row in cells for cell in row if (m := _STAMP_RE.match(cell))]
    days = {m.group(1) for m in marks}
    if len(days) != 1:
        return ""
    for i in range(len(widths)):
        if any(_STAMP_RE.match(row[i]) for row in cells):
            for row in cells:
                row[i] = _STAMP_RE.sub(r"\2", row[i])
            widths[i] = max([visible_len(header[i])] + [visible_len(row[i]) for row in cells])
    return days.pop().rstrip("T")


def ranked(header: Sequence[str], rows: Sequence[Sequence[object]], **kwargs: object) -> list[str]:
    """A table of artifacts ranked most to least frequent (domains, hosts,
    URLs, user agents, commands ...): the default view shows the top 10 and
    the bottom 10, -v all of them."""
    kwargs.setdefault("max_rows", TOP_ROWS)
    kwargs.setdefault("tail", TOP_ROWS)
    return table(header, rows, **kwargs)  # type: ignore[arg-type]


def bullets(items: Iterable[object], *, max_items: Optional[int] = DEFAULT_ROWS, indent: int = 2, noun: str = "item") -> list[str]:
    items = [str(i) for i in items if str(i).strip()]
    shown = items if (max_items is None or verbose()) else items[:max_items]
    lines = [f"{' ' * indent}{dim('•')} {item}" for item in shown]
    if len(items) > len(shown):
        lines.append(more(len(items) - len(shown), noun))
    return lines


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

_FLOW_WIDTH = 44  # two IPv4 addresses and what is behind them; two IPv6 ones go beneath


def plain(value: object) -> str:
    """A value as an analyst would write it (see :func:`pcapper.findings.plain`)."""
    return _plain(value, ts)


def _scrub(value: object) -> str:
    """Finding text as displayed: secrets masked under --redact, terminal
    control bytes escaped (a detection can quote a community string, a
    password or raw payload)."""
    from ..utils import display_safe, output_redaction_enabled, redact_sensitive_text

    text = plain(value)
    if output_redaction_enabled():
        text = redact_sensitive_text(text)
    return display_safe(text)


def finding(obj: object, attack_for: Callable[[str], str] | None = None) -> Finding:
    """A Finding from any analyzer's anomaly object or detection dict, its
    texts fit for the terminal. The hosts an analyzer ranked are evidence
    too, unless they are one client and one server: the finding's flow."""
    found = read(obj, ts)
    if not found.attack and attack_for is not None:
        found.attack = attack_for(found.title) or ""
    found.title, found.detail = _scrub(found.title), _scrub(found.detail)
    if len(found.sources) > 1 or len(found.destinations) > 1:
        for roles, hosts in ((("clients", "sources"), found.sources), (("servers", "destinations"), found.destinations)):
            if hosts:
                role = roles[0] if first(obj, f"top_{roles[0]}") else roles[1]
                found.evidence.append(f"{role}: " + ", ".join(
                    f"{host} ({count(n)})" if n is not None else host for host, n in hosts))
    found.evidence = [_scrub(line) for line in found.evidence]
    found.relevance = relevance(found, obj)
    return found


def naming(count: int, total: int, host: str) -> str:
    """"5 of them name 10.0.0.5", "both name 10.0.0.5"; nothing for one."""
    if count < 2:
        return ""
    return f"{'both' if total == 2 else 'all' if count == total else f'{count:,} of them'} name {host}"


# What bash, PowerShell and cmd read nothing into between double quotes. Not
# "$", "`", "!", "%" and quotation marks, nor the curly ones, which PowerShell
# takes for straight ones.
_HARMLESS = r"\w .,:=+@#~(){}\[\]&;'-"
_COMMAND_RE = re.compile(rf'(?:[\w .,:/=\\-]|<[\w ]+>|"[{_HARMLESS}/\\]*(?<!\\)")*')


def quoted(name: str) -> str:
    """A file's name in a command, in quotation marks where it needs them."""
    return name if re.fullmatch(r"[\w.:/\\-]+", name) else f'"{name}"'


def extracting(name: str) -> str:
    """The flags that write a file to disk. Its name comes from the capture and
    the command is there to be copied: of "$(reboot).exe" it holds only a part
    that no shell acts on, which -extract takes as well."""
    part = max(re.findall(rf"[{_HARMLESS}]{{3,}}", name), key=len, default="")[:60].strip(" -")
    return f'--files -extract "{part}"' if part else ""


def focus_host(findings: Iterable[Finding], *, exclude: Iterable[str] = ()) -> str:
    """The internal address the material findings name most, worst first
    (sources before targets): where a report's "the host behind the finding"
    next step points. "" when no finding names an internal host."""
    from ..utils import is_private_ip, is_unicast_host_ip

    skip = {str(x) for x in exclude}
    told: dict[tuple[str, str], int] = {}  # a finding counts once, however often it was seen
    for f in findings:
        rank = sev_rank(f.severity)
        if rank < 2:
            continue
        for weight, end in ((2, host_of(f.src)), (1, host_of(f.dst))):
            if end and end not in skip and is_unicast_host_ip(end):
                told[(end, f.title)] = max(told.get((end, f.title), 0), rank * 10 + weight)
    score: dict[str, int] = {}
    for (end, _title), worth in told.items():
        score[end] = score.get(end, 0) + worth
    # An internal host first; an OT lab on routable addresses has none.
    internal = {ip: n for ip, n in score.items() if is_private_ip(ip)}
    pool = internal or score
    return max(sorted(pool), key=lambda ip: pool[ip]) if pool else ""


def worst(findings: Iterable[Finding]) -> int:
    return max((sev_rank(f.severity) for f in findings), default=-1)


def material(findings: Iterable[Finding]) -> bool:
    """Whether any finding is above INFO. An absent protocol with only
    informational findings ("no X traffic detected") is still absent."""
    return any(sev_rank(f.severity) > 0 for f in findings)


def verdict(
    findings: Sequence[Finding],
    *,
    high: str,
    medium: str,
    clean: str = "no findings",
    low: str = "low severity only",
) -> tuple[Optional[str], str]:
    """(badge severity, headline text) for a report. The badge is the worst
    finding's severity; None (shown as OK) only when there are no findings."""
    if not findings:
        return None, clean
    rank = worst(findings)
    severity = next(f.severity for f in findings if sev_rank(f.severity) == rank)
    if rank >= 3:
        text = high
    elif rank == 2:
        text = medium
    elif rank == 1 or low != "low severity only":
        text = low
    else:
        text = "informational only"
    return severity, join([plural(finding_count(findings), "finding"), text])


def finding_count(findings: Iterable[Finding]) -> int:
    """How many findings a report lists: the same finding on several flows is
    one row (``×12``), so a headline's count is the rows beneath it."""
    return len({(sev_rank(f.severity), f.title) for f in findings})


def findings_block(
    items: Iterable[Finding],
    *,
    max_groups: Optional[int] = 12,
    detail_width: int = 110,
    keep_order: bool = False,
    more_hint: str = "",
) -> list[str]:
    """Findings grouped by (severity, title), worst first. Each group is one
    aligned line (badge, title, flow, count, ATT&CK technique) and one dim line
    with its time and that flow's detail. With -v every occurrence is listed with
    its time, flow, detail and evidence. ``keep_order`` keeps the order the
    caller ranked them in (worst severity still first); ``more_hint`` names
    where the groups the default view leaves out are listed."""
    items = list(items)
    if not items:
        return []
    groups: dict[tuple[int, str], list[Finding]] = {}
    for f in items:
        groups.setdefault((sev_rank(f.severity), f.title), []).append(f)
    # What matches the analyst's hypothesis comes first within its grade.
    marks = {key: next((mark for mark in (RELEVANT, ADJACENT) if any(f.relevance == mark for f in group)), "")
             for key, group in groups.items()}
    lens = {RELEVANT: 0, ADJACENT: 1}
    if keep_order:
        position = {key: i for i, key in enumerate(groups)}
        ordered = sorted(groups.items(), key=lambda kv: (-kv[0][0], lens.get(marks[kv[0]], 2), position[kv[0]]))
    else:
        # What an attacker does before what is merely weak, the frequent before the rare, then as it happened.
        ordered = sorted(groups.items(), key=lambda kv: (
            -kv[0][0], lens.get(marks[kv[0]], 2), not any(f.attack for f in kv[1]), -len(kv[1]),
            min((f.ts for f in kv[1] if f.ts), default=float("inf")), kv[0][1]))
    shown = ordered if (max_groups is None or verbose()) else ordered[:max_groups] + [
        (key, group) for key, group in ordered[max_groups:] if marks[key] == RELEVANT]

    rows = []
    beneath: list[str] = []  # the flow, where it is too long for the title's line
    for (_rank, name), group in shown:
        flows = Counter(_flow_text(f) for f in group if _has_flow(f))
        flow_txt = ""
        if len(flows) > 1:  # "+2" are the other flows then, not the other hosts of this one
            first = flows.most_common(1)[0][0]
            flow_txt = next(_flow_text(f, whole=False) for f in group if _flow_text(f) == first) + f" +{len(flows) - 1}"
        elif flows:
            flow_txt = next(iter(flows))
        fits = len(flow_txt) <= _FLOW_WIDTH
        beneath.append("" if fits else flow_txt)
        rows.append((name, group, flow_txt if fits else "", len(flows) > 1 or not fits))
    flow_w = max((len(ft) for _, _, ft, _ in rows), default=0)
    count_w = max((len(f"×{len(g)}") for _, g, _, _ in rows if len(g) > 1), default=0)
    # A technique is claimed for a finding worth acting on; LOW and INFO are
    # context (an engineering station enumerating its own PLC).
    labels = [attack_label(next((f.attack for f in g if f.attack), "")) if sev_rank(g[0].severity) >= 2 else ""
              for _, g, _, _ in rows]
    attack_w = max(map(len, labels), default=0)
    tags = [f"[{marks[key]}]" if marks[key] else "" for key, _group in shown]
    tag_w = max(map(len, tags), default=0)
    # The title takes whatever the line has left after the other columns.
    budget = (LINE_WIDTH - 2 - BADGE_W - 2 - (flow_w + 2 if flow_w else 0) - (count_w + 2 if count_w else 0)
              - (min(attack_w, 24) + 2 if attack_w else 0) - (tag_w + 2 if tag_w else 0))
    longest = max(len(name) for name, _, _, _ in rows)
    title_w = longest if verbose() else min(longest, max(42, budget))

    lines: list[str] = []
    indent = INDENT
    for (name, group, flow_txt, several), attack, long_flow, tag in zip(rows, labels, beneath, tags):
        head = [badge(group[0].severity), cut(name, title_w).ljust(title_w)]
        if tag_w:
            head.append((strong if tag == f"[{RELEVANT}]" else dim)(tag.ljust(tag_w)))
        if flow_w:
            head.append(flow_txt.ljust(flow_w))
        if count_w:
            head.append(dim(f"×{len(group)}".rjust(count_w)) if len(group) > 1 else " " * count_w)
        if attack:
            # The label takes what the line has left: the technique's name
            # when it fits, else its ID (the pivot; -v shows the name).
            room = LINE_WIDTH - 2 - visible_len("  ".join(head)) - 2
            if not verbose() and len(attack) > room:
                tid = attack.split(" ", 1)[0]
                attack = tid if len(tid) <= room else ""
            if attack:
                head.append(dim(attack))
        lines.append("  " + "  ".join(head).rstrip())
        if verbose():
            for f in sorted(group, key=lambda f: (f.ts or 0.0)):
                # The line above names the flow; here only when they differ.
                where = join([ts(f.ts) if f.ts else "", _flow_text(f) if several and _has_flow(f) else ""], "  ")
                text = join([where, f.detail], "  ")
                if text:
                    lines.append(indent + dim(text))
                for ev in f.evidence:
                    if ev != f.detail:
                        lines.append(indent + dim(f"  {ev}"))
        else:
            times = sorted(f.ts for f in group if f.ts)
            named = [f for f in group if several and _has_flow(f) and (flow_txt or long_flow).startswith(_flow_text(f, whole=False))]
            sample = next((f for f in named + group if f.detail), None) or next((f for f in group if f.evidence), None)
            text = (sample.detail or "; ".join(sample.evidence)) if sample else ""
            when = join([ts_range(times[0], times[-1]) if times else "", long_flow], "  ")
            room = LINE_WIDTH - len(indent) - len(when) - 2
            # Two long addresses leave the text no room: it gets a line of its own.
            infos = [join([when, cut(text, min(detail_width, room))], "  ")] if room >= 24 or not text else [
                when, cut(text, min(detail_width, LINE_WIDTH - len(indent)))]
            lines += [indent + dim(info) for info in infos if info]
    hidden = len(ordered) - len(shown)
    if hidden > 0:
        lines.append(dim(f"  … {count(hidden)} more {noun_for(hidden, 'finding')} ({more_hint})") if more_hint
                     else more(hidden, "finding"))
    return lines


def lens_line(items: Sequence[Finding]) -> list[str]:
    """What the marks of ``--hypothesis`` mean, and how many findings have
    them. Empty without a hypothesis, or without findings to weigh."""
    lens = get_active_lens()
    if lens is None or not items:
        return []
    matching, near = (finding_count(f for f in items if f.relevance == mark) for mark in (RELEVANT, ADJACENT))
    return [dim("  " + join([
        f"{matching or 'none'} of {plural(finding_count(items), 'finding')} "
        f"{'matches' if matching <= 1 else 'match'} the hypothesis '{lens.pattern}'",
        f"{near} {'shows' if near == 1 else 'show'} a technique of the same tactic [adjacent]" if near else "",
    ]))]


# ---------------------------------------------------------------------------
# The report
# ---------------------------------------------------------------------------


class Report:
    """Collects one analyzer's report and renders it in the house style.

    ``section(..., detail=True)`` marks a section as reference material: it is
    printed with -v and listed in the footer otherwise.
    """

    def __init__(self, name: str, capture: object) -> None:
        self.name = name
        self.capture = str(getattr(capture, "name", capture) or "")
        self.rollup = self.capture.startswith(ROLLUP_NAME)
        if self.rollup:  # ALL_PCAPS, or ALL_PCAPS_<n> from a dedicated merge
            count = self.capture[len(ROLLUP_NAME):].lstrip("_")
            self.capture = f"all captures ({count})" if count.isdigit() else "all captures"
        self._head: list[str] = []
        self._body: list[str] = []
        self._omitted: list[str] = []
        self._next: list[tuple[str, str]] = []
        self._chained = False  # chain() was called: the report chose its steps
        self._findings: list[Finding] = []
        self._verdict: Optional[tuple[int, object, str]] = None  # headline's place, severity, text

    # -- headline -----------------------------------------------------------
    def headline(self, severity: object, text: str, scope: str = "") -> "Report":
        """The verdict under the title: ``severity`` None/"" means no findings
        (OK); False is a lookup or tool result with no verdict (neutral mark)."""
        if severity is False:
            mark = dim("•".ljust(BADGE_W))
        else:
            mark = badge(severity) if severity not in (None, "") else ok_badge()
            self._verdict = (len(self._head), severity, text)
        self._head.append(f"  {mark}  {text}".rstrip())
        if scope:
            self.scope(scope)
        return self

    def scope(self, text: str) -> "Report":
        """A dim context line under the headline (counts, roles, time span),
        wrapped at its `` · `` separators to the terminal width rather than
        cut: every part of it is a fact."""
        if not text:
            return self
        room = LINE_WIDTH - len(INDENT)
        if visible_len(text) <= room or verbose():
            self._head.append(INDENT + dim(text))
            return self
        line = ""
        parts: list[str] = []
        for part in text.split(" · "):
            # A part too long for a line of its own breaks between words.
            parts += textwrap.wrap(part, room, break_long_words=False, break_on_hyphens=False) if (
                visible_len(part) > room and "\x1b" not in part) else [part]
        for part in parts:
            candidate = f"{line} · {part}" if line else part
            if line and visible_len(candidate) > room:
                self._head.append(INDENT + dim(line))
                candidate = part
            line = candidate
        if line:
            self._head.append(INDENT + dim(line))
        return self

    def note(self, label_text: str, text: str) -> "Report":
        """A highlighted hint under the headline, e.g. ``NOTE  2 masters``."""
        room = LINE_WIDTH - len(INDENT)
        first, *more = textwrap.wrap(text, room, break_long_words=False, break_on_hyphens=False) if visible_len(text) > room and "\x1b" not in text else [text]
        self._head.append(f"  {caution(label_text.ljust(BADGE_W))}  {first}")
        self._head += [INDENT + line for line in more]
        return self

    def absent(self, what: str, errors: Iterable[object] = ()) -> str:
        """The whole report for a capture without this protocol: one line
        (plus any errors, which may explain the absence)."""
        where = ("in these captures" if self.rollup else "in this capture") if not _LIMIT else "in the packets chosen"
        first, *more = textwrap.wrap(f"no {what} {where}", LINE_WIDTH - len(INDENT)) or [""]
        self._head.append(f"  {dim('–'.ljust(BADGE_W))}  {dim(first)}")
        self._head += [INDENT + dim(line) for line in more]
        return self.errors(errors).render()

    def line(self, text: str) -> "Report":
        self._head.append(text)
        return self

    # -- body ---------------------------------------------------------------
    def section(self, name: str, lines: Iterable[str], *, detail: bool = False) -> "Report":
        day = getattr(lines, "day", "")
        lines = [ln for ln in lines if ln is not None]
        if not lines:
            return self
        if detail and not verbose():
            self._omitted.append(name.lower())
            return self
        self._body.append("")
        self._body.append(section_title(f"{name} · {day}" if day else name))
        self._body.extend(lines)
        return self

    def errors(self, items: Optional[Iterable[object]]) -> "Report":
        """What could not be read or counted, and so is missing here."""
        texts = [text for text in map(str, items or ()) if text.strip()]
        shown = texts if verbose() or len(texts) <= MOST_ERRORS else texts[:MOST_ERRORS - 1]
        lines = [line for text in shown for line in textwrap.wrap(
            _scrub(text), LINE_WIDTH, initial_indent=f"  {bad('!')} ", subsequent_indent="    ", break_long_words=False, break_on_hyphens=False)]
        return self.section("Errors", lines + ([more(len(texts) - len(shown), "error")] if len(texts) > len(shown) else []))

    def omitted(self, name: str) -> "Report":
        """Record a -v-only section that was built outside :meth:`section`."""
        if not verbose():
            self._omitted.append(name.lower())
        return self

    def findings(self, items: Iterable["Finding"], **kwargs: object) -> "Report":
        """The "Findings" section, remembered: a report that names no next
        steps of its own chains to the host its findings name most."""
        items = list(items)
        self._findings.extend(items)
        # A headline is never milder than the worst finding beneath it.
        if self._verdict is not None:
            place, severity, text = self._verdict
            rank = worst(items)
            if rank > (sev_rank(severity) if severity not in (None, "") else -1):
                severity = sev_code(rank) if rank else "info"
                self._verdict = (place, severity, text)
                self._head[place] = f"  {badge(severity)}  {text}".rstrip()
        return self.section("Findings", findings_block(items, **kwargs) + lens_line(items))  # type: ignore[arg-type]

    # -- chaining -----------------------------------------------------------
    def chain(self, *steps: object) -> "Report":
        """Where the detail this report leaves out lives. Each step is a
        ``(flags, why)`` pair (or bare flags), printed in the closing "Next"
        section as ``pcapper <capture> FLAGS  why`` (flags that begin with
        "pcapper" are a command for another file): a report answers its own
        question, and the analyst chains to the function that holds the rest
        rather than every report repeating it. Steps without flags and repeats
        are dropped, and any that a shell could take for more than it says; the
        default view keeps the first NEXT_STEPS, -v all."""
        self._chained = True
        for step in steps:
            flags, why = (step if isinstance(step, (tuple, list)) else (step, ""))[:2]
            flags = " ".join(str(flags or "").split())
            if flags and _COMMAND_RE.fullmatch(flags) and all(flags != have for have, _ in self._next):
                self._next.append((flags, str(why or "")))
        return self

    def _next_lines(self) -> list[str]:
        if not self._chained and self._findings:
            # The default next steps: the host behind the worst finding.
            host = focus_host(self._findings)
            if host:
                self.chain((f"--hostdetails -ip {host}", "the host behind the finding"),
                           (f"--timeline -ip {host}", "what it did before and after"))
        if not self._next:
            return []
        steps = self._next if verbose() else self._next[:NEXT_STEPS]
        prefix = "pcapper -summarize <captures>" if self.rollup else "pcapper <capture>"
        commands = [flags if flags.startswith("pcapper ") else f"{prefix} {flags}" for flags, _why in steps]
        # A command with a long file name gets its reason on the next line; it
        # does not push the reasons of the others off the screen.
        long = LINE_WIDTH - 40
        width = max((len(c) for c in commands if len(c) <= long), default=0)
        out = ["", section_title("Next")]
        room = max(16, LINE_WIDTH - 4 - width)
        for command, (_flags, why) in zip(commands, steps):
            if len(command) > long and why:
                out += [f"  {command}", f"      {dim(cut(why, LINE_WIDTH - 6))}"]
                continue
            out.append(f"  {command.ljust(width)}  {dim(cut(why, room))}" if why else f"  {command}")
        return out

    # -- output -------------------------------------------------------------
    def lines(self) -> list[str]:
        out = title(self.name, self.capture)
        out += self._head
        out += self._body
        out += self._next_lines()
        if self._omitted and not quiet():
            seen: list[str] = []
            for name in self._omitted:
                if name not in seen:
                    seen.append(name)
            # As many section names as fit the line, then "+N more".
            shown = seen if len(seen) <= 7 else seen[:6] + [f"+{len(seen) - 6} more"]
            if visible_len(join(shown)) > LINE_WIDTH - len("  -v adds  "):
                room = LINE_WIDTH - len("  -v adds  ") - len(" · +99 more")
                shown = []
                for name in seen:
                    if shown and visible_len(join(shown + [name])) > room:
                        break
                    shown.append(name)
                shown.append(f"+{len(seen) - len(shown)} more")
            out += ["", f"  {dim('-v adds')}  {dim(join(shown))}"]
        return out

    def render(self) -> str:
        return finalize(self.lines())


def finalize(lines: Iterable[str]) -> str:
    """Redaction, terminal-safety and external-address colouring, the same
    for every report."""
    from ..utils import is_public_ip, output_redaction_enabled, redact_sensitive_text, terminal_safe

    text = "\n".join(lines)
    if output_redaction_enabled():
        text = redact_sensitive_text(text)
    text = terminal_safe(text)
    if not use_color():
        return text

    def _ip(match: re.Match[str]) -> str:
        value = match.group(0)
        return external(value) if is_public_ip(value) else value

    # Colour public addresses only in unstyled text: inside a styled span the
    # address's own reset would end that span's colour or dimming early.
    out: list[str] = []
    styled = False
    pos = 0
    for m in _ANSI_RE.finditer(text):
        chunk = text[pos:m.start()]
        out.append(chunk if styled else _IPV6_RE.sub(_ip, _IPV4_RE.sub(_ip, chunk)))
        out.append(m.group(0))
        styled = m.group(0) not in ("\x1b[0m", "\x1b[m")
        pos = m.end()
    tail = text[pos:]
    out.append(tail if styled else _IPV6_RE.sub(_ip, _IPV4_RE.sub(_ip, tail)))
    return "".join(out)


_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# Two or more colons: an IPv6 address; is_public_ip() rejects the times, MACs
# and other colon-separated tokens this also matches.
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Fa-f:])")
