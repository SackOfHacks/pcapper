"""Rendered output for --decode: what one text says under the usual encodings, the
readable results first."""

from __future__ import annotations

from ..decode import DecodeResult, DecodeSummary
from . import _style as st
from ._common import _redact_in_text


def _table(results: list[DecodeResult], noun: str) -> list[str]:
    return st.table(["Encoding", "Text"], [[row.encoding, _redact_in_text(row.text)] for row in results], noun=noun, max_rows=None,
                    keep=("Encoding",))


def _headline(summary: DecodeSummary, readable: list[DecodeResult], files: list[DecodeResult]) -> str:
    if readable:
        return f"readable text behind {readable[0].encoding}" + (f", and {len(readable) - 1} more" if len(readable) > 1 else "")
    if files:
        return f"a file ({files[0].file_type}) behind {files[0].encoding}"
    return "reads as it is, nothing else comes out" if summary.reads else "nothing readable comes out"


def render_decode_summary(summary: DecodeSummary) -> str:
    rep = st.Report("Decode", "input")
    readable = [row for row in summary.results if row.readable]
    files = [row for row in summary.results if row.file_type and not row.readable]
    others = [row for row in summary.results if not row.file_type and not row.readable]
    rep.headline(False, _headline(summary, readable, files),
                 st.join([st.plural(len(summary.source), "character"), st.cut(_redact_in_text(summary.source), 90)]))
    rep.errors(summary.errors)
    rep.section("Readable", _table(readable, "text"))
    rep.section("Files", st.table(["Encoding", "Type", "Size", "Begins with"],
                                  [[row.encoding, row.file_type, st.size(row.size), row.text[:47]] for row in files],
                                  noun="file", max_rows=None, keep=("Encoding", "Type")))
    # Nearly every encoding makes something of any text: of use only when nothing reads.
    rep.section("Not readable", _table(others, "result"), detail=bool(readable or files))
    return rep.render()
