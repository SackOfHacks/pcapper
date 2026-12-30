"""Rendered output for --self-check."""

from __future__ import annotations

import platform
from typing import Sequence

from ..self_check import Part
from . import _style as st


def render_self_check(parts: Sequence[Part], version: str, configuration: str, plugins: Sequence[str], plugin_faults: Sequence[str]) -> str:
    rep = st.Report("Self-check", f"pcapper {version}")
    missing = [part for part in parts if part.fault]
    if any(part.needed for part in missing):
        severity, text = "high", "pcapper can't work here"
    elif missing:
        severity, text = "low", f"{st.plural(len(missing), 'part')} missing: {', '.join(part.serves for part in missing)} won't work"
    else:
        severity, text = "", "all parts are there"
    rep.headline(severity, text, st.join([f"{platform.system()} {platform.release()}", f"Python {platform.python_version()}",
                                          f"configuration {configuration}" if configuration else "no configuration file"]))
    rep.errors(f"Plugin left out: {fault}" for fault in plugin_faults)
    rep.section("Parts", st.table(
        ["Part", "State", "Version", "For"],
        [[part.name, st.caution(part.fault) if part.fault else "OK", part.version or "-", part.serves] for part in parts], max_rows=None))
    rep.section("Plugins", [f"  {line}" for line in plugins])
    return rep.render()
