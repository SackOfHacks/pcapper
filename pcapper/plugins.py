"""Analyses that other packages add: an entry point in the group
"pcapper.plugins" is a function that returns a PluginSpec, or several."""

from __future__ import annotations

from dataclasses import dataclass, replace
from importlib import metadata
from typing import Callable, Iterable

PluginAnalyze = Callable[..., object]
PluginRender = Callable[[object], str]
PluginMerge = Callable[[Iterable[object]], object]


@dataclass(frozen=True)
class PluginSpec:
    name: str
    flag: str
    help: str
    group: str = "it"
    analyze: PluginAnalyze | None = None
    render: PluginRender | None = None
    merge: PluginMerge | None = None
    title: str | None = None
    export_key: str | None = None

    def dest(self) -> str:
        return self.flag.lstrip("-").replace("-", "_")


@dataclass(frozen=True)
class PluginLoadResult:
    plugins: list[PluginSpec]
    errors: list[str]


def _fault(spec: object) -> str:
    """What keeps an entry point's answer from being a plugin."""
    if not isinstance(spec, PluginSpec):
        return f"gave {type(spec).__name__} instead of a PluginSpec"
    if not spec.name or not str(spec.flag or "").startswith("--"):
        return f"needs a name and a flag that begins with --, has {spec.name!r} and {spec.flag!r}"
    return "" if spec.analyze is not None else f"{spec.flag} has no analyze function"


def load_plugins() -> PluginLoadResult:
    plugins: list[PluginSpec] = []
    errors: list[str] = []
    try:
        entry_points = metadata.entry_points()
        if hasattr(entry_points, "select"):
            entries = entry_points.select(group="pcapper.plugins")
        else:  # Python 3.9
            entries = entry_points.get("pcapper.plugins", [])
    except Exception as exc:  # noqa: BLE001
        return PluginLoadResult([], [f"entry points: {type(exc).__name__}: {exc}"])
    for entry in entries:
        try:
            made = entry.load()()
        except Exception as exc:  # noqa: BLE001 - other people's code
            errors.append(f"{entry.name}: {type(exc).__name__}: {exc}")
            continue
        for spec in made if isinstance(made, (list, tuple)) else [made]:
            if fault := _fault(spec):
                errors.append(f"{entry.name}: {fault}")
            else:
                plant = str(spec.group or "").strip().lower() in {"ot", "ics", "industrial"}
                plugins.append(replace(spec, group="ot" if plant else "it"))
    return PluginLoadResult(plugins, errors)


def plugin_map(plugins: Iterable[PluginSpec]) -> dict[str, PluginSpec]:
    return {spec.name: spec for spec in plugins}
