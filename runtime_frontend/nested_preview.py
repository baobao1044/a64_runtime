"""Inert, separately selected static-v1 host preview. No worker input or SVG execution."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from hashlib import sha256
from io import StringIO
from pathlib import Path
import re
import xml.etree.ElementTree as ET

VERSION = "static-v1"
DAYMARK_SVG_SHA256 = "0205666731da8d44b4185958c723cb995190bd47f5210769c832e358914e0f63"
MAX_BYTES = 16 * 1024
MAX_NODES = 17
MAX_DEPTH = 2
NS = "http://www.w3.org/2000/svg"
TAG = "{" + NS + "}"
CANVAS = {"width": "360", "height": "640", "viewBox": "0 0 360 640"}
FONT = {"font-family": "monospace", "font-size": "14", "fill": "black"}


class PreviewError(ValueError):
    """Input is not an inert snapshot of the exact bounded static format."""


@dataclass(frozen=True)
class Caption:
    text: str
    x: int
    y: int

    @property
    def origin(self) -> tuple[int, int]:
        return self.x, self.y


@dataclass(frozen=True)
class Group:
    flow: str
    children: tuple[Caption | Group, ...]

    @property
    def origin(self) -> tuple[int, int]:
        return self.children[0].origin


def require(condition, detail):
    if not condition:
        raise PreviewError(detail)


def blank(s):
    return s is None or not s.strip(" \t\r\n")


def shape(node, tag, attrs):
    require(node.tag == TAG + tag and node.attrib == attrs and blank(node.tail),
            "unexpected static preview element or attributes")


def coord(value, low, high):
    require(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,2}", value) is not None,
            "invalid static preview coordinate")
    n = int(value)
    require(low <= n <= high, "static preview coordinate is outside its viewport")
    return n


def parse_static(data: bytes, *, version: str) -> Group:
    """Decode one explicit standalone host-preview format into inert typed data."""
    require(version == VERSION, "unsupported explicit nested preview version")
    require(type(data) is bytes and 0 < len(data) <= MAX_BYTES and data.startswith(b"<svg ")
            and all(marker not in data for marker in (b"<!", b"<?", b"\0")),
            "unsupported static preview bytes")
    try:
        events = ET.iterparse(StringIO(data.decode("utf-8")), events=("start-ns",))
        namespaces = [item for _, item in events]
        root = events.root
    except (UnicodeDecodeError, ET.ParseError, ValueError):
        raise PreviewError("invalid static preview XML") from None
    require(namespaces == [("", NS)], "unexpected static preview namespace")
    shape(root, "svg", CANVAS)
    require(blank(root.text) and len(root) == 1, "unexpected static preview canvas")
    wrapper = root[0]
    shape(wrapper, "g", FONT)
    require(blank(wrapper.text) and len(wrapper) == 1, "unexpected static preview font wrapper")

    remaining = MAX_NODES

    def parse(node, depth):
        nonlocal remaining
        require(depth <= MAX_DEPTH and remaining > 0, "static preview is too deep or large")
        remaining -= 1
        if node.tag == TAG + "text":
            require(len(node) == 0 and set(node.attrib) == {"x", "y"} and blank(node.tail),
                    "unexpected static caption markup or attributes")
            text = node.text or ""
            require(bool(text) and not any(c in text for c in "\t\r\n")
                    and len(text.encode("utf-16-le")) // 2 <= 36,
                    "caption is outside the static text profile")
            return Caption(text, coord(node.get("x"), 20, 340), coord(node.get("y"), 42, 616))
        flow = node.get("data-flow")
        require(flow in ("vertical", "horizontal") and blank(node.text) and len(node) > 0,
                "unknown or empty static layout group")
        shape(node, "g", {"data-flow": flow})
        children = tuple(parse(child, depth + 1) for child in node)
        points = [child.origin for child in children]
        fixed, ordered = (0, 1) if flow == "vertical" else (1, 0)
        require(all(p[fixed] == points[0][fixed] for p in points)
                and all(first[ordered] < second[ordered] for first, second in zip(points, points[1:])),
                "child coordinates do not match their declared static orientation")
        return Group(flow, children)

    result = parse(wrapper[0], 0)
    require(isinstance(result, Group) and result.flow == "vertical" and result.origin == (20, 42),
            "unsupported root of this static nested adapter")
    return result


def owned_daymark_svg(path: Path) -> bytes:
    """Load only the exact, original separately published inert Daymark evidence."""
    with Path(path).open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    require(0 < len(data) <= MAX_BYTES and sha256(data).hexdigest() == DAYMARK_SVG_SHA256,
            "Daymark static preview does not match its public evidence pin")
    return data


class StaticPreview:
    """A label-only projection. It never creates buttons, binds routes or starts a child."""

    def __init__(self, parent):
        from tkinter import ttk

        self.frame = ttk.Frame(parent, takefocus=False)
        self.snapshot = None

    def show_static(self, data: bytes, *, version: str):
        from tkinter import TclError, ttk

        # Fully validate before creating widgets. Stage the whole replacement
        # off-grid; failed materialization cannot replace the previous snapshot.
        model = parse_static(data, version=version)

        def group_in(frame, group):
            for i, item in enumerate(group.children):
                if isinstance(item, Caption):
                    widget = ttk.Label(frame, text=item.text, takefocus=False)
                else:
                    widget = ttk.Frame(frame, takefocus=False)
                    group_in(widget, item)
                r, c = (i, 0) if group.flow == "vertical" else (0, i)
                widget.grid(row=r, column=c, sticky="nw", padx=(0, 10), pady=(0, 6))

        staged = ttk.Frame(self.frame, takefocus=False)
        try:
            group_in(staged, model)
            staged.grid(row=0, column=0, sticky="nw")
        except (TclError, ValueError):
            staged.destroy()
            raise
        before = self.snapshot
        self.snapshot = staged
        if before is not None:
            before.destroy()
        return staged


def main():
    parser = argparse.ArgumentParser(description="Display the original inert Daymark preview; no Android or input worker.")
    parser.add_argument("--daymark-svg", type=Path, required=True)
    a = parser.parse_args()
    try:
        data = owned_daymark_svg(a.daymark_svg)
        parse_static(data, version=VERSION)
    except (OSError, PreviewError) as error:
        parser.error(str(error))
    import tkinter as tk

    root = tk.Tk()
    root.title("Daymark • static host preview")
    view = StaticPreview(root)
    view.frame.pack(anchor="nw", padx=20, pady=20)
    view.show_static(data, version=VERSION)
    root.mainloop()


if __name__ == "__main__":
    main()
