"""Pure parser tests: no display, authorization or input tokens required."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from runtime_frontend.nested_preview import (
    Caption, DAYMARK_SVG_SHA256, Group, MAX_BYTES, PreviewError, VERSION, owned_daymark_svg, parse_static,
)


def svg(inner):
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="360" height="640" viewBox="0 0 360 640">'
            '<g font-family="monospace" font-size="14" fill="black">' + inner + '</g></svg>').encode("utf-8")


def cap(x, y, value):
    return f'<text x="{x}" y="{y}">{value}</text>'


def group(flow, *nodes):
    return f'<g data-flow="{flow}">{"".join(nodes)}</g>'


BODY = group(
    "vertical", cap(20, 42, "Title &amp; &lt;caption&gt;"),
    group("horizontal", cap(20, 78, "A"), cap(51, 78, "B")),
    cap(20, 114, "after"),
)


class StaticNestedFormatTest(unittest.TestCase):
    def test_nested_flow_and_caption_decode(self):
        model = parse_static(svg(BODY), version=VERSION)
        self.assertEqual(model, Group("vertical", (
            Caption("Title & <caption>", 20, 42),
            Group("horizontal", (Caption("A", 20, 78), Caption("B", 51, 78))),
            Caption("after", 20, 114),
        )))

    def test_capabilities_and_unknown_content_refused(self):
        self.assertRaises(PreviewError, parse_static, svg(BODY), version="legacy")
        for change in (
            lambda d: d.replace(b'data-flow="horizontal"', b'data-flow="horizontal" data-action="unrouteable"'),
            lambda d: d.replace(b'<text x="20"', b'<text tabindex="0" x="20"'),
            lambda d: d.replace(b'data-flow="horizontal"', b'data-flow="horizontal" xmlns:q="urn:test"'),
            lambda d: d.replace(b'<text x="20"', b'<image x="20"', 1),
            lambda d: d.replace(b'<g data-flow="horizontal">', b'<g data-flow="horizontal"><!-- extra -->'),
            lambda d: d.replace(b'</svg>', b'<?static version?></svg>'),
            lambda d: d.replace(b'<g data-flow="horizontal">', b'<g data-flow="horizontal">\0'),
            lambda d: d.replace(b'width="360"', b'width="500"'),
        ):
            with self.subTest(change=change):
                self.assertRaises(PreviewError, parse_static, change(svg(BODY)), version=VERSION)

    def test_reject_wrong_coordinates_and_budget(self):
        for inner in (
            BODY.replace('x="51" y="78"', 'x="51" y="79"'),
            BODY.replace('x="51" y="78"', 'x="20" y="78"'),
            BODY.replace('x="51" y="78"', 'x="051" y="78"'),
            BODY.replace('x="51" y="78"', 'x="390" y="78"'),
            group("vertical", group("horizontal", group("vertical", cap(20, 42, "depth")))),
            group("vertical", *(cap(20, 42+i, "n") for i in range(18))),
            group("vertical", cap(20, 42, "N" * 37)),
            group("vertical", cap(20, 42, "🚲" * 19)),
        ):
            with self.subTest(inner=inner):
                self.assertRaises(PreviewError, parse_static, svg(inner), version=VERSION)
        self.assertRaises(PreviewError, parse_static, svg(BODY) + b" " * MAX_BYTES, version=VERSION)

    def test_owned_entry_requires_exact_published_svg(self):
        self.assertRegex(DAYMARK_SVG_SHA256, "^[a-f0-9]{64}$")
        with TemporaryDirectory() as dirname:
            path = Path(dirname) / "preview.svg"
            path.write_bytes(svg(BODY))
            self.assertRaises(PreviewError, owned_daymark_svg, path)


if __name__ == "__main__":
    unittest.main()
