"""Strict grammar for the owned text-frame SVG and success receipt."""
import re
import xml.etree.ElementTree as ET

NS="{http://www.w3.org/2000/svg}"
TITLE="Portable Activity"
SVG_ATTR={"width":"360","height":"640","viewBox":"0 0 360 640","{http://www.w3.org/XML/1998/namespace}space":"preserve"}
RECTS=(
    {"width":"360","height":"640","rx":"28","fill":"#172431"},
    {"x":"10","y":"10","width":"340","height":"620","rx":"20","fill":"#fafbfe"},
    {"x":"156","y":"18","width":"48","height":"5","rx":"2.5","fill":"#596674"},
)
RECEIPT=re.compile(rb"portable-text steps=([1-9]\d*) launcher_unit=([1-9]\d*) dex_units=([1-9]\d*)\r?\n")


def need(cond, why):
    if not cond: raise AssertionError(why)


def expected_rows(s):
    expanded=s.replace("\r\n","\n").replace("\r","\n")
    rows=[]
    for line in expanded.split("\n"):
        rows.extend(line[i:i+36] for i in range(0,len(line),36)) if line else rows.append("")
    return rows


def rows_from(raw,expected):
    need(0<len(raw)<=16384 and raw.startswith(b"<svg ") and raw.endswith(b"</svg>\n"),
         "wanted a standalone capped SVG, not appended diagnostics")
    need(b"<!" not in raw and b"<?" not in raw and b"\xef\xbb\xbf" not in raw,
         "unexpected XML declaration, markup, or BOM")
    doc=ET.fromstring(raw.decode("utf-8",errors="strict"))
    need(doc.tag==NS+"svg" and doc.attrib==SVG_ATTR and (doc.text or "").strip()=="",
         "unexpected root or root text")
    need(len(doc)==4,"unexpected canvas nodes")
    for rect,attrs in zip(doc[:3],RECTS):
        need(rect.tag==NS+"rect" and rect.attrib==attrs and not len(rect) and
             (rect.text or "").strip()=="" and (rect.tail or "").strip()=="","unexpected rectangle")
    g=doc[3]
    need(g.tag==NS+"g" and g.attrib=={"font-family":"monospace","fill":"#172431"}
         and (g.text or "").strip()=="" and (g.tail or "").strip()=="","unexpected group wrapper")
    want=expected_rows(expected)
    need(len(g)==1+len(want) and 1<=len(want)<=19,"guest text row count mismatch")
    title=g[0]
    need(title.tag==NS+"text" and title.attrib=={"x":"26","y":"66","font-size":"15","font-weight":"bold"}
         and title.text==TITLE and not list(title) and (title.tail or "").strip()=="","invalid fixed title")
    got=[]
    for i,n in enumerate(g[1:]):
        need(n.tag==NS+"text" and n.attrib=={"x":"26","y":str(104+26*i),"font-size":"14"}
             and not list(n) and (n.tail or "").strip()=="","guest code may only select text nodes")
        got.append(n.text or "")
    need(got==want,f"guest label mismatch: {got!r} != {want!r}")
    if any(x in expected for x in "<>&\""):
        for source, escaped in (("<",b"&lt;"), (">",b"&gt;"), ("&",b"&amp;"), ('"',b"&quot;")):
            need(source not in expected or escaped in raw,"literal XML special was not escaped")
    return got


def receipt(stderr):
    m=RECEIPT.fullmatch(stderr)
    need(m is not None,f"unexpected success receipt: {stderr!r}")
    count,unit,units=map(int,m.groups())
    need(unit<=units and count<=4096,"bad reported bounds")
    return {"steps":count,"launcher_unit":unit,"dex_units":units}
