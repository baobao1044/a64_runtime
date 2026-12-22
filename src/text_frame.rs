//! A fixed, standalone SVG preview of first-party guest TextView data.
//! This is a host-side visualization, not an Android window or compositor.
//! Wrapping counts Unicode scalar values (not glyph widths). Coordinates,
//! markup and style are host constants; guest strings occur only in text nodes.

use std::fmt::{self, Write};

pub const MAX_TITLE_CHARS: usize = 32;
pub const MAX_TEXT_BYTES: usize = 4096;
pub const MAX_LINE_CHARS: usize = 36;
pub const MAX_LINES: usize = 19;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    TitleTooLong,
    TextTooLong,
    InvalidXmlCharacter,
    MultilineTitle,
    TooManyLines,
    InvalidActionToken,
    DuplicateActionToken,
    StaticLayoutLimit,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TitleTooLong => "title exceeds scalar limit",
            Self::TextTooLong => "guest text exceeds byte limit",
            Self::InvalidXmlCharacter => "input contains a character forbidden in XML 1.0",
            Self::MultilineTitle => "frame title must be a single line",
            Self::TooManyLines => "guest text exceeds the viewport line limit",
            Self::InvalidActionToken => "invalid layout action token",
            Self::DuplicateActionToken => "duplicate layout action token",
            Self::StaticLayoutLimit => "static layout exceeds its depth, node, text or viewport budget",
        })
    }
}

impl std::error::Error for FrameError {}

fn xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

fn escape(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' => out.push_str("&#x9;"),
            _ => out.push(c),
        }
    }
}

const SVG_HEADER: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="360" height="640" viewBox="0 0 360 640" xml:space="preserve">
<rect width="360" height="640" rx="28" fill="#172431"/>
<rect x="10" y="10" width="340" height="620" rx="20" fill="#fafbfe"/>
<rect x="156" y="18" width="48" height="5" rx="2.5" fill="#596674"/>
<g font-family="monospace" fill="#172431">
<text x="26" y="66" font-size="15" font-weight="bold">"##;

/// Produce a 360-by-640 SVG. Accepts up to 32 title scalars and 4096 guest
/// bytes, wrapping the body at 36 scalars with at most 19 display lines.
/// LF, CRLF and CR each start a display line; blank and terminal lines count.
/// Empty input is allowed. Input over any limit is rejected, never truncated.
pub fn render_text_frame(title: &str, text: &str) -> Result<String, FrameError> {
    if title.len() > MAX_TITLE_CHARS * 4 || title.chars().count() > MAX_TITLE_CHARS {
        return Err(FrameError::TitleTooLong);
    }
    if text.len() > MAX_TEXT_BYTES {
        return Err(FrameError::TextTooLong);
    }
    if !title.chars().chain(text.chars()).all(xml_char) {
        return Err(FrameError::InvalidXmlCharacter);
    }
    if title.contains(['\r', '\n']) {
        return Err(FrameError::MultilineTitle);
    }
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut rows = Vec::new();
    for line in text.split('\n') {
        let mut start = 0;
        for (n, (i, _)) in line.char_indices().enumerate() {
            if n != 0 && n % MAX_LINE_CHARS == 0 {
                if rows.len() == MAX_LINES {
                    return Err(FrameError::TooManyLines);
                }
                rows.push(&line[start..i]);
                start = i;
            }
        }
        if rows.len() == MAX_LINES {
            return Err(FrameError::TooManyLines);
        }
        rows.push(&line[start..]);
    }

    let mut out = String::from(SVG_HEADER);
    escape(title, &mut out);
    out.push_str("</text>\n");
    for (index, row) in rows.into_iter().enumerate() {
        write!(
            out,
            r#"<text x="26" y="{}" font-size="14">"#,
            104 + 26 * index
        )
        .expect("writing to a String cannot fail");
        escape(row, &mut out);
        out.push_str("</text>\n");
    }
    out.push_str("</g>\n</svg>\n");
    Ok(out)
}

#[derive(Clone, Copy)]
pub(crate) struct LayoutRow<'a> {
    pub text: &'a str,
    pub button: bool,
    pub token: Option<&'a str>,
}

/// Render ordered leaves as a bounded host preview, not as Android layout.
pub(crate) fn render_layout_frame(
    title: &str,
    rows: &[LayoutRow<'_>],
) -> Result<String, FrameError> {
    if title.len() > MAX_TITLE_CHARS * 4 || title.chars().count() > MAX_TITLE_CHARS {
        return Err(FrameError::TitleTooLong);
    }
    if !title.chars().all(xml_char) {
        return Err(FrameError::InvalidXmlCharacter);
    }
    if title.contains(['\r', '\n']) {
        return Err(FrameError::MultilineTitle);
    }
    if rows.len() > MAX_LINES {
        return Err(FrameError::TooManyLines);
    }
    let mut total = 0;
    let mut tokens = Vec::new();
    for row in rows {
        if row.text.len() > MAX_TEXT_BYTES - total {
            return Err(FrameError::TextTooLong);
        }
        total += row.text.len();
        if !row.text.chars().all(xml_char) {
            return Err(FrameError::InvalidXmlCharacter);
        }
        if let Some(token) = row.token {
            if !row.button
                || token.len() != 72
                || !token.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(FrameError::InvalidActionToken);
            }
            if tokens.contains(&token) {
                return Err(FrameError::DuplicateActionToken);
            }
            tokens.push(token);
        }
    }

    let mut out = String::from(SVG_HEADER);
    escape(title, &mut out);
    out.push_str("</text>\n");
    let mut line_index = 0;
    for row in rows {
        out.push_str(if row.button {
            r#"<g data-kind="button""#
        } else {
            r#"<g data-kind="label""#
        });
        if let Some(token) = row.token {
            write!(out, r#" data-action="{token}""#).unwrap();
        }
        out.push_str(">\n");
        let normalized = row.text.replace("\r\n", "\n").replace('\r', "\n");
        for line in normalized.split('\n') {
            let mut start = 0;
            for (index, (offset, _)) in line.char_indices().enumerate() {
                if index != 0 && index % MAX_LINE_CHARS == 0 {
                    render_layout_line(&mut out, &mut line_index, &line[start..offset], row.button)?;
                    start = offset;
                }
            }
            render_layout_line(&mut out, &mut line_index, &line[start..], row.button)?;
        }
        out.push_str("</g>\n");
    }
    out.push_str("</g>\n</svg>\n");
    Ok(out)
}

fn render_layout_line(
    out: &mut String,
    index: &mut usize,
    text: &str,
    button: bool,
) -> Result<(), FrameError> {
    if *index == MAX_LINES {
        return Err(FrameError::TooManyLines);
    }
    let y = 104 + 26 * *index;
    if button {
        writeln!(out, r##"<rect x="20" y="{}" width="320" height="24" rx="5" fill="#e1e8f0"/>"##, y - 17).unwrap();
    }
    write!(out, r#"<text x="26" y="{y}" font-size="14">"#).unwrap();
    escape(text, out);
    out.push_str("</text>\n");
    *index += 1;
    Ok(())
}

/// Display-only hierarchy for a standalone host SVG. It deliberately has no
/// action handles and cannot be emitted as an interactive worker frame.
pub enum StaticLayout<'a> {
    Column(Vec<StaticLayout<'a>>),
    Row(Vec<StaticLayout<'a>>),
    Caption(&'a str),
}

const STATIC_GAP: u32 = 10;
const STATIC_WIDTH: u32 = 320;
const STATIC_HEIGHT: u32 = 592;
const STATIC_MAX_NODES: usize = 17;

struct StaticPlan<'a> {
    width: u32,
    height: u32,
    caption: Option<&'a str>,
    horizontal: bool,
    children: Vec<StaticPlan<'a>>,
}

fn plan_static<'a>(
    node: &StaticLayout<'a>, depth: usize, left: &mut usize, text_left: &mut usize,
) -> Result<StaticPlan<'a>, FrameError> {
    *left = left.checked_sub(1).ok_or(FrameError::StaticLayoutLimit)?;
    if depth > 2 {
        return Err(FrameError::StaticLayoutLimit);
    }
    let (horizontal, nodes) = match node {
        StaticLayout::Column(nodes) => (false, nodes),
        StaticLayout::Row(nodes) => (true, nodes),
        StaticLayout::Caption(text) => {
            *text_left = text_left.checked_sub(text.len()).ok_or(FrameError::TextTooLong)?;
            if !text.chars().all(xml_char) {
                return Err(FrameError::InvalidXmlCharacter);
            }
            let units = text.encode_utf16().count();
            if units == 0 || units > MAX_LINE_CHARS || text.contains(['\t', '\r', '\n']) {
                return Err(FrameError::StaticLayoutLimit);
            }
            return Ok(StaticPlan {
                width: (units as u32) * 9 + 12,
                height: 26,
                caption: Some(text),
                horizontal: false,
                children: Vec::new(),
            });
        }
    };
    if nodes.is_empty() || nodes.len() > *left {
        return Err(FrameError::StaticLayoutLimit);
    }
    let (mut width, mut height) = (0, 0);
    let mut children = Vec::with_capacity(nodes.len());
    for node in nodes {
        let child = plan_static(node, depth + 1, left, text_left)?;
        let gap = if children.is_empty() { 0 } else { STATIC_GAP };
        if horizontal {
            width += gap + child.width;
            height = height.max(child.height);
        } else {
            width = width.max(child.width);
            height += gap + child.height;
        }
        if width > STATIC_WIDTH || height > STATIC_HEIGHT {
            return Err(FrameError::StaticLayoutLimit);
        }
        children.push(child);
    }
    Ok(StaticPlan { width, height, caption: None, horizontal, children })
}

const STATIC_ORIGIN: (u32, u32) = (20, 24);

fn placed_children<'a, 'caption>(
    node: &'a StaticPlan<'caption>, x: u32, y: u32,
) -> impl Iterator<Item = (&'a StaticPlan<'caption>, u32, u32)> {
    node.children.iter().scan((x, y), move |(x, y), child| {
        let placed = (child, *x, *y);
        if node.horizontal {
            *x += child.width + STATIC_GAP;
        } else {
            *y += child.height + STATIC_GAP;
        }
        Some(placed)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

fn collect_static_rects(node: &StaticPlan<'_>, x: u32, y: u32, out: &mut Vec<StaticRect>) {
    if node.caption.is_some() {
        out.push(StaticRect { x, y, width: node.width, height: node.height });
        return;
    }
    for (child, left, top) in placed_children(node, x, y) {
        collect_static_rects(child, left, top, out);
    }
}

/// Host layout in leaf preorder, directly from the typed tree, never an SVG
/// round trip. Coordinates use the same estimated bounds as the inert preview.
pub(crate) fn static_layout_rects(root: &StaticLayout<'_>) -> Result<Vec<StaticRect>, FrameError> {
    let plan = bounded_static_plan(root)?;
    let mut rects = Vec::new();
    collect_static_rects(&plan, STATIC_ORIGIN.0, STATIC_ORIGIN.1, &mut rects);
    Ok(rects)
}

fn emit_static(node: &StaticPlan<'_>, x: u32, y: u32, out: &mut String) {
    if let Some(text) = node.caption {
        write!(out, r#"<text x="{x}" y="{}">"#, y + 18).unwrap();
        escape(text, out);
        out.push_str("</text>\n");
        return;
    }
    let flow = if node.horizontal { "horizontal" } else { "vertical" };
    writeln!(out, r#"<g data-flow="{flow}">"#).unwrap();
    for (child, left, top) in placed_children(node, x, y) {
        emit_static(child, left, top, out);
    }
    out.push_str("</g>\n");
}

fn bounded_static_plan<'a>(root: &StaticLayout<'a>) -> Result<StaticPlan<'a>, FrameError> {
    let mut nodes = STATIC_MAX_NODES;
    let mut text = MAX_TEXT_BYTES;
    let plan = plan_static(root, 0, &mut nodes, &mut text)?;
    if plan.width > STATIC_WIDTH || plan.height > STATIC_HEIGHT {
        return Err(FrameError::StaticLayoutLimit);
    }
    Ok(plan)
}

/// Render inert text in bounded, estimated host geometry. No Android style,
/// actual font measurement, action attributes or protocol frame is produced.
pub fn render_static_layout(root: &StaticLayout<'_>) -> Result<String, FrameError> {
    let plan = bounded_static_plan(root)?;
    let mut out = String::from(concat!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="360" height="640" viewBox="0 0 360 640">"#,
        "\n", r#"<g font-family="monospace" font-size="14" fill="black">"#, "\n"
    ));
    emit_static(&plan, STATIC_ORIGIN.0, STATIC_ORIGIN.1, &mut out);
    out.push_str("</g>\n</svg>\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_nested_layout_preview_is_bounded_noninteractive_and_escaped() {
        let preview = StaticLayout::Column(vec![
            StaticLayout::Caption("Heading & <caption>"),
            StaticLayout::Row(vec![StaticLayout::Caption("A"), StaticLayout::Caption("B")]),
        ]);
        let svg = render_static_layout(&preview).unwrap();
        let rect = static_layout_rects(&preview).unwrap();
        assert_eq!((rect[1].x, rect[1].y, rect[2].x, rect[2].y), (20, 60, 51, 60));
        assert_eq!(rect[1].width, 21);
        assert!(svg.contains("Heading &amp; &lt;caption&gt;"));
        assert!(svg.contains(r#"<text x="20" y="78">A</text>"#));
        assert!(svg.contains(r#"<text x="51" y="78">B</text>"#));
        assert!(!svg.contains("data-action"));
        assert!(!svg.contains("data-kind"));
        let wide = "w".repeat(30);
        for rejected in [
            StaticLayout::Row(vec![StaticLayout::Caption(&wide), StaticLayout::Caption(&wide)]),
            StaticLayout::Column(Vec::new()),
            StaticLayout::Column((0..18).map(|_| StaticLayout::Caption("x")).collect()),
            StaticLayout::Column(vec![StaticLayout::Row(vec![StaticLayout::Column(vec![
                StaticLayout::Caption("too deep"),
            ])])]),
        ] {
            assert_eq!(render_static_layout(&rejected), Err(FrameError::StaticLayoutLimit));
        }
    }

    #[test]
    fn portable_linear_scene_order_escape_and_optional_action() {
        let token = "ab".repeat(36);
        let rows = [
            LayoutRow { text: "<first>&", button: false, token: None },
            LayoutRow { text: "second", button: true, token: Some(&token) },
            LayoutRow { text: "", button: true, token: None },
        ];
        let svg = render_layout_frame("<title>", &rows).unwrap();
        assert!(svg.contains("&lt;title&gt;"));
        assert!(svg.contains("<g data-kind=\"label\">\n<text x=\"26\" y=\"104\" font-size=\"14\">&lt;first&gt;&amp;</text>"));
        assert!(svg.contains(&format!(r#"<g data-kind="button" data-action="{token}">"#)));
        assert!(svg.contains(r#"<g data-kind="button">"#));
        assert!(svg.find("&lt;first&gt;").unwrap() < svg.find(">second</text>").unwrap());
        assert_eq!(svg.matches("data-action=").count(), 1);
        assert_eq!(svg, render_layout_frame("<title>", &rows).unwrap());
    }

    #[test]
    fn portable_linear_scene_rejects_invalid_tokens_and_bounds() {
        let token = "a".repeat(72);
        let bad = "A".repeat(72);
        for (button, value) in [(true, bad.as_str()), (false, token.as_str()), (true, "abc")] {
            let rows = [LayoutRow { text: "", button, token: Some(value) }];
            assert_eq!(render_layout_frame("", &rows), Err(FrameError::InvalidActionToken));
        }
        let rows = [LayoutRow { text: "", button: true, token: Some(&token) }; 2];
        assert_eq!(render_layout_frame("", &rows), Err(FrameError::DuplicateActionToken));
        let long = "a".repeat(MAX_TEXT_BYTES / 2 + 1);
        let rows = [LayoutRow { text: &long, button: false, token: None }; 2];
        assert_eq!(render_layout_frame("", &rows), Err(FrameError::TextTooLong));
        let rows = [LayoutRow { text: "", button: false, token: None }; MAX_LINES + 1];
        assert_eq!(render_layout_frame("", &rows), Err(FrameError::TooManyLines));
        let broken = "a\r\n".repeat(MAX_LINES);
        let rows = [LayoutRow { text: &broken, button: false, token: None }];
        assert_eq!(render_layout_frame("", &rows), Err(FrameError::TooManyLines));
    }

    #[test]
    fn exact_content_and_repeatability() {
        let frame = render_text_frame("Demo", "n = 42\n xin chào ").unwrap();
        let exact = "<text x=\"26\" y=\"66\" font-size=\"15\" font-weight=\"bold\">Demo</text>\n<text x=\"26\" y=\"104\" font-size=\"14\">n = 42</text>\n<text x=\"26\" y=\"130\" font-size=\"14\"> xin chào </text>\n</g>\n</svg>\n";
        assert!(frame.ends_with(exact));
        assert_eq!(
            frame,
            render_text_frame("Demo", "n = 42\n xin chào ").unwrap()
        );
    }

    #[test]
    fn guest_markup_is_only_escaped_text() {
        let svg = render_text_frame("A &amp; B", "<script>'\"&</script>\t]]>").unwrap();
        assert!(svg.contains(">A &amp;amp; B</text>"));
        assert!(svg.contains(">&lt;script&gt;&apos;&quot;&amp;&lt;/script&gt;&#x9;]]&gt;</text>"));
        assert!(!svg.contains("<script"));
    }

    #[test]
    fn xml_and_title_input_checks() {
        for invalid in ['\0', '\u{b}', '\u{1f}', '\u{fffe}', '\u{ffff}'] {
            let s = invalid.to_string();
            assert_eq!(
                render_text_frame(&s, ""),
                Err(FrameError::InvalidXmlCharacter)
            );
            assert_eq!(
                render_text_frame("", &s),
                Err(FrameError::InvalidXmlCharacter)
            );
        }
        assert!(render_text_frame("🦀", "\u{e000}\u{fffd}\u{10ffff}").is_ok());
        assert_eq!(
            render_text_frame("b\rc", ""),
            Err(FrameError::MultilineTitle)
        );
        assert_eq!(
            render_text_frame("b\nc", ""),
            Err(FrameError::MultilineTitle)
        );
    }

    #[test]
    fn line_endings_and_boundaries() {
        let a = render_text_frame("", "a\nb\n\n").unwrap();
        assert_eq!(a, render_text_frame("", "a\rb\r\n\r").unwrap());
        assert_eq!(a.matches("<text ").count(), 5); // title + four display lines
        assert!(render_text_frame(&"🦀".repeat(MAX_TITLE_CHARS), "").is_ok());
        assert_eq!(
            render_text_frame(&"🦀".repeat(MAX_TITLE_CHARS + 1), ""),
            Err(FrameError::TitleTooLong)
        );
        assert_eq!(
            render_text_frame("", &"a".repeat(MAX_TEXT_BYTES + 1)),
            Err(FrameError::TextTooLong)
        );
        let full = "🦀".repeat(MAX_LINE_CHARS * MAX_LINES);
        let svg = render_text_frame("", &full).unwrap();
        assert_eq!(svg.matches("<text ").count(), 1 + MAX_LINES);
        assert_eq!(svg.matches(&"🦀".repeat(MAX_LINE_CHARS)).count(), MAX_LINES);
        assert_eq!(
            render_text_frame("", &(full + "a")),
            Err(FrameError::TooManyLines)
        );
        assert_eq!(
            render_text_frame("", &"\n".repeat(MAX_LINES)),
            Err(FrameError::TooManyLines)
        );
    }
}
