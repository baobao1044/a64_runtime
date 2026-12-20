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
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TitleTooLong => "title exceeds scalar limit",
            Self::TextTooLong => "guest text exceeds byte limit",
            Self::InvalidXmlCharacter => "input contains a character forbidden in XML 1.0",
            Self::MultilineTitle => "frame title must be a single line",
            Self::TooManyLines => "guest text exceeds the viewport line limit",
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

    let mut out = String::from(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="360" height="640" viewBox="0 0 360 640" xml:space="preserve">
<rect width="360" height="640" rx="28" fill="#172431"/>
<rect x="10" y="10" width="340" height="620" rx="20" fill="#fafbfe"/>
<rect x="156" y="18" width="48" height="5" rx="2.5" fill="#596674"/>
<g font-family="monospace" fill="#172431">
<text x="26" y="66" font-size="15" font-weight="bold">"##,
    );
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

#[cfg(test)]
mod tests {
    use super::*;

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
