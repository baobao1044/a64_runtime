//! Small invariant decimal subset of Java Formatter for authenticated resources.
pub(crate) const MAX_RESOURCE_FORMAT_UTF16: usize = 1024;
pub(crate) const MAX_RESOURCE_FORMAT_ARGS: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ResourceIntFormatError {
    InputLimit,
    ArgumentLimit,
    OutputLimit,
    InvalidFormat,
    InvalidIndex,
    MissingArgument,
}

/// Supports only `%%`, `%d`, and canonical one-based `%N$d`. Indexed
/// conversions do not advance the independent ordinary argument cursor.
/// Extra arguments are ignored, as with Java Formatter, within the argument cap.
/// Numbers use ASCII minus and decimal digits independently of locale.
pub(crate) fn format_resource_i32(
    format: &str,
    args: &[i32],
) -> Result<String, ResourceIntFormatError> {
    use ResourceIntFormatError::*;
    const MAX_BYTES: usize = 3 * MAX_RESOURCE_FORMAT_UTF16;
    if format.len() > MAX_BYTES || format.encode_utf16().count() > MAX_RESOURCE_FORMAT_UTF16 {
        return Err(InputLimit);
    }
    if args.len() > MAX_RESOURCE_FORMAT_ARGS {
        return Err(ArgumentLimit);
    }

    let mut output = String::with_capacity(MAX_BYTES);
    let mut units = 0;
    let mut append = |chunk: &str| {
        let len = chunk.encode_utf16().count();
        if len > MAX_RESOURCE_FORMAT_UTF16 - units {
            return Err(OutputLimit);
        }
        units += len;
        // UTF-8 uses at most three bytes per UTF-16 code unit.
        output.push_str(chunk);
        Ok(())
    };
    let mut rest = format;
    let mut next = 0;
    while let Some(percent) = rest.find('%') {
        append(&rest[..percent])?;
        rest = &rest[percent + 1..];
        match rest.as_bytes().first() {
            Some(b'%') => {
                append("%")?;
                rest = &rest[1..];
            }
            Some(b'd') => {
                let value = *args.get(next).ok_or(MissingArgument)?;
                next += 1;
                append_decimal(value, &mut append)?;
                rest = &rest[1..];
            }
            Some(b'0') => return Err(InvalidIndex),
            Some(b'1'..=b'9') => {
                let mut index = 0usize;
                let mut digits = 0;
                for byte in rest.bytes().take_while(u8::is_ascii_digit) {
                    index = index
                        .checked_mul(10)
                        .and_then(|n| n.checked_add(usize::from(byte - b'0')))
                        .ok_or(InvalidIndex)?;
                    if index > MAX_RESOURCE_FORMAT_ARGS {
                        return Err(InvalidIndex);
                    }
                    digits += 1;
                }
                rest = rest[digits..].strip_prefix("$d").ok_or(InvalidFormat)?;
                let value = *args.get(index - 1).ok_or(MissingArgument)?;
                append_decimal(value, &mut append)?;
            }
            _ => return Err(InvalidFormat),
        }
    }
    append(rest)?;
    Ok(output)
}

fn append_decimal(
    value: i32,
    append: &mut impl FnMut(&str) -> Result<(), ResourceIntFormatError>,
) -> Result<(), ResourceIntFormatError> {
    let mut buf = [0; 11];
    let mut pos = buf.len();
    let mut magnitude = value.unsigned_abs();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (magnitude % 10) as u8;
        magnitude /= 10;
        if magnitude == 0 {
            break;
        }
    }
    if value < 0 {
        pos -= 1;
        buf[pos] = b'-';
    }
    append(std::str::from_utf8(&buf[pos..]).expect("decimal digits are ASCII"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_signed_extremes_percent_and_mixed_indices() {
        assert_eq!(
            format_resource_i32("残り %2$d / %d / %d / %1$d: %%%3$d",
                &[i32::MIN, i32::MAX, 0]).unwrap(),
            "残り 2147483647 / -2147483648 / 2147483647 / -2147483648: %0",
        );
        assert_eq!(format_resource_i32("%d", &[-42]).unwrap(), "-42");
        assert_eq!(format_resource_i32("plain %%d", &[]).unwrap(), "plain %d");
    }

    #[test]
    fn rejects_missing_invalid_and_other_formatter_features() {
        use ResourceIntFormatError::*;
        for format in ["%", "%n", "%s", "%x", "%+d", "%1$D", "%1$", "%<d", "% d"] {
            assert_eq!(format_resource_i32(format, &[1]), Err(InvalidFormat), "{format}");
        }
        for format in ["%0$d", "%01$d", "%17$d", "%99999999999999999999999$d"] {
            assert_eq!(format_resource_i32(format, &[1]), Err(InvalidIndex), "{format}");
        }
        assert_eq!(format_resource_i32("%2$d", &[1]), Err(MissingArgument));
        assert_eq!(format_resource_i32("%d %d", &[1]), Err(MissingArgument));
        assert_eq!(format_resource_i32("%16$d", &[7; 16]).unwrap(), "7");
    }

    #[test]
    fn counts_utf16_and_rejects_expansion_past_budget() {
        use ResourceIntFormatError::*;
        let bmp = "界".repeat(MAX_RESOURCE_FORMAT_UTF16);
        assert_eq!(format_resource_i32(&bmp, &[]).unwrap(), bmp);
        let non_bmp = "🙂".repeat(MAX_RESOURCE_FORMAT_UTF16 / 2);
        assert_eq!(format_resource_i32(&non_bmp, &[]).unwrap(), non_bmp);
        assert_eq!(format_resource_i32(&(non_bmp + "a"), &[]), Err(InputLimit));
        let prefix = "a".repeat(MAX_RESOURCE_FORMAT_UTF16 - 11);
        assert_eq!(format_resource_i32(&(prefix.clone() + "%d"), &[i32::MIN]).unwrap().len(),
            MAX_RESOURCE_FORMAT_UTF16);
        assert_eq!(format_resource_i32(&(prefix + "a%d"), &[i32::MIN]), Err(OutputLimit));
        assert_eq!(format_resource_i32("", &[0; MAX_RESOURCE_FORMAT_ARGS + 1]), Err(ArgumentLimit));
    }
}
