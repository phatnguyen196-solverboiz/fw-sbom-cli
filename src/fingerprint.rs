use sha2::{Digest, Sha256};

pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Normalize C preprocessing tokens without discarding literal values or
/// joining tokens that were separate in the original source.
pub fn normalized_sha256(bytes: &[u8]) -> String {
    let bytes = splice_lines(bytes);
    let mut hasher = Sha256::new();
    hasher.update(b"fw-sbom:c-tokens:v1\0");
    let mut directive_tokens = None;
    let mut previous_end = 0;
    let mut at_line_start = true;
    let mut defines_macro = false;
    let mut tokens = Tokens::new(&bytes);
    while let Some(token) = tokens.next() {
        if token.text == b"\n" {
            if directive_tokens.is_some() {
                hash_token(&mut hasher, b"\n");
            }
            directive_tokens = None;
            at_line_start = true;
            continue;
        }
        if at_line_start && matches!(token.text, b"#" | b"%:") {
            directive_tokens = Some(0);
            defines_macro = false;
        }
        at_line_start = false;
        if let Some(count) = &mut directive_tokens {
            if *count == 1 {
                defines_macro = token.text == b"define";
                tokens.angle_header =
                    matches!(token.text, b"include" | b"include_next" | b"import");
            }
            if *count == 3 && defines_macro && token.text == b"(" && token.start == previous_end {
                hasher.update(0_u64.to_le_bytes());
            }
            *count += 1;
        }
        hash_token(&mut hasher, token.text);
        previous_end = token.start + token.text.len();
    }
    if directive_tokens.is_some() {
        hash_token(&mut hasher, b"\n");
    }
    format!("{:x}", hasher.finalize())
}

fn hash_token(hasher: &mut Sha256, token: &[u8]) {
    hasher.update((token.len() as u64).to_le_bytes());
    hasher.update(token);
}

pub fn contains_identifiers(bytes: &[u8], identifiers: &[&str]) -> bool {
    let bytes = splice_lines(bytes);
    let mut found = vec![false; identifiers.len()];
    for token in Tokens::new(&bytes) {
        for (target, seen) in identifiers.iter().zip(&mut found) {
            if token.text == target.as_bytes() {
                *seen = true;
            }
        }
        if found.iter().all(|seen| *seen) {
            return true;
        }
    }
    false
}

/// Collect simple scalar #define declarations. Repeated conflicting values
/// are retained so the caller can reject an ambiguous version declaration.
pub fn macro_values(bytes: &[u8], name: &str) -> Vec<String> {
    let bytes = splice_lines(bytes);
    let mut output = Vec::new();
    let mut directive = Vec::new();
    for token in Tokens::new(&bytes) {
        if token.text == b"\n" {
            collect_macro(&directive, name, &mut output);
            directive.clear();
        } else if directive.len() < 5 {
            directive.push(token.text);
        }
    }
    collect_macro(&directive, name, &mut output);
    output
}

fn collect_macro(tokens: &[&[u8]], name: &str, output: &mut Vec<String>) {
    if let [b"#" | b"%:", b"define", macro_name, value] = tokens
        && *macro_name == name.as_bytes()
        && let Ok(value) = std::str::from_utf8(value)
    {
        if let Some(literal) = value
            .strip_prefix('"')
            .and_then(|literal| literal.strip_suffix('"'))
        {
            output.push(literal.to_owned());
        } else if value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            output.push(value.to_owned());
        }
    }
}

fn splice_lines(bytes: &[u8]) -> Vec<u8> {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let mut normalized = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match &bytes[index..] {
            [b'\\', b'\r', b'\n', ..] => index += 3,
            [b'\\', b'\n', ..] => index += 2,
            [b'\r', b'\n', ..] => {
                normalized.push(b'\n');
                index += 2;
            }
            [b'\r', ..] => {
                normalized.push(b'\n');
                index += 1;
            }
            [other, ..] => {
                normalized.push(*other);
                index += 1;
            }
            [] => break,
        }
    }
    normalized
}

struct Token<'a> {
    text: &'a [u8],
    start: usize,
}

struct Tokens<'a> {
    bytes: &'a [u8],
    offset: usize,
    in_comment: bool,
    angle_header: bool,
}

impl<'a> Tokens<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            offset: 0,
            in_comment: false,
            angle_header: false,
        }
    }

    fn skip_whitespace_and_comments(&mut self) {
        while let Some(&next) = self.bytes.get(self.offset) {
            let tail = &self.bytes[self.offset..];
            if self.in_comment && tail.starts_with(b"*/") {
                self.in_comment = false;
                self.offset += 2;
            } else if self.in_comment || next.is_ascii_whitespace() && next != b'\n' {
                self.offset += 1;
            } else if tail.starts_with(b"/*") {
                self.in_comment = true;
                self.offset += 2;
            } else if tail.starts_with(b"//") {
                self.offset += tail.iter().position(|&b| b == b'\n').unwrap_or(tail.len());
            } else {
                break;
            }
        }
    }
}

impl<'a> Iterator for Tokens<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        self.skip_whitespace_and_comments();
        let start = self.offset;
        let rest = self.bytes.get(start..)?;
        let first = *rest.first()?;
        let angle_header = std::mem::take(&mut self.angle_header);
        let header_end = if angle_header && first == b'<' {
            rest.iter()
                .position(|&byte| matches!(byte, b'>' | b'\n'))
                .filter(|&end| rest[end] == b'>')
        } else {
            None
        };
        let width = if let Some(end) = header_end {
            end + 1
        } else if let Some(quote) = literal_quote(rest) {
            quoted_len(rest, quote)
        } else if is_ident_start(first) {
            rest.iter()
                .take_while(|&&b| is_ident_start(b) || b.is_ascii_digit())
                .count()
        } else if first.is_ascii_digit()
            || first == b'.' && rest.get(1).is_some_and(u8::is_ascii_digit)
        {
            pp_num_len(rest)
        } else {
            const PUNCTUATORS: &[&[u8]] = &[
                b"%:%:", b">>=", b"<<=", b"...", b"->*", b"<=>", b"##", b"++", b"--", b"->", b"&&",
                b"||", b"<<", b">>", b"<=", b">=", b"==", b"!=", b"*=", b"/=", b"%=", b"+=", b"-=",
                b"&=", b"^=", b"|=", b"<:", b":>", b"<%", b"%>", b"%:", b"::", b".*",
            ];
            PUNCTUATORS
                .iter()
                .find(|token| rest.starts_with(token))
                .map_or(1, |token| token.len())
        };
        self.offset += width;
        Some(Token {
            text: &self.bytes[start..self.offset],
            start,
        })
    }
}

fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || byte >= 128
}

fn literal_quote(bytes: &[u8]) -> Option<usize> {
    [b"u8".as_slice(), b"u", b"U", b"L", b""]
        .iter()
        .filter_map(|prefix| {
            let tail = bytes.strip_prefix(*prefix)?;
            matches!(tail.first(), Some(b'"' | b'\'')).then_some(prefix.len())
        })
        .next()
}

fn quoted_len(bytes: &[u8], quote: usize) -> usize {
    let mut index = quote + 1;
    while index < bytes.len() {
        if bytes[index] == bytes[quote] {
            return index + 1;
        }
        if bytes[index] == b'\\' {
            index += 1;
        }
        index += 1;
    }
    bytes.len()
}

fn pp_num_len(bytes: &[u8]) -> usize {
    let mut index = 1;
    while let Some(&next) = bytes.get(index) {
        if !(is_ident_start(next)
            || next.is_ascii_digit()
            || matches!(next, b'.' | b'\'')
            || matches!(next, b'+' | b'-') && matches!(bytes[index - 1], b'e' | b'E' | b'p' | b'P'))
        {
            break;
        }
        index += 1;
    }
    index
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_formatting_and_comments() {
        assert_eq!(
            normalized_sha256(b"#define X 1\r\nint x = X;"),
            normalized_sha256(b" # define X /* rationale */ 1\n\n int x=X; // remark")
        );
        assert_eq!(
            normalized_sha256(b"#define X 1\n"),
            normalized_sha256(b"#define X /* line 1\nline 2 */ 1\n")
        );
        assert!(contains_identifiers(b"void x(int y);", &["x", "y"]));
        assert!(!contains_identifiers(
            b"/* x */ const char *z = \"x\";",
            &["x"]
        ));
    }

    #[test]
    fn preserves_meaningful_boundaries() {
        for (left, right) in [
            ("a + ++x", "a++ + x"),
            ("\"a /* marker */\"", "\"a\""),
            ("#define F(x) x", "#define F (x) x"),
            ("#define F X\nY", "#define F X Y"),
            ("#include <a / b.h>", "#include <a/b.h>"),
            ("L \"abc\"", "L\"abc\""),
        ] {
            assert_ne!(
                normalized_sha256(left.as_bytes()),
                normalized_sha256(right.as_bytes())
            );
        }
    }

    #[test]
    fn reads_only_simple_real_definitions() {
        assert_eq!(
            macro_values(
                b"/* #define F 9 */\n# define F \\ \n 2\n#define F \"1.2.3\" /* note */",
                "F"
            ),
            vec!["1.2.3"]
        );
    }
}
