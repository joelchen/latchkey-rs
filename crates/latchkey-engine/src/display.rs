//! Display name and logo URL validation (`display.go` and `datastore/internal/write/display.go`).

use url::Url;

pub const MAX_DISPLAY_NAME: usize = 64;
pub const MAX_LOGO_URL: usize = 2048;

/// Reports whether the server accepts `name`: empty, or at most `MAX_DISPLAY_NAME` characters with no blank edges or invisible characters.
pub fn valid_display_name(name: &str) -> bool {
    name.is_empty()
        || (name.trim() == name
            && name.chars().count() <= MAX_DISPLAY_NAME
            && !name.chars().any(is_invisible))
}

/// Reports whether `r` is a control (`Cc`), format (`Cf`), line separator (`Zl`), or paragraph separator (`Zp`) character.
pub fn is_invisible(r: char) -> bool {
    let cp = r as u32;
    // Cc: U+0000..=U+001F, U+007F..=U+009F
    if cp <= 0x001F || (0x007F..=0x009F).contains(&cp) {
        return true;
    }
    // Zl (U+2028) and Zp (U+2029)
    if cp == 0x2028 || cp == 0x2029 {
        return true;
    }
    // Cf (Format characters, including zero-width space U+200B..U+200F, bidi overrides U+202A..U+202E, U+2060..U+206F, BOM U+FEFF, etc.)
    matches!(
        cp,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// Reports whether `s` is printable ASCII with no quotes, angle brackets, backslash or backtick.
pub fn escaped_url(s: &str) -> bool {
    !s.chars()
        .any(|r| r <= ' ' || r > '~' || matches!(r, '"' | '\'' | '<' | '>' | '\\' | '`'))
}

/// Reports whether the server accepts `logo`: empty, or an escaped `https` URL with no credentials of at most `MAX_LOGO_URL` bytes.
pub fn valid_logo_url(logo: &str) -> bool {
    if logo.is_empty() {
        return true;
    }
    if logo.len() > MAX_LOGO_URL || !escaped_url(logo) {
        return false;
    }
    let Ok(u) = Url::parse(logo) else {
        return false;
    };
    u.scheme() == "https"
        && u.host_str().is_some_and(|h| !h.is_empty())
        && u.username().is_empty()
        && u.password().is_none()
}
