use bytes::Bytes;
use memchr::memmem;

const REDACT_MARKER: &[u8] = b"[REDACTED]";
const SECRET_PREFIXES: [&[u8]; 5] = [
    b"Bearer ",
    b"password=",
    b"Password=",
    b"api_key=",
    b"token=",
];

/// Fast-path secret/PII redactor.
/// Returns the original `Bytes` zero-copy when no secret markers are found.
#[must_use]
pub fn redact_secrets(raw: Bytes) -> Bytes {
    let mut has_match = false;
    for prefix in SECRET_PREFIXES {
        if memmem::find(&raw, prefix).is_some() {
            has_match = true;
            break;
        }
    }
    if !has_match {
        return raw;
    }

    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    let slice = raw.as_ref();

    while i < slice.len() {
        let mut matched_len = None;
        for prefix in SECRET_PREFIXES {
            if slice[i..].starts_with(prefix) {
                matched_len = Some(prefix.len());
                break;
            }
        }

        if let Some(plen) = matched_len {
            out.extend_from_slice(&slice[i..i + plen]);
            out.extend_from_slice(REDACT_MARKER);
            i += plen;
            while i < slice.len()
                && !matches!(slice[i], b' ' | b'"' | b'\'' | b';' | b',' | b'}' | b'&')
            {
                i += 1;
            }
        } else {
            out.push(slice[i]);
            i += 1;
        }
    }

    Bytes::from(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_copy_when_clean() {
        let input = Bytes::from_static(b"INFO sensor-01 temp=25.4");
        let output = redact_secrets(input.clone());
        assert_eq!(output, input);
    }

    #[test]
    fn redacts_bearer_and_password() {
        let input = Bytes::from_static(b"WARN auth header='Bearer eyJhbGciOi' password=secret123");
        let output = redact_secrets(input);
        assert_eq!(
            output.as_ref(),
            b"WARN auth header='Bearer [REDACTED]' password=[REDACTED]"
        );
    }
}
