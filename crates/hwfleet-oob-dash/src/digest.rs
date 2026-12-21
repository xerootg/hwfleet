//! Pure RFC 2617 / RFC 7616 HTTP Digest authentication codec.
//!
//! Handles servers that emit multiple `WWW-Authenticate` headers (for example `Negotiate`
//! followed by `Digest`) and quoted parameter values containing `=` or spaces.

use md5::{Digest as _, Md5};
use sha2::Sha256;

use crate::error::DashError;

/// Hash algorithm negotiated by an HTTP Digest challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlgorithm {
    /// MD5 (default in RFC 2617 and DMTF DASH).
    Md5,
    /// MD5-sess.
    Md5Sess,
    /// SHA-256 (RFC 7616).
    Sha256,
    /// SHA-256-sess (RFC 7616).
    Sha256Sess,
}

impl DigestAlgorithm {
    fn parse(raw: Option<&str>) -> Result<Self, DashError> {
        let Some(value) = raw else {
            return Ok(Self::Md5);
        };
        match value.trim().to_ascii_uppercase().as_str() {
            "MD5" => Ok(Self::Md5),
            "MD5-SESS" => Ok(Self::Md5Sess),
            "SHA-256" => Ok(Self::Sha256),
            "SHA-256-SESS" => Ok(Self::Sha256Sess),
            other => Err(DashError::DigestChallenge(format!(
                "unsupported digest algorithm {other:?}"
            ))),
        }
    }

    fn header_name(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Md5Sess => "MD5-sess",
            Self::Sha256 => "SHA-256",
            Self::Sha256Sess => "SHA-256-sess",
        }
    }

    fn is_sess(self) -> bool {
        matches!(self, Self::Md5Sess | Self::Sha256Sess)
    }

    fn hash_hex(self, input: &str) -> String {
        match self {
            Self::Md5 | Self::Md5Sess => {
                let mut hasher = Md5::new();
                hasher.update(input.as_bytes());
                hex_lower(&hasher.finalize())
            }
            Self::Sha256 | Self::Sha256Sess => {
                let mut hasher = Sha256::new();
                hasher.update(input.as_bytes());
                hex_lower(&hasher.finalize())
            }
        }
    }
}

/// Parsed HTTP Digest challenge extracted from `WWW-Authenticate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestChallenge {
    /// Protection realm string.
    pub realm: String,
    /// Server-generated nonce.
    pub nonce: String,
    /// Quality of protection options, if advertised.
    pub qop: Option<String>,
    /// Opaque token to echo back verbatim, if advertised.
    pub opaque: Option<String>,
    /// Hash algorithm.
    pub algorithm: DigestAlgorithm,
    /// Whether `algorithm` was explicitly specified by the server.
    pub algorithm_explicit: bool,
}

impl DigestChallenge {
    /// Selects and parses the first `Digest` challenge from all `WWW-Authenticate` header values.
    pub fn parse_headers<'a>(
        headers: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, DashError> {
        for raw in headers {
            if let Some(rest) = strip_digest_scheme(raw) {
                return Self::parse_params(rest);
            }
        }
        Err(DashError::DigestChallenge(
            "no Digest scheme found in WWW-Authenticate headers".to_owned(),
        ))
    }

    fn parse_params(input: &str) -> Result<Self, DashError> {
        let mut realm = None;
        let mut nonce = None;
        let mut qop = None;
        let mut opaque = None;
        let mut algorithm_raw = None;

        for (key, val) in split_auth_params(input)? {
            match key.to_ascii_lowercase().as_str() {
                "realm" => realm = Some(val),
                "nonce" => nonce = Some(val),
                "qop" => qop = Some(val),
                "opaque" => opaque = Some(val),
                "algorithm" => algorithm_raw = Some(val),
                _ => {}
            }
        }

        let realm = realm
            .ok_or_else(|| DashError::DigestChallenge("missing realm parameter".to_owned()))?;
        let nonce = nonce
            .ok_or_else(|| DashError::DigestChallenge("missing nonce parameter".to_owned()))?;
        let algorithm = DigestAlgorithm::parse(algorithm_raw.as_deref())?;

        Ok(Self {
            realm,
            nonce,
            qop,
            opaque,
            algorithm,
            algorithm_explicit: algorithm_raw.is_some(),
        })
    }

    /// Computes the `Authorization` header value for a single HTTP request.
    pub fn authorization_header(
        &self,
        method: &str,
        uri: &str,
        username: &str,
        password: &str,
        nc: u32,
        cnonce: &str,
    ) -> Result<String, DashError> {
        let use_auth_qop = self.qop.as_deref().is_some_and(|q| {
            q.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("auth"))
        });

        if self.qop.is_some() && !use_auth_qop {
            return Err(DashError::DigestChallenge(format!(
                "unsupported qop {:?} (only \"auth\" is supported)",
                self.qop
            )));
        }

        let base_ha1 = self
            .algorithm
            .hash_hex(&format!("{username}:{}:{password}", self.realm));
        let ha1 = if self.algorithm.is_sess() {
            self.algorithm
                .hash_hex(&format!("{base_ha1}:{}:{cnonce}", self.nonce))
        } else {
            base_ha1
        };
        let ha2 = self.algorithm.hash_hex(&format!("{method}:{uri}"));
        let nc_hex = format!("{nc:08x}");

        let response = if use_auth_qop {
            self.algorithm.hash_hex(&format!(
                "{ha1}:{}:{nc_hex}:{cnonce}:auth:{ha2}",
                self.nonce
            ))
        } else {
            self.algorithm
                .hash_hex(&format!("{ha1}:{}:{ha2}", self.nonce))
        };

        let mut out = format!(
            "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\"",
            escape_quoted(username),
            escape_quoted(&self.realm),
            escape_quoted(&self.nonce),
            escape_quoted(uri),
        );
        if self.algorithm_explicit {
            out.push_str(&format!(", algorithm={}", self.algorithm.header_name()));
        }
        if use_auth_qop {
            out.push_str(&format!(
                ", qop=auth, nc={nc_hex}, cnonce=\"{}\"",
                escape_quoted(cnonce)
            ));
        }
        out.push_str(&format!(", response=\"{response}\""));
        if let Some(opaque) = &self.opaque {
            out.push_str(&format!(", opaque=\"{}\"", escape_quoted(opaque)));
        }
        Ok(out)
    }
}

/// Strips the `Digest` scheme token and returns the challenge parameter text.
///
/// RFC 7235 allows several challenge schemes in one `WWW-Authenticate` value joined
/// with commas (e.g. `Negotiate, Digest realm="..."`), so the token is located rather
/// than only matched at the start. The token must be followed by whitespace, or be
/// the entire value.
fn strip_digest_scheme(header: &str) -> Option<&str> {
    let mut start = 0;
    loop {
        let rest = header[start..].trim_start();
        // `get` keeps the slice on a char boundary: controller-supplied header values
        // are untrusted, and a multi-byte char at the front would panic a plain `[..6]`.
        if rest
            .get(..6)
            .is_some_and(|token| token.eq_ignore_ascii_case("digest"))
            && let Some(after) = rest.get(6..)
        {
            if after.is_empty() {
                return Some("");
            }
            if after.starts_with([' ', '\t']) {
                return Some(after.trim_start());
            }
        }
        start += header[start..].find(',')? + 1;
    }
}

fn split_auth_params(input: &str) -> Result<Vec<(String, String)>, DashError> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();

    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return Err(DashError::DigestChallenge(format!(
                "malformed auth parameter near {:?}",
                &input[key_start..]
            )));
        }
        let key = input[key_start..i].trim().to_owned();
        i += 1; // skip '='
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1; // opening quote
            let mut s = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let ch = input[i + 1..].chars().next().ok_or_else(|| {
                        DashError::DigestChallenge("unexpected end of quoted value".to_owned())
                    })?;
                    s.push(ch);
                    i += 1 + ch.len_utf8();
                } else if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    let ch = input[i..].chars().next().ok_or_else(|| {
                        DashError::DigestChallenge("unexpected end of quoted value".to_owned())
                    })?;
                    s.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err(DashError::DigestChallenge(format!(
                    "unterminated quoted value for {key:?}"
                )));
            }
            s
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            input[val_start..i].trim().to_owned()
        };
        out.push((key, val));
    }

    Ok(out)
}

fn escape_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '"' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_digest_from_multiple_authenticate_headers() {
        let headers = [
            "Negotiate",
            r#"Digest realm="Example Smart NIC-abc123=", qop="auth", opaque="733389c4", nonce="xyz987==""#,
        ];
        let parsed = DigestChallenge::parse_headers(headers);
        assert!(parsed.is_ok());
        if let Ok(challenge) = parsed {
            assert_eq!(challenge.realm, "Example Smart NIC-abc123=");
            assert_eq!(challenge.nonce, "xyz987==");
            assert_eq!(challenge.qop.as_deref(), Some("auth"));
            assert_eq!(challenge.opaque.as_deref(), Some("733389c4"));
            assert_eq!(challenge.algorithm, DigestAlgorithm::Md5);
        }
    }

    #[test]
    fn decodes_escaped_multibyte_in_quoted_values() {
        let header = r#"Digest realm="r\é\a\lm", nonce="abc""#;
        let challenge = DigestChallenge::parse_headers([header]);
        assert!(challenge.is_ok(), "challenge: {:?}", challenge);
        if let Ok(challenge) = challenge {
            assert_eq!(challenge.realm, "réalm");
        }
    }

    #[test]
    fn finds_digest_in_combined_and_tab_separated_headers() {
        let combined = r#"Negotiate, Digest realm="evo", nonce="n1""#;
        let challenge = DigestChallenge::parse_headers([combined]);
        assert!(challenge.is_ok(), "combined header: {:?}", challenge);
        if let Ok(challenge) = challenge {
            assert_eq!(challenge.realm, "evo");
            assert_eq!(challenge.nonce, "n1");
        }

        // A multi-byte leading character must not panic the byte-slice search.
        let challenge = DigestChallenge::parse_headers([r#"🙂 Digest realm="x", nonce="n""#]);
        assert!(challenge.is_err());

        let challenge = DigestChallenge::parse_headers(["Digest\trealm=\"t\", nonce=\"n2\""]);
        assert!(challenge.is_ok(), "tab-separated scheme: {:?}", challenge);
        if let Ok(challenge) = challenge {
            assert_eq!(challenge.realm, "t");
            assert_eq!(challenge.nonce, "n2");
        }
    }

    #[test]
    fn derives_sess_ha1_from_base_ha1_nonce_and_cnonce() -> Result<(), Box<dyn std::error::Error>> {
        // RFC 2831 section 3: the -sess HA1 is H(H(a1):nonce:cnonce). Recompute the
        // expected value from the hash primitives directly.
        let nonce = "dcd98b7102dd2f0e8b11d0f600bfb0c093";
        let cnonce = "0a4f113b";
        for (algorithm, header_name) in [
            (DigestAlgorithm::Md5Sess, "MD5-sess"),
            (DigestAlgorithm::Sha256Sess, "SHA-256-sess"),
        ] {
            let challenge = DigestChallenge {
                realm: "testrealm@host.com".to_owned(),
                nonce: nonce.to_owned(),
                qop: Some("auth".to_owned()),
                opaque: None,
                algorithm,
                algorithm_explicit: true,
            };
            let base_ha1 = algorithm.hash_hex("Mufasa:testrealm@host.com:Circle Of Life");
            let expected_ha1 = algorithm.hash_hex(&format!("{base_ha1}:{nonce}:{cnonce}"));
            let header = challenge.authorization_header(
                "GET",
                "/dir/index.html",
                "Mufasa",
                "Circle Of Life",
                1,
                cnonce,
            )?;
            let expected_response = algorithm.hash_hex(&format!(
                "{expected_ha1}:{nonce}:00000001:{cnonce}:auth:{}",
                algorithm.hash_hex("GET:/dir/index.html")
            ));
            assert!(
                header.contains(&format!("algorithm={header_name}")),
                "header: {header}"
            );
            assert!(
                header.contains(&format!("response=\"{expected_response}\"")),
                "header: {header}"
            );
        }
        Ok(())
    }

    #[test]
    fn computes_rfc2617_md5_auth_vector() {
        // RFC 2617 section 3.5 example vector
        let header = r#"Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41""#;
        let challenge = DigestChallenge::parse_headers([header]);
        assert!(challenge.is_ok());
        if let Ok(c) = challenge {
            let auth = c.authorization_header(
                "GET",
                "/dir/index.html",
                "Mufasa",
                "Circle Of Life",
                1,
                "0a4f113b",
            );
            assert!(auth.is_ok());
            if let Ok(hdr) = auth {
                assert!(hdr.contains(r#"response="6629fae49393a05397450978507c4ef1""#));
                assert!(hdr.contains(r#"nc=00000001"#));
                assert!(hdr.contains(r#"opaque="5ccc069c403ebaf9f0171e9517f40e41""#));
            }
        }
    }

    #[test]
    fn computes_sha256_digest_header() {
        let header =
            r#"Digest realm="lab@example.test", qop="auth", algorithm=SHA-256, nonce="nonce123""#;
        let challenge = DigestChallenge::parse_headers([header]);
        assert!(challenge.is_ok());
        if let Ok(c) = challenge {
            assert_eq!(c.algorithm, DigestAlgorithm::Sha256);
            let auth = c.authorization_header("POST", "/wsman", "op", "pw", 1, "abcdef01");
            assert!(auth.is_ok());
            if let Ok(hdr) = auth {
                assert!(hdr.contains("algorithm=SHA-256"));
                assert!(hdr.contains("qop=auth"));
            }
        }
    }

    #[test]
    fn rejects_non_digest_headers() {
        let res = DigestChallenge::parse_headers(["Negotiate", "Basic realm=\"x\""]);
        assert!(res.is_err());
    }
}
