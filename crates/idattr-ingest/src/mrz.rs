//! ICAO 9303 **TD3** (passport) Machine-Readable Zone: parsing, the standard **check-digit**
//! algorithm, and a builder. TD3 is two lines of 44 characters.
//!
//! The check digit over a field is `(Σ value(cᵢ)·wᵢ) mod 10`, weights `7,3,1` repeating, where
//! `'0'..'9'` map to `0..9`, `'A'..'Z'` to `10..35`, and the filler `'<'` to `0` (ICAO 9303 Part 3).
//! This is a genuine, specified algorithm — the parser validates every field check digit and the
//! composite, and rejects a document whose digits do not agree.

use thiserror::Error;

/// MRZ validation/parse errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MrzError {
    /// A line was not exactly 44 characters.
    #[error("MRZ line {line} must be 44 chars, got {len}")]
    BadLength {
        /// Which line (1 or 2).
        line: u8,
        /// Its actual length.
        len: usize,
    },
    /// A character outside `[A-Z0-9<]` appeared in a checked field.
    #[error("invalid MRZ character")]
    BadChar,
    /// A check digit did not match the field it covers.
    #[error("check-digit mismatch in field: {0}")]
    CheckDigit(&'static str),
    /// A date field was not 6 digits / not a sane date.
    #[error("bad date field: {0}")]
    BadDate(&'static str),
}

/// Map an MRZ character to its check-digit value, or `None` if invalid.
#[must_use]
fn char_value(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some(u32::from(c - b'0')),
        b'A'..=b'Z' => Some(u32::from(c - b'A') + 10),
        b'<' => Some(0),
        _ => None,
    }
}

/// The ICAO 9303 check digit over `data` (weights 7,3,1 repeating). Returns the digit `0..=9` as an
/// ASCII byte, or [`MrzError::BadChar`] if `data` has an invalid character.
///
/// # Errors
/// [`MrzError::BadChar`] on an out-of-alphabet byte.
pub fn check_digit(data: &[u8]) -> Result<u8, MrzError> {
    const WEIGHTS: [u32; 3] = [7, 3, 1];
    let mut sum = 0u32;
    for (i, &c) in data.iter().enumerate() {
        let v = char_value(c).ok_or(MrzError::BadChar)?;
        sum += v * WEIGHTS[i % 3];
    }
    Ok(b'0' + u8::try_from(sum % 10).expect("0..=9 fits in u8"))
}

fn expect_check(data: &[u8], digit: u8, field: &'static str) -> Result<(), MrzError> {
    if check_digit(data)? == digit {
        Ok(())
    } else {
        Err(MrzError::CheckDigit(field))
    }
}

/// A parsed, check-digit-validated TD3 MRZ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mrz {
    /// Document (passport) number, trailing filler trimmed.
    pub document_number: String,
    /// 3-letter nationality / issuing state.
    pub nationality: String,
    /// Date of birth, `YYMMDD` as on the document.
    pub dob_yymmdd: String,
    /// Birth year with the ICAO century pivot applied.
    pub birth_year: u64,
    /// Sex marker as on the document ('M'/'F'/'<').
    pub sex: char,
    /// Expiry date, `YYMMDD`.
    pub expiry_yymmdd: String,
}

impl Mrz {
    /// Parse and fully validate a TD3 MRZ (both lines, all check digits incl. the composite).
    ///
    /// # Errors
    /// [`MrzError`] on bad length, bad characters, a failing check digit, or a bad date.
    pub fn parse_td3(line1: &str, line2: &str) -> Result<Self, MrzError> {
        let l1 = line1.as_bytes();
        let l2 = line2.as_bytes();
        if l1.len() != 44 {
            return Err(MrzError::BadLength { line: 1, len: l1.len() });
        }
        if l2.len() != 44 {
            return Err(MrzError::BadLength { line: 2, len: l2.len() });
        }

        // Line 2 field layout (0-based):
        //  [0..9] doc number, [9] cd | [10..13] nationality | [13..19] DOB, [19] cd
        //  [20] sex | [21..27] expiry, [27] cd | [28..42] personal no, [42] cd | [43] composite cd
        let doc = &l2[0..9];
        expect_check(doc, l2[9], "document number")?;
        let dob = &l2[13..19];
        expect_check(dob, l2[19], "date of birth")?;
        let expiry = &l2[21..27];
        expect_check(expiry, l2[27], "expiry date")?;
        let personal = &l2[28..42];
        expect_check(personal, l2[42], "personal number")?;

        // Composite: doc+cd (0..10) ++ DOB+cd+sex? No — ICAO composite covers chars 1-10, 14-20,
        // 22-43 (1-based) = doc+cd, DOB+cd, expiry+cd+personal+cd. (0-based below.)
        let mut composite = Vec::with_capacity(10 + 7 + 22);
        composite.extend_from_slice(&l2[0..10]);
        composite.extend_from_slice(&l2[13..20]);
        composite.extend_from_slice(&l2[21..43]);
        expect_check(&composite, l2[43], "composite")?;

        let nationality = ascii_field(&l2[10..13])?;
        let document_number = trim_filler(&ascii_field(doc)?);
        let dob_yymmdd = digits6(dob, "date of birth")?;
        let expiry_yymmdd = digits6(expiry, "expiry date")?;
        let birth_year = pivot_year(&dob_yymmdd)?;
        let sex = l2[20] as char;

        Ok(Self {
            document_number,
            nationality,
            dob_yymmdd,
            birth_year,
            sex,
            expiry_yymmdd,
        })
    }
}

fn ascii_field(b: &[u8]) -> Result<String, MrzError> {
    for &c in b {
        char_value(c).ok_or(MrzError::BadChar)?;
    }
    Ok(String::from_utf8_lossy(b).into_owned())
}

fn trim_filler(s: &str) -> String {
    s.trim_end_matches('<').replace('<', "")
}

fn digits6(b: &[u8], field: &'static str) -> Result<String, MrzError> {
    if b.len() != 6 || !b.iter().all(u8::is_ascii_digit) {
        return Err(MrzError::BadDate(field));
    }
    Ok(String::from_utf8_lossy(b).into_owned())
}

/// ICAO century pivot for a 2-digit year on a passport DOB: years `<= (currentYY)` are 20xx, else
/// 19xx. Uses a fixed pivot of 30 (any DOB `00..30` → 20xx, `31..99` → 19xx) — adequate for adults
/// and stable across runs; a production system pivots on the live date.
fn pivot_year(yymmdd: &str) -> Result<u64, MrzError> {
    let yy: u64 = yymmdd[0..2].parse().map_err(|_| MrzError::BadDate("year"))?;
    Ok(if yy <= 30 { 2000 + yy } else { 1900 + yy })
}

/// Build a valid TD3 MRZ (both lines, correct check digits) from fields — for the simulated scanner.
///
/// # Errors
/// [`MrzError::BadChar`] if a field contains a character outside the MRZ alphabet, or a length issue.
pub fn build_td3(
    nationality: &str,
    document_number: &str,
    dob_yymmdd: &str,
    sex: char,
    expiry_yymmdd: &str,
    surname: &str,
    given_names: &str,
) -> Result<(String, String), MrzError> {
    // Line 1: P< issuer name field, filler-padded to 44.
    let name = format!("{}<<{}", to_mrz(surname), to_mrz(given_names));
    let mut l1 = format!("P<{}{}", pad(nationality, 3), name);
    l1 = pad(&l1, 44);

    let doc = pad(&to_mrz(document_number), 9);
    let nat = pad(nationality, 3);
    let dob = pad(dob_yymmdd, 6);
    let exp = pad(expiry_yymmdd, 6);
    let personal = pad("", 14);

    let doc_cd = check_digit(doc.as_bytes())? as char;
    let dob_cd = check_digit(dob.as_bytes())? as char;
    let exp_cd = check_digit(exp.as_bytes())? as char;
    let personal_cd = check_digit(personal.as_bytes())? as char;

    let mut l2 = format!("{doc}{doc_cd}{nat}{dob}{dob_cd}{sex}{exp}{exp_cd}{personal}{personal_cd}");
    // composite over the same span the parser checks
    let mut composite = Vec::new();
    composite.extend_from_slice(&l2.as_bytes()[0..10]);
    composite.extend_from_slice(&l2.as_bytes()[13..20]);
    composite.extend_from_slice(&l2.as_bytes()[21..43]);
    let comp_cd = check_digit(&composite)? as char;
    l2.push(comp_cd);

    Ok((l1, l2))
}

/// Uppercase + replace spaces with `<`, dropping characters outside the MRZ alphabet.
fn to_mrz(s: &str) -> String {
    s.to_ascii_uppercase()
        .chars()
        .map(|c| if c == ' ' { '<' } else { c })
        .filter(|&c| c == '<' || c.is_ascii_uppercase() || c.is_ascii_digit())
        .collect()
}

/// Right-pad with `<` filler to `n`, or truncate to `n`.
fn pad(s: &str, n: usize) -> String {
    let mut t: String = s.chars().take(n).collect();
    while t.len() < n {
        t.push('<');
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    // Authoritative check-digit examples from ICAO Doc 9303 Part 3.
    #[test]
    fn icao_documented_check_digits() {
        assert_eq!(check_digit(b"520727").unwrap(), b'3');
        assert_eq!(check_digit(b"AB2134<<<").unwrap(), b'5');
        assert_eq!(check_digit(b"D23145890734").unwrap(), b'9');
    }

    #[test]
    fn build_then_parse_roundtrips_and_validates() {
        let (l1, l2) = build_td3("GBR", "L898902C3", "740812", 'F', "401231", "ERIKSSON", "ANNA MARIA").unwrap();
        assert_eq!(l1.len(), 44);
        assert_eq!(l2.len(), 44);
        let mrz = Mrz::parse_td3(&l1, &l2).unwrap();
        assert_eq!(mrz.document_number, "L898902C3");
        assert_eq!(mrz.nationality, "GBR");
        assert_eq!(mrz.dob_yymmdd, "740812");
        assert_eq!(mrz.birth_year, 1974);
        assert_eq!(mrz.sex, 'F');
        assert_eq!(mrz.expiry_yymmdd, "401231");
    }

    #[test]
    fn corrupting_a_field_breaks_its_check_digit() {
        let (l1, l2) = build_td3("GBR", "L898902C3", "740812", 'F', "401231", "X", "Y").unwrap();
        let mut b = l2.into_bytes();
        b[13] = if b[13] == b'7' { b'8' } else { b'7' }; // flip DOB digit, leave its check digit
        let corrupted = String::from_utf8(b).unwrap();
        let err = Mrz::parse_td3(&l1, &corrupted).unwrap_err();
        assert!(matches!(err, MrzError::CheckDigit(_)), "got {err:?}");
    }

    #[test]
    fn bad_length_is_rejected() {
        assert!(matches!(
            Mrz::parse_td3("too short", "also short"),
            Err(MrzError::BadLength { .. })
        ));
    }

    #[test]
    fn century_pivot() {
        assert_eq!(pivot_year("740812").unwrap(), 1974);
        assert_eq!(pivot_year("050101").unwrap(), 2005);
        assert_eq!(pivot_year("301231").unwrap(), 2030);
        assert_eq!(pivot_year("310101").unwrap(), 1931);
    }
}
