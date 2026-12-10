// This file and its contents are supplied under the terms of the
// Common Development and Distribution License ("CDDL"), version 1.0.
// You may only use this file in accordance with the terms of version
// 1.0 of the CDDL.
//
// A full copy of the text of the CDDL should have accompanied this
// source. A copy of the CDDL is also available via the Internet at
// http://www.illumos.org/license/CDDL.

// Copyright 2026 The NoctOS Project

//! The parts of `noctos-localed` that only work on text.
//!
//! On illumos the system locale is a set of `LANG=` and `LC_*=` lines in
//! `/etc/default/init`, beside `TZ=`: init reads the file at boot and hands
//! the variables to everything it starts.

/// Where the system locale is kept.
pub const INIT_DEFAULTS: &str = "/etc/default/init";
/// One directory per installed locale.
pub const LOCALE_DIR: &str = "/usr/lib/locale";

/// The variables illumos's C library knows; these are stored.
pub const STORED: [&str; 8] = [
    "LANG",
    "LC_CTYPE",
    "LC_NUMERIC",
    "LC_TIME",
    "LC_COLLATE",
    "LC_MONETARY",
    "LC_MESSAGES",
    "LC_ALL",
];

/// Variables of other C libraries (glibc's extra categories, gettext's
/// `LANGUAGE`). Callers written for Linux send them; they are accepted and
/// not kept, as nothing on illumos would read them.
pub const ACCEPTED_ONLY: [&str; 7] = [
    "LANGUAGE",
    "LC_PAPER",
    "LC_NAME",
    "LC_ADDRESS",
    "LC_TELEPHONE",
    "LC_MEASUREMENT",
    "LC_IDENTIFICATION",
];

/// `VAR=value` split at the first `=`.
pub fn assignment(entry: &str) -> Option<(&str, &str)> {
    let (var, value) = entry.split_once('=')?;
    Some((var.trim(), value.trim()))
}

/// Whether `name` has the form of a locale name (`en_US.UTF-8`,
/// `sr_RS.UTF-8@latin`, `C`): it is used as a file name and written into a
/// file that a shell-like parser reads.
pub fn valid_locale_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b'-'))
}

/// The value of an uncommented `var=` line, without quotes.
fn line_value<'a>(line: &'a str, var: &str) -> Option<&'a str> {
    let value = line.trim_start().strip_prefix(var)?.strip_prefix('=')?;
    Some(value.trim().trim_matches('"').trim())
}

/// The locale in the text of `/etc/default/init`, as `VAR=value` entries in
/// the order of [`STORED`]. The first line for a variable counts, as for
/// libc's `defread`; empty values are left out.
pub fn locale_from_init(content: &str) -> Vec<String> {
    STORED
        .iter()
        .filter_map(|var| {
            let value = content.lines().find_map(|line| line_value(line, var))?;
            (!value.is_empty()).then(|| format!("{var}={value}"))
        })
        .collect()
}

/// `content` with the locale replaced by `settings`: each variable of
/// [`STORED`] that `settings` names gets its first line rewritten (or a line
/// appended), every other line for a stored variable is removed, and all
/// other lines, comments included, stay as they are.
pub fn rewrite_locale(content: &str, settings: &[(&str, &str)]) -> String {
    let mut pending: Vec<(&str, &str)> = settings
        .iter()
        .copied()
        .filter(|(var, value)| STORED.contains(var) && !value.is_empty())
        .collect();
    let mut out = String::with_capacity(content.len() + 64);
    for line in content.split_inclusive('\n') {
        let Some(var) = STORED.iter().find(|var| line_value(line, var).is_some()) else {
            out.push_str(line);
            continue;
        };
        if let Some(at) = pending.iter().position(|(v, _)| v == var) {
            let (var, value) = pending.remove(at);
            out.push_str(&format!("{var}={value}"));
            if line.ends_with('\n') {
                out.push('\n');
            }
        }
        // Otherwise the line is dropped: the variable is no longer set, or
        // it was a second line for one already written.
    }
    for (var, value) in pending {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("{var}={value}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The file as on an OmniOS installation.
    const INIT: &str = "# comment\nTZ=America/New_York\nCMASK=022\n";

    #[test]
    fn names() {
        for good in [
            "C",
            "POSIX",
            "en_US.UTF-8",
            "de_DE.ISO8859-15",
            "sr_RS.UTF-8@latin",
        ] {
            assert!(valid_locale_name(good), "{good}");
        }
        for bad in [
            "", "../etc", "en_US/..", ".hidden", "en US", "a;b", "x\ny", "\"C\"",
        ] {
            assert!(!valid_locale_name(bad), "{bad}");
        }
    }

    #[test]
    fn assignments() {
        assert_eq!(
            assignment("LANG=en_US.UTF-8"),
            Some(("LANG", "en_US.UTF-8"))
        );
        assert_eq!(assignment("LANG="), Some(("LANG", "")));
        assert_eq!(assignment("LANG"), None);
    }

    #[test]
    fn reading() {
        assert!(locale_from_init(INIT).is_empty());
        let text = "TZ=UTC\nLC_TIME=\"de_DE.UTF-8\"\n#LANG=fr_FR.UTF-8\nLANG=en_US.UTF-8\n\
                    LANG=it_IT.UTF-8\nLC_ALL=\nLANGUAGE=en\n";
        assert_eq!(
            locale_from_init(text),
            ["LANG=en_US.UTF-8", "LC_TIME=de_DE.UTF-8"]
        );
    }

    #[test]
    fn first_setting() {
        let new = rewrite_locale(INIT, &[("LANG", "en_US.UTF-8"), ("LC_TIME", "de_DE.UTF-8")]);
        assert_eq!(
            new,
            "# comment\nTZ=America/New_York\nCMASK=022\nLANG=en_US.UTF-8\nLC_TIME=de_DE.UTF-8\n"
        );
        assert_eq!(
            locale_from_init(&new),
            ["LANG=en_US.UTF-8", "LC_TIME=de_DE.UTF-8"]
        );
    }

    #[test]
    fn replacing_and_removing() {
        let old = "LANG=en_US.UTF-8\nTZ=UTC\nLC_TIME=de_DE.UTF-8\n#LC_NUMERIC=x\nLC_NUMERIC=de_DE.UTF-8\n\
                   LANG=stale\nCMASK=022";
        let new = rewrite_locale(
            old,
            &[("LC_NUMERIC", "fr_FR.UTF-8"), ("LANG", "fr_FR.UTF-8")],
        );
        assert_eq!(
            new,
            "LANG=fr_FR.UTF-8\nTZ=UTC\n#LC_NUMERIC=x\nLC_NUMERIC=fr_FR.UTF-8\nCMASK=022"
        );
        // Nothing set: every locale line goes, the rest stays.
        assert_eq!(rewrite_locale(old, &[]), "TZ=UTC\n#LC_NUMERIC=x\nCMASK=022");
    }

    #[test]
    fn foreign_and_empty_are_not_written() {
        let new = rewrite_locale(
            INIT,
            &[("LC_PAPER", "de_DE.UTF-8"), ("LANG", ""), ("LC_TIME", "C")],
        );
        assert_eq!(
            new,
            "# comment\nTZ=America/New_York\nCMASK=022\nLC_TIME=C\n"
        );
    }

    #[test]
    fn unchanged_when_same() {
        let text = "TZ=UTC\nLANG=en_US.UTF-8\n";
        assert_eq!(rewrite_locale(text, &[("LANG", "en_US.UTF-8")]), text);
    }
}
