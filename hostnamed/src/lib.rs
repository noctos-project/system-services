// This file and its contents are supplied under the terms of the
// Common Development and Distribution License ("CDDL"), version 1.0.
// You may only use this file in accordance with the terms of version
// 1.0 of the CDDL.
//
// A full copy of the text of the CDDL should have accompanied this
// source. A copy of the CDDL is also available via the Internet at
// http://www.illumos.org/license/CDDL.

// Copyright 2026 The NoctOS Project

//! The parts of `noctos-hostnamed` that only work on text: checking a host
//! name, rewriting the hosts file, and reading `os-release` and `smbios(8)`
//! output. Kept apart from the service so that they can be tested anywhere.

/// Where illumos keeps the host name across boots; `svc:/system/identity:node`
/// sets the running name from it.
pub const NODENAME: &str = "/etc/nodename";
/// The hosts file (`/etc/hosts` is a link to it).
pub const HOSTS: &str = "/etc/inet/hosts";
pub const OS_RELEASE: &str = "/etc/os-release";

/// The longest name accepted. Linux's `HOST_NAME_MAX`, which is what the
/// callers of this interface expect; illumos itself allows more.
pub const MAX_NAME: usize = 64;

/// Whether `name` can be a host name: letters, digits and `-` in labels
/// separated by single dots, no label starting or ending with `-`, at most
/// [`MAX_NAME`] bytes.
pub fn valid_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_NAME {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// The name in the text of `/etc/nodename`: its first line, trimmed.
pub fn nodename_from(text: &str) -> Option<String> {
    let name = text.lines().next()?.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

fn is_loopback(address: &str) -> bool {
    address == "::1" || address.starts_with("127.")
}

/// The hosts file after the machine was renamed from `old` to `new`.
///
/// Only lines for a loopback address are touched, and on those only the names
/// that are `old` itself or `old` followed by a domain (`old.local`). White
/// space and comments stay as they are. Returns `None` when nothing changes.
pub fn rename_in_hosts(text: &str, old: &str, new: &str) -> Option<String> {
    if old.is_empty() || old == new {
        return None;
    }
    let mut changed = false;
    let mut out = String::with_capacity(text.len() + 16);
    for line in text.split_inclusive('\n') {
        let (body, comment) = match line.find('#') {
            Some(at) => line.split_at(at),
            None => (line, ""),
        };
        let address = body.split_whitespace().next().unwrap_or("");
        if !is_loopback(address) {
            out.push_str(line);
            continue;
        }
        // Walk the line as runs of white space and of anything else, so the
        // layout survives.
        let mut rest = body;
        let mut first = true;
        while !rest.is_empty() {
            let space = rest.starts_with(char::is_whitespace);
            let end = rest
                .find(|c: char| c.is_whitespace() != space)
                .unwrap_or(rest.len());
            let (run, tail) = rest.split_at(end);
            rest = tail;
            if space {
                out.push_str(run);
                continue;
            }
            // The first word is the address.
            if std::mem::take(&mut first) {
                out.push_str(run);
            } else if run == old {
                out.push_str(new);
                changed = true;
            } else if let Some(domain) = run
                .strip_prefix(old)
                .filter(|domain| domain.starts_with('.'))
            {
                out.push_str(new);
                out.push_str(domain);
                changed = true;
            } else {
                out.push_str(run);
            }
        }
        out.push_str(comment);
    }
    changed.then_some(out)
}

/// The value of `key` in `os-release` text, without its quotes.
pub fn os_release_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let value = line.trim().strip_prefix(key)?.strip_prefix('=')?.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
            .unwrap_or(value);
        Some(value.to_owned())
    })
}

/// A field of `smbios -t SMB_TYPE_SYSTEM` output (`  Manufacturer: QEMU`).
pub fn smbios_field(output: &str, field: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let value = line.trim_start().strip_prefix(field)?.strip_prefix(':')?;
        let value = value.trim();
        (!value.is_empty()).then(|| value.to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostnames() {
        for good in ["noctos", "omniosomnios-test", "a", "host.example.org", "x1"] {
            assert!(valid_hostname(good), "{good}");
        }
        let long = "a".repeat(65);
        for bad in [
            "",
            "-lead",
            "trail-",
            "two..dots",
            ".lead",
            "trail.",
            "under_score",
            "space name",
            "näme",
            long.as_str(),
        ] {
            assert!(!valid_hostname(bad), "{bad}");
        }
        assert!(valid_hostname(&"a".repeat(63)));
    }

    #[test]
    fn nodename() {
        assert_eq!(nodename_from("box\n").as_deref(), Some("box"));
        assert_eq!(nodename_from("  box  \nmore\n").as_deref(), Some("box"));
        assert_eq!(nodename_from("\n"), None);
        assert_eq!(nodename_from(""), None);
    }

    /// The file as OmniOS's installer leaves it.
    const HOSTS_TEXT: &str = "# Host table\n\
        ::1\t\tlocalhost omniosomnios-test.local omniosomnios-test\n\
        127.0.0.1\tlocalhost loghost omniosomnios-test.local omniosomnios-test\n";

    #[test]
    fn hosts_rename() {
        let new = rename_in_hosts(HOSTS_TEXT, "omniosomnios-test", "noctos").unwrap();
        assert_eq!(
            new,
            "# Host table\n\
             ::1\t\tlocalhost noctos.local noctos\n\
             127.0.0.1\tlocalhost loghost noctos.local noctos\n"
        );
    }

    #[test]
    fn hosts_leaves_the_rest() {
        let text = "10.0.0.5  box box.lan   # the box itself\n\
                    127.0.0.1 localhost box   # box is here\n\
                    127.0.0.1 boxer box-2 notbox\n\
                    #127.0.0.1 box\n\
                    ::1 localhost";
        let new = rename_in_hosts(text, "box", "crate").unwrap();
        assert_eq!(
            new,
            "10.0.0.5  box box.lan   # the box itself\n\
             127.0.0.1 localhost crate   # box is here\n\
             127.0.0.1 boxer box-2 notbox\n\
             #127.0.0.1 box\n\
             ::1 localhost"
        );
    }

    #[test]
    fn hosts_unchanged() {
        assert_eq!(rename_in_hosts(HOSTS_TEXT, "other", "noctos"), None);
        assert_eq!(rename_in_hosts(HOSTS_TEXT, "noctos", "noctos"), None);
        assert_eq!(rename_in_hosts(HOSTS_TEXT, "", "noctos"), None);
        // A name that only looks like an address is not one.
        assert_eq!(
            rename_in_hosts("127.0.0.1 localhost\n", "127.0.0.1", "x"),
            None
        );
    }

    #[test]
    fn os_release() {
        let text = "NAME=\"OmniOS\"\nPRETTY_NAME=\"OmniOS Community Edition v11 r151061\"\n\
                    CPE_NAME=\"cpe:/o:omniosce:omnios:11:151061:0\"\nID=omnios\n\
                    HOME_URL=\"https://omnios.org/\"\n";
        assert_eq!(
            os_release_value(text, "PRETTY_NAME").as_deref(),
            Some("OmniOS Community Edition v11 r151061")
        );
        assert_eq!(os_release_value(text, "ID").as_deref(), Some("omnios"));
        assert_eq!(os_release_value(text, "NAME").as_deref(), Some("OmniOS"));
        assert_eq!(os_release_value(text, "VERSION"), None);
    }

    #[test]
    fn smbios() {
        let out = "ID    SIZE TYPE\n256   74   SMB_TYPE_SYSTEM (type 1) (system information)\n\n\
                   \x20 Manufacturer: QEMU\n  Product: Standard PC (Q35 + ICH9, 2009)\n\
                   \x20 Version: pc-q35-11.1\n\n  SKU Number: \n  Family: \n";
        assert_eq!(smbios_field(out, "Manufacturer").as_deref(), Some("QEMU"));
        assert_eq!(
            smbios_field(out, "Product").as_deref(),
            Some("Standard PC (Q35 + ICH9, 2009)")
        );
        assert_eq!(smbios_field(out, "Family"), None);
        assert_eq!(smbios_field(out, "Serial"), None);
    }
}
