# system-services

D-Bus system services for NoctOS, an illumos distribution: native providers
of the `org.freedesktop.*1` interfaces that desktop software (COSMIC Settings
and its applets) expects, built on what illumos has instead of systemd.

The services share one small crate (`common`, library `noctos_service`): who
is calling (from the bus), whether they may (illumos RBAC,
`chkauthattr(3SECDB)`, in place of polkit), and logging to syslog. The bus
starts a service with its standard streams on `/dev/null`, so syslog
(facility `daemon`; changes, refusals and failures as `notice`, in
`/var/adm/messages` by default) is where their messages go.

## noctos-logind — `org.freedesktop.login1`

Started on demand by the system bus as root; it then stays, because clients
wait for its signals. It answers what desktop software asks of logind from
what illumos already has.

| Asked of logind | illumos source |
|---|---|
| sessions (`ListSessions`, `GetSession`, `GetSessionByPID`, `Session` objects) | the logins in `utmpx` (what `who` prints); the session of a process is the login among its ancestors (`/proc/<pid>/psinfo`) |
| the seat | one seat, `seat0`: a login on `console` or a virtual terminal is local and active |
| `PowerOff`, `Reboot`, `CanPowerOff`, `CanReboot` | `shutdown -y -g 0 -i 5` / `-i 6`, for root and for users holding the RBAC authorisation `solaris.system.shutdown`, which the "Console User" profile gives to whoever is logged in at the console |
| `Suspend`, `Hibernate` and their `Can…` | not supported: `na` |
| `Session.Type`, `SetType` | `tty` for every login until whatever starts a desktop in it calls `SetType` (`wayland`, `x11`, …); allowed to the session's user and root. Clients decide by it: COSMIC's lock button skips `tty` sessions |
| `LockSession`, `Session.Lock`/`Unlock` | emit the `Lock`/`Unlock` signals a lock screen waits for; allowed to the session's user and root |
| `Inhibit` | hands out a lock (a pipe's read end) and records it; nothing is delayed or blocked by it yet |
| `/org/freedesktop/login1/session/auto` | the session of whoever asks; properties only (`Id`, `Name`, `User`, `Remote`, `Active`). COSMIC's polkit agent reads `Id` there |

**For polkit.** Where there is no systemd, polkit is built to learn about
sessions from ConsoleKit. The same service therefore also owns the name
`org.freedesktop.ConsoleKit` and provides exactly what polkit's ConsoleKit
session monitor uses: `Manager.GetSessionForUnixProcess` (the reply is
`/org/freedesktop/ConsoleKit/session/<id>`, `<id>` being login1's session
id) and the key file `/var/run/ConsoleKit/database` (one `[Session <id>]`
group with `uid`, `is_local`, `is_active`; rewritten when the logins
change). polkit must take the last element of that path as the session id
(a small patch in NoctOS's polkit package); unpatched polkit uses the whole
path, which can never equal the id a login1 client passes. It is not a
ConsoleKit implementation: nothing else of that interface exists.

Not provided: device hand-over (illumos's `/etc/logindevperm` does that at
login), the `self` object paths, methods and signals on `auto`, multi-seat,
session termination. Sessions are read again on each call; `SessionNew` and
`SessionRemoved` are sent then.

## noctos-timedated — `org.freedesktop.timedate1`

Started on demand by the system bus (as root, through
`dbus-daemon-launch-helper`) and exits after 30 seconds without callers. It logs to syslog (facility `daemon`):
changes, refusals and failures as `notice` (in `/var/adm/messages` by default),
routine progress as `info`.

| Interface member | illumos source |
|---|---|
| `Timezone`, `SetTimezone` | `TZ=` in `/etc/default/init`; `/etc/localtime` is kept as a link to the zone file for programs that look there; `tzreload -a` afterwards |
| `ListTimezones` | `/usr/share/lib/zoneinfo/tab/zone_sun.tab`, plus `UTC` |
| `LocalRTC`, `SetLocalRTC` | `/etc/rtc_config`, `rtc -z` (`fix_system` is not supported) |
| `CanNTP`, `NTP`, `SetNTP` | an NTP service in SMF (chrony, ntpsec or ntp), `svcadm enable/disable`; after enabling it waits up to 10 seconds for the service to be online |
| `NTPSynchronized` | `ntp_adjtime(2)` status |
| `SetTime` | `clock_settime(CLOCK_REALTIME)`; refused while NTP is enabled |
| `TimeUSec`, `RTCTimeUSec` | the system time |

Reading is open to everyone. Changes are allowed to root and to users holding
the RBAC authorisation `solaris.system.date` (`chkauthattr(3SECDB)`); the
`interactive` arguments are ignored, as there is no polkit agent.

## noctos-hostnamed — `org.freedesktop.hostname1`

Started on demand by the system bus and gone after 30 seconds without callers,
like `noctos-timedated`, and it logs the same way.

| Interface member | illumos source |
|---|---|
| `Hostname` | `uname(2)`, the running name |
| `StaticHostname` | `/etc/nodename`, the name `svc:/system/identity:node` sets at boot |
| `SetStaticHostname` | writes `/etc/nodename`, replaces the old name on the loopback lines of `/etc/inet/hosts` (the name itself and the name followed by a domain; nothing else in the file), then sets the running name with `sethostname(3C)` |
| `SetHostname` | the running name only |
| `KernelName`, `KernelRelease`, `KernelVersion` | `uname(2)` |
| `OperatingSystemPrettyName`, `OperatingSystemCPEName`, `OperatingSystemHomeURL` | `/etc/os-release` |
| `HardwareVendor`, `HardwareModel` | `smbios -t SMB_TYPE_SYSTEM` (Manufacturer, Product) |
| `PrettyHostname`, `Chassis`, `Deployment`, `Location` | empty; their setters answer `NotSupported` (illumos has no `/etc/machine-info`). `IconName` is `computer` |

A name must be at most 64 bytes of letters, digits and `-` in labels separated
by single dots. Reading is open to everyone. Renaming is allowed to root and
to users holding the RBAC authorisation `solaris.system.maintenance`: illumos
has no authorisation for the host name, and until NoctOS defines one the right
to take the machine into maintenance mode stands for "administers this
machine" (one constant, `AUTH_HOSTNAME`).

## noctos-localed — `org.freedesktop.locale1`

Started on demand by the system bus and gone after 30 seconds without callers,
like the two above, and it logs the same way.

On illumos the system locale is a set of `LANG=` and `LC_*=` lines in
`/etc/default/init`, beside `TZ=`. init reads the file at boot and hands the
variables to everything it starts, so a change reaches services at the next
boot; a desktop session picks it up at the next login if its start script
reads the file (NoctOS's does).

| Interface member | illumos source |
|---|---|
| `Locale` | the `LANG`, `LC_CTYPE`, `LC_NUMERIC`, `LC_TIME`, `LC_COLLATE`, `LC_MONETARY`, `LC_MESSAGES` and `LC_ALL` lines of `/etc/default/init`, as `VARIABLE=locale`; empty when none is set |
| `SetLocale` | rewrites those lines: the variables named are set, the others removed, every other line of the file kept. A locale must be `C`, `POSIX` or a directory in `/usr/lib/locale`. glibc's extra categories (`LC_PAPER`, `LC_NAME`, `LC_ADDRESS`, `LC_TELEPHONE`, `LC_MEASUREMENT`, `LC_IDENTIFICATION`) and `LANGUAGE` are accepted and not kept: illumos's C library has no such categories |
| `X11Layout` …, `VConsoleKeymap` …, `SetX11Keyboard`, `SetVConsoleKeyboard` | empty, and `NotSupported`: the console keyboard is `kbd(1)`'s, the desktop's layout its own setting |

Reading is open to everyone. Changes are allowed to root and to users holding
`solaris.system.maintenance`, as for the host name and for the same reason
(constant `AUTH_LOCALE`).

## noctos-chkpwd and pam_noctos_chkpwd — password check for unprivileged programs

Not a bus service: a PAM module and its helper (crate `chkpwd`).

illumos's `pam_unix_auth` and `pam_unix_account` read `/etc/shadow`
themselves, so a program that runs as an ordinary user and checks that
user's password through PAM (a lock screen) is refused. Linux's `pam_unix`
hands the check to a set-uid helper, `unix_chkpwd`, in that case; illumos has
no counterpart. These two are one:

- **`noctos-chkpwd`**, installed set-uid root. It takes no arguments, reads
  one password from standard input (not a terminal), and runs PAM's password
  and account steps as root for the **caller's own account only**, under the
  PAM service `noctos-chkpwd` (which follows `other` unless `/etc/pam.conf`
  gives it lines of its own). It answers with its exit status and takes a
  second longer to report a wrong password.
- **`pam_noctos_chkpwd.so`**, for the service of the unprivileged program.
  Its auth step passes the password PAM has collected to the helper; its
  account step returns what the helper's account step said, and refuses if
  auth did not run through the module. A user name other than the caller's
  is refused, for every caller: a lock screen run by root checks root's
  password, and a root program that logs other users in is refused and must
  use the system's own modules. Auth and account never answer `PAM_IGNORE`.

`/etc/pam.conf`, for a service `SERVICE`:

    SERVICE auth    requisite pam_authtok_get.so.1
    SERVICE auth    required  <libdir>/security/$ISA/pam_noctos_chkpwd.so
    SERVICE account required  <libdir>/security/$ISA/pam_noctos_chkpwd.so

Both log to syslog's `auth` facility.

### Files to install

- `noctos-chkpwd` → `<libexecdir>/`, owner root, set-uid. The module has
  that path compiled in: `/opt/noct/libexec/noctos-chkpwd`, or the value of
  `NOCTOS_CHKPWD_HELPER` at build time.
- `libpam_noctos_chkpwd.so` → `<libdir>/security/64/pam_noctos_chkpwd.so`

For each service (`timedated`/`timedate1`, `logind`/`login1`, `hostnamed`/`hostname1`, `localed`/`locale1`):

- `noctos-timedated`, `noctos-logind`, `noctos-hostnamed`, `noctos-localed` → `<libexecdir>/`
- `localed/data/org.freedesktop.locale1.service.in` and
  `localed/data/org.freedesktop.locale1.conf`, and
- `hostnamed/data/org.freedesktop.hostname1.service.in` and
  `hostnamed/data/org.freedesktop.hostname1.conf`, and
- `logind/data/org.freedesktop.login1.service.in`,
  `logind/data/org.freedesktop.ConsoleKit.service.in` (a second service
  file for the same program) and
  `logind/data/org.freedesktop.login1.conf`, in the same way as:
- `timedated/data/org.freedesktop.timedate1.service.in` →
  `<datadir>/dbus-1/system-services/org.freedesktop.timedate1.service`
  (replace `@LIBEXECDIR@`)
- `timedated/data/org.freedesktop.timedate1.conf` →
  `<datadir>/dbus-1/system.d/org.freedesktop.timedate1.conf`; the bus must
  reload its configuration afterwards.

### Building

    cargo build --release --locked

Needs the illumos `libsecdb` (for `chkauthattr`), part of the base system.

## License

CDDL-1.0; see `LICENSE`.
