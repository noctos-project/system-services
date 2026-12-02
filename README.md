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
| `LockSession`, `Session.Lock`/`Unlock` | emit the `Lock`/`Unlock` signals a lock screen waits for; allowed to the session's user and root |
| `Inhibit` | hands out a lock (a pipe's read end) and records it; nothing is delayed or blocked by it yet |

Not provided: device hand-over (illumos's `/etc/logindevperm` does that at
login), the `self` and `auto` object paths, multi-seat, session
termination. Sessions are read again on each call; `SessionNew` and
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

### Files to install

For each service (`timedated`/`timedate1`, `logind`/`login1`):

- `noctos-timedated`, `noctos-logind` → `<libexecdir>/`
- `logind/data/org.freedesktop.login1.service.in` and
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
