# system-services

D-Bus system services for NoctOS, an illumos distribution: native providers
of the `org.freedesktop.*1` interfaces that desktop software (COSMIC Settings
and its applets) expects, built on what illumos has instead of systemd.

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

- `noctos-timedated` → `<libexecdir>/noctos-timedated`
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
