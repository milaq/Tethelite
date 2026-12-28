# Tethelite SMS Gateway

An SMS gateway for the following compact stacked hardware combination:
- **LilyGO T-ETH-Elite (ESP32-S3)**
- **T-ETH-Elite LTE Shield**
- **SIMCom A7670E modem**

It exposes a web UI plus an HTTP/HTTPS API that can send SMS from any
script on the network. It supports the usual SMS gateway features like
user quota and SMS and email forwarding.

The firmware is pure ESP-IDF (no Arduino) and stores all configuration,
accounts, API keys, certificates and received messages in NVS without any
filesystem.

<p align="center">
  <img src="assets/t-eth-elite.jpg" alt="T-ETH ELite" width="32%" />
  <img src="assets/t-eth-lte.jpg" alt="T-ETH LTE Shield" width="32%" />
  <img src="assets/SIMComA7670E.png" alt="SIMCom A7670E" width="32%" />
</p>

## Hardware

The pins below are internal interconnects between the ESP32-S3, the W5500 on
the T-ETH-Elite main board, and the A7670E on the stacked LTE Shield. With the
correct stacked hardware they are already wired — this table documents the
firmware's fixed assignments, not free expansion GPIOs. Do not repurpose them.

| Function | Pins |
| --- | --- |
| W5500 Ethernet (SPI3) | SCLK 48, MISO 47, MOSI 21, CS 45, INT 14, RST — |
| A7670E UART1 | RX 4, TX 6, PWRKEY 3, DTR 5, RING 1 @ 115200 |
| Status LED | GPIO 38 |

**Storage:** 16 MB flash — 512 KB NVS + 4 MB factory app.

Ethernet is the primary network path (DHCP by default). WiFi is optional and is
configured exclusively at runtime in the web UI; it is only brought up after
Ethernet has been without an address for 15 seconds, and returns to standby once
Ethernet has been stable for 10 seconds.

### Status LED

GPIO 38 is driven directly (no PWM). The pattern reflects overall health:

| State | Pattern | Cycle |
| --- | --- | --- |
| Network, modem, SIM and registration ready | 3.9 s on, 0.1 s off | 4.0 s |
| Network up, but modem, SIM or registration not ready | 0.5 s on, 0.5 s off | 1.0 s |
| No network | 0.1 s on, 0.1 s off | 0.2 s |

Registration means `+CREG` reporting home (`1`) or roaming (`5`); the status
is refreshed with `AT+CREG?` once a minute, so the LED can lag a lost network
by up to that long.

### Case

You can find a 3D-printable case in the subfolder `case`.

<img src="assets/3dcase.png" alt="3D printed case" width="50%" />

## Building

```sh
pio run
```

The web UI is `src/webui.html`. `tools/embed_webui.py` runs automatically before
each build and regenerates `src/webui_embed.c`, which is what gets linked into
the firmware. Do not edit `webui_embed.c` by hand.

Flashing is intentionally left to the operator:

```sh
pio run -t upload
```

## First boot

1. Connect Ethernet. The device gets a DHCP lease and a hostname derived from
   its MAC address (for example `smsgw-a1b2c3`).
2. Optionally watch the serial console at 115200 baud to see the address.
3. Open `http://<address>/`. The first visit asks you to create the first
   administrator account.
4. Sign in, then configure SMSC, WiFi fallback, NTP/DNS, SMTP and forwarding
   rules under **Settings**.

HTTPS is enabled by default. If no certificate is stored, the firmware generates
a self-signed EC P-256 certificate for the device hostname, `smsgateway.local`
and the current IP address once the network is up. HTTP on port 80 always stays
available; redirecting HTTP to HTTPS is an opt-in setting. Custom certificates
and keys can be uploaded in PEM form. The HTTPS listener accepts TLS 1.2 and
1.3 by default; **Require TLS 1.3** under Settings restricts it to TLS 1.3,
rejecting clients that only support 1.2. Outgoing SMTP is unaffected and keeps
TLS 1.2 support.  In either version the server never offers 8-byte
authentication tags (the AES-CCM_8 suites).

## Web UI

* **Dashboard** — modem, network, time, certificate, inbox and quota status.
  Admins also see the carrier billing counter and the modem's supported network
  modes and preferred mode.
* **Send SMS** — queue a message and follow its delivery state.
* **Inbox** — stored received messages and forwarding state. Admins can also
  delete individual messages or all messages.
* **Forwarding** — rules that forward received SMS to an email address or to
  another phone number. Templates support `{from}`, `{text}`, `{time}` /
  `{ts}`, `{id}` and `{hostname}`. Matching is a case-insensitive literal
  substring, not a regex. `{ts}` expands to the raw UTC timestamp
  (`2026-12-09T18:54:08Z`) while `{time}` expands to the same instant in a
  readable form (`2026-12-09 18:54:08 UTC`). The default SMS body is
  `{from}: {text}` and the default email body is
  `SMS from {from} at {time}:\n{text}`. Messages can optionally be deleted
  after all matching rules succeed. Failed rules are retried every 300 seconds
  for up to 3600 seconds by default. Retries can be disabled with the
  **Retry failed forwards** checkbox under **Forwarding**; the interval is at
  least 30 seconds and the window must be longer than the interval.
* **Users** — add/remove accounts, set roles and monthly SMS quotas.
* **API Keys** — create bearer tokens (shown once), enable/disable or delete.
* **Settings** — hostname, Ethernet/WiFi, NTP/DNS, modem/SIM (including the
  preferred network mode), SMTP, HTTPS and certificate management.

All timestamps are stored and returned by the API in UTC. The web UI renders
the dashboard clock, inbox, SMS job, API key and carrier billing reset times in
the browser's local timezone, so two viewers in different zones will see the
same instants with different wall-clock times. The log view and certificate
validity dates stay in UTC, and forwarding templates always expand to UTC.

Roles are `admin` and `user`. A `user` can send SMS, view the inbox, see
filtered status, manage their own password and API keys, but cannot change
device configuration or manage messages. Only an `admin` can delete individual
messages or all inbox messages. Changing a user's role signs that user out; an
admin cannot change their own role, and editing an admin's role requires
another admin.

## Script API

Create an API key in the web UI, then send an SMS in a single request:

```sh
curl -X POST https://<gateway>/api/send \
  -H "Authorization: Bearer tg_xxxxxxxx_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" \
  -H "Content-Type: application/json" \
  -d '{"to":"+15551234567","text":"Hello from my script"}'
```

`POST /api/send` never waits for the modem. It returns `202 Accepted` with a job
id:

```json
{"ok":true,"id":"a1b2c3d4e5f6","state":"QUEUED"}
```

Poll the job:

```sh
curl "https://<gateway>/api/job?id=a1b2c3d4e5f6" \
  -H "Authorization: Bearer <key>"
```

Add `&format=text` to get a single token instead of JSON:
`QUEUED`, `SENDING`, `SENT`, `FAILED`, `REJECTED` or `ERR`.

The same key can read `/api/status`.

Send the key in the `Authorization: Bearer <key>` header (or `X-API-Key`).
The legacy `?apikey=<key>` query parameter on `/api/status`, `/api/send` and
`/api/job` is kept for backward compatibility but is discouraged: URLs can end
up in browser history, proxy logs or screenshots. Use the header instead.

API keys work over HTTPS by default. Plain HTTP can be allowed explicitly in
**Settings → HTTPS** (not recommended). Keys are stored as SHA-256 hashes only.

### Text-mode send

```sh
curl -X POST "https://<gateway>/api/send?format=text" \
  -H "Authorization: Bearer <key>" \
  -H "Content-Type: application/json" \
  -d '{"to":"+15551234567","text":"ping"}'
# QUEUED
```

### Connection limits

The gateway keeps up to **7 established TCP sessions per protocol** — 7 for
plain HTTP and 7 for HTTPS, so up to 14 at once. That is a limit on open
connections, **not** on concurrent or total requests: `POST /api/send` returns
`202` in milliseconds, so a handful of slots serves many clients. Short-lived
connections are recycled immediately, and throughput is bounded by request
processing, not by the slot count.

When all slots for a protocol are in use, a new connection is not rejected. The
server closes the least-recently-used idle session to make room, and the new
connection waits in the listen backlog. The evicted client sees a closed
keep-alive socket and reconnects on its next request.

An idle keep-alive connection keeps its slot until the client closes it; TCP
keepalive probes only reclaim connections whose peer has disappeared. The
dashboard's `Clients` row shows current usage as `HTTP n, HTTPS m`.

Client guidance:

* Prefer one request per connection, or at most 1–2 pooled connections per
  client. Dozens of intermittent clients can share these slots comfortably.
* On plain HTTP, closing after each response frees the slot immediately and
  avoids the server evicting a connection you were about to reuse.
* On HTTPS, reusing a connection is cheaper than reconnecting: each new TLS
  handshake is comparatively expensive.
* Treat a `connection reset` on `POST /api/send` as safe to retry once. The
  reset happens before the request is serviced, so no duplicate SMS is created.

## Notes

* Messages longer than a single SMS are split into concatenated parts; every
  part counts as one unit against the sender's monthly quota.
* Quota failures are rejected before the job is queued; failures during sending
  refund the unsent parts.
* The gateway also counts every successfully sent SMS part for carrier billing.
  This counter is informational and never blocks a send. It resets at 00:00 UTC
  on a configurable day (1–28) under **Settings → Modem & SIM**, and includes
  forwarded messages. The dashboard shows that reset instant in the browser's
  timezone. It is separate from the per-user monthly quota.
* Forwarded messages do not consume a user's quota and are capped at 20 per
  hour. A loop guard prevents forwarding messages that originate from the
  gateway's own number (`AT+CNUM`).
* Forwarding retries apply only to the rules that failed; rules that already
  succeeded are never resent. A rule counts as delivered only once the modem
  has actually accepted the SMS (or the SMTP server has accepted the email),
  not merely when it was queued. Each attempt uses the current rule, SMTP and
  network settings, and a rule deleted or disabled during the retry window is
  dropped and treated as not delivered. The inbox shows a yellow
  `forward retrying` badge while a message is pending. Pending sends and
  retries are kept in RAM, so a reboot ends them and leaves the message marked
  `forward failed` or `partial forward` (or unforwarded if the reboot lands
  during the very first send). The retry window and interval are read live, so
  changing them affects messages that are already pending; disabling retries
  ends pending retries and leaves the message marked failed or partial. Both
  values are in seconds, the interval is at least 30 seconds, and the window
  must always be greater than the interval. Email forwarding runs on its own
  task, so a slow SMTP server does not stop new messages from being matched or
  forwarded.
* Some A7670E variants do not expose SMS support. The firmware detects this,
  reports `smsSupported: false` and keeps the rest of the UI usable.
* The dashboard's **Network type** row shows the active access technology
  (`LTE`, `2G`, `3G` or `no service`) with the serving band in parentheses
  (`LTE (B3)`, `2G (GSM 900)`) as reported by `AT+CPSI?`; if the firmware does
  not answer `AT+CPSI?`, `AT+COPS?` is used for the technology without a band.
  It refreshes with the same 60 s poll as signal and operator.
* Admins also see **Supported modes** (what `AT+CNMP=?` reports the modem can
  do) and **Enabled modes** (the modes allowed by the preferred mode currently
  in effect). The `Number` row is shown to every signed-in user.
* The A7670E-FASE is documented as LTE-FDD B1/B3/B5/B7/B8/B20 plus GSM 900/1800
  and has no WCDMA, so the settings offer `Automatic`, `2G only` and `LTE only`.
  3G is only ever shown if a module reports it, and is not selectable.
* **Settings → Modem & SIM → Network mode** applies `AT+CNMP` (`2` automatic,
  `13` GSM only, `38` LTE only). Forcing a mode re-registers the modem and can
  interrupt SMS briefly; the setting is saved in device NVS and re-applied on
  boot, including restoring automatic mode after a factory reset. Support is
  detected at runtime, so a mode the exact module does not advertise is
  disabled. The SIM and carrier can still lack coverage in that mode, which is
  why selecting 2G is not a guarantee of registration.
* If the SIM stops being detected, the firmware retries in the background:
  every minute for 5 minutes using a soft `AT+CFUN` cycle, then every
  5 minutes until 1 hour, then every 15 minutes until 24 hours have elapsed.
  After that it stops and a manual **Restart modem** is required. A PIN- or
  PUK-locked SIM is reported as `sim locked` and is not restarted
  automatically.
* SMTP supports unencrypted connections, STARTTLS, and implicit TLS, with
  AUTH PLAIN/LOGIN, a system CA bundle, a custom CA, or an explicit insecure
  mode.
* All modem traffic is serialized through one modem task, so HTTP requests never
  race each other on the UART.

## Usage of AI

This project was built with assistance from the following AI code generation tools:
- DeepSeek-V4.1-Flash-1017
