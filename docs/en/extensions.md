# Extensions

[Documentation index](README.md) · [Deutsch](../de/extensions.md)

Extensions connect devices, services and views that Ironwatch does not know out of the box – a router, a
storage system, an application with an HTTP API – **without code and without an extra container**. A package
is a single YAML (or JSON) file. Ironwatch reads it and then

- shows a **form** for each device/service you add (address, user, password …),
- **polls** it with its built-in request engine (HTTP/HTTPS, JSON, XML/SOAP, plain text, Prometheus format,
  SNMP v1/v2c/v3, Network UPS Tools),
- interprets the **syslog messages** of network devices, if the package has rules for them,
- stores the values like any other metric, shows **facts and charts on the detail page** and in **dashboards**,
- evaluates the **alert rules** that come with the package.

Packages contain no executable code, only descriptions; uploading them is safe. Passwords entered in the form
are stored encrypted.

## Using extensions

![Extensions](../images/en/extensions.png)

*Settings → Extensions*

- **Catalog:** ready-made packages from the [extension catalog](../../extensions/) – click *Install*. When a
  newer version is published, the button shows *Update to …*. The default catalog is the state of the
  repository at the release tag of the running version (e.g. `v0.1.21`), not the `main` branch: new packages
  appear with the next Ironwatch update. It is built into Ironwatch and needs no access to GitHub (it also
  works without internet access). A different catalog (e.g. of a partner) can be configured under
  *Catalog and network access*.
- **Update available:** Ironwatch compares the installed packages with the catalog once an hour. A package with a
  newer version gets the badge *Update to … available* on its card, and the alert rule *Extension update
  available* (warning, under *Settings → Alert rules*) notifies the administrators' channels **once per new
  version** – not again on every check, not again while the catalog is unreachable or its signature is invalid.
  The alert resolves (15 minutes) after the update is installed; a later version notifies again. Tenant channels
  never receive it. While the catalog is unreachable or blocked, the check uses the versions of its last good check, so
  an upgrade by upload still resolves the alert. With several core instances the check result is shared through the
  database.
- **Publisher signature:** the catalog section shows whether the catalog is *Built into this release*, from a
  *Verified publisher*, *Unsigned* or has an *invalid signature* – see
  [Signed catalogs](#signed-catalogs). The card of a package installed from the catalog shows the same label.
- **Upload package:** install a `.yaml`/`.json` file. If it is invalid, all problems are listed with the field
  they refer to. Uploading a package with the same `id` again updates it; settings of existing devices and alert
  rules are kept.
- **Review before installing:** before a package from the catalog or an upload is installed, Ironwatch shows what
  it contacts – the address you enter per device, further hosts the package names itself (fixed hosts and defaults
  of its address setting) and whether it switches off TLS certificate checks (*always* or *optional* via a setting
  of the device). Only **Install** in this review installs the package. A catalog package that changes between
  review and installation is refused. The hosts and an always-disabled TLS check also appear on the card of an
  installed package.
- **Add device / Add service:** fill in the form, press **Test connection** – it polls once and shows every
  request with its HTTP status and all values found – then **Save**. Within a minute the device appears in the
  system list with its own detail page.
- **Enable/disable** a package stops polling and its alert rules; **Delete** removes it with its devices and rules.
![Form with test result](../images/en/extension-test.png)

- Alert rules of a package appear under *Settings → Alert rules* and can be adjusted like built-in rules.
- Dashboards of a package appear under **Dashboards** in the main menu.

**Where polling runs – *Polled by*:** **Central** means the Ironwatch server polls the device itself; it must be
reachable from there. Devices in other networks (a customer's router behind NAT, a service in a branch office)
are polled by a **site collector** in that network: choose it under *Polled by*. The collector's runner fetches its
devices from Ironwatch, polls them locally and sends the results back; *Test connection* also runs on the
collector, so the test shows exactly what the collector can reach. Install a site collector as described in
[Connecting systems](connecting.md#6-site-collectors-for-remote-networks); collectors installed before this feature
get the runner by running the install command again.

**What the Ironwatch server may reach:** requests of centrally polled packages (and *Test connection*) run in the
Ironwatch core, inside the stack network. So that a package cannot read or change the stack's own data, the core
checks every connection when it is made – on the address actually dialled, so a host name that later resolves to
another address (DNS rebinding) is caught too. Always blocked:

- loopback (`127.0.0.0/8`, `::1`) and the unspecified address,
- link-local addresses (`169.254.0.0/16`, `fe80::/10`), including the cloud metadata service `169.254.169.254`,
- the stack network `IRONWATCH_SUBNET` (default `10.182.0.0/24`) and the current addresses of the stack services
  (`victoriametrics`, `postgres`, `core`, …).

Devices in private networks (`10.x`, `172.16–31.x`, `192.168.x`, `fd00::/8`) and the internet stay reachable.
Exceptions are set under *Settings → Extensions → Catalog and network access → Allowed internal targets*, one per
line: `host:port` (e.g. `vsphere-exporter:9752`), `host` (any port) or a CIDR range (e.g. `10.182.0.50/32`). By
default only the vSphere exporter of the stack is allowed. An exception applies to every package and notification
channel, so allow only what you trust. Site collectors are not restricted: they poll the network they are
installed in, including `127.0.0.1` on the collector itself.

The same check applies to notification channels (webhook, ntfy server, e-mail server); the ntfy server bundled
with the stack is always reachable. Failed channel tests show only the HTTP status, never the response of the
server.

**Where passwords go:** values of `password` settings (passwords, API tokens, SNMP communities) are sent only
in `auth`, `headers` and `body` of a request (SNMP: as community or v3 passwords), and only to the address entered
for the device – its setting `url`, `address` or `host`. A package that puts a password into a URL or sends it to
a fixed host is rejected on installation; central polling and site collectors check the target again before each
request (see [Requests](#requests)).

**Tools on your servers:** for software that offers Prometheus metrics (e.g. NiFi, many exporters and
applications), you don't even need a package: add a **Prometheus endpoint** check to a profile
(*Settings → Agents → Profiles*); the agent then reads the metrics directly on the server.

The FRITZ!Box and an Elasticsearch cluster connected via extensions (screenshots with demo data):

![FRITZ!Box](../images/en/fritzbox.png)

![Elasticsearch](../images/en/elasticsearch.png)

## Writing a package

A minimal, complete package for a service with a JSON status API:

```yaml
ironwatch: 1                 # format version
id: my-app                   # unique: a-z, 0-9, -
version: 1.0.0
name: {en: My App, de: Meine App}
description: {en: Health of My App, de: Zustand von Meine App}
author: Example Ltd
license: MIT

device:
  class: service             # service | network
  settings:                  # the form; values are available as {{key}}
    - {key: url, type: text, label: URL, default: "http://localhost:8080", required: true}
    - {key: token, type: password, label: API token}
  collect:
    interval: 60s
    requests:
      - id: health
        url: "{{url}}/api/health"
        auth: {type: bearer, token: "{{token}}"}
        format: json
        metrics:
          - {name: myapp_up, value: status, map: {ok: 1, "*": 0}}
          - {name: myapp_queue_length, value: queue.length}
  views:
    facts:
      - {label: Queue, query: myapp_queue_length, unit: count}
    charts:
      - id: queue
        title: {en: Queue length, de: Warteschlange}
        unit: count
        series: [{query: myapp_queue_length}]
  alerts:
    - id: down
      name: {en: My App unhealthy, de: Meine App gestört}
      query: max by (tenant, site, host) (myapp_up)
      condition: below
      threshold: 1
      severity: critical
      for: 2m
```

Test it: upload it under *Settings → Extensions*, add a service and press *Test connection*.

### Top level

| Field | Required | Meaning |
|---|---|---|
| `ironwatch` | yes | format version, currently `1` |
| `id` | yes | unique id, 2–63 characters `a-z 0-9 -`; uploading the same id again updates the package |
| `version` | yes | e.g. `1.2.0` |
| `name`, `description` | name | text or translations `{en: …, de: …}` (English is the fallback) |
| `author`, `license`, `homepage`, `category` | no | shown in the UI; `homepage` must be an http(s) URL |
| `icon` | no | inline SVG (max. 32 KB), shown as an image |
| `device` | one of both | defines monitored devices/services (below) |
| `dashboards` | one of both | pages in the *Dashboards* menu (below) |

### `device`

| Field | Meaning |
|---|---|
| `class` | `network` – shown as network device; when the required requests fail, the built-in rule *Network device not responding* fires. `service` – application or cloud service. |
| `settings` | form fields: `key`, `type` (`text`, `password`, `number`, `bool`, `select` with `options`), `label`, `help`, `default`, `required`. `password` fields are stored encrypted and never shown again. `name` and `site` are reserved (every instance has them). `showIf: {other_key: "a|b"}` shows the field only while another setting has one of these values. |
| `collect.interval` | 10s – 1h, default 60s |
| `collect.timeout` | for all requests of one poll, default 10s |
| `collect.login` | optional sign-in before the requests, for APIs with session tokens ([below](#login-with-a-session-token)) |
| `collect.requests` | 1–20 requests (below) |
| `views.facts` | key figures on the detail page |
| `views.charts` | charts on the detail page |
| `alerts` | alert rules |
| `syslog` | rules for syslog lines of the devices ([below](#syslog-rules)) |

### Requests

| Field | Meaning |
|---|---|
| `id` | unique name, shown in the test result |
| `method` | `GET` (default), `POST`, `PUT` |
| `url` | `http://…`, `https://…` or a setting holding the base URL, e.g. `{{url}}/api/status` |
| `headers`, `body` | optional; templates allowed |
| `auth` | `{type: basic, username, password}`, `{type: digest, …}` (e.g. FRITZ!Box), `{type: bearer, token}` or `{type: login}` (the token of [`collect.login`](#login-with-a-session-token)) |
| `insecureTLS` | `true` or a `bool` setting like `"{{skip_tls_verify}}"` to accept self-signed certificates |
| `format` | `json`, `xml` (also SOAP), `text` (regular expressions), `prometheus` (text exposition format), `snmp` ([below](#snmp-requests)), `nut` ([below](#nut-requests)), `modbus` ([below](#modbus-requests)), `bacnet` ([below](#bacnet-requests)) or `mqtt` ([below](#mqtt-requests)) |
| `optional` | `true`: a failure does not mark the device as down (e.g. features only some models have) |
| `metrics` | values to extract (json, xml, text) |
| `include`, `prefix` | only `prometheus`: keep metrics whose name matches the regex, add a prefix |
| `follow` | only `json`: read the documents the answer links to ([below](#following-links)) |

**Templates:** `{{key}}` inserts a setting; `{{key|url}}`, `{{key|xml}}`, `{{key|json}}` escape it for URLs,
XML bodies and JSON bodies. `{{name}}` and `{{site}}` are the instance's name and site.

**Password settings** (`type: password`) may only be used in `auth`, `headers` and `body`, never in `url` or
`insecureTLS`. A request that uses one must go to the device's own address: its `url` has to begin with a
connection setting – `{{url}}` (e.g. `{{url}}/api`), `http(s)://{{address}}` or `http(s)://{{host}}`, optionally
with a port such as `:49000` – declared as a `text` setting. For SNMP the same applies to `snmp.target` (default
`{{address}}`). Packages that need a token in the query string are not supported; send it in a header instead.

### Login with a session token

Some APIs do not accept the password with every request but hand out a session token at a sign-in (e.g. the
OAuth2 password grant of Veeam Backup & Replication). `collect.login` sends such a sign-in once per poll, before
the requests; requests with `auth: {type: login}` then send the token as `Authorization: Bearer <token>`. With
`logout` the session is ended after the last request, so the server does not keep one open session per poll.

```yaml
collect:
  login:
    url: "{{url}}/api/oauth2/token"
    headers: {Content-Type: application/x-www-form-urlencoded}
    body: "grant_type=password&username={{username|url}}&password={{password|url}}"
    insecureTLS: "{{skip_tls_verify}}"
    token: access_token          # path of the token in the JSON answer (default access_token)
    logout: "{{url}}/api/oauth2/logout"
  requests:
    - id: jobs
      url: "{{url}}/api/v1/jobs"
      auth: {type: login}
      format: json
      metrics: [...]
```

| Field | Meaning |
|---|---|
| `url`, `method` (default `POST`), `headers`, `body`, `insecureTLS` | like a request; the answer must be JSON |
| `token` | path of the token in the answer, default `access_token` |
| `logout` | optional URL; a request with the token and the login's headers after the last request |
| `logoutMethod` | `POST` (default) or `DELETE` |
| `header` | header that carries the token, e.g. `Guacamole-Token`; default `Authorization: Bearer <token>` |

The login appears as request `login` in the test result. If it fails, the device counts as down and requests with
`auth: {type: login}` are not sent; HTTP 400, 401 and 403 are reported as a refused login. The token counts as a
credential of the instance: login, logout and every request with `auth: {type: login}` must go to the instance's own
address (`{{url}}`, `{{address}}` or `{{host}}`, as for password settings). The token is kept for one poll only.
Site collectors need Ironwatch 0.1.32 or later for packages with a login, 0.1.33 or later for `header` and
`logoutMethod`.

### Following links

APIs such as Redfish spread one device over documents that link to each other, and the paths differ between vendors
(`/Systems/1`, `/Systems/System.Embedded.1`, …). `follow` reads the documents an answer links to instead of the
answer itself: each entry is a path to a link or a list of links – an OData link `{"@odata.id": "/redfish/v1/Systems/1"}`
or a string – and the steps are followed one after the other. The metrics apply to the documents of the last step.

```yaml
- id: drives
  url: "{{url}}/redfish/v1/Systems"
  auth: {type: basic, username: "{{username}}", password: "{{password}}"}
  format: json
  follow: [Members, Storage, Members, Drives]   # systems → storage collection → controllers → drives
  metrics:
    - {name: x_drive_health, value: Status.Health, map: {OK: 0, Warning: 1, Critical: 2}, labels: {storage: $parent.Id, drive: Name}}
```

- A followed document sees the document that linked to it as `$parent` (`$parent.Id`, `$parent.$parent.Name`);
  elements of `each` see the document they belong to as `$parent`.
- Links are only followed on the same instance: a link must be an absolute path (`/redfish/v1/…`), so scheme, host
  and port stay those of the request. Other links are skipped with a warning. A fragment (`#/Fans/0`) is ignored; a
  path prefix of the request URL (a reverse proxy) is not kept, because links are absolute.
- The followed requests are `GET` with the request's `headers`, `auth` and `insecureTLS`. Within one poll each
  document is fetched only once, even if several requests walk through it.
- A missing link is not an error (e.g. a chassis without power supplies); a request whose steps end without any
  document reports an error. At most 6 steps and 200 documents per request.
- Site collectors need Ironwatch 0.1.34 or later for packages with `follow`.

### SNMP requests

A request with an `snmp` block queries an SNMP agent instead of an HTTP server (`format: snmp` is implied).
Without further fields it uses the standard settings below, which Ironwatch **adds to the form automatically**
when the package does not define them itself:

| Setting | Meaning |
|---|---|
| `address` | host name or IP address, optionally with port (default 161) |
| `snmp_version` | `2c` (default), `3` or `1` |
| `snmp_community` | v1/v2c, `public` if empty (stored encrypted) |
| `snmp_user`, `snmp_auth_protocol`, `snmp_auth_password`, `snmp_priv_protocol`, `snmp_priv_password`, `snmp_context` | v3; without an authentication password `noAuthNoPriv`, without a privacy password `authNoPriv` |

The form only shows the fields of the chosen version (see `showIf`). Fields of the `snmp` block override the
standard settings and are templates: `snmp: {version: "2c", community: "{{community}}"}` uses a fixed version and a
setting of the package. With a fixed version, only the fields of that version are added.

SNMP metrics use `oid` or `walk` instead of `value`:

```yaml
- id: ups
  snmp: {}
  metrics:
    - {name: ups_battery_charge_percent, oid: 1.3.6.1.2.1.33.1.2.4.0}       # one value
    - {name: ups_on_battery, oid: 1.3.6.1.2.1.33.1.4.1.0, map: {"5": 1, "*": 0}}
    - name: ups_info                                                        # info metric with labels
      oid: 1.3.6.1.2.1.33.1.1.2.0
      const: 1
      labels: {model: 1.3.6.1.2.1.33.1.1.2.0, firmware: 1.3.6.1.2.1.33.1.1.3.0}
    - name: if_in_octets                                                    # table column: one series per row
      walk: 1.3.6.1.2.1.2.2.1.10
      labels: {ifindex: index, ifname: 1.3.6.1.2.1.2.2.1.2}
```

- `oid` – numeric OID of a single value (`.0` for scalars). Labels name further OIDs.
- `walk` – OID of a table column; every row becomes a series. Labels are `index` (the row index) or another
  column of the same table, whose value in the same row is used. An empty table is reported as a warning unless the
  metric is `optional` (e.g. an alarm table that only has rows while an alarm is active).
- Numbers (Integer, Counter, Gauge, TimeTicks in hundredths of a second) are taken as they are – use `scale`,
  e.g. `0.01` for TimeTicks → seconds. Text values can be turned into numbers with `map`; binary values such as MAC
  addresses become `00:1a:2b:…`.
- OIDs a device does not have are reported as a warning in the test result; put them in an `optional` request.

The core sends SNMP through the same network guard as HTTP requests. Devices in other networks are polled by
the site collector (*Polled by*); site collectors need version 0.1.18 or later for SNMP packages.

### NUT requests

A request with a `nut` block reads the variables of one UPS from a [Network UPS Tools](https://networkupstools.org)
server (upsd) over its own TCP protocol (`format: nut` is implied). Ironwatch sends only the read-only command
`LIST VAR <ups>` and then `LOGOUT` – no login, no commands that change anything.

| Field | Meaning |
|---|---|
| `nut.target` | NUT server as `host` or `host:port` (default port 3493); default `{{address}}` |
| `nut.ups` | UPS name from `ups.conf` (`upsc -l` lists them); default `{{ups}}` |

The settings `address` and `ups` are added to the form automatically when the package does not define them.
Metrics name a variable in `value`, e.g. `battery.charge`; labels may name variables as well. The flags of
`ups.status` are available as `ups.status.OL`, `ups.status.OB`, `ups.status.LB`, `ups.status.RB` and so on: `1`
while the flag is set, `0` otherwise.

```yaml
requests:
  - id: ups
    nut: {}
    metrics:
      - {name: myups_on_battery, value: ups.status.OB}
      - {name: myups_charge_percent, value: battery.charge, optional: true}
      - {name: myups_info, const: 1, labels: {model: device.model}}
```

Variables a UPS does not report are a warning unless the metric is `optional`. Answers such as `ERR UNKNOWN-UPS` or
`ERR DATA-STALE` appear as the request's error. NUT requests go through the network guard like HTTP requests; TLS
(`STARTTLS`) and servers that require a login for reading are not supported. Site collectors need version 0.1.33 or
later for NUT packages.

### Modbus requests

A request with a `modbus` block reads registers of a Modbus TCP device – UPS cards, generator and ATS
controllers, energy meters, sensors, or serial Modbus RTU devices behind a Modbus TCP gateway (`format: modbus` is
implied). The client is **read-only by construction**: it only knows the function codes 1 to 4 (read coils,
discrete inputs, holding registers, input registers); there is no code path that writes. Modbus has no
authentication, so poll such devices from a site collector inside their network rather than opening it up.

```yaml
requests:
  - id: status
    modbus:
      reads:
        - {name: battery_charge, function: input, address: 30, type: uint16, scale: 0.1}
        - {name: output_power, function: holding, address: 120, type: float32, order: cdab}
        - {name: on_battery, function: discrete, address: 4}
        - {name: alarm_fan, function: holding, address: 200, type: bits, bit: 3}
        - {name: serial, function: holding, address: 300, type: string, count: 8}
    metrics:
      - {name: myups_battery_charge_percent, value: battery_charge}
      - {name: myups_output_power_watts, value: output_power, labels: {phase: "'L1'"}}
      - {name: myups_on_battery, value: on_battery}
      - {name: myups_info, const: 1, labels: {serial: serial}}
```

| Field | Meaning |
|---|---|
| `modbus.target` | device or gateway as `host` or `host:port` (default port 502); default `{{address}}` |
| `modbus.unit` | unit identifier (slave address) 0–255, a number or a setting; default `{{unit}}` |
| `modbus.base` | `0` (default): addresses are protocol addresses; `1`: addresses count from 1 as in many manuals |
| `modbus.gap` | merge reads that are at most this many registers apart into one request (default `0`: only adjacent ones) |
| `modbus.pause` | pause between two requests for slow devices and gateways, e.g. `100ms` (at most `5s`) |
| `modbus.reads` | 1 to 200 values, see below |

Each read:

| Field | Meaning |
|---|---|
| `name` | identifier; metrics name it in `value`, labels may name string reads |
| `function` | `coil` (1), `discrete` (2, discrete inputs), `holding` (3, holding registers), `input` (4, input registers) |
| `address` | register or coil address as in the register map (decimal or `0x…`), see `base` |
| `type` | `uint16` (default for registers), `int16`, `uint32`, `int32`, `uint64`, `int64`, `float32`, `float64`, `string` (`count` registers), `bits` (one bit of a register, `bit` 0–15), `bool` (register not zero; the only type for coils and discrete inputs) |
| `order` | byte order of multi-byte values on the wire, for the big-endian value ABCD: `abcd` (default, high word first), `cdab` (low word first), `badc` (bytes in each word swapped), `dcba` |
| `scale`, `offset` | numeric types: value = raw × scale + offset, e.g. `scale: 0.1, offset: -40` |

The settings `address` and `unit` (number, default 1) are added to the form automatically when the package does
not define them. Metrics name a read in `value`; `scale` and `map` of the metric apply as usual. Labels name a
read (usually a `string`) or fixed text in single quotes, such as `phase: "'L1'"` – registers have no names, so
labels like the phase are written into the package.

Reads of the same function are merged into as few requests as possible (at most 125 registers or 2000 coils
each). **Test connection** lists every read with its address, raw registers and decoded value, e.g.
`output_power (holding 120) [0x0000 0x4348] = 200` – that is the quickest way to find the right `base`, `type` and
`order`, because vendor register maps are often off by one. An exception answer (e.g. *illegal data address*) is
reported for that block and the other blocks are still read; a timeout, a closed connection or an answer with the
wrong transaction ID or unit fail the request. Modbus requests go through the network guard like HTTP requests.
Site collectors need version 0.1.34 or later for Modbus packages.

### BACnet requests

A request with a `bacnet` block reads properties of BACnet/IP objects – building automation such as cooling units
(CRAC/CRAH, in-row coolers, chillers), air handling, heating and the controllers of these systems, also BACnet MS/TP
devices behind a BACnet router (`format: bacnet` is implied). The client is **read-only by construction**: the only
confirmed services it can encode are *ReadProperty* and *ReadPropertyMultiple*, the only unconfirmed one is
*Who-Is*; there is no code path for *WriteProperty*, commands or any other service. BACnet/IP has no
authentication, so poll such devices from a site collector inside the building network.

```yaml
requests:
  - id: unit
    bacnet:
      device: "{{device_instance}}"
      reads:
        - {name: supply, object: analog-input:1}
        - {name: supply_fault, object: ai:1, property: status-flags, bit: 1}
        - {name: setpoint, object: "{{setpoint_object}}"}
        - {name: alarm, object: binary-input:2}
        - {name: mode, object: msv:4}
        - {name: vendor, object: device, property: vendor-name}
    metrics:
      - {name: mycrac_supply_celsius, value: supply}
      - {name: mycrac_supply_fault, value: supply_fault}
      - {name: mycrac_setpoint_celsius, value: setpoint, optional: true}
      - {name: mycrac_alarm, value: alarm}
      - {name: mycrac_info, const: 1, labels: {vendor: vendor}}
```

| Field | Meaning |
|---|---|
| `bacnet.target` | device or BACnet router as `host` or `host:port` (default port 47808); default `{{address}}` |
| `bacnet.device` | device instance (0–4194302), a number or a setting; only needed for the device object and discovery. Without it the device object is read with the wildcard instance 4194303 |
| `bacnet.network`, `bacnet.mac` | for a device behind a BACnet router: its network number (1–65534) and its address there (MS/TP 0–254, or hex bytes such as `c0a80a32bac0`) |
| `bacnet.discover` | `true` or a `bool` setting: send *Who-Is* to the target first and read the device that answers with *I-Am*. On a site collector the target may be the broadcast address of the local subnet (e.g. `192.0.2.255`), and the collector listens on the BACnet port (shared with other BACnet software where possible), because many devices broadcast their *I-Am* there – only for *Who-Is*/*I-Am* and one discovery at a time; the reads then use a port of their own. The central Ironwatch only sends *Who-Is* to the address itself and only sees devices that answer the sender |
| `bacnet.batch` | properties per *ReadPropertyMultiple* request (default 16, at most 50); `1` reads every property with *ReadProperty* |
| `bacnet.reads` | 1 to 200 properties, see below |

Each read:

| Field | Meaning |
|---|---|
| `name` | identifier; metrics name it in `value`, labels may name text properties |
| `object` | `type:instance` – `analog-input`, `analog-output`, `analog-value`, `binary-input`, `binary-output`, `binary-value`, `multi-state-input`, `multi-state-output`, `multi-state-value` (short `ai`, `ao`, `av`, `bi`, `bo`, `bv`, `msi`, `mso`, `msv`) – or `device`. May be a setting such as `"{{supply_object}}"`; a setting left empty skips the read |
| `property` | `present-value` (default), `status-flags`, `event-state`, `out-of-service`, `units`, `reliability`, `object-name`, `description`, `high-limit`, `low-limit`, `number-of-states`, `system-status`, `vendor-name`, `vendor-identifier`, `model-name`, `firmware-revision`, `application-software-version`, `location`, `protocol-revision`, or a property number |
| `index` | array index of an array property |
| `bit` | one flag of a bit string, 0 to 31 – for `status-flags`: 0 in-alarm, 1 fault, 2 overridden, 3 out-of-service. Without `bit` a bit string is a number (bit 0 = 1, bit 1 = 2, …) |

Values become numbers as they come: `real`, `double`, `unsigned`, `signed`, enumerations (binary objects:
0 inactive, 1 active; `event-state`: 0 normal, 1 fault, 2 offnormal, 3 high-limit, 4 low-limit; `units`: the BACnet
engineering unit, e.g. 62 °C, 64 °F, 98 %), booleans 1/0; character strings serve as labels. A `null` gives no
value. Properties of the same object share one read access specification; when a device rejects
*ReadPropertyMultiple* or the answer would need segmentation, Ironwatch reads the properties one by one. A device
that fails a whole *ReadPropertyMultiple* because of one unknown object or property gets that batch read property
by property, so the other values still count.
**Test connection** lists every read with object, property, data type and value, e.g.
`supply (analog-input:1 present-value) real = 19.5`, plus the *I-Am* answer with discovery. Errors of single
properties (*unknown object*, *unknown property*) are reported per read and the others still count; no answer
within three attempts fails the request. Unicast requests go through the network guard like HTTP requests. Site
collectors need version 0.1.36 or later for BACnet packages.

### MQTT requests

A request with an `mqtt` block subscribes to topics on an existing MQTT broker – IoT sensors, Zigbee gateways
(Zigbee2MQTT), Tasmota or Shelly devices, energy meters – and turns the last message of each topic into metrics
(`format: mqtt` is implied). The client speaks MQTT 3.1.1 (also accepted by MQTT 5 brokers) and is **subscribe-only
by construction**: it can encode CONNECT, SUBSCRIBE, PINGREQ and DISCONNECT, there is no code path that publishes. It
subscribes with QoS 0, so it never acknowledges messages either.

Unlike the other request types the connection outlives a poll: the first poll connects and subscribes (retained
messages arrive at once), the broker pushes messages in between, and every poll reads the last message per topic.
A lost connection is re-established in the background (after 5 s, then up to every minute); the values received
before stay until they are stale. Retained messages count from the moment of subscribing (the broker does not say
when they were sent), and when the broker repeats an unchanged retained message after a reconnect it keeps its age –
a sensor that died long ago does not look fresh again. Empty messages carry no value (an empty retained message
clears the topic). The subscription ends at once when the instance is deleted, disabled, moved to a collector or its
settings change, after a connection test that opened it, and otherwise when the instance has not been polled for
three intervals (at least 5 minutes).

```yaml
requests:
  - id: sensors
    insecureTLS: "{{skip_tls_verify}}"
    mqtt:
      tls: "{{tls}}"
      username: "{{username}}"
      password: "{{password}}"
      topics: ["zigbee2mqtt/+", "tele/+/SENSOR"]
      stale: 90m
    metrics:
      - {name: mysensor_temperature_celsius, each: "zigbee2mqtt/+", value: temperature, optional: true, labels: {sensor: $topic.1}}
      - {name: myplug_power_watts, each: "tele/+/SENSOR", value: ENERGY.Power, labels: {plug: $topic.1}}
      - {name: mysensor_stale, value: $stale, labels: {topic: $topic}}
```

| Field | Meaning |
|---|---|
| `mqtt.target` | broker as `host` or `host:port` (default 1883, with TLS 8883; `mqtts://host` switches TLS on); default `{{address}}` |
| `mqtt.tls` | `true` or a `bool` setting: connect with TLS. `insecureTLS` of the request skips the certificate check |
| `mqtt.username`, `mqtt.password` | sign-in at the broker (optional) |
| `mqtt.clientCert`, `mqtt.clientKey` | client certificate and key (PEM, only with TLS) for brokers that require one |
| `mqtt.ca` | CA certificate (PEM) of a broker certificate from a private CA |
| `mqtt.topics` | 1 to 32 topic filters; `+` stands for one level, `#` at the end for any number |
| `mqtt.stale` | a topic without a message for this long is stale: a duration (`90m`) or minutes (`90`), default 1 hour |

Metrics apply to every topic of the subscription, or with `each` only to the topics that match this topic filter.
`value` and `labels` are paths in the JSON payload as for `format: json`; `.` is the whole payload – for plain
payloads such as `21.5` or `ON` (with a `map`). In addition every topic has `$topic` (the topic), `$topic.N` (level N,
counted from 0; `-1` is the last), `$age` (seconds since the last message), `$stale` (1 when it is older than
`stale`) and `$staleAfter` (the stale time in seconds, for alert rules). Stale topics give no values any more, only `$age` and `$stale` – so an alert can tell a sensor that stopped
reporting from a value that does not change. Fields a payload does not have give a warning unless the metric is
`optional`. The instance is down while there is no connection to the broker (and no values from before), when
every topic is stale (the broker answers, but nothing publishes any more), and when no message at all arrived for
longer than `stale` after subscribing.

At most 2000 topics are kept per subscription, messages larger than 64 KB are skipped (counted in the test output).
Password settings may be used in `username`, `password` and `clientKey`; the broker must then be the instance's own
address. Since setting fields are single lines, PEM blocks may be pasted with spaces instead of line breaks.
Connections go through the network guard like HTTP requests. Site collectors need version 0.1.36 or later for MQTT
packages.

### Metrics

| Field | Meaning |
|---|---|
| `name` | Prometheus metric name (`a-z A-Z 0-9 _`); prefix it with your package, e.g. `myapp_` |
| `value` | path to the value (see below); a JSON `null` gives no value and no warning |
| `const` | fixed value instead of `value`, e.g. `1` for info metrics that carry labels |
| `map` | text → number, e.g. `{Up: 1, "*": 0}` (`*` = all other values); `true`/`false` become 1/0 |
| `scale` | factor, e.g. `1000` for kbit/s → bit/s or `0.1` for tenths |
| `timestamp` | `true`: the value is a date or date and time (`2026-12-31`, `2026-12-31 14:00:00`, RFC 3339; UTC without a zone) and is stored as Unix time in seconds – e.g. `snipeit_license_expires_timestamp_seconds - time()` gives the time left. An empty value or `null` gives no value |
| `optional` | `true`: a missing `value` field gives no value and no warning – for APIs that leave out empty fields instead of sending `null`, or fields only newer versions have. Without it a missing field is reported as a warning, so a mistyped path shows up in the test result |
| `labels` | additional labels: `label name: path` |
| `each` | path to a list or object – one series per element; paths in `value`/`labels` are relative to the element |
| `regex` | only `text`: regular expression with the named group `(?P<value>…)`; other named groups become labels |

**Paths:**
- JSON: `status.health`, `nodes[0].name`, `$.a.b`. With `each` over an object, `$key` is the key of the element.
  `list.#` is the number of elements of a list (or keys of an object), e.g. `partitions.#`.
- XML: `NewUpTime` (first element with this name anywhere, namespaces ignored), `Parent/Child`, `@attribute`.

Every series automatically gets the labels `tenant`, `site`, `host` (the instance name), `os` and
`extension`. They cannot be overwritten. In addition each poll writes `up` (1 = all required requests worked),
`ironwatch_extension_duration_seconds` and `ironwatch_extension_interval_seconds` (the poll interval). A device
counts as reachable until its next poll is due: with a 5-minute interval it does not show as offline between two
polls and does not fire *System unreachable*.

### Syslog rules

Network devices often report events only by syslog. `device.syslog` turns these lines into searchable fields.
The collectors apply the rules to syslog lines from the package's instances. A line counts as coming from an
instance when its host is the instance name. For `network` packages it also counts when the line comes from the
instance's IP address (the `address` setting), because the collector maps that address to the instance name.

```yaml
device:
  syslog:
    - id: on_battery
      match: "(?i)on battery power"           # only lines that match
      fields: {event: on_battery}             # fixed fields
      level: warning                          # replaces the syslog severity
    - id: login
      pattern: "(?i)user '(?P<user>[^']+)' logged (?P<action>in|out)"   # named groups become fields
      fields: {event: login}
```

| Field | Meaning |
|---|---|
| `id` | unique name |
| `match` | regular expression; the rule only applies to matching lines |
| `pattern` | regular expression with named groups `(?P<name>…)`; each group becomes a field |
| `fields` | fixed fields, e.g. `event: login_failed` (letters, digits, space and `_.:/-`) |
| `level` | `emergency`, `alert`, `critical`, `error`, `warning`, `notice`, `informational` or `debug` |

At least one of `pattern`, `fields` or `level` is required. Fixed fields and the level are only set on lines that
match `match` and `pattern`. Field names follow the rules of *Settings → Log processing* (lower case, not
`host`, `level` …). The rules run after the masking rules of the installation. The fields can be searched and
filtered under *Logs*, e.g. `event:on_battery`.

Devices send syslog to the collector that polls them (UDP or TCP port 514; see
[Connecting](connecting.md#syslog)). When two packages watch the same address (e.g. *UPS-MIB* and *APC* on one network
card), the lines carry the name of one instance; the rules of both packages still apply.

### Views

Queries are PromQL/MetricsQL. On the detail page they are automatically restricted to the instance; in
dashboards to the tenants the viewer may see. `$window` is replaced by a suitable range for `rate()`.

| Element | Fields |
|---|---|
| fact | `label`, `query`, `field` (show this label instead of the value), `unit` |
| chart | `id`, `title`, `unit`, `series: [{name, query, label}]` – `label` draws one line per value of this label |

**Units:** `%`, `bps` (bits/s), `bytes`, `s`, `count`, `duration` (seconds as "3 d 4 h"),
`map:0=green,1=yellow,2=red` (number → text) or any text such as `dB`.

### Inventory

`device.inventory` names what a device runs, for the device firmware check on the *Security* page. Each entry takes
an info metric of the package; every sample of it in a poll becomes one inventory item of the instance (a controller
such as a UniFi console reports its managed devices this way). Fields are templates: `{label}` is replaced by the
sample's label, other text is kept.

| Field | Meaning |
|---|---|
| `metric` | name of a metric the package collects, e.g. `apc_ups_info` |
| `where` | optional: only samples whose labels match these regular expressions, e.g. `{type: BMC}` |
| `kind` | `firmware` (default), `os`, `bios`, `bmc` or `software` |
| `component` | tells several items of an instance apart, e.g. `"BMC {manager}"` (empty = the device itself) |
| `vendor`, `product`, `model` | vendor, firmware or software product (e.g. `FRITZ!OS`) and hardware model |
| `version` | required, e.g. `"{firmware}"`; samples without a version are skipped |
| `versionPattern` | optional regular expression: keep only the part it matches (its group `version` if it has one), e.g. the release out of a whole `sysDescr`; samples where it does not match are skipped |
| `serial`, `hardware` | serial number and hardware revision |
| `cpe` | optional NVD product without version, `cpe:2.3:<part>:<vendor>:<product>`, e.g. `cpe:2.3:o:avm:fritz\!os` |

```yaml
  inventory:
    - {metric: apc_ups_info, vendor: APC, product: UPS firmware, model: "{model}", serial: "{serial}", version: "{firmware}"}
```

Without `cpe` Ironwatch's curated mapping decides which NVD product matches (by package, vendor, product, model and
version); items without a match are shown as *not assessed*. At most 20 entries per package and 2,000 items per
instance.

### Alert rules

| Field | Meaning |
|---|---|
| `id`, `name` | rule id and display name |
| `message` | notification text with `{host}`, `{subject}`, `{value}` |
| `query` | PromQL; the result must keep the labels `tenant`, `site`, `host` (e.g. `max by (tenant, site, host) (…)`) |
| `subject` | optional label used as subject, e.g. a node or disk |
| `condition`, `threshold` | `above` or `below` the threshold |
| `unit` | unit of the threshold/value in messages |
| `severity` | `info`, `warning` (default), `critical` |
| `for` | how long the condition must last, e.g. `5m` |
| `disabled` | `true` = rule is created switched off |

### Dashboards

```yaml
dashboards:
  - id: overview
    title: {en: Routers, de: Router}
    panels:
      - {title: Online, type: stat, unit: count, query: "sum(fritzbox_wan_connected)"}
      - title: Routers
        type: table
        width: 2                       # 1 or 2 columns
        query: max by (tenant, host, model) (fritzbox_info)
        columns:
          - {label: Router, field: host}
          - {label: Model, field: model}
          - {label: Status, field: value, map: {"1": online, "0": offline}}
      - title: Download
        type: chart
        unit: bps
        series: [{query: "max by (host) (fritzbox_receive_rate_bps)", label: host}]
```

Panel types: `stat` (one number), `table` (one row per series; columns are labels or `value`), `chart`.

Dashboards built in the web UI use the same panels: **Export** on such a dashboard writes a package with just
`dashboards`, and **Import** under *Dashboards* takes the dashboards of a package – see
[Using → Dashboards](using.md#export-and-import).

### Limits

Manifest max. 256 KB, 20 requests, 300 metric definitions, request body 64 KB, response 4 MB, 10,000 series
per Prometheus request, 10,000 rows per SNMP table, 50 syslog rules. 6 `follow` steps and 200 followed documents per request. Redirects are not followed; only `http`/`https` URLs are allowed. Central requests cannot
reach the Ironwatch server and its stack network (see [above](#using-extensions)); HTTP proxies from the
environment are not used for them.

## Publishing packages

Packages in the official catalog live in [`extensions/`](../../extensions/) of the repository, listed in
`extensions/index.json`:

```json
{
  "ironwatch": 1,
  "extensions": [
    {"id": "my-app", "name": {"en": "My App"}, "description": {"en": "…"}, "version": "1.0.0", "category": "service", "file": "my-app.yaml",
     "sha256": "<SHA-256 of my-app.yaml, hex>"}
  ]
}
```

`file` is relative to `index.json`. A partner can host their own catalog with the same structure (any web
server or Git hosting) and enter its URL under *Catalog source*. Ironwatch installs a package from a catalog
only if

- the catalog is fetched via `https://` (redirects must stay on `https://` too),
- the file lies on the same server as `index.json` (same host and port),
- its SHA-256 matches the `sha256` field (`sha256sum my-app.yaml`), and
- the catalog signature is not invalid (see [Signed catalogs](#signed-catalogs)).

Pull requests with new packages are welcome – the backend tests validate every package in the folder and the
checksums in `index.json`. After changing a package,
`IRONWATCH_UPDATE_CATALOG=1 go test -count=1 -p 1 ./internal/extensions ./internal/catalog` (in `backend/`) updates them
and the copy of the catalog built into Ironwatch.

### Signed catalogs

A catalog publisher can sign `index.json` with an **Ed25519** key. The signature is a separate file
`index.json.sig` next to the index (one base64 signature per line; several lines while a key is rotated). Since
the index lists the SHA-256 of every package, the signature covers the packages too.

In Ironwatch the administrator enters the publisher's public key under *Settings → Extensions → Catalog and
network access → Trusted publisher keys*, one per line: `ed25519:<key> Name` (the name is shown as *Verified
publisher*). Ironwatch then fetches `index.json.sig` with the catalog and shows:

| Label | Meaning | Install / update |
|---|---|---|
| *Built into this release* | the default catalog, part of the Ironwatch binary | allowed |
| *Verified publisher: Name* | signed with a trusted key | allowed |
| *Unsigned* | no `index.json.sig`, or no trusted key configured | allowed – blocked if *Require a valid signature* is on |
| *Signature invalid* | signature file present but not valid for any trusted key (wrong key, changed index, malformed or unreachable signature file) | **always blocked** |

With *Require a valid signature* an unsigned catalog is blocked as well (at least one trusted key is required).
**Without it a trusted key only labels the catalog:** if someone removes `index.json.sig`, packages can still be
installed, as *Unsigned*. A blocked catalog offers no updates either. Packages uploaded by hand are not affected.

**Old indexes (rollback):** a valid signature does not say how recent an index is – an attacker who controls the
catalog's server (or a mirror) could serve an older, validly signed index. Ironwatch therefore

- never installs an older version from the catalog over a newer installed one (*downgrade* refused; an older
  version can still be uploaded by hand), and
- checks the optional field `"serial"` of a signed index: Ironwatch remembers the highest serial seen per catalog
  and publisher key and treats a lower one as *Signature invalid*. Add `"serial": 1` to `index.json` and increase it
  with every signed release (the signing tool warns when it is missing). A new publisher key starts with its own
  serial.

Not detected: an index that is **frozen** at its latest signed state (the server keeps serving the same index and
signature, so new versions are withheld). Signatures carry no expiry date; compare the catalog with the
publisher's release notes if that matters to you.

**Keys and signing** – with the tool `ironwatch-catalog-sign` (in `backend/`, needs Go):

```sh
# once: create a key pair; the private key file is created with mode 0600 and never overwritten
go run ./cmd/ironwatch-catalog-sign keygen -out ~/catalog-signing.key
# prints the public key (ed25519:…) – give it to the administrators of your catalog's users

# after every change of index.json (and after updating the checksums)
go run ./cmd/ironwatch-catalog-sign sign -key ~/catalog-signing.key path/to/index.json   # writes index.json.sig
go run ./cmd/ironwatch-catalog-sign verify -pub ed25519:… path/to/index.json
```

In CI the private key can come from the environment variable `IRONWATCH_CATALOG_KEY` instead of `-key`. Keep the
private key out of the repository (`*.key` files are ignored by git) – whoever has it can publish packages that
Ironwatch installations trust. To rotate a key, sign with the old and the new key (`sign -out new.sig`, then append
its line to `index.json.sig`), let the administrators add the new public key, and later drop the old one.

## Examples

- [avm-fritzbox.yaml](../../extensions/avm-fritzbox.yaml) – SOAP with digest authentication, optional
  requests, value maps, facts, charts, alerts, a dashboard.
- [elasticsearch.yaml](../../extensions/elasticsearch.yaml) – JSON, `each` over an object of nodes, labels per
  node, alerts with subjects.
- [kibana.yaml](../../extensions/kibana.yaml) – JSON status API, scaling, `rate()` with `$window`.
- [mediawiki.yaml](../../extensions/mediawiki.yaml) – public JSON API without login, optional basic auth, an
  `up`-based availability alert.
- [proxmox-backup-server.yaml](../../extensions/proxmox-backup-server.yaml) – operational monitoring: an info metric
  whose label is empty unless there is an error, several job lists joined in one alert with `label_replace` and
  `or`, forecasts and ages compared with `time()`.
- [veeam-backup.yaml](../../extensions/veeam-backup.yaml) – sign-in with a session token (`collect.login`, OAuth2
  password grant) and logout, one series per session joined to the newest per job, a forecast from the trend of
  the free space with `deriv()`, case-insensitive state maps for several API versions.
- [proxmox-ve.yaml](../../extensions/proxmox-ve.yaml) – API token in a header, `each` over lists, one request per
  object type, alerts on state changes, a dashboard table.
- [vmware-vsphere.yaml](../../extensions/vmware-vsphere.yaml) – reads a Prometheus exporter (`format: prometheus`
  with `include`), states as labels, alerts with `and`/`unless` across states.
- [rabbitmq.yaml](../../extensions/rabbitmq.yaml) – top-level JSON lists (`each: "$"`), `columns` in the URL for
  small answers, length of a list with `#`, values only running nodes have (`optional`), alerts with `and` across two
  metrics.
- [kafka.yaml](../../extensions/kafka.yaml) – Prometheus exporter, missing series as a signal (partitions without a
  leader) with `or … * 0`, comparison with the maximum of the last hours (`max_over_time`).
- [ups-mib.yaml](../../extensions/ups-mib.yaml) – SNMP with the standard settings, table walks per phase, status
  codes as facts.
- [apc-ups.yaml](../../extensions/apc-ups.yaml) – SNMP with a vendor MIB, TimeTicks scaled to seconds, syslog rules.
- [synology-dsm.yaml](../../extensions/synology-dsm.yaml) – SNMP tables of disks and volumes, Counter64 sizes,
  label filters in queries.
- [truenas.yaml](../../extensions/truenas.yaml) – bearer token, `each` over a top-level list (`$`), POST requests,
  `$key`/`$value` of an object, JSON `null` values (skipped).
- [opnsense.yaml](../../extensions/opnsense.yaml) – basic auth with API key and secret, one `optional` request per
  privilege, a `text` request with `regex` over a JSON answer (values such as `"1.2 ms"`), `changes()` for failovers.
- [unifi-network.yaml](../../extensions/unifi-network.yaml) – API key in a header of its own (`headers`), a filter
  in the URL, reading only the `totalCount` of a list (`limit=1`), several `map`s over the same state field.
- [mantisbt.yaml](../../extensions/mantisbt.yaml) – operational monitoring: a text request with `regex` and
  `const` (detects an error page served with HTTP 200), token in the `Authorization` header, an alert on unusual
  response times with `quantile_over_time`.
- [snipe-it.yaml](../../extensions/snipe-it.yaml) – bearer token plus `Accept` header, list totals (`total`),
  dates as `timestamp` and expiry queries with `time()`, `optional` requests for older versions.
- [nut-ups.yaml](../../extensions/nut-ups.yaml) – `format: nut` with the standard settings, status flags as
  metrics, a fact computed from two flags.
- [eastron-sdm630.yaml](../../extensions/eastron-sdm630.yaml) – `format: modbus` with float32 input registers in
  several blocks, fixed `phase` labels, a pause for slow gateways.
- [dse-genset.yaml](../../extensions/dse-genset.yaml) – `format: modbus` with holding registers, `bits` of a status
  register, 32-bit values, sentinel values left out by range filters in PromQL, an alert on the history of a counter
  (`tlast_change_over_time`, `lifetime`).
- [eaton-ups.yaml](../../extensions/eaton-ups.yaml) – SNMP alarm table whose rows point to well-known alarm OIDs,
  one metric per alarm with a `map` and `optional` walks.
- [bacnet-cooling.yaml](../../extensions/bacnet-cooling.yaml) – `format: bacnet` with the objects as settings (empty
  settings skip a read), one flag of `status-flags`, the device object in an `optional` request.
- [mqtt-sensors.yaml](../../extensions/mqtt-sensors.yaml) – `format: mqtt` with TLS and client certificate settings,
  one series per topic with `$topic`, `$age` and `$stale`, an alert that only counts sensors with readings.
- [entity-sensor.yaml](../../extensions/entity-sensor.yaml) – SNMP table with labels from another MIB (same index),
  fixed-point values whose scale and precision are columns of their own, combined in PromQL with `10 ^`.
- [apc-rpdu.yaml](../../extensions/apc-rpdu.yaml) – YAML anchors for shared label sets, a ratio of two tables joined
  `on` a label, unique alert subjects with `label_join`, a rule that looks back 7 days with `max_over_time`.
- [power-room.yaml](../../extensions/power-room.yaml) – a package with dashboards only, combining the metrics of
  several packages; [power-supply.yaml](../../extensions/power-supply.yaml) the same with `{__name__=~"…"}`.
- [guacamole.yaml](../../extensions/guacamole.yaml) – sign-in with a form body, the token in a header of its own
  (`login.header`), logout with `DELETE`, `each` over an object keyed by identifier with `$key`.
- [step-ca.yaml](../../extensions/step-ca.yaml) – public health endpoint with a `map`, `optional` requests.
- [gitlab.yaml](../../extensions/gitlab.yaml) – version numbers split into major/minor/patch with nested `regex`
  groups, compared with a public release list in PromQL; a check that answers HTTP 503 when it fails.
- [gitea.yaml](../../extensions/gitea.yaml) – one `text` request with a `regex` that reads two differently shaped
  answers (Gitea and Forgejo), `$value[0]` of an object of lists, an optional bearer token.
- [redfish-bmc.yaml](../../extensions/redfish-bmc.yaml) – `follow` through linked documents (Redfish collections),
  `$parent` labels, alerts comparing a reading with a threshold from the same answer (`>= bool`).
- [keycloak.yaml](../../extensions/keycloak.yaml) – `collect.login` with an OAuth2 client credentials grant,
  health and Prometheus metrics on a second address without credentials.
- [nextcloud.yaml](../../extensions/nextcloud.yaml) – a public status request decides availability, a second optional
  request with a token header *or* basic auth (whichever is filled in), `$key`/`$value` of an object of app
  updates, fill levels computed from several byte values in PromQL.

### Setting up a FRITZ!Box

1. On the FRITZ!Box, create a dedicated user for monitoring under *System → FRITZ!Box Users* with the right
   **FRITZ!Box settings**.
2. *Home Network → Network → Network Settings*: enable **Allow access for applications** (TR-064); for the
   current transfer rates also **Transmit status information over UPnP**.
3. In Ironwatch install the *AVM FRITZ!Box* package, *Add device*, choose the collector in the FRITZ!Box's network
   under *Polled by* (or *Central* if Ironwatch runs in the same network), enter the **IP address or `fritz.box`** as
   address (the FRITZ!Box rejects other host names as DNS rebinding protection), user and password, then
   **Test connection**.

### Setting up Proxmox VE

The package reads a Proxmox VE host or a whole cluster through the API: nodes, virtual machines, LXC
containers and storage – state, CPU, memory, network, disk usage and which guests no backup job covers. The
host appears as one system (detail page with key figures and charts); all guests are listed in the dashboard
*Proxmox VMs and containers*. Guests with their own Ironwatch agent additionally appear as systems of their own.

1. On a Proxmox node (shell as root), create a read-only user and an API token:

   ```bash
   pveum user add ironwatch@pve --comment "Ironwatch monitoring"
   pveum acl modify / --users ironwatch@pve --roles PVEAuditor
   pveum user token add ironwatch@pve monitoring --privsep 0
   ```

   The last command shows the token secret **once**. `PVEAuditor` can read everything but change nothing.
2. In Ironwatch install the *Proxmox VE* package, *Add device*, enter the address of any node
   (`https://pve01.example.local:8006`), the token ID `ironwatch@pve!monitoring` and the secret, then
   **Test connection**. Leave *Accept self-signed certificate* on unless the node has a trusted certificate.

Alerts: *node offline* and *storage almost full* (85 %), *node memory high* (90 %), *VM/container stopped* –
a guest that ran within the last 24 hours and is stopped now; guests that are always off do not count. *Guest
without backup* is created switched off – enable it under *Settings → Alert rules* if every guest should be backed
up.

### Setting up Proxmox Backup Server

The *Proxmox Backup Server* package watches the operation of a PBS, not its content: whether the API answers,
the datastores (usage, PBS' forecast of when they will be full, errors), failed backups, the age of the last
backup of every backup group, the last run of garbage collection, verify, sync and prune jobs, and the
certificate. It polls every 5 minutes.

1. On the PBS (shell as root), create a user without a password and an API token, and give both the role
   **Audit** (read everything, change nothing). In PBS a token only has the rights that both the user and the
   token have:

   ```bash
   proxmox-backup-manager user create ironwatch@pbs --comment "Ironwatch monitoring"
   proxmox-backup-manager user generate-token ironwatch@pbs monitoring
   proxmox-backup-manager acl update / Audit --auth-id ironwatch@pbs
   proxmox-backup-manager acl update / Audit --auth-id 'ironwatch@pbs!monitoring'
   ```

   `generate-token` shows the secret **once**. In the web UI: *Configuration → Access Control → User
   Management / API Token / Permissions*.
2. In Ironwatch, install the *Proxmox Backup Server* package, choose *Add service*, enter the address
   (`https://pbs.example.local:8007`), the token ID `ironwatch@pbs!monitoring`, the secret and the **datastore**
   whose backup groups should be checked for their age, then click **Test connection**. Leave *Accept self-signed
   certificate* on unless PBS has a trusted certificate.

Alerts:

- *PBS unreachable* (critical, after 10 minutes): the API does not answer or refuses the token.
- *Datastore unavailable* (critical): PBS cannot open a datastore (e.g. the disk or NFS share is missing).
  Removable datastores that are not mounted do not count.
- *Datastore almost full* (85 %) and *datastore full soon* (PBS' own forecast says full within 14 days).
- *Backup failed*: a backup task ended with an error or warnings in the last 24 hours (subject: datastore and
  group, e.g. `backup01:vm/100`). It covers every namespace and datastore.
- *Backup too old*: the last backup of a group in the chosen datastore is older than 26 hours. Groups without
  a backup for 30 days count as retired (e.g. a deleted VM) and no longer alert – remove their old snapshots in
  PBS. Only the root namespace is checked; for weekly backups, change the threshold under *Settings → Alert
  rules*.
- *Job failed*: the last run of garbage collection (`GC <datastore>`) or of a verify, sync or prune job was not
  `OK` (errors or warnings); it ends with the next good run.
- *Job overdue*: a scheduled job should have started more than 2 hours ago – the PBS scheduler does not run
  jobs.
- *Certificate expiring*: the certificate of the web interface expires within 14 days.

Notes: garbage collection status needs PBS 3.3 or later (`/admin/gc`); older versions show the request *gc* as
failed, everything else works. Only pull sync jobs are read. A datastore PBS cannot open and a removable datastore
that is not mounted have no size; the test result shows this as a warning of the request *datastores*. Jobs that
never ran have no state and are not judged.

### Setting up Veeam Backup & Replication

The *Veeam Backup & Replication* package reads the REST API of the backup server (port 9419, Veeam Backup &
Replication 12 and 13): the result of the last run of every job, the age of the last successful run per job, the
repositories (usage, offline, forecast of when they will be full), the backup proxies and the license. It polls
every 5 minutes; at every poll it signs in with user and password and signs out again afterwards.

1. On the backup server, create a local or domain user for monitoring and give it a role under *Menu → Users and
   Roles*:
   - **Backup Viewer** is enough for jobs, sessions, repositories and proxies;
   - license and version (*server info*) are only readable with **Backup Administrator**. With Backup Viewer these
     two requests fail in the test result, everything else works.

   Check that the REST API service (*Veeam Backup Server RESTful API*) runs and that port 9419 is reachable from
   Ironwatch (or from the site collector).
2. In Ironwatch, install the *Veeam Backup & Replication* package, choose *Add service* and enter the address
   (`https://vbr.example.local:9419`), user (e.g. `EXAMPLE\ironwatch`) and password. Choose the **REST API
   version** that fits the server: `1.1-rev0` for 12.0/12.1, `1.2-rev0` for 12.2/12.3 (default), `1.3-rev0` for
   13. Click **Test connection**. Leave *Accept self-signed certificate* on unless the REST API has a trusted
   certificate.

Alerts:

- *Backup server unreachable* (critical, after 10 minutes): the REST API does not answer or refuses the login.
- *Job failed* (critical) and *job with warnings*: the last run of a job ended with an error or with warnings; the
  alert ends with the next successful run. Disabled jobs are left out. While a job runs, Veeam reports no result.
- *Backup too old*: the last run with success or warnings of a job ended more than 26 hours ago. Disabled jobs
  and jobs without a successful run for 30 days (retired, run by hand) are left out; for weekly jobs, change the
  threshold under *Settings → Alert rules*.
- *Repository offline* (critical), *repository almost full* (85 %) and *repository full soon*: at the trend of the
  free space over the last 7 days the repository is full within 14 days.
- *Proxy offline*: a backup proxy that is not disabled is offline (Veeam Backup & Replication 13 only).
- *License invalid* (critical), *license expiring* (within 30 days), *support contract expiring* (info) and
  *license instances used up* (95 % of the licensed instances).

Notes: the age of the last successful run is the newest of two sources – the end of a successful session among
the last 500 finished job sessions, and the start of the last successful run that Ironwatch saw in the job states
during the last 30 days. A job that keeps failing therefore still alerts after its last success has left the
session list (on busy servers 500 sessions may cover less than a day); only a success from before Ironwatch started
watching the server is unknown, and then the *job failed* alert covers the job. Proxy states
need API 1.3 (Veeam Backup & Replication 13), the license API 1.2; on older versions these requests fail in the test
result without marking the server as down. Repository sizes are those Veeam reports (in GB); object storage
repositories without a capacity are left out of the usage alerts. The package has not been tested against a real
backup server yet, only against the examples of the official API reference.

### Setting up VMware vSphere

The package shows the ESXi hosts, virtual machines and datastores of a vCenter or a standalone ESXi host:
connection and power state, CPU, memory and datastore usage. The vCenter (or ESXi host) appears as one system
(detail page with key figures and charts); all VMs are listed in the dashboard *vSphere VMs*.

vCenter needs a login session and its REST API has hardly any performance data, so Ironwatch does not talk to
vCenter directly. A small exporter, [govc_exporter](https://github.com/Intrinsec/govc_exporter) (Apache 2.0, image
`intrinsec/govc-exporter:1.2.0`), logs in with a **read-only user** and publishes the values in Prometheus format,
and the package reads them. You need one exporter and one device for each vCenter or standalone ESXi host. Do not
add ESXi hosts that a vCenter manages a second time.

1. **Create a read-only user.**
   - *vCenter:* in the vSphere Client, go to *Administration → Single Sign On → Users and Groups → vsphere.local*
     and add a user `ironwatch-monitor`. Then select the vCenter at the top of the inventory, open
     *Permissions → Add*, choose that user and the role **Read-only**, and tick *Propagate to children*.
   - *Standalone ESXi (no vCenter):* in the ESXi Host Client, go to *Manage → Security & users → Users* and add a
     user, then use *Host → Permissions* to give it the role **Read-only**. Or use an SSH shell as root:

     ```bash
     esxcli system account add -i ironwatch-monitor -d "Ironwatch monitoring" -p '<password>' -c '<password>'
     esxcli system permission set -i ironwatch-monitor -r ReadOnly
     ```

   *Read-only* can see the inventory and its state but cannot change or open anything.
2. **Start the exporter.** Run it wherever vCenter is reachable from.
   - *In the Ironwatch stack* (vCenter is reachable from the Ironwatch server). In the `deploy` folder, store the
     password as a secret file. It is never put into `.env` or Git, and only the exporter (user `nobody`, UID
     65534) can read it:

     ```bash
     mkdir -p secrets
     read -rsp 'vCenter password: ' PW; printf '%s' "$PW" > secrets/vsphere-password; unset PW
     sudo chown 65534 secrets/vsphere-password && sudo chmod 400 secrets/vsphere-password
     ```

     In `.env`, add the profile and the address and user, then run `docker compose up -d`:

     ```bash
     COMPOSE_PROFILES=security,vsphere          # or just vsphere
     VSPHERE_URL=https://vcenter.example.local/sdk
     VSPHERE_USER=ironwatch-monitor@vsphere.local
     ```

     The exporter is reachable only inside the stack network, as `http://vsphere-exporter:9752`. This address is
     on the list of allowed internal targets by default (*Settings → Extensions → Catalog and network access*);
     if you removed it, add `vsphere-exporter:9752` again.
     `VSPHERE_INSECURE=false` makes it check the vCenter certificate against the system CAs. By default it
     accepts the self-signed certificate.
   - *Next to a site collector* (vCenter is in a customer network). On the collector machine:

     ```bash
     sudo install -d -m 755 /etc/ironwatch
     read -rsp 'vCenter password: ' PW; printf '%s' "$PW" | sudo tee /etc/ironwatch/vsphere-password >/dev/null; unset PW
     sudo chown 65534 /etc/ironwatch/vsphere-password && sudo chmod 400 /etc/ironwatch/vsphere-password
     docker run -d --name ironwatch-vsphere-exporter --restart unless-stopped -p 127.0.0.1:9752:9752 \
       -e VC_URL=https://vcenter.example.local/sdk -e VC_USERNAME=ironwatch-monitor@vsphere.local -e VC_INSECURE=true \
       -v /etc/ironwatch/vsphere-password:/run/secrets/vsphere_password:ro \
       --entrypoint /bin/sh intrinsec/govc-exporter:1.2.0 -c \
       'VC_PASSWORD="$(cat /run/secrets/vsphere_password)" && export VC_PASSWORD && exec /bin/govc_exporter --web.disable-exporter-metrics --no-collector.respool --no-collector.spod'
     ```

     The port is bound to `127.0.0.1` only. The runner uses the host network and reaches the exporter at
     `http://127.0.0.1:9752`.

   For a standalone ESXi host, use `https://esxi01.example.local/sdk` as the address and the local user (without
   `@vsphere.local`). `docker logs` for the exporter must not show `Login failure`.
3. In Ironwatch, install the *VMware vSphere* package and choose *Add service*. Enter the exporter address
   (`http://vsphere-exporter:9752` with *Polled by* set to *Central*, or `http://127.0.0.1:9752` with the site
   collector), then click **Test connection**. Every request should be OK and the values should list hosts, VMs
   and datastores.

Alerts: *ESXi host disconnected* (disconnected or not responding), *VM powered off* (a VM that was powered on
within the last 24 hours and is off or suspended now; VMs that are always off do not count), *datastore almost
full* (85 %), *datastore inaccessible*, *ESXi host memory high* (90 %). There is also *exporter cannot read
vCenter*, which fires on a wrong password, a locked user or missing permissions. Without it, these problems would
only show as missing values. VM CPU is shown in MHz, as vCenter reports it.

### Setting up RabbitMQ

The package watches a RabbitMQ cluster (3.12 to 4.x) over the HTTP API of the management plugin. It shows memory and
disk alarms, nodes that are not running, network partitions, file descriptors, and ready and unacknowledged messages
per queue. It also shows queues without consumers. One device stands for the whole cluster, because every node answers
for all of them. All queues are listed in the dashboard *RabbitMQ queues*.

Why the management API and not the Prometheus endpoint (`rabbitmq_prometheus`, port 15692)? The Prometheus endpoint
describes only the node you ask. It knows neither partitions nor nodes that are not running, and it lists single
queues only through the expensive `/metrics/per-object` endpoint. The management API shows the whole cluster in three
small requests. Ironwatch reads only the columns the package needs (`columns=…`).

1. **Create a monitoring user.** On one node:

   ```bash
   rabbitmqctl add_user ironwatch          # prompts for the password, so it stays out of the shell history
   rabbitmqctl set_user_tags ironwatch monitoring
   # per virtual host: access without rights – needed so the API lists its queues
   rabbitmqctl set_permissions --vhost / ironwatch '^$' '^$' '^$'
   rabbitmqctl set_permissions --vhost billing ironwatch '^$' '^$' '^$'
   ```

   The tag `monitoring` allows reading node, connection and queue data. The empty permissions (`'^$'` for configure,
   write and read) let the user **neither publish, consume nor purge** messages, and it cannot create anything. Do not
   use the administrator or the tag `administrator`. New virtual hosts need the same `set_permissions` line, otherwise
   their queues are missing.
2. The management plugin must be enabled (`rabbitmq-plugins enable rabbitmq_management`). Port 15672 (HTTP) or 15671
   (TLS) must be reachable from the Ironwatch server or the site collector. Prefer TLS, because the password is sent
   with basic auth.
3. In Ironwatch, install the package *RabbitMQ* and choose *Add service*. Enter the address of one node, the user and
   the password, then click **Test connection**. The requests *overview*, *nodes* and *queues* should be OK.

Alerts:

- *Node not running* (2 min, critical).
- *Memory alarm* and *disk alarm* (critical): RabbitMQ blocks all publishers then.
- *Network partition* (critical).
- *Memory near watermark*: 90 % of `vm_memory_high_watermark`.
- *File descriptors running out*: 80 %.
- *Queue not available* (critical): down, crashed, or a quorum queue without majority.
- *Queue backlog*: more than 10,000 ready messages for 15 minutes.
- *Queue keeps growing*: grew by more than 1,000 messages in an hour and is still growing.
- *Many unacknowledged messages*: more than 5,000. This usually means a consumer hangs or does not acknowledge.
- *Queue without consumer*: messages have been waiting for 10 minutes. Empty queues without consumers do not count.

The thresholds for backlog and unacknowledged messages depend on the application. You can adjust them in the alert
rules.

### Setting up Apache Kafka

Kafka speaks no HTTP, so Ironwatch reads an exporter:
[kafka_exporter](https://github.com/danielqsj/kafka_exporter) (Apache 2.0, image `danielqsj/kafka-exporter:v1.11.0`).
It connects to the brokers like an ordinary client and serves the cluster's metadata in the Prometheus format. The
package shows brokers, under-replicated and offline partitions, the consumer lag per group and topic, and consumer
groups without members. One exporter and one device stand for one cluster.

Why this way? The JMX exporter runs as a Java agent in every broker. It would need one device per broker, its metric
names depend on its rules file, and it does not report the consumer lag at all. The REST APIs of Redpanda or Strimzi
exist only in those environments. kafka_exporter works with any Kafka (ZooKeeper or KRaft, also Redpanda and Amazon
MSK) and needs read access to metadata only.

**Limits:** kafka_exporter does not know the **active controller** (JMX `ActiveControllerCount`). The package detects
its consequences instead: partitions without a leader count as *offline*, and a broker that drops out of the cluster
raises *Broker missing*. To watch the controller itself, you also need the JMX exporter on the controllers. This
package does not cover that.

1. **Create a read-only user.** This is only needed for clusters with authentication (SASL) and ACLs. Example for
   SCRAM:

   ```bash
   kafka-configs.sh --bootstrap-server kafka-1:9093 --command-config admin.properties \
     --alter --add-config 'SCRAM-SHA-512=[password=<password>]' --entity-type users --entity-name ironwatch
   for res in "--cluster" "--topic *" "--group *"; do
     kafka-acls.sh --bootstrap-server kafka-1:9093 --command-config admin.properties \
       --add --allow-principal User:ironwatch --operation Describe $res
   done
   ```

   `Describe` on the cluster, topics and groups is enough for metadata, offsets and lag. The user gets **no** `Read`
   or `Write`: it can neither read nor write messages, and it cannot change offsets.
2. **Start the exporter** on a machine that reaches the brokers. The easiest place is next to the site collector:

   ```bash
   sudo install -d -m 755 /etc/ironwatch
   read -rsp 'Kafka password: ' PW; printf 'SASL_USER_PASSWORD=%s\n' "$PW" | sudo tee /etc/ironwatch/kafka-exporter.env >/dev/null; unset PW
   sudo chmod 600 /etc/ironwatch/kafka-exporter.env
   docker run -d --name ironwatch-kafka-exporter --restart unless-stopped -p 127.0.0.1:9308:9308 \
     --env-file /etc/ironwatch/kafka-exporter.env danielqsj/kafka-exporter:v1.11.0 \
     --kafka.server=kafka-1.example.local:9093 --kafka.server=kafka-2.example.local:9093 \
     --sasl.enabled --sasl.mechanism=scram-sha512 --sasl.username=ironwatch \
     --tls.enabled --tls.ca-file=/etc/ssl/certs/ca-certificates.crt
   ```

   Without authentication, leave out the `--sasl.*` options and the env file. Without TLS, leave out the `--tls.*`
   options. The password is only in the env file, not on the command line or in `ps`. The port is bound to
   `127.0.0.1` only. The exporter has no login of its own, so do not expose its port to the network. With very many
   topics, filter with `--topic.exclude` or `--group.exclude`, because one request reads at most 10,000 series
   (about two per partition).
3. In Ironwatch, install the package *Apache Kafka* and choose *Add service*. Enter `http://127.0.0.1:9308` with the
   site collector as *Polled by*, then click **Test connection**. The values should include `kafka_brokers` and
   `kafka_topic_partitions`. `docker logs ironwatch-kafka-exporter` must not show login errors.

Alerts:

- *Offline partitions* (critical): partitions without a leader. Nobody can write or read them.
- *Under-replicated partitions*: 10 minutes. Short phases during restarts or reassignments are normal.
- *Broker missing* (critical): fewer brokers than in the last 6 hours. After an intended reduction, the alert ends
  6 hours later.
- *Consumer lag high*: more than 10,000 messages for 15 minutes.
- *Consumer lag keeps growing*: grew by more than 1,000 messages in an hour and is still growing.
- *Consumer group without members*: lag, but no consumer. Delete abandoned groups with
  `kafka-consumer-groups.sh --delete --group <name>`.

### Setting up a UPS

Three packages cover most UPS devices with a network card:

- *UPS (standard UPS-MIB)* for devices that implement RFC 1628 – Riello (NetMan), Socomec (NET VISION), Generex
  CS141, Eaton and the network cards of many other vendors.
- *APC UPS* for APC / Schneider Electric with a network management card (PowerNet-MIB). It also interprets the
  card's syslog messages: battery operation, power restored, self-test, battery replacement, logins.
- *Eaton UPS (XUPS-MIB)* for Eaton and Powerware with a network card (Network-M2/M3, Network-MS, ConnectUPS): the
  vendor MIB adds the battery failure, aged and test flags, the serial number and the date of the last battery
  replacement.

1. On the network card, enable SNMP – preferably SNMPv3 with a read-only user (APC: *Configuration → Network →
   SNMPv3 → User Profiles* and *Access Control*), otherwise v1/v2c with a read community. Allow access from the
   collector's address.
2. For the APC syslog rules: *Configuration → Logs → Syslog*, server = the address of the site collector, port
   514.
3. In Ironwatch install the package, *Add device*, choose the collector in the UPS's network under *Polled by*,
   enter the address, the SNMP version and the community or the v3 user, then **Test connection**.

![UPS detail page](../images/en/ups.png)

Alerts: *UPS on battery* and *battery low* (critical), *UPS overloaded* (critical, above 90 % for 2 minutes),
*low charge* (below 50 % for 5 minutes), *high load* (above 80 % for 10 minutes), *short UPS runtime* (below
10 minutes for 2 minutes), *UPS on bypass* (2 minutes), *replace battery* (APC: replace indicator; UPS-MIB: alarm
*battery bad*; Eaton: battery aged or alarm *battery bad*), *self-test failed*, *high battery temperature* (above
40 °C for 10 minutes; APC and UPS-MIB, a missing sensor gives no alarm), *UPS alarm* (UPS-MIB and Eaton: active
alarms), *UPS self-test disabled* (APC: automatic test set to *never*) and for Eaton *UPS battery failure*, *UPS
temperature alarm* and *UPS failure* (internal, inverter or charger). *Network device not responding* fires when
the card does not answer.

Self-test date: only APC cards report a calendar date (shown as *Last self-test*). UPS-MIB only knows the card's
uptime at the last test – lost on a restart of the card, and many cards only report tests started over SNMP – and
XUPS-MIB has no date at all, so there is no "self-test overdue" rule; rely on the UPS's own automatic self-test
schedule (APC: *UPS self-test disabled* checks it). The battery replacement date (APC, Eaton) is free text on the
card and only shown.

### Setting up a UPS with Network UPS Tools

UPS devices without a network card – usually on USB – are managed by [Network UPS Tools](https://networkupstools.org)
(NUT) on the server they are plugged into; Synology, QNAP, TrueNAS, OPNsense, pfSense and Proxmox hosts with the
`nut` package run the same server. The *UPS (Network UPS Tools)* package reads one UPS per device over the NUT
protocol (TCP 3493, read-only, no login): status (on line, on battery, low battery, replace battery, overload),
charge, runtime, load, input and output voltage, battery voltage and temperature, and model, firmware and driver.

1. Let upsd accept connections from the network: in `upsd.conf` add `LISTEN 0.0.0.0 3493` (or the server's own
   address) and restart upsd; by default it only listens on localhost. Allow TCP 3493 from the collector's
   address in the firewall. Reading needs no user in `upsd.users`.
   - Synology DSM: *Control Panel → Hardware & Power → UPS*, enable *Enable network UPS server* and add the
     collector's address under *Permitted DiskStation Devices*. The UPS name is `ups`.
2. Find the UPS name on the NUT server: `upsc -l` (e.g. `ups`); `upsc <name>` shows the values.
3. In Ironwatch install the package, *Add device*, choose the collector in the server's network under *Polled
   by*, enter the address of the NUT server and the UPS name, then **Test connection**. A wrong name shows *the
   NUT server does not know the UPS*, a driver that lost the UPS *DATA-STALE*.

Not every UPS reports every value – an APC Back-UPS, for example, has no output voltage; missing values are left
out. Alerts: *UPS on battery*, *UPS battery low* and *UPS overloaded* (critical), *Replace UPS battery*, *Short UPS
runtime* (below 10 minutes for 2 minutes), *High UPS load* (above 80 % for 10 minutes), *UPS on bypass* (2 minutes)
and *High UPS battery temperature* (above 40 °C for 10 minutes). NUT reports the result of the last self-test
(`ups.test.result`) as free text that differs per driver, so it is not evaluated. *Network device not responding*
fires when the NUT server does not answer.

### Setting up an Eastron SDM630 energy meter

The *Energy meter Eastron SDM630 (Modbus)* package reads a three-phase SDM630 (also SDM630-Modbus V2) over Modbus
TCP: voltage, current, active power and power factor per phase, total active and apparent power, total power
factor, frequency, and imported, exported and total energy. It only reads input registers (function code 4). The
meter itself speaks Modbus RTU on RS485, so it is connected through a Modbus TCP gateway (RS485 to Ethernet;
9600 baud, 8N1 by default on the meter).

1. Wire the meter to the gateway and set the gateway to Modbus TCP server mode on port 502. Note the meter's
   Modbus address (default 1).
2. In Ironwatch install the package, *Add device*, choose the collector in the meter's network under *Polled by*,
   enter the gateway address and the meter address as *Unit ID*, then **Test connection**. The result lists every
   register with its raw value. *Gateway target device failed to respond* means a wrong unit ID or baud rate.

Energy is stored in Wh (`sdm630_import_energy_wh` and so on). Alerts: *Phase voltage missing* (critical, below
50 V), *Low phase voltage* (below 207 V for 5 minutes), *High phase voltage* (above 253 V for 5 minutes) and
*Mains frequency out of range* (more than 0.5 Hz away from 50 Hz for 2 minutes). *Network device not responding*
fires when the gateway does not answer. Other meters can be added as packages of their own with the same request
type, see [Modbus requests](#modbus-requests).

### Setting up a generator controller (Deep Sea Electronics)

The package *Generator controller Deep Sea Electronics (Modbus)* reads a DSE controller of a standby generator over
Modbus TCP – controllers with an Ethernet port, or RS485 controllers behind a Modbus TCP gateway. It uses the register map of the DSE
*GenComm* standard (version 2.228) and only reads holding registers (function code 3): the mode keys and the system
control page are never touched.

1. In the controller's configuration enable Modbus TCP (or the RS485 port and the gateway), note the slave ID and
   give it a fixed address. Allow TCP 502 only from the site collector – Modbus has no authentication, so keep the
   controller in the facility network and let a site collector inside it poll it.
2. In Ironwatch install the package, *Add device*, choose the site collector under *Polled by*, enter the address
   and the slave ID as *unit*, then **Test connection**. It lists every register with its raw value; registers the
   controller does not implement show the GenComm "unimplemented" value (e.g. `0xFFFF`) and are left out of facts,
   charts and alerts.

Values: control mode, shutdown/controlled shutdown/electrical trip/warning alarm flags, engine speed, coolant temperature, oil pressure,
fuel level, starter battery voltage, generator and mains voltage (L-N per phase) and frequency, generator power, and
(page 7 of the 8xxx/7xxx/6xxx/L40x/4xxx families) run hours, number of starts and the time to the next maintenance.
The 3xx and Exxx families lay out page 7 differently: there run hours, starts, *maintenance due* and *test run
overdue* are not valid – switch these two rules off under *Settings → Alert rules* for such controllers.

Alerts: *Generator not in AUTO* (critical, 15 minutes in STOP, OFF, MANUAL, test off load or configuration mode –
the classic failure after maintenance; *AUTO with manual restore* counts as automatic, and *test on load* does not
alarm, because the monthly load test runs in that mode with staff on site; a test left running shows up as
*Generator running*), *Generator shutdown alarm* (critical: shutdown alarm, controlled shutdown, electrical trip or
controller failure – a failed start shows up here as the shutdown alarm the controller raises),
*Mains failure at the generator* (critical, a mains phase below 80 V for a minute; only phases that carried more than
150 V in the last 7 days count, so single-phase or unwired mains sensing gives no alarm), *Generator running* (the
engine turns for a minute – on mains failure and during scheduled test runs in AUTO; not in the manual test modes
*test on load* and *test off load*), *Generator warning alarm*, *Generator fuel low*
(below 30 %), *Generator starter battery low* (below 12 V per 12 V for 10 minutes; a battery that showed more than 18 V
in the last 7 days counts as 24 V), *Generator maintenance due* and *Generator test run overdue* (the engine run time has not grown for more than
30 days; the threshold can be raised up to 45 days, the window of the rule; a new device only counts the days
Ironwatch has seen it).

Not in the standard, so not read: the date of the last test run (the run time history stands in for it), flags for
"mains available" and "generator on load" (the mains voltage and the engine speed stand in for them), and the
individual named alarms (fail to start, low oil pressure, …) – their register position differs per controller
family; the controller's display or event log names the alarm behind *shutdown alarm*. ComAp, DEIF and Woodward
controllers are not covered yet. The package was tested against register images built from the standard, not
against a real controller – check the values in **Test connection** before relying on the alerts.

### Setting up a cooling unit (BACnet)

The *Cooling unit (BACnet/IP)* package reads a precision cooling unit (CRAC/CRAH, in-row cooler) over BACnet/IP:
supply and return air temperature, supply and return setpoints, return air humidity, compressor running, common
alarm and filter change due, plus vendor, model, firmware and system status of the controller. It only reads.

1. Enable BACnet/IP on the unit or its BACnet card (UDP 47808) and get the point list (BACnet object list, PICS) from
   the vendor documentation or the unit's web interface. Units on BACnet MS/TP are reached through a BACnet router.
2. In Ironwatch install the package, *Add device*, choose the collector in the building network under *Polled by*,
   enter the unit's address and, if known, its device instance. Enter the BACnet objects of the points as in the
   point list, e.g. `analog-input:1` or `ai:1`. Only the supply air temperature is required (default
   `analog-input:1`); the other points have no defaults on purpose – a guessed object could raise a false alarm – and
   are not read while empty. Then **Test connection**:
   it lists every object with its value; *unknown object* means a wrong object number.

Binary objects read 1 for *active* – the package expects *active* to mean alarm, running and filter dirty.
Temperatures are expected in °C (property `units` = 62). For a unit behind a BACnet router, or to find the device
by *Who-Is*, copy the package and set `network`/`mac` or `discover`, see [BACnet requests](#bacnet-requests).

Alerts: *Cooling unit alarm* (critical, common alarm active), *Supply air temperature high* (above 27 °C for
5 minutes, the upper end of the ASHRAE recommended inlet range), *Supply air above setpoint* (more than 3 K for
15 minutes), *Supply air sensor fault* (fault flag of the supply temperature), *Cooling unit not operational*
(critical, system status *non-operational*) and *Filter change due* (info). *Network device not responding* fires
when the unit does not answer.

### Setting up MQTT sensors

The *MQTT temperature and humidity sensors* package subscribes to sensors that publish flat JSON over MQTT, such as
Zigbee sensors through [Zigbee2MQTT](https://www.zigbee2mqtt.io/) (`zigbee2mqtt/<name>` →
`{"temperature": 21.4, "humidity": 48, "battery": 91, "linkquality": 120}`). One instance is one broker connection;
every topic below the topic filter becomes a sensor with the label `topic`. It reads temperature, humidity, air
pressure, battery and link quality, and the time since the last message of each sensor.

1. On the broker create a user that may only **read** (subscribe to) the sensor topics – e.g. in Mosquitto an ACL
   `topic read zigbee2mqtt/#`. Ironwatch never publishes; the ACL makes sure of it on the broker side as well.
2. In Ironwatch install the package, *Add device* and choose the collector that can reach the broker under
   *Polled by* (or *Central*). Enter the broker address, user and password, the topic filter (default
   `zigbee2mqtt/+`) and after how many minutes without a message a sensor counts as stale (default 90 – many
   battery sensors only report on change, at least once an hour). For TLS switch on *TLS* and, if needed, paste the
   CA certificate and a client certificate with key. Then **Test connection**: it lists the topics with their last
   message.

Alerts: *Sensor stale* (a sensor that reported a temperature or humidity in the last 7 days sent no reading for
longer than the stale time – judged from the stored history, so it also fires for a sensor that went quiet before
Ironwatch or the collector restarted; not while the broker is unreachable, nor for deleted or disabled instances), *Sensor temperature high* (above 30 °C for 10 minutes), *Sensor humidity high* (above 70 % for
15 minutes), *Sensor humidity low* (below 20 % for 30 minutes) and *Sensor battery low* (info, below 15 % for one
hour). *System unreachable* fires when the broker cannot be reached. Sensors with other payloads (e.g. Tasmota
`tele/<device>/SENSOR` with nested objects) can be added as packages of their own, see [MQTT requests](#mqtt-requests).

### Setting up room sensors

Heat, water and open doors take down server rooms and network cabinets more often than software does. Two packages
read room sensors over SNMP:

- *Sensors (standard ENTITY-SENSOR-MIB)* for every device with the ENTITY-SENSOR-MIB (RFC 3433) – sensor boxes and
  gateways, but also switches, routers and PDUs. It reads every sensor with its name: temperature, humidity, airflow,
  voltage, current, power and contact sensors (true/false), and converts the fixed-point values with the scale and
  precision the device reports.
- *APC environment sensors* for the temperature/humidity probes (AP9335T, AP9335TH) and dry contacts (AP9810) on the
  universal I/O ports of APC / Schneider Electric network management cards (NMC 2 and 3, e.g. in UPS devices).

APC rack PDUs report their own probes and door, smoke and leak sensors, see [rack PDUs](#setting-up-rack-pdus).

1. On the device enable SNMP – preferably SNMPv3 with a read-only user, otherwise v1/v2c with a read community – and
   allow access from the collector's address.
2. Give the contact sensors names that say what they are: the MIBs only know "contact" and "true/false", so the
   water, smoke and door rules recognise a sensor by a whole word in its name – *water*, *leak*, *leakage*, *flood*
   (also *Wasser*, *Wassermelder*, *Leck*, *Leckage*); *smoke*, *fire alarm* (*Rauch*, *Rauchmelder*, *Brandmelder*);
   *door* (*Tür*, *Türkontakt*). "Firewall" or "Cabinet fan" do not count. On APC cards set the normal state of each
   contact as well; the card reports an alarm when the contact leaves it.
3. In Ironwatch install the package, *Add device*, choose the collector in the device's network under *Polled by*,
   enter the address, the SNMP version and the community or the v3 user, then **Test connection**.

Alerts: *Room temperature high* (above 30 °C for 5 minutes) and *critical* (above 35 °C for 2 minutes), *Humidity
high* and *low* (above 80 % or below 20 % for 10 minutes), *Water detected* and *Smoke detected* (critical, at once),
*Door open* (for 10 minutes), *Contact in alarm* (APC, other contacts) and *Sensor not answering* (the device has no
reading or lost the probe, for 5 minutes). *Network device not responding* fires when the device itself does not
answer. Thresholds and durations can be changed in the alert rules.

With the ENTITY-SENSOR-MIB, readings only count while the device reports the sensor as ok; an unavailable or broken
sensor raises *Sensor not answering* instead of a wrong reading. Switches and routers list their internal sensors
(CPU, ASIC, transceivers) in the same table, and these run well above room temperature. The room temperature rules and
the dashboard *Power & room* therefore only take sensors whose name marks a room sensor: a word such as *room*,
*ambient*, *environment*, *rack*, *probe* (*Raum*, *Serverraum*, *Umgebung*, *Fühler*), or a name that is just
*Temperature 2* or *Sensor 1*, the defaults of many sensor boxes. The detail page still shows all temperatures.

### Setting up rack PDUs

Two packages read metered and switched rack PDUs over SNMP – **read-only**: they never switch outlets or breakers.

- *APC rack PDU* for APC / Schneider Electric rack PDUs with rPDU2 firmware (PowerNet-MIB): power, apparent power,
  power factor and energy per PDU, current, voltage and power per phase, current per bank with the breaker rating,
  outlet states, current and energy per outlet (models with outlet metering), and the probes and door, smoke, leak,
  motion and vibration sensors on the sensor port. Daisy-chained PDUs appear with their number in the chain.
- *Eaton ePDU* for Eaton ePDU G3/G4 (EATON-EPDU-MIB): voltage, current, rated current and load per input phase, power,
  apparent power, power factor, frequency and energy per input, current, load and state per breaker group, outlet
  states, current, power and energy per outlet. Daisy-chained units appear with their strapping index in the label
  `row` (e.g. `0.1.3` = unit 0, input 1, row 3).

1. Enable SNMP on the PDU's network interface (SNMPv3 with a read-only user, or v1/v2c with a read community) and
   allow access from the collector's address. A read-only user is enough; the packages never write.
2. In Ironwatch install the package, *Add device*, choose the collector in the PDU's network under *Polled by*, enter
   the address and the SNMP credentials, then **Test connection**. Tables a model does not have (banks, outlet
   metering, switched outlets, sensors) are optional and do not mark the PDU as down.

Alerts:

- *PDU phase near breaker rating*: the current of a phase is above 80 % of its rated current for 5 minutes – at that
  load a PDU fed from two sides trips its breaker when the other side fails. APC compares with the rated phase current
  of the PDU, Eaton with the rated current of the input (the PDU's own percentage).
- *PDU bank near breaker rating* (APC) and *PDU breaker near its rating* (Eaton): the same for banks and breaker groups.
- *PDU overload* (APC, critical): a phase or bank reports overload by the PDU's own thresholds. *PDU breaker off*
  (Eaton, critical): a breaker is off.
- *PDU phases unbalanced*: (highest − lowest phase current) / average above 50 % for 15 minutes, from 2 A average on.
- *PDU outlet switched off*: an outlet is off but was on at some point during the last 7 days. Outlets that are never
  used stay quiet; the alert ends when the outlet is on again or after 7 days.
- APC sensors: room temperature, humidity, water, smoke, door and sensor connection as for
  [room sensors](#setting-up-room-sensors), by the sensor type the PDU reports. Eaton: *PDU unit not answering* when
  the network module loses a daisy-chained unit.

*Network device not responding* fires when the PDU does not answer. Energy is stored in Wh (`apc_rpdu_energy_wh`,
`eaton_epdu_energy_wh`, also per outlet); the PDUs allow resetting the counters, which `increase()` handles.

Raritan PDUs (PDU2-MIB) are not covered yet: their tables mix all measurements in one table indexed by sensor type
and give the decimal places in a separate table, which the request engine cannot combine yet.

### The dashboard "Power & room"

The package *Power & room dashboard* adds the dashboard *Power & room* for the sensor, PDU and UPS packages: sensors
above 30 °C, contacts in alarm, UPS devices on battery, breakers off, the highest temperature per site, all contacts
with their state, the highest phase load per PDU, power per site, and the PDU energy of the last 30 days per tenant
and site – a basis for allocating power costs. It has no devices of its own; panels of packages that are not
installed stay empty.

### The dashboard "Power supply"

The package *Power supply dashboard* adds the dashboard *Power supply* for the UPS and generator packages (UPS-MIB,
APC, Eaton, NUT, DSE): UPS devices on battery and on bypass, generators not in AUTO and running, the power source and
the runtime of every UPS, the control mode and the days since the last engine run of every generator, battery charge
and fuel level over time. It has no devices of its own; panels of packages that are not installed stay empty.

### Setting up a Synology NAS

The *Synology DSM* package reads DSM 6 and 7 over SNMP: system, power supply and fans, temperature, every disk
(state, health on DSM 7, temperature, bad sectors, remaining life of SSDs), storage pools and volumes (state,
usage, forecast until full, running data scrubbing), CPU, memory, network and whether a DSM update is available.
Snapshots, replication and the time of the last data scrubbing are not in Synology's SNMP MIBs; the DSM web API
would need a session ID in the URL, which packages do not support for security reasons.

1. In DSM, open *Control Panel → Terminal & SNMP → SNMP* and enable the SNMP service – preferably **SNMPv3** with a
   user, authentication (SHA) and privacy (AES), otherwise SNMPv1/v2c with a community other than `public`.
2. If the DSM firewall is on, allow UDP port 161 from the collector's address.
3. In Ironwatch, install the *Synology DSM* package, choose *Add device*, select the collector in the NAS's network
   under *Polled by*, enter the address, the SNMP version and the community or the v3 user, then click
   **Test connection**. On DSM 6, the request *disk_health* reports a warning because the value only exists on
   DSM 7.

![Synology NAS detail page](../images/en/synology.png)

Alerts: *system failure*, *power supply failed*, *volume degraded or crashed* and *disk failed* (critical),
*disk health critical* (DSM 7: critical or failing), *fan failed*, *volume almost full* (85 % for 15 minutes),
*volume full soon* (full in less than 14 days at the growth of the last 3 days; only after 12 hours of data),
*new bad sectors* (increase within 24 hours), *SSD worn out* (DSM 7: less than 10 % life left), *system temperature
high* (60 °C for 10 minutes), *disk temperature high* (55 °C for 10 minutes) and *DSM update available* (info). Usage is shown for volumes only:
the free space of a storage pool is the space not yet given to volumes, which is usually close to zero.

### Setting up TrueNAS

The *TrueNAS* package reads TrueNAS SCALE (and CORE) through the REST API: pools (state, health, usage, forecast
until full, last scrub or resilver with its error count), disks and their temperature, periodic snapshot,
replication and cloud sync tasks (state of the last run), the alerts TrueNAS shows itself, memory, load and
available updates.

1. In TrueNAS, create an API key: user menu (top right) → *API Keys* → *Add*. Since TrueNAS 24.04 you can create
   the key for a user with the role *Read-only administrator*; older versions only offer keys with full access.
   Copy the key – TrueNAS shows it only once.
2. In Ironwatch, install the *TrueNAS* package, choose *Add device*, enter the address (`https://truenas.example.local`)
   and the key, then click **Test connection**. Leave *Accept self-signed certificate* on unless TrueNAS has a
   trusted certificate.

![TrueNAS detail page](../images/en/truenas.png)

Alerts: *pool degraded or offline* and *critical TrueNAS alert* (active, not dismissed messages of level critical,
alert or emergency in the TrueNAS web UI) are critical. Further *pool almost full* (80 % for 15 minutes, the level
at which ZFS performance drops), *pool full soon* (full in less than 14 days at the growth of the last 3 days; only
after 12 hours of data), *scrub found errors*, *no scrub for a long time* (last scrub older than 45 days; TrueNAS
scrubs every 35 days by default), *snapshot task failed*, *replication failed* and *cloud sync failed* (enabled
tasks only), *TrueNAS alert* (levels warning and error), *disk temperature high* (55 °C) and *TrueNAS update
available* (info). A pool that was never scrubbed or whose last scan was a resilver has no scrub date and does not
fire *no scrub for a long time*. TrueNAS reports SMART errors itself; they arrive as *TrueNAS alert*. TrueNAS 25.04 marks the REST API as
deprecated in favour of a WebSocket API; the package works as long as TrueNAS still offers it.

### Setting up server hardware (Redfish)

The *Server hardware (Redfish)* package reads the baseboard management controller (BMC) of a server through the
DMTF Redfish API – Dell iDRAC 8/9, HPE iLO 4/5/6, Lenovo XClarity Controller, Supermicro, Fujitsu iRMC, OpenBMC and
others. It sees what the operating system does not: overall health and power state, power supplies and their
redundancy, power consumption, temperatures with the thresholds configured in the BMC, fans and fan redundancy, RAID
and NVMe controllers, drives (health, predicted failure, remaining life of SSDs) and volumes (virtual disks), memory
and processor health, and as inventory manufacturer, model, serial number, BIOS and BMC firmware. It also covers
hosts without an Ironwatch agent (ESXi hosts, appliances). Resource paths differ between vendors; the package starts
at the Redfish collections and follows their links, so only the BMC address is needed.

1. Create a **read-only user** on the BMC:
   - **Dell iDRAC 9:** *iDRAC Settings → Users → Local Users → Add*, role *Read Only*. Redfish is on by default
     (*iDRAC Settings → Services → Redfish*). iDRAC 8 needs a current firmware.
   - **HPE iLO 5/6:** *Administration → User Administration → New*, no privileges besides *Login*. iLO 4 needs a
     current firmware (storage details may be missing there).
   - **Lenovo XClarity Controller:** *BMC Configuration → User/LDAP → Create*, role *Read-only*.
   - **Supermicro:** *Configuration → Users → Add User*, privilege *User* (or *Operator*). Depending on the board,
     storage information over Redfish needs an additional license; the rest works without it.
   - **Fujitsu iRMC:** *User Management → New User*, privilege *User*, Redfish role *ReadOnly*.
   - **OpenBMC:** a user with the role *ReadOnly*.
2. In Ironwatch, install the package, choose *Add device*, enter the BMC address (`https://bmc-srv01.example.local`),
   user and password, then click **Test connection**. BMC networks are usually separated: choose the site collector
   of that network under *Polled by*. Leave *Accept self-signed certificate* on unless the BMC has a trusted
   certificate.

The package signs in with HTTP Basic authentication on every request (supported by all Redfish services); Redfish
sessions (`X-Auth-Token`) are not used yet. A poll reads 20–60 documents and runs every 3 minutes; BMCs answer
slowly, so the time limit is 90 seconds.

Alerts: *server hardware critical* (health rollup of the system), *power supply failed*, *power supply redundancy
lost* (only redundancy groups in state `Enabled`), *fan failed* (health critical, or the reading of a present fan at
or below the BMC's lower critical threshold; not while the server is switched off), *temperature critical* (health
critical, or the reading at or above the upper or at or below the lower critical threshold of the BMC),
*drive failed* and *volume degraded* (degraded or failed virtual disk) are critical. Further *power supply warning*
(10 minutes, e.g. no input power), *fan redundancy lost* (groups in state `Enabled`), *temperature high* (above the BMC's warning threshold for
10 minutes), *drive degraded or failure predicted*, *storage controller not OK* and *memory not OK*. A BMC that does
not answer fires the general *device not responding* rule. Empty bays (state `Absent`) are ignored.

Not covered: the system event log (paths and sizes differ between vendors, and the entries already show up in the
health states), warranty data and the newer `PowerSubsystem`/`ThermalSubsystem` resources (the package uses `Power`
and `Thermal`, which all common BMCs offer). Old firmware that names fans `FanName` instead of `Name` shows fans
without a name. IPMI is not supported: BMCs offer Redfish since about 2016 (iDRAC 8, iLO 4, Supermicro X10), and IPMI
would need a request type of its own.

### Setting up OPNsense

The *OPNsense* package watches the operation of an OPNsense firewall through its REST API: gateways (down, latency,
packet loss), enabled services, available firmware updates, CPU, memory, disk, state table, CARP, VPN tunnels
(IPsec, WireGuard, OpenVPN) and interfaces (link, errors, traffic). It was built against OPNsense 25.7.

1. Create a group for monitoring in *System → Access → Groups* with only the privileges below and a user in it
   (*System → Access → Users*, no shell, a long random password). Required: **Lobby: Dashboard** (system,
   updates, memory, disk, state table) and **System: Gateways**. Optional, each for one request: **Status:
   Services**, **Reporting: Traffic** (interfaces), **Interfaces: Virtual IPs: Status** (CARP), **Status: IPsec**,
   **VPN: WireGuard: Status**, **Status: OpenVPN** and **Diagnostics: System Activity** (CPU). A request without its
   privilege fails with *login refused* in the test result; the device stays up.
   OPNsense has no read-only variant of some privileges: *System: Gateways* also allows changing gateways,
   *Status: Services* and *Status: OpenVPN* allow starting and stopping services, *VPN: WireGuard: Status* allows
   reloading WireGuard. Leave out what you do not need.
2. In the user's settings, create an **API key** (*API keys → +*); OPNsense downloads a file with `key` and `secret`.
   Keep the user's language on the default (English): the update state is read from a text of the dashboard.
3. In Ironwatch, install the *OPNsense* package, choose *Add device*, enter the address of the web interface
   (`https://fw01.example.local`, with port if the GUI does not use 443), the key and the secret, then click
   **Test connection**. Leave *Accept self-signed certificate* on unless the firewall has a trusted certificate.
   The web interface only listens on the interfaces allowed under *System → Settings → Administration*; allow the
   collector's address there and in the firewall rules.

Alerts: *gateway down* (critical, 2 minutes; *force down* set by an administrator does not count), *gateway latency
or packet loss* (the gateway is above the thresholds configured for it in OPNsense, 5 minutes), *service stopped*,
*state table almost full* (80 %), *disk almost full* (85 %), *memory high* (90 % without the ZFS cache), *CPU high*
(90 % for 15 minutes), *CARP role changed* (failover), *CARP demoted* (not in maintenance mode), *IPsec tunnel down*
and *OpenVPN client connection down* (connected within the last 24 hours), *interface link down* (had a link within
24 hours), *interface errors* (more than 10 in 15 minutes) and *update available* (info). *WireGuard peer offline* is
created switched off, because road-warrior peers go offline all the time; switch it on for site-to-site peers with
a keepalive. *Network device not responding* fires when the API does not answer.

The update state is the result of the last update check (the dashboard or *System → Firmware → Status → Check for
updates*); Ironwatch does not start a check itself. The request *zfs_arc* reports a warning on installations with
UFS, because only ZFS has the ARC cache. Gateways without monitoring (*Disable Gateway Monitoring*) report no
latency; if no gateway is monitored, the request *gateway_quality* shows a warning.

### Setting up pfSense

pfSense has no REST API without an additional package, so the *pfSense* package uses SNMP with the modules of the
built-in SNMP daemon: packet filter running, state table, CPU, file systems, uptime and interfaces (link, errors,
traffic). Gateways, VPN tunnels, CARP and updates are not available over SNMP; use the notifications of pfSense
itself for those.

1. In pfSense, open *Services → SNMP*, enable the SNMP daemon, set a read community other than `public` and bind it
   to the interface the collector reaches (*Interface Binding*). Under *Modules*, keep **MibII**, **PF** and
   **Host Resources** enabled. The pfSense daemon only offers SNMPv1/v2c.
2. Allow UDP port 161 from the collector's address in the firewall rules of that interface.
3. In Ironwatch, install the *pfSense* package, choose *Add device*, select the collector in the firewall's network
   under *Polled by*, enter the address, version `2c` and the community, then click **Test connection**.

Alerts: *packet filter disabled* (critical), *state table almost full* (80 %), *CPU high* (90 % for 15 minutes),
*disk almost full* (85 %), *interface link down* (had a link within 24 hours), *interface errors* (more than 10 in
15 minutes) and *pfSense restarted* (info). Memory is not shown: the SNMP daemon counts it in a way that does not
say how much is really free. *Network device not responding* fires when the firewall does not answer SNMP.

### Setting up UniFi Network

The *UniFi Network* package watches one site of the UniFi Network application over the official Network API with
an API key: devices offline, disconnected or stuck, available firmware updates, clients (total, wireless, wired),
devices waiting for adoption and – when configured – uptime, CPU, memory and WAN throughput of the gateway. WAN and
internet status, the provider and internet latency come from the site health of the classic controller API (see
below). It is based on the API description of Network 11.0 on developer.ui.com; the API exists from Network 9.0.
Create one instance per site.

1. In the Network application, open *Settings → Control Plane → Integrations*, create an **API key** and copy it
   (it is shown only once). The key has the permissions of the account that creates it, and the API can also change
   settings – treat the key like a password.
2. Find the **site ID**: the API knows sites only by their UUID. The easiest way, from a computer in the console's
   network:

   ```sh
   curl -k -H "X-API-KEY: <key>" https://192.168.1.1/proxy/network/integration/v1/sites
   ```

   The answer lists `id` (the site ID) and `internalReference` (the internal name; the first site is called
   `default`) of each site. After the first poll Ironwatch also shows all sites of the console as the metric
   `unifi_site_info`.
3. Optionally find the **gateway device ID** (`…/integration/v1/sites/<site ID>/devices`, field `id` of the device
   with `"gateway"` in `features`). Without it, uptime, CPU, memory and throughput of the gateway are missing; the
   *gateway* request then reports HTTP 404 in the test result while the device stays reachable.
4. In Ironwatch, install the *UniFi Network* package, choose *Add device*, select the collector in the console's
   network under *Polled by* and enter the address **with the path `/proxy/network`**
   (`https://udm.example.local/proxy/network`), the API key, site ID, internal site name and, if you have it, the
   gateway ID; then click **Test connection**. Keep *Accept self-signed certificate* switched on as long as the
   console has no trusted certificate.

Alerts: *device offline* and *device disconnected* (connection to the console interrupted or isolated, 5 minutes
each), *device stuck* (updating, provisioning or adopting for 30 minutes), *firmware update available* (info, per
device), *WAN down* and *internet unreachable* (critical, 2 minutes), *WAN or internet degraded* (warning of the
console, 15 minutes), *internet latency high* (above 100 ms for 15 minutes), *gateway restarted* (info), *gateway
CPU high* and *gateway memory high* (90 % for 15 minutes). *Clients dropped sharply* (more than 50 % fewer than in
the last hour, from 10 clients on) is created switched off because in offices the number falls this way every
evening. *Network device not responding* fires when the API does not answer.

Notes:

- **Login:** the package only uses the API key in the `X-API-KEY` header. The classic login with user and password
  (`/api/auth/login`) needs a session cookie and a CSRF token from the login answer, but the package engine sends
  every request on its own and keeps no session. Network versions before 9.0 and installations without an API key
  are therefore not supported.
- **WAN and internet:** the official API has no WAN status. The *health* and *health_wan* requests therefore read
  `/api/s/<internal site name>/stat/health` of the classic API, which UniFi OS consoles also answer with the API key.
  Ubiquiti does not document this endpoint; it may change with any Network version. If it does not answer, only
  WAN, internet, provider and latency are missing. Without a UniFi gateway there is no WAN status.
- **Self-hosted Network application** (without UniFi OS): enter the address without `/proxy/network`, e.g.
  `https://unifi.example.local:8443`. This variant has not been checked against real installations.
- **Through the cloud** (UniFi Connector, no VPN): enter
  `https://api.ui.com/v1/connector/consoles/<console ID>/proxy/network` as the address with an API key from
  unifi.ui.com and choose the central collector; according to Ubiquiti this needs console firmware 5.0.3 or later.
  Not checked, nor whether the connector passes on the classic site health.
- **Limits:** the device list is read with up to 200 devices per site. The official API does not provide clients
  per SSID or the uptime of individual access points and switches without one request per device; the package shows
  clients per site by kind (wireless, wired) and the uptime of the gateway. *Pending adoption* counts all sites of
  the console.

### Setting up Mantis Bug Tracker

The *Mantis Bug Tracker* package watches the operation of MantisBT 2.x, not its content: it reads no issues. Every
minute it checks

- the **web interface**: the login page (`login_page.php`) must show the login form. An error page – such as
  *APPLICATION ERROR* without a database connection, which MantisBT delivers with HTTP 200 – counts as a failure;
- the **REST API** with the API token (`/api/rest/users/me`, reads the account from the database);
- the **response time** of both requests together, compared with the median of the last 24 hours.

1. In MantisBT, create a dedicated account under *Manage → Users → Create New Account*, e.g. `ironwatch`, with
   access level **viewer** and the option *Protected* (the account cannot change its own settings). It does not
   need access to any project.
2. Log in as this account and create a token under *My Account → API Tokens*. Copy it – MantisBT shows it only
   once. The REST API must be enabled (the default, `$g_webservice_rest_enabled = ON`).
3. In Ironwatch, install the *Mantis Bug Tracker* package, choose *Add device*, enter the address of the
   installation (`https://bugs.example.com` or `https://www.example.com/mantisbt`) and the token, then click
   **Test connection**.

Alerts:

- *Mantis not working* (critical, after 3 minutes): web interface without login form, REST API unreachable or
  token refused.
- *Mantis fails intermittently* (warning): more than two failed checks within an hour, even if none lasts long
  enough for the alert above.
- *Mantis unusually slow* (warning, after 10 minutes): at least three times slower than the median of the last 24
  hours and above 0.5 s.
- *Mantis slow* (warning, after 5 minutes): above 5 s.

The web server and database behind it are watched by the agent on the Mantis server (modules *Apache* or *nginx*
and *MySQL/MariaDB*, see [Connecting](connecting.md)).

Up to version 1.x the package counted open issues per project and severity. If you need that, upload version
1.0.0 from the Git history as your own package.

### Setting up Snipe-IT

The *Snipe-IT* package reads the asset management [Snipe-IT](https://snipeitapp.com) through its REST API: assets in
total, deployed, ready to deploy, pending, undeployable and archived (per status label), audits due and overdue,
licenses with their seats and expiry dates, and assets whose warranty ends soon.

1. In Snipe-IT, create a **dedicated user** for monitoring (*People → Create New*), e.g. `ironwatch`, with
   *Login enabled* switched on and no group. Under *Permissions* allow only:
   - *View Assets*, *View Licenses* and *View Status Labels* (everything the package reads),
   - under *User Self Accounts*: *Manage API Tokens* (`self.api`), so that the user may create a token.

   Leave all other permissions on *Deny*, in particular *Super User*, *Admin Access* and *Manage License Keys* – the
   package does not need product keys. With *Full Multiple Companies Support* enabled, the user only counts what its
   company may see.
2. Log in as this user, open the user menu (top right) → *Manage API keys*, create a new token named e.g.
   `Ironwatch` and copy it – Snipe-IT shows it only once. The page also shows how long tokens are valid
   (`API_TOKEN_EXPIRATION_YEARS`). Administrators can instead create the token on the command line:
   `php artisan snipeit:make-api-key --user_id=<ID> --name=Ironwatch`.
3. In Ironwatch, install the *Snipe-IT* package, choose *Add service*, enter the address of Snipe-IT (its `APP_URL`,
   e.g. `https://assets.example.com`) and the token, then click **Test connection**. A token without enough rights
   shows *HTTP 403 – login refused* for the request concerned.

The package polls every 5 minutes. Expiry dates (licenses, warranties) are compared with the current time in the
queries, so the counts update without a new poll. Notes:

- **Warranties:** Snipe-IT computes the end of a warranty from the purchase date and the warranty months and cannot
  filter by it. The package therefore reads the 500 most recently purchased assets (the API maximum per page) and
  takes the warranty end of each; in larger inventories older purchases are not considered – their warranty has
  usually ended already. Archived assets count only if Snipe-IT shows them in the asset list (*Settings → General*,
  *Archived Assets*).
- **Licenses:** expiring and expired licenses are counted from the expiry date. Snipe-IT 8.3.2 and later lists
  expired licenses separately (`status=inactive`); the package reads both lists, so older versions work as well. Up
  to 500 licenses are read.
- **Audits:** *due* means the next audit date lies within the *audit warning days* of the Snipe-IT settings
  (*Settings → Notifications*, *Audit Warning Threshold*), *overdue* that it has passed.

Alerts: *Snipe-IT unreachable* (critical, also when the token is refused), *License expiring* (expires within 30
days), *License expired* (expired within the last 30 days – older licenses are history), *Audits overdue* (at least
one asset for an hour) and *Warranty expiring* (info, within 30 days, created switched off). The thresholds (days)
can be changed under *Settings → Alert rules*. The dashboard *Snipe-IT expiries* lists licenses and warranties that
end within 90 days across all Snipe-IT instances.

**Older versions:** the package works with Snipe-IT 5.x as well (tested with 5.1.5). Two things need 6.4 or later:
audits (due/overdue – before 6.4 Snipe-IT has no such API routes, so the audit facts stay empty and the alert *Audits
overdue* does not fire) and the version fact (`/api/v1/version`). Licenses, assets and warranties are complete.

### Setting up step-ca

The *step-ca* package watches a [smallstep step-ca](https://smallstep.com/docs/step-ca/) certificate authority over
its HTTPS API: `/health`, the version and the provisioners. These endpoints need no login.

1. In Ironwatch install the package, *Add service* and enter the address of the CA with the port from
   `"address"` in `ca.json`, e.g. `https://ca.example.local:9000`.
2. Leave *Accept certificate of the own CA* on: step-ca serves a certificate issued by its own root, which
   Ironwatch does not trust otherwise. Then **Test connection**.

Alerts: *step-ca unreachable* and *step-ca not healthy* (critical). The expiry of the root and intermediate
certificates is not shown: step-ca hands them out only as PEM, which the request engine does not read, and the
open-source step-ca has no metrics endpoint.

### Setting up Apache Guacamole

The *Apache Guacamole* package reads the REST API of a [Guacamole](https://guacamole.apache.org) gateway: whether it
answers and signs in, and the active remote desktop connections with user and connection. Ironwatch signs in at
every poll (`POST /api/tokens`), sends the token in the header `Guacamole-Token` and ends the session afterwards
(`DELETE /api/session`), so no sessions pile up.

1. In Guacamole create a user for the monitoring in the database authentication (*Settings → Users → New User*),
   e.g. `ironwatch`, with a password and without two-factor authentication. Only with the permission *Administer
   system* does Guacamole list all active connections; without it the list is incomplete. Guacamole has no
   read-only administrator role, so keep the password in Ironwatch only.
2. In Ironwatch install the package, *Add service*, enter the address of the web application (e.g.
   `https://remote.example.local/guacamole`), user, password and the database back end (`postgresql`, `mysql` or
   `sqlserver`), then **Test connection**.

Alert: *Guacamole unreachable* (critical, also when the login is refused). The facts show active connections,
active users and the longest running connection.

### Setting up GitLab

The *GitLab* package watches the operation of a self-managed GitLab (Omnibus, Docker or Helm, CE or EE) every two
minutes:

- **Readiness** (`/-/readiness?all=1`): Rails, database, Redis and Gitaly. A failing check (HTTP 503) makes GitLab
  count as down.
- **Version** and **available updates**: the installed version (`/api/v4/version`) is compared with the released
  versions on gitlab.com (tags of `gitlab-org/gitlab`, public, without a token).
- **CI/CD runners** of the whole instance: online, offline, stale.
- **Sidekiq**: latency and backlog per queue, running processes, enqueued and dead jobs.

1. **Allow Ironwatch to call the health check.** GitLab answers `/-/readiness` only from addresses in its monitoring
   allowlist (by default only localhost; other addresses get HTTP 404). Add the address Ironwatch polls from – the
   Ironwatch server, or the site collector chosen under *Polled by* – to `/etc/gitlab/gitlab.rb` and run
   `gitlab-ctl reconfigure`:

   ```ruby
   gitlab_rails['monitoring_whitelist'] = ['127.0.0.0/8', '::1/128', '192.0.2.10/32']
   ```

   Helm chart: `gitlab.webservice.monitoring.ipWhitelist`; Docker: the same line in `GITLAB_OMNIBUS_CONFIG`.
2. **Create a token.** Use a dedicated account, e.g. `ironwatch`, and create a personal access token under
   *User settings → Access tokens* with **only the scope `read_api`** and an expiry date. Which rights the account
   needs depends on what you want to see:

   | Account | Readiness, version, updates | Runners | Sidekiq |
   |---|---|---|---|
   | normal user | yes | – | – |
   | auditor (GitLab EE) | yes | yes | – |
   | administrator | yes | yes | yes |

   With **Admin Mode** switched on (*Admin → Settings → General → Sign-in restrictions*), an administrator's token also
   needs the scope `admin_mode`. `read_api` only reads: the token can neither change settings nor push code. Requests
   the token may not make fail as *optional* with HTTP 403 and do not make GitLab count as down.
3. In Ironwatch, install the *GitLab* package, choose *Add service*, enter the `external_url` of GitLab and the token,
   then click **Test connection**.

**Update check:** the setting *Release list for update checks* points to
`https://gitlab.com/api/v4/projects/gitlab-org%2Fgitlab/repository/tags` (the 50 newest versions; release candidates
are skipped). Empty it if Ironwatch or the collector may not reach the internet – then only that request fails. The
comparison uses version numbers only, which are the same for CE and EE.

**Certificate:** the package does not read the expiry of the GitLab certificate. Add a *Website (HTTP/HTTPS)* check
for the GitLab address (see [Connecting systems](connecting.md)); it reports the days until the certificate expires
and alerts with the rule *Certificate expiring*.

Alerts:

- *GitLab not ready* (critical, after 5 minutes): no answer, a readiness check fails, or the token is refused.
- *GitLab patch release available* (warning, after 1 hour): a newer patch release of the installed minor version
  exists, e.g. 17.5.2 for 17.5.1. GitLab publishes security fixes as patch releases.
- *GitLab version no longer maintained* (warning): there are three or more newer minor versions; GitLab backports
  security fixes only to the current and the two previous ones.
- *GitLab update available* (info, switched off): any newer minor version – GitLab releases one every month.
- *GitLab runner offline* (warning, after 15 minutes): a runner that is not paused has not contacted GitLab for
  more than two hours. Stale runners (not seen for months) only appear in the facts.
- *GitLab Sidekiq queue delayed* (warning): jobs of a queue have waited longer than 5 minutes for 10 minutes.
- *GitLab Sidekiq not running* (critical, after 5 minutes): no Sidekiq process – mails, pipelines and webhooks stand
  still.
- *GitLab Sidekiq jobs failing* (warning): more than 10 jobs died within an hour (all retries used up).

Up to 100 runners are read. The server itself (CPU, disks, PostgreSQL) is watched by the agent on the GitLab host.

### Setting up Gitea and Forgejo

The *Gitea / Forgejo* package works with both, because Forgejo keeps the API of Gitea. Every minute it reads

- the **health check** `/api/healthz` (database and cache, Gitea 1.17 and later): *fail* (HTTP 424) makes the server
  count as down, *warn* is reported separately;
- the **version** (`/api/v1/version`, for Forgejo e.g. `11.0.1+gitea-1.22.0`);
- the **Actions runners** of the whole server: online, offline and busy. This needs Gitea 1.24 or Forgejo 15 and an
  administrator token; older versions answer HTTP 404 – the request is optional;
- with the metrics endpoint switched on: users, repositories, organisations, open and closed issues.

1. Health and version need no token. For the runners, sign in as a **site administrator** (a dedicated account,
   e.g. `ironwatch`) and create a token under *Settings → Applications → Generate new token* with the single scope
   **`read:admin`** set to *Read* and all other scopes on *No access*. The token can read administrative lists but
   change nothing.
2. Optional – metrics: in `app.ini` set

   ```ini
   [metrics]
   ENABLED = true
   TOKEN = <a long random value>
   ```

   and restart Gitea/Forgejo. Without `TOKEN` the endpoint is public; with it, enter the value as *Metrics token*.
3. In Ironwatch, install the *Gitea / Forgejo* package, choose *Add service*, enter the `ROOT_URL` and the tokens,
   then click **Test connection**.

Alerts: *Gitea/Forgejo unhealthy* (critical, after 3 minutes – no answer or a failed check), *health warning*
(warning, after 10 minutes), *runner offline* (warning, after 15 minutes) and *runners all busy* (info: every online
runner has been running a job for 30 minutes, so new jobs wait). Up to 50 runners are read. For the certificate, add a
*Website (HTTP/HTTPS)* check as described for GitLab.

### Setting up Keycloak

The *Keycloak* package watches Keycloak 25 and later (the Quarkus distribution with the management interface on port
9000). Every minute it reads

- the **readiness** `/health/ready` on the management port: database connections, cluster, shutdown. *DOWN*
  (HTTP 503) makes Keycloak count as down;
- the **user event metrics** on the management port: successful and failed logins per realm, client and reason
  (`invalid_user_credentials`, `user_not_found`, `user_temporarily_disabled` …), plus waiting database connections
  and Java heap;
- through the **admin API** with a service account: whether **brute-force detection** is switched on, whether events
  are stored in the realm, and the **version**.

1. **Switch on health and metrics** (options of `kc.sh start` or environment variables `KC_…`):

   ```
   --health-enabled=true --metrics-enabled=true --event-metrics-user-enabled=true
   ```

   User event metrics exist from Keycloak 26.2 (in 26.1 as the preview feature `user-event-metrics`). Without them
   everything else works; only the failed logins stay empty. Ironwatch (or the collector) must reach port 9000; do not
   publish that port to the internet.
2. **Create a service account** in the realm you want to watch: *Clients → Create client*, client ID `ironwatch`,
   *Client authentication* on, under *Authentication flow* only **Service accounts roles** (switch off *Standard
   flow* and *Direct access grants*). In the client's tab *Service accounts roles* choose *Assign role → Filter by
   clients* and add **`realm-management` → `view-realm`** – nothing else. Copy the secret from the tab *Credentials*.
3. In Ironwatch, install the *Keycloak* package, choose *Add service* and enter the public address, the management
   interface (e.g. `https://sso.example.com:9000`), the realm, client ID and secret, then click **Test connection**.
   For several realms add one service per realm.

**Version:** Keycloak shows its version only to some accounts: up to 26.3 to every service account with an admin
role, in 26.4 only in the master realm, from 26.5 only with `manage-realm` (or in the master realm). Ironwatch does not
ask for `manage-realm`, because that role may change the realm. Without it the version fact stays empty; everything
else works.

**Locked users:** Keycloak has no public API that lists the users locked by brute-force detection, so the package
reports the failed logins and whether detection is on, not individual users.

Alerts:

- *Keycloak not ready* (critical, after 3 minutes): readiness DOWN, management port unreachable or the service
  account refused.
- *Keycloak many failed logins* (warning): more than 50 failed logins in a realm within 15 minutes – a password
  guessing attack, or a client with old credentials. Adjust the threshold to the size of the realm.
- *Keycloak brute-force protection off* (warning, after 1 hour): *Realm settings → Security defenses → Brute force
  detection* is switched off.
- *Keycloak waiting for database connections* (warning, after 5 minutes): requests wait for a free connection – the
  pool (`db-pool-max-size`) is too small or the database is slow.
- *Keycloak restarted* (info).

For the certificate of the public address, add a *Website (HTTP/HTTPS)* check.

### Setting up Nextcloud

The *Nextcloud* package reads two endpoints every minute:

- **`status.php`** (public, no login): version, **maintenance mode** and whether a **database upgrade** is pending.
  It answers in maintenance mode too, so it decides whether Nextcloud counts as reachable.
- the **serverinfo API** `/ocs/v2.php/apps/serverinfo/api/v1/info` of the *Monitoring* app (`serverinfo`, shipped
  with Nextcloud): free space of the data directory, users, files, shares, users active in the last 5 minutes, hour
  and 24 hours, installed apps and **apps with updates**, an available **Nextcloud update**, PHP and database version,
  **database size**, PHP **OPcache** and **APCu** fill levels, CPU load and memory of the server.

1. **Token (recommended).** On the Nextcloud server, as the web server user, set a long random token:

   ```
   sudo -u www-data php occ config:app:set serverinfo token --value "$(openssl rand -hex 32)"
   sudo -u www-data php occ config:app:get serverinfo token
   ```

   The token only reads the server information; it is not a user account. Enter it as *Serverinfo token*.
2. **Without a token:** create an account in the group *admin* (e.g. `ironwatch`), sign in as that account and create
   an **app password** under *Personal settings → Security → Devices & sessions*. Enter the account and the app
   password and leave the token empty. Prefer the token: an administrator account can change everything.
3. In Ironwatch, install the *Nextcloud* package, choose *Add service*, enter the address (e.g.
   `https://cloud.example.org`, with the path if Nextcloud runs in a subdirectory) and the token or the account, then
   click **Test connection**.

Wrong tokens and passwords count as failed logins for Nextcloud's brute-force protection, which then slows down the
requests from Ironwatch's address. Check the connection test before you leave the service running.

**Updates:** the package asks for apps and updates (`skipApps=false`, `skipUpdate=false`). Nextcloud answers from the
results of its own update check, which runs in the background jobs; with `'updatechecker' => false` in `config.php`
nothing is reported. Failed app updates are not part of the API.

**Cron:** Nextcloud does not report the time of the last background job (cron) over any API. The package shows the
time of the last **update check** instead, which Nextcloud makes in a background job about once a day. The alert
*Nextcloud update check stale* (more than 72 hours) is a hint that cron does not run, but it also fires when the
server cannot reach the update server or the update check is switched off, so it is **disabled** by default. For a
reliable check look at *Administration settings → Basic settings → Background jobs*, or on the server compare
`occ config:app:get core lastcron` (Unix time) with the current time.

Alerts:

- *Nextcloud unreachable* (critical, after 3 minutes): `status.php` does not answer.
- *Nextcloud in maintenance mode* (warning, after 15 minutes).
- *Nextcloud database upgrade needed* (critical, after 5 minutes): the code is newer than the database, run
  `occ upgrade`.
- *Nextcloud server information not readable* (warning, after 15 minutes, outside maintenance mode): the serverinfo API
  refuses the token or the app password, or the *Monitoring* app is disabled.
- *Nextcloud storage almost full* (warning): less than 10 GiB free in the data directory. Nextcloud reports no free
  space for some storage back ends (e.g. object storage as primary storage); then this alert stays silent.
- *Nextcloud OPcache almost full* (warning, after 30 minutes): more than 90 % used or OPcache reports *cache full* –
  raise `opcache.memory_consumption` (and `opcache.interned_strings_buffer` if the strings line in the chart is full).
- *Nextcloud update available* and *app updates available* (info, after 1 hour).
- *Nextcloud update check stale* (warning, disabled, see above).

For the certificate, add a *Website (HTTP/HTTPS)* check.
