# Administration

[Documentation index](README.md) · [Deutsch](../de/administration.md)

All settings are under *Settings* (administrators only). Every change is recorded in the audit log.

## Users and roles

*Settings → Users*

| Role | May |
|---|---|
| Customer | only the [customer portal](#customer-portal) of their tenants: state, open problems, maintenance, reports |
| Viewer | view overview, systems, logs, checks, alerts and shared dashboards |
| Operator | additionally acknowledge alerts and build, share and export dashboards |
| Administrator | additionally change all settings |

- **Create user:** a one-time password is shown once; the user must change it at the first sign-in.
- **Reset password** creates a new one-time password and signs the user out everywhere.
- **Disable** blocks sign-in immediately and ends running sessions.
- The last active administrator cannot be disabled, deleted or demoted.
- **Reset 2FA** removes the two-factor authentication of a user (e.g. lost phone) and signs them out.
- Ten failed sign-ins within 15 minutes temporarily block further attempts for that user/address.

### Two-factor authentication

Every user can protect their account with a code from an authenticator app (TOTP – e.g. Microsoft
Authenticator, Google Authenticator, Aegis, 1Password): user menu → *Account & sign-in* →
*Two-factor authentication* → enter the password → scan the QR code → enter the six-digit code.

![Setting up two-factor authentication](../images/en/mfa.png)

- After activation, **ten recovery codes** are shown once. Each works exactly once at sign-in if the
  phone is not at hand ("No access to the app?"). New codes can be generated on the same page (password and a
  current code required); the old ones become invalid.
- Activating 2FA signs out all other sessions of the user. Every code is accepted only once.
- At sign-in the password is checked first, then the code is asked for. Wrong codes count towards the
  sign-in block; for codes there is additionally a limit per account regardless of the address.
- **Policy:** under *Settings → Users → Two-factor authentication* administrators decide whether 2FA is
  optional, required for administrators or required for all users. Affected users without 2FA are taken to
  the setup with their next action and can use nothing else until then; they cannot turn it off. To choose
  a policy, the administrator needs 2FA on their own account first.
- **Lost phone:** sign in with a recovery code, or have an administrator use **Reset 2FA**. If the only
  administrator is affected, see [Lost admin password](operations.md#lost-admin-password).
- The secret keys are stored encrypted with the key from the `ironwatch_secrets` volume. Setting up,
  turning off, resetting, new recovery codes, wrong codes and policy changes appear in the audit log.

### Tenant visibility

For viewers and operators, **Visible tenants** can be restricted to selected tenants (e.g. for a customer's
own staff). They then see only those tenants' systems, alerts, metrics, logs and checks. The filter is
applied by the server in every query, so it cannot be bypassed from the browser. Messages about Ironwatch
itself (tenant `platform`) are visible only to users without restriction. Administrators always see
everything.

### Customer portal

The role **Customer** is for the staff of a customer: read-only, and always restricted to at least one tenant
(*Visible tenants*; the option *all tenants* does not exist for customers). After signing in, customers see only the
portal and the reports of their tenants:

- **State** of their systems, network devices and checks (*operational*, *degraded*, *outage*, *maintenance*),
- **open problems** with the [public message](using.md#public-messages-for-customers) of the incident: outages
  of systems and devices and failing checks by name, every other alert only as "problem on <system>" with its
  severity – without rule, subject or value, which may name vulnerabilities, instances, addresses or URLs,
- **maintenance windows** (time and scope, without the internal reason),
- **availability reports** of their tenants, also as PDF – without device addresses, check types and targets,
  operating systems and maintenance reasons.

Customers never see settings, other tenants, logs, metrics, dashboards, security findings, alert details,
acknowledging users, notification channels, tickets, check targets, device addresses, credentials or extension
configuration. The server enforces this on every request: all other endpoints answer customers with *forbidden*.
With [single sign-on](#single-sign-on-openid-connect) or [LDAP](#ldap--active-directory), a group can be mapped
to the role *Customer*; such a mapping needs at least one tenant. Staff can open the portal under `#/portal` to see
what customers see (with their own tenants).

## Single sign-on (OpenID Connect)

*Settings → Single sign-on* – users sign in with an existing identity provider (Microsoft Entra ID, Keycloak,
Authentik, Google Workspace, …). The sign-in page then shows a **Sign in with …** button; local sign-in with
user name and password remains available as a fallback (keep at least one local administrator).

![Single sign-on settings](../images/en/sso.png)

1. Register an application (client) with the identity provider: type *web*, authorization code flow,
   redirect URI = the **Redirect URL** shown in the settings (`https://<ironwatch>/api/v1/auth/oidc/callback`).
2. Enter **issuer URL**, **client ID** and **client secret** (stored encrypted) and click **Test connection**.
3. Map groups to roles under **Groups → roles** – optionally restricted to tenants. Users in none of the groups
   cannot sign in; `*` stands for everybody the provider lets in. If several mappings match, the highest role
   wins, and only the tenants of the mappings with that role apply (a viewer mapping for tenant A and an operator
   mapping for tenant B make an operator of B only).
4. Tick **Offer single sign-on** and save.

How it works:

- At the first sign-in the user is created (badge **SSO** in the user list). Role and visible tenants are set
  again from the groups at every sign-in – change them in the identity provider. Disabling a user in Ironwatch
  blocks single sign-on as well.
- Accounts are linked by issuer and subject, not by name: if a local user with the same name exists, the
  sign-in is refused (no account takeover).
- Single sign-on users have no local password and do not use Ironwatch's two-factor authentication – the
  identity provider is responsible for that (e.g. conditional access / MFA in Entra ID).
- Technically: authorization code flow with PKCE, state and nonce; the ID token is verified against the
  provider's keys. Failed sign-ins appear in the audit log (`auth.oidc_failed`) with the reason.

**Microsoft Entra ID:** issuer `https://login.microsoftonline.com/<directory-id>/v2.0`. Enable the groups claim in
the app registration (*Token configuration → Add groups claim*); Entra sends the groups' **object IDs**, so
enter those as group. With many groups (more than 200) Entra sends no groups at all – then define *app roles*,
assign them to users/groups and set the groups claim to `roles` under *Advanced*.

**Keycloak:** issuer `https://<host>/realms/<realm>`; add a *Group Membership* mapper with token claim name
`groups` and *Full group path* off to the client.

## LDAP / Active Directory

*Settings → LDAP / Active Directory* – users sign in with their directory account in the **normal sign-in form**
(user name and password, no extra button). For Active Directory, `sAMAccountName` and `user@domain` (UPN) both work.

![LDAP / Active Directory settings](../images/en/ldap.png)

1. **Connection:** `ldaps://dc01.corp.example:636`, or `ldap://…:389` with **StartTLS**. If the certificate comes
   from an internal CA, paste its certificate (PEM). Without TLS, passwords would travel in clear text – the page
   warns about it.
2. **Service account:** a normal user with read access (bind DN, e.g. `CN=svc-ironwatch,OU=Service,DC=corp,DC=example`),
   password stored encrypted.
3. **Users:** choose a **preset** (Active Directory, AD with nested groups, OpenLDAP) and enter the **base DN**.
   `{username}` in the user filter is replaced by the escaped user name; the filter must find exactly one entry.
4. **Groups:** read from `memberOf`, or searched with a group filter (`{dn}` = the user's DN). The preset
   *AD with nested groups* also finds memberships through nested groups.
5. **Groups → roles:** as for single sign-on; the group can be given as CN (`IW-Admins`) or full DN.
6. **Test connection** with a user name (and optionally the password) shows the DN, the groups found and the
   role the user would get – before anything is saved. Then tick **Allow sign-in with directory accounts** and save.

How it works:

- At sign-in Ironwatch binds with the service account, searches the user, then binds as that user with the
  entered password (an empty password is always refused). Groups are read with the service account.
- A **local account with the same name always takes precedence** – the directory cannot take over the local
  `admin`. Directory accounts get the badge **LDAP** in the user list; role and tenants are set again at every
  sign-in. Disabling a user in Ironwatch blocks the sign-in; disabled AD accounts cannot sign in anyway.
- Passwords are changed in the directory. Ironwatch's **two-factor authentication** works for directory
  accounts too (set up with the directory password) and follows the 2FA policy.
- Accounts are linked by `objectGUID` (AD) or `entryUUID` (OpenLDAP), so renames and moves in the directory are
  fine. Refused sign-ins (no matching group, directory unreachable) appear in the audit log as `auth.ldap_failed`.

## Tenants and agent tokens

*Settings → Tenants & agents* – see [Connecting systems](connecting.md#1-create-a-tenant-and-an-agent-token).
A tenant can only be deleted when no tokens, devices, checks or profiles refer to it.

## Notifications

*Settings → Notifications*

**General:**
- **Web UI address** – used for links in messages (e.g. `https://monitoring.example.com`).
- **Reminder for unacknowledged alerts** – repeat interval (default every 4 hours; *never* = no reminders) and
  **reminders for** – *critical alerts only* (default), *warnings and critical alerts* or *all alerts*. Below
  that, an alert is sent once; if it stays open, it is listed in the daily summary.
- **Time of the daily summary** (default 08:00) for channels with a daily summary.
- **Time zone** of times in messages.
- **Group alerts with the same cause into one incident** (default on) and **incident window** (default 5 minutes,
  1–60): alerts of a system or site that fire shortly after each other are sent as one message, later ones as one
  bundled update at most once per window, and one all-clear when everything is resolved – see
  [Incidents](using.md#incidents). Switched off, every alert is notified on its own.

**Channels** – each with minimum severity, optional tenant (only alerts of that tenant), message language,
"also notify when resolved", **daily summary** and **Send test**:

| Channel | Configuration |
|---|---|
| E-mail | SMTP server, port, encryption (STARTTLS/TLS/none), optional login, sender, recipients |
| Telegram | bot token (create with `@BotFather` → `/newbot`), chat ID (add the bot to the group; `https://api.telegram.org/bot<token>/getUpdates` shows the ID, e.g. `-100…`) |
| Push (ntfy) | built-in push server or your own ntfy server; topic (built-in: must start with `ironwatch-`) |
| Webhook | URL and optional `Authorization` header; receives a JSON document per alert. The URL is treated like a password (Slack, Teams and Discord carry the token in it): stored encrypted and shown only as server, e.g. `https://hooks.slack.com/…` |
| Ticket system | Zammad or GLPI: opens one ticket per incident, see [Ticket systems](#ticket-systems) |

**Escalation and on-call hours** (per channel):

- **Escalation** – *notify immediately* (default) or only *after N minutes without acknowledgement*. A delayed
  channel receives an alert only if it is still active and nobody has acknowledged it by then; the message carries
  the note "Escalation: not acknowledged for …". This gives escalation steps, e.g. e-mail to the team immediately,
  push to the on-call phone after 15 minutes, Telegram to the team lead after an hour. Minimum severity and tenant
  apply as for every channel – steps per severity or tenant are separate channels.
- **On-call hours** – *always* (default) or only on certain weekdays from–to (notification time zone). "To" before
  "from" spans midnight (18:00–08:00, the weekday is the start), equal times mean all day. Outside these hours the
  channel is not notified; an alert that is still active and unacknowledged when the hours begin is sent then.
- **Acknowledging** stops reminders and further escalation steps. Reminders count per channel from its last
  message; only channels that were notified about an alert get the all-clear.
- Administrators see under *Alerts* which channels were notified about each alert (times in the tooltip).

**Daily summary** (per channel): once a day at the configured time, one message lists all open alerts of the
channel's tenants – critical alerts, warnings and hints, also those below the channel's minimum severity (e.g.
ended vendor support, available updates). Acknowledged alerts are marked, alerts in a maintenance window are left
out, and a day without open alerts sends nothing. A typical setup: one e-mail channel from *critical* with the
daily summary – urgent problems arrive immediately, everything else once in the morning.

Passwords and tokens are stored encrypted (AES-256-GCM) and never shown again; leave the field empty
when editing to keep them. Exception: when you change **where** they are sent – SMTP server, port or encryption,
ntfy server, webhook URL, URL or system of a ticket system – enter them again (otherwise saving fails with "The destination changed"). The same
applies to the LDAP server address (also StartTLS and CA certificate), the OIDC issuer URL, the address, collector
or tenant of a network device, the tenant of an agent profile with connection strings, and the target settings
(URL, address, TLS check), collector or tenant of an extension instance. This way a stolen admin session cannot
redirect stored credentials to a server of its own.

### Ticket systems

A channel of the type **Ticket system** opens one ticket per [incident](using.md#incidents) in **Zammad** or
**GLPI** – not one per alert. Alerts joining the incident later are added as notes (Zammad: article, GLPI:
follow-up), at the same pace as the bundled updates of the other channels. On the all-clear the ticket is
**closed**, gets a **note**, or is left alone, as configured. If a new alert joins the still open incident after the
ticket was closed, the ticket is reopened. The ticket number is shown at the incident under *Alerts*.

| System | Settings |
|---|---|
| Zammad | URL (e.g. `https://helpdesk.example.org`), access token of a user with the `ticket.agent` permission, group, customer (e-mail address; Zammad creates it if needed). Priority from the severity: info → 1 low, warning → 2 normal, critical → 3 high. Closing sets the state `closed`. |
| GLPI | URL of the folder with `apirest.php` (e.g. `https://helpdesk.example.org/glpi`; the REST API must be enabled under *Setup → General → API*), user token of the API user, optionally the app token of the API client, entity and category. Urgency and priority from the severity (2/3/4). Closing adds a solution and sets the status *Closed*. |

- Incidents must be switched on (*General*); without them ticket channels get nothing. Ticket channels have no daily
  summary; minimum severity, tenant, escalation and on-call hours work as on any channel. Incidents of security events only get no all-clear, their ticket
  stays open.
- **Send test** opens a test ticket and closes it right away – URL, token, group and permissions are checked in one
  step.
- Several Ironwatch instances open only one ticket per incident. If the ticket system cannot be reached, the error
  is shown at the channel (*Last delivery*) and the ticket is opened again after 5 minutes while the incident is open
  and unacknowledged. First Ironwatch looks for the ticket of the earlier attempt by a reference (Zammad: tag
  `ironwatch-…`, GLPI: external ID) – if only the answer got lost, no second ticket is opened. If the incident is
  resolved meanwhile, a ticket found this way is closed; without a hit nothing is opened any more. Searching tags
  needs Elasticsearch in Zammad: **without Elasticsearch, Zammad can end up with duplicate tickets when an answer
  gets lost.**
- Notes and all-clears that arrive while the ticket is still being opened wait and are written afterwards; what the
  ticket system refuses is tried again every 5 minutes, for about an hour at most. Closing can be repeated: a ticket
  that is closed already gets no second article or solution. A closed ticket counts as reopened only once the ticket
  system confirmed it.
- A ticket belongs to the ticket system it was opened in. If the channel then points to another URL or system,
  Ironwatch no longer touches the old ticket; an incident still open gets a new ticket in the new system. Switching
  between Zammad and GLPI drops the stored tokens.
- Tokens are stored encrypted and never appear in error messages; when the URL or system changes they have to be
  entered again. The ticket system has to be reachable like a webhook target – addresses of the Ironwatch services
  themselves are blocked, redirects are not followed.
- **Jira, Freshdesk, Redmine & co.** are not built in (yet): the webhook channel sends a fixed JSON document without
  templates, so it can neither produce the request format of these APIs nor take the ticket ID from the answer. Until
  then, a bridge (e.g. a small script or an automation in the ticket system that accepts the webhook JSON) is the way.

### Push to the phone

*Settings → Notifications → Push to phones (ntfy app)* guides you step by step:

1. Install the **ntfy** app (App Store, Google Play, F-Droid).
2. In the app, add a user for this server with the login shown there (revealing it is recorded in the audit log).
3. Subscribe to the topic on the same server.
4. Create a *Push (ntfy)* channel with the same topic and click **Send test**.

The bundled server rejects anonymous access. For instant delivery on iOS set `NTFY_BASE_URL` and
`NTFY_UPSTREAM_BASE_URL` (see [Installation](installation.md#configuration-reference-deployenv)).

## Alert rules

*Settings → Alert rules* – each rule can be switched on/off and has a severity, a threshold and a
**duration** (how long the problem must persist before it is reported; avoids alarms on short spikes).

| Rule | Default | Threshold |
|---|---|---|
| System unreachable | critical | 5 minutes without data |
| High CPU usage | warning | 90 % for 10 min |
| Low memory | warning | 90 % for 10 min |
| Disk almost full | warning | 85 % for 5 min |
| Disk critically full | critical | 95 % for 2 min |
| Network device not responding | critical | for 3 min |
| Website/port check failed | critical | for 2 min |
| Certificate expiring | warning | fewer than 21 days |
| Database unreachable | critical | for 2 min |
| Container no longer running | warning | for 2 min |
| Service not running ([services](using.md#services)) | warning | for 5 min |
| Security event (security module) | critical | Wazuh level 12 or higher |
| Exploited vulnerability (security module, threat intelligence) | critical | CVE in the CISA KEV catalogue |
| Out of vendor support (security module, threat intelligence) | warning | less than 30 days to end of support, or ended |
| Platform component degraded | critical | for 2 min |
| Extension update available | warning | the catalog offers a newer version of an installed package (once per version) |
| Network vulnerability | critical | a Greenbone scan found a high or critical vulnerability, or one with a CVE in the CISA KEV catalogue, on a monitored system (once per system and address) – see [Network vulnerability scans](connecting.md#network-vulnerability-scans-greenbone--openvas) |
| Unknown device in network | warning | network discovery found a device that is neither monitored nor marked as known or ignored (only collectors with the alert switched on, once per device) – see [Network discovery](connecting.md#network-discovery) |
| Unusually high CPU ([baselines](#baselines-unusual-for-this-system)) | warning | 2 times usual and +20 percentage points, for 15 min |
| Unusually high memory use | warning | 1.5 times usual and +15 percentage points, for 30 min |
| Disks unusually busy | warning | 2 times usual and +25 percentage points, for 15 min |
| Unusually high network traffic | warning | 3 times usual and +10 Mbit/s, for 15 min |
| Check unusually slow | warning | 3 times usual and +0.5 s, for 15 min |

A **security event** is a single event, not a state: the alert stays open for 10 minutes and then closes without an
all-clear (nothing was fixed); a new event raises it again. **Exploited vulnerabilities** and **end of support**
count as resolved only after they have not been reported for 30 minutes – Wazuh rebuilds its vulnerability data
regularly, and a short gap should cause neither an all-clear nor a new alert.

### Baselines: unusual for this system

Fixed thresholds miss a server that usually runs at 5 % CPU suddenly sitting at 60 %, and they report the database
server that reaches 95 % every night during its backup. The **baseline rules** therefore compare each value with
what is **usual for this system at this time of day**:

- **Usual value** = the higher of two values: the median of the hourly mean around the same time on the last 7
  days, and the hourly mean around the same time on the **same weekday last week**. Ironwatch thus learns daily
  patterns (office hours, nightly backups) and weekly ones (a full backup every Saturday).
- **Alert** when the current value reaches at least **threshold times** the usual value **and** a fixed minimum
  distance above it (CPU +20, memory +15, disks +25 percentage points, network +10 Mbit/s, checks +0.5 s) – for
  the configured **duration**. The minimum distance keeps nearly idle systems quiet (1 % → 3 % CPU is three
  times as much, but harmless).
- **New systems** are judged only once they have at least a week of history (last week and at least 5 of the 7
  days with data).
- Measured are: CPU and memory use, the busy time of the busiest disk (share of time with I/O in flight), network
  throughput in both directions (virtual interfaces left out) and the response time of successful website/port
  checks (failed ones are reported by *Website/port check failed*).
- The message names both values, e.g. "srv-01: unusually high CPU – 85 %, usually 20 % at this time".

The threshold is a factor (1.2 to 20). Maintenance windows and follow-on fault suppression apply as for every
rule. If the rules are too sensitive for a system, raise the factor or the duration; the fixed thresholds (e.g.
*High CPU usage*) are not affected.

### Log rules

Below the built-in rules, administrators add their own **log rules**: a log search (as in the
[log explorer](using.md#log-explorer): search text, systems, sources, tenants, levels), *at least N matches within*
a window (1 minute to 24 hours) and a severity. Example: "failed password", 5 matches or more in 5 minutes →
warning.

- Every 30 seconds Ironwatch counts the matches **per system**; from the threshold on that system gets an alert, which
  closes once there are fewer matches in the window. At most 50 systems per rule and run.
- The notification contains the **latest three matching lines**; in the alert list they are in the tooltip.
- **Test with current logs** shows, before saving, the matches per system in the chosen window and whether the
  rule would alert there.
- Shortcut: search in the log explorer and choose **As alert rule** – search text and filters are taken over.
- A rule without any filter is refused (it would count every log entry). Deleting a rule closes its open alerts.

## Log processing

*Settings → Log processing* – rules that agents and collectors apply to every log line **before sending it**.
Personal data therefore never leaves the server (GDPR). Changes reach the agents within a minute and apply to new
lines; lines already stored stay as they are.

**Mask** replaces data in the line:

| What | Example | becomes |
|---|---|---|
| e-mail addresses | `login by anna@example.com` | `login by <email>` |
| IPv4 / IPv6 addresses | `from 192.168.1.20` | `from <ip>` |
| IBAN | `DE89 3704 0044 0532 0130 00` | `<iban>` |
| passwords, tokens, API keys | `password=secret`, `Authorization: Bearer eyJ…` | `password=<secret>`, `Bearer <secret>` |
| custom pattern (regular expression) | `customer-(\d+)` on `customer-4711` | `customer-<masked>` |

In a custom pattern, parentheses mark the part that is replaced; without parentheses the whole match.
Instead of a placeholder, a **pseudonym** can be used, e.g. `<email:3f9a1c0b7d2e>`: the same value always gives
the same pseudonym, so you can still search for "all lines of this user" without seeing the address. Pseudonyms are
built with a secret key of the installation (SHA-256) and cannot be reversed with a list of known addresses as long
as the key stays secret. Passwords and tokens are always replaced with a placeholder.

**Extract fields** turns parts of the line into fields of their own that you can search and filter by in the
[log explorer](using.md#log-explorer) (`duration_ms:>500`, `status:500`):

- **Regular expression** – named groups become fields, e.g. `took (?P<duration_ms>\d+)ms`.
- **key=value (logfmt)** – for lines like `status=200 path=/login`; fields comma-separated, with `field=key` if
  the key has another name.
- **JSON lines** need no rule: they are split into fields automatically when stored (nested keys as `a.b`).

**Applies to:** tenants, systems and sources (journal, log files, Windows events, Docker containers, syslog); empty
means all. Masking always runs before field extraction – fields never contain the original data.

**Test** shows the result before/after and the fields before saving: on pasted sample lines or, if the box stays
empty, on the latest 10 lines in scope (these have already passed the active rules).

Not covered are the logs of the Ironwatch platform itself (tenant `platform`) and Wazuh events, which the Wazuh
agent sends separately. Older agents process the rules as well – nothing needs to be reinstalled.

## Status pages

*Settings → Status pages* – public status pages per tenant, **off** until they are enabled. A page lists
**services** under public names; each service stands for one or more systems, network devices or checks of the
tenant (e.g. *Online shop* = two web servers and an HTTP check). A service with several objects counts as *outage*
when all of them are down and as *partial outage* when some are. A service, container, database or proxy backend
that is down, a VM without heartbeat or many failing web requests make it *degraded*, a maintenance window
*maintenance*. Other alerts (vulnerabilities, certificates, disks, resources, logs …) neither change the state nor
appear on the page; the same applies to the states in the customer portal.

The page shows the overall state, the open incidents that affect a service with their
[public message](using.md#public-messages-for-customers) (or a neutral standard text), current and planned
maintenance (next 30 days, without the reason) and the availability per day of the last 30, 60 or 90 days
(computed like the [reports](using.md#reports--sla)). An optional text and logo (SVG, PNG or WebP, max. 512 KB)
appear below the title. Host names, addresses, check targets, alert texts, metric values and the tenant itself never
appear on the page – only the public names and their states. *Preview* shows the page as visitors see it, also
while it is off.

- **Address:** `https://<ironwatch>/status/<address>` (with a path prefix: `https://example.org/ironwatch/status/…`),
  served by the gateway without sign-in. Without an own choice the address is random and cannot be guessed (128 bit);
  a readable one (`a-z`, `0-9`, `-`) can be set instead. **New address** replaces it at once, e.g. after it was
  passed on by mistake. Search engines are asked not to index the pages.
- **Load:** a page is computed at most every 30 seconds and may be cached by browsers and proxies for as long; each
  client address may fetch the status pages 120 times per minute.
- Unknown, disabled and deleted pages look the same to visitors (*not found*).

## Appearance (white-label)

*Settings → Appearance* – a **product name** and a **logo** are enough; the logo is also used as favicon.
Optional: company name, logo for dark mode, favicon, primary and accent colour, default language, links to
legal notice, privacy policy and support. Logos: SVG, PNG or WebP, max. 512 KB. Changes apply immediately,
including the sign-in page; there is no product name hard-coded anywhere.

## Integrations

*Settings → Integrations → Wazuh* – switch the integration on/off, set the dashboard address if it is
published under another URL, and **Show login** for the Wazuh dashboard (recorded in the audit log). Wazuh
agents are installed together with the Ironwatch agent unless disabled; the install commands insert the
enrollment password they need on request (also recorded in the audit log, see
[Connecting systems](connecting.md#enrollment-password-security-module)).

*Settings → Integrations → Threat intelligence* (default: on) – shortly after start and then daily Ironwatch
downloads [CISA's KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and
[FIRST's EPSS scores](https://www.first.org/epss/) to rank vulnerabilities, and the data of the
[Debian security tracker](https://security-tracker.debian.org/tracker/) for the more detailed fix states on Debian and the
lifecycle data of [endoflife.date](https://endoflife.date) for the end of support. Always the complete public lists are
downloaded; which CVEs your systems have never leaves Ironwatch. The page shows the data date, counts and the last
error; after errors it retries hourly.

Without internet access: mirror the files internally and set their addresses in `.env` – `IRONWATCH_KEV_URL`
(JSON, default `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`) and
`IRONWATCH_EPSS_URL` (CSV, gzip, default `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`) and
`IRONWATCH_DEBIAN_TRACKER_URL` (JSON, default `https://security-tracker.debian.org/tracker/data/json`) and
`IRONWATCH_EOL_URL` (JSON, default `https://endoflife.date/api/v1/products/full`).

**Device firmware (NVD):** with *Match device firmware against the NVD* (default: on, same page) Ironwatch compares
the firmware inventory of extension packages with the [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities).
Unlike the lists above the NVD offers no complete download: Ironwatch asks for each needed product by name only (e.g.
`cpe:2.3:o:dell:idrac9_firmware`) – never for versions, device names or addresses – and compares the versions locally.
Answers are kept in the database and refreshed daily, failed downloads retried hourly; if a product's data is older
than 3 days the *Security* page marks its devices as having outdated data; without an API key Ironwatch
sends at most one request every 7 seconds (the NVD allows 5 per 30 s). Optional in `.env`: `IRONWATCH_NVD_API_KEY`
(free key from the NVD, one request per second) and `IRONWATCH_NVD_URL` (a mirror answering the same requests, default
`https://services.nvd.nist.gov/rest/json/cves/2.0`). Without access to the NVD and no mirror the devices stay *not
assessed*.

## Audit log

*Settings → Audit log* – the latest 200 sign-ins and configuration changes with user, object and IP address.

## Next

[Operations →](operations.md)
