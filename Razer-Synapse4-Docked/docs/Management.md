# Host and container management

Run `./razerctl` from the permanent host installation directory. The host manager handles Docker deployment, configuration, integrity, backup and restore. In Portainer, open the running container console using `/bin/bash` and enter `help` or `razer help`.

```text
  razer status                    View application status
  razer maintenance               Queue maintenance manually
  razer verify                    Verify preserved resources
  razer config                    View application settings
  razer ca                        Retrieve public CA certificate
  razer ca reset                  Replace CA and TLS certificates
  razer url                       Show HOSTS entries, DNS lists and service URLs
    razer url <Docker_IP>         Generate ready-to-copy HOSTS mappings
    ./razerctl url <Host_IP>      Same command from the Docker host
  razer settings                  HOSTS, certificates, Pi-hole and AdGuard downloads
  razer axon enable               Online
  razer axon disable              Offline
  razer dashboard password        Create or Change Password
```

Use `help` at the `razer@ducked` prompt. In Macvlan or routed Docker mode, `./razerctl url` detects the configured container address. For host publication, supply the reachable host IPv4. Recovery and diagnostic tools remain callable for scripts and troubleshooting.

Keep Docker administration on the host. Use Portainer to view logs or open the container console. Do not mount the Docker socket in the container or launch a second stack against the same volumes.

## Settings

Open **Settings** beside **Backup & Restore**. **Certs** downloads the public certificate. Check its fingerprint independently with `razer ca`. **Address** shows one complete HOSTS list. Enter the address reachable from the intended clients. **Optional** offers exact Pi-hole and AdGuard rules. Select **Pi-Hole A** or **AdGuard A** for the allowlist. Choose **Pi-Hole B** or **AdGuard B** for the blocklist. **Download** saves the selected list. These controls leave DNS settings unchanged.

The four **URL** buttons beneath the preview select the matching list and copy its subscription address. If clipboard access is unavailable, use the selected text and your browser’s Copy command. The buttons use the private Docker IPv4 address in **Address**. If it is empty, enter the IPv4 address your DNS service can reach. IPv6 HOSTS previews remain available, but the server publishes its subscription URLs on the hostname or IPv4.

The fourth tab tests [outbound DNS](Networking.md#custom-dns-resolver) before saving. The fifth tab, **Total Windows**, always uses **All Time**, including while a day or a different history range is selected in Network Activity. It shows full hours, minutes and seconds for blocked domains alongside event counts, Additional Occurrences (AO) and pending repeats. Network Activity keeps its own range, dates and abbreviated times.

Select **Storage** or the disk icon on **Preserved Resources**. Use the two buttons above the graph to switch views.

- **Docker** opens first. Each segment shows space allocated to one of this installation’s persistent volumes. Separate copies use separate blocks. Hard links share blocks and remain separate entries in the file lists. Directory space, database metadata, certificates and settings contribute to this total. Images, container layers, external logs and other applications are outside the measurement. The resource card still measures file content.
- **System** shows used, available and reserved space on each backing filesystem. A filesystem appears once even when several volumes share it. Used space includes other applications. System Reserved is the free space unavailable to an ordinary process. The application’s acquisition reserve is a separate threshold.

Expand a guide, public download or device to inspect the files. Each model has one row with separate controls for drivers and recovery files. Confirm a removal only after reviewing the names and sizes. This removes the selected optional copies for everyone on the server. Shared device files, original indexes, baseline packages, the CA, the Vault and request history stay in place. If a PDF has two distinct URL records, deleting the first reference frees no object bytes. Device archive cleanup rebuilds and verifies the retained content before swapping directories. A filesystem without reflinks may need temporary space for the retained files. The application checks again at confirmation time and rejects stale selections. After removal, a direct request can retrieve an eligible missing file. A fresh device request on a later day in Docker’s time zone also makes eligible files available for scheduled recovery. Public sources, integrity checks, retry limits and free space still apply.

With automatic acquisition enabled, successful full maintenance checks every connection belonging to each model. After seven days of inactivity, it can remove unshared recovery objects and eligible archived files with a known public source. Automatic cleanup leaves guides, public downloads, shared files, original indexes and protected archive entries in place. Storage keeps file names, hashes, sizes, removal times and eligible source URLs. If the last report is at least seven days old at startup, cleanup waits seven more days. Merely restarting a running installation does not reset the window. Keep a full volume backup of anything irreplaceable.

Select **Welcome** under **Storage** to revisit the introduction. The opt-out applies to the current browser and portal address. Clear the checkbox to show the page on the next visit.

Run `./razerctl settings` on the host or `razer settings --help` in the container. For example, `./razerctl settings pihole block > razer-pihole-block.txt` creates a list for review. Use `adguard` for AdGuard and `allow` for allowlists.

## Release notifications

Opening the signed-in dashboard in Secure mode starts a background check of the 30 most recent [GitHub releases](https://github.com/91ajames/Razer-Synapse-4-Offline-Setup/releases). It checks at most once per day per running dashboard process. An uploaded Docked ZIP with a higher numeric version enables **UPDATE AVAILABLE** beside the version. The link opens Releases. Installation stays manual. Drafts, prereleases, installer-only releases, README edits and same-version filenames do not trigger the notice. Offline mode skips the check.

## Commands

The default recovery scope covers shared and requested resources. Use `./razerctl recovery scope full` only to include the entire inventory in background maintenance.

| Command (after `./razerctl`) | Purpose |
|---|---|
| `configure [--prefix PREFIX] [--encrypt]` | Create a fresh network-independent configuration; refuses existing container/target volumes |
| `networks [--stack FILE]` | Inspect IPv4 interfaces, Macvlan networks and optional saved static assignments |
| `network --macvlan NAME --ip ADDRESS --check` | Preview a [Macvlan switch](Networking.md). Omit `--check` only when ready to reconnect the service. |
| `network --upstream-dns IP` | Select an independent upstream DNS server. Use `auto` to resume Docker defaults. |
| `dns [IP]` | Print dashboard and resource DNS records. See [policy and diagnostics](Networking.md#central-dns-setup) for other selections. |
| `dns --check` | Check container DNS for resources and active Secure hosts |
| `prepare` | Fresh-only candidate build and regression validation |
| `up` / `stop` | Start prepared image / stop idle service |
| `status` / `health` / `logs` | Worker state, readiness, recent container logs |
| `upgrade-zip ZIP SHA256` / `rollback` | [Install a compatible Docker release or restore a recorded predecessor](Lifecycle.md) |
| `maintenance` | Queue one maintenance cycle (not a second downloader) |
| `verify` | Audit original and recovery integrity |
| `coverage-list` | Remaining upstream URLs; attempted coverage appears in status |
| `catalog` | Eligible missing-resource catalog |
| `config` | Project configuration (not arbitrary environment variables) |
| `ca` | Export public CA to `Razer_CA.crt`; prints PEM SHA-256, refuses existing export |
| `url [Host_IP]` | Display Windows HOSTS, DNS subscriptions and Data Farm. The optional IPv4 changes the displayed mappings only. |
| `dashboard-password` | Create or change the Data Farm password in an interactive terminal |
| `dashboard` | Archive metadata and checksum verification |
| `backup-check PATH` / `backup PATH` / `backup-verify PATH` | Space preflight / private backup / archive checksum verification |
| `restore PATH` | Restore into unused deployment; not an in-place recovery command |
| `storage` | Read-only Docker inventory review |

## Networking

No application-level bind or client address configuration is required. The container listens on its service ports; platform publication, firewall rules, network routing and VPN policy control reachability. Use the canonical Compose file with the host manager; a separately administered Portainer stack can set its own Docker port mappings, but changing managed Compose source will cause the host manager to refuse the altered manifest. Do not mix concurrent stack changes with host lifecycle commands. The native client needs standard HTTP/HTTPS ports and correct DNS or HOSTS routing. See [Client setup](Client_Setup.md) and [Feedback vault](Feedback_Vault.md).

## Data Farm

Data Farm starts automatically with the mirror and runs in all operating modes. Run `razer url` to see service links. `razer url <Docker_IP>` includes a direct HTTP link for the supplied IPv4 address.

| Open | Availability |
|---|---|
| `https://razer.home.arpa/` | Dashboard and sign-in on 443 when resource hosting is ready. During a fresh installation, allow initial acquisition to finish. |
| `http://<Docker_IP>/` | Direct sign-in, dashboard and Vault on port 80 for private IPv4 clients. The URL stays at the root of the private IP. |
| `http://razer.home.arpa/` | Redirects to the HTTPS name. |

**Use plain HTTP only on a trusted private LAN.** Anyone who can observe or alter the connection can capture the dashboard password, session or data. An encrypted ZIP protects its contents only. Keep these ports off the public internet. Use the HTTPS hostname on shared networks and verify the CA independently before installing it.

The HTTP sign-in page offers **Consider upgrading to HTTPS**. Selecting the link opens the named portal in a separate tab. To stay at the private IP on a trusted LAN, confirm the network before entering the local password. Direct access checks private client and destination addresses and rejects proxy forwarding headers. The listener recognizes IPv4 clients on both IPv4-only and dual-stack systems. The HTTP hostname redirects to HTTPS. A rejected IP request stays on the IP. For Macvlan and routed Docker profiles the requested address must match the assigned address. For host publication, Docker controls the listening interfaces. HTTP sessions are separate from the Secure HTTPS cookie, tied to client and host addresses and subject to the same idle timeout. Avoid reverse proxies that conceal a public client’s address. Switching origins requires a fresh sign-in.

Point `razer.home.arpa` to the reachable Razer address for the selected [profile](Networking.md). The name stays the same across LAN address changes. The certificate validates that name after the client trusts the verified local CA. It cannot locate the host or authenticate an arbitrary IP address. Never bypass a certificate warning. Use verified HTTPS for the Vault whenever possible.

**Access.** Restrict both ports to trusted clients. On a fresh installation, `./razerctl up` prompts for the Data Farm password before the first resource download. Upgrades retain the existing password. Use `razer dashboard password` in the container or `./razerctl dashboard-password` on the Docker host to create or change it. Select **Razer Feedback Vault** after signing in to open the report list in a popup.

Before sign-in the server returns the page design, panel positions, sizes and units. It withholds activity, operating mode, uptime, totals, history, maintenance, backups and reports. The shared password grants access to all these items, including replacing statistics, downloading encrypted reports and permanently deleting a confirmed report. Each ZIP uses its existing archive password. Keyboard, pointer, touch and wheel activity renew the 30-minute idle timeout. Automatic polling leaves that timeout unchanged. **Sign Out** ends access to the dashboard and the Vault for that session. A password change or hosting restart ends all sessions. Feedback intake is a separate setting.

### Backup & Restore

Open **Backup & Restore** in Resource Overview after signing in. Statistics downloads and restores also require a local connection. Keep copies private. A reverse proxy can make an outside connection look local. The statistics file saves the layout, chart range and recent hourly totals with the statistics. Credentials, reports and resource files stay outside this backup.

1. Select **Download Backup** to save one JSON Lines file for all recorded dates, regardless of the chart selection. It includes daily counters, event counts for each approved branch, completed repeat windows and finished maintenance history. Versions 1 through 4 are accepted and leave the existing layout in place. Restoring an older file replaces these counts with whatever that file recorded. Keep the file unchanged.
2. Choose a trusted backup to review its UTC creation time, recorded days, maintenance runs, repeat windows and request total. The format and checksum checks detect damaged files. They cannot prove who created the backup.
3. Wait for any running maintenance pass to finish. Check the confirmation box and select **Replace Statistics** within five minutes. The server verifies the same file again and replaces the entire saved history in one transaction, including today. Records absent from the file disappear. Repeating a restore does not add the totals twice.
4. Wait for the next dashboard report. To undo a restore, use **Download Previous Copy** and restore that file. The next successful restore replaces the previous copy. Keep independent backups elsewhere.

Dashboard transfers support files up to 512 MiB, 100,000 maintenance runs and 256 distinct port keys including the shared resource counters. These limits do not expire stored history. Leave free space for validation and the previous copy. Uptime, This Run, pending repeats, current resources, suspension state and the schedule stay live. Backups exclude raw logs, settings, certificates, keys, preserved files and Vault content. Downloading a backup leaves counters unchanged. A confirmed restore replaces them. Use a [full host backup](Storage.md) for installation recovery.

### Device & Drivers

Open **Device & Drivers** next to **Backup & Restore** to browse [the full device catalog](Device_Inventory.md). **Server-observed** shows models requested across the LAN in the last seven days and dates of successful deliveries. **Discovery** opens the extraction summary. **Download TXT Resources** exports the two URL lists, observed models and a profile report. Use **Backup & Restore** for dashboard history.

Run `./razerctl devices --discovery` to review the extraction totals with no container access. Run `./razerctl status` to see **Next recovery retry** in UTC when the scheduler has a separate timer. A timer indicates the next scheduling opportunity. Individual URLs may still be suspended, out of scope or waiting for another prerequisite.

### Reading the charts

The overview starts on **Today**. Choose **All time**, **This run** or **Today** for the overview, published ports and upstream totals. The server and page each refresh about every five seconds. Allow up to two refresh cycles for a new event to appear. Stored files are counted about once per minute. Recording continues when the page is closed.

- **Locally Served** counts actual resource bytes sent to clients, including ranges and repeats. **Local Requests** counts each approved 2xx or 3xx response once. HEAD, OPTIONS and cache checks can increase the request count without adding any resource bytes.
- **Downloads** counts response data read from original servers during the initial acquisition, updates, recovery and public file downloads. This includes data later rejected during validation. Recovery during the initial sweep counts toward the initial download.
- **Secure Traffic** combines both directions for all vendor TLS tunnels, including past Avatar and Deals traffic. These numbers include TLS overhead.
- **Preserved Resources** measures the current logical sizes of resource files plus recovery and update objects. This includes existing files on upgrade and excludes top-level indexes, feedback archives and logs. The period selector leaves this value unchanged.
- **Published Ports** always shows the combined all-time request count in its heading. The HTTP and HTTPS rows, byte totals and **Both Ports** bar follow All time, This run or Today. HTTPS shows the active period next to its request count.
- **Both Ports** sums the measured inbound and outbound bytes from the two Razer rows. Dashboard polling, DNS lists, local health checks, Vault activity and unrelated destinations are excluded, even on the shared listeners.

Opening a dashboard file counts the response on the serving port. Downloading a missing guide or public file contributes to **Initial Download**. A local replay adds only delivery and client traffic. Direct visits through vendor TLS count toward Secure.

Point to **404 Not Found** below the graph for recovery information. Every missing response counts, even for repeated requests for one file. Only eligible resources enter recovery. The worker records one row per URL in `/recovery/recovery_failures.sqlite3`. For an unchanged declaration, it allows at most one recovery attempt per 24 hours and suspends automatic attempts after three recorded failures. Three client requests can produce three 404s without three recovery attempts. Run `razer recovery deferred` in the container or `./razerctl recovery deferred` on the host to review suspended resources. Successful verification clears a failure record. A changed URL, expected size or digest is a new declaration.

### Daily Transfers

Daily Transfers starts on **7 Days** and remembers the selected range with the server layout. **24 Hours** shows the current hour and 23 preceding hours in server time. Selecting an hour opens Network Activity for its date. Each month shows its actual 28, 29, 30 or 31 days. Future dates are dimmed. Use the arrows to move one month at a time or choose a saved month and year from the menu. The current month advances automatically at the local month boundary. You can also select **7 Days**, **14 Days** or **30 Days** for a rolling view. The overview period works independently.

- The **left bar** shows locally served bytes in mint, downloads in gold and Secure traffic in coral.
- The **right bar** starts with every available category visible. It includes one entry per HTTP response, each Razer TLS handshake, each successful Secure tunnel opening and each recorded maintenance, recovery or retry run. Only the HTTP responses contribute to **Requests**.
- **Requests** counts HTTP responses. The categories are **Local**, Blocked (403), 404 Not Found, 503 Unavailable and any remaining errors. A 503 can occur while a file is being recovered. On upgrade, the previous run’s combined counts are split only when the saved statuses and the port counter agree and the observations belong to one UTC date. Earlier Replies preserves any unsplit historical balance.
- **Razer TLS** counts completed local TLS handshakes for approved mirror and diagnostic names. Home and Vault handshakes are excluded. One connection can carry several requests or none.
- **Secure** counts successful tunnel openings. Attempts, progress messages and closes add no extra openings.
- **Auto**, **Manual** and **Retry** count passes on their local start dates. **Recovered** counts files across all passes, including background recovery. One retry can recover several files.

Use the colored labels below the chart to hide or show categories. At least one stays active for each bar. Labels stay visible when a segment is hidden. A dash means zero in the daily legend. **Recovered** shows a measured zero as 0. N/A means the measurement was unavailable. Earlier Replies appears only on calendars containing older unsplit counts. A thin stripe makes small values visible inside the stack, so use those exact figures when comparing very different counts.

Point to a date to preview its chart values. Click or tap to show the selected day's observed domains, paths and counts in Network Activity. Historical rows use recorded daily observations. Pending repeats are live only. The history columns continue to cover the configured period through today. Select **Today** to restore live activity. Select it again or press Escape to return to today in a live view or the latest recorded day of the selected month.

Data Farm keeps daily and lifetime counters across upgrades. Days with partial coverage show only the recorded portion. The time beside an event uses the local abbreviation or UTC offset in effect when it occurred. For example, an Eastern time server shows EST in December and EDT in July. Docker logs retain UTC timestamps.

### Maintenance

A circle marks automatic maintenance. A diamond marks a manual pass. A square marks a retry. Background passes remain in maintenance history and have no separate chart marker. Every pass counts on its local start date, including passes that downloaded zero bytes. A client request alone never creates a maintenance pass.

**Full Maintenance Retry** identifies a failed or deferred full pass. The delay starts at the configured retry interval, doubles on successive failures and is capped at the regular interval. A successful full pass restores the regular schedule. A resource retry has its own timer. Restarting preserves the failure count and applies the startup delay. The service can remain healthy while a maintenance job fails.

The live panel shows the current or most recent pass. Hover, focus or select a bar to inspect runs that started during its local day or hour. Select it again to clear the selection. Downloaded bytes, activated changes, recovered records and upstream 404s are summed across those runs. Verified Records uses the latest measured inventory in the period. An interruption can leave individual totals unavailable. The schedule stays live. Historical selections show the suspension count recorded at the end of the last completed run in that period.

| Field | What it counts |
|---|---|
| Verified Records | Verified index entries, archives and recovery records at the integrity audit. A dash means no audit count was recorded. |
| Updated | Changed resource entries activated by the pass. A staged candidate counts only after activation. |
| Recovered | Successful proactive recovery records, including reuse of an existing object. |
| Upstream 404 | HTTP 404 responses received from original servers during this pass, including repeated requests for the same URL. Earlier passes without a measurement show a dash in the Maintenance panel. |
| Suspended Now | Current missing resources paused after three failed recovery attempts on the same declaration. This live count covers all failure causes and refreshes about once a minute. |
| Suspended at end | For a selected hour or day, the last completed run’s snapshot. A dash indicates no recorded snapshot. |
| Downloaded | Response bytes attributed to the pass, including its proactive recovery work. |

A client may request a suspended resource repeatedly. Each actual 404 response still counts once on the graph and in Published Ports. Suspension itself never creates a request. A new declaration can make a resource eligible again. Use `razer recovery deferred` for individual entries.

**View results** opens the selected run or period. **Download Details** separates bytes by source. The highlighted categories have help on hover, keyboard focus or tap. **Suspended Now** gives the current reasons. **Suspended at end** is the historical snapshot for the selected period. Downloaded includes comparison bodies, even when nothing changed. Verified unchanged bytes are part of that total. An HTTP 304 response reuses the saved copy without downloading a replacement body. Runs are grouped by local start time. Daily Transfers counts bytes as they arrive, so a pass crossing midnight can span two chart dates.

Select a date in Daily Transfers, then hover over or focus **Auto**, **Manual** or **Retry** to see that category’s start times, durations, outcomes and measurements. Scroll within long lists or use the arrow and Page Up or Page Down keys. Escape closes the details. With a touchscreen, tap a run label once for details and again to toggle its bar segment. Tap elsewhere to dismiss.

Details cover today and the previous six local dates. Daily totals and the latest pass remain available afterward. A completed retry means the worker finished checking. Look at **Recovered** and **Upstream 404** for the results.

### Live network activity

For a telemetry destination with forwarding disabled, **Blocked** on the domain row describes its policy. An expanded **TLS disconnect** records a connection ending before HTTP. It contributes one TLS event and zero HTTP responses. Only actual HTTP 403 responses enter the blocked-request total.

The **Today** line counts HTTP responses across the filtered domains, including collapsed and hidden rows. The counter continues through a restart or upgrade and starts a new day at local midnight. The TLS and Secure filters show their corresponding event counts. Request totals can briefly lead the tree while data is still being delivered.

Expand a domain to inspect its public paths, methods, response codes and connection outcomes. **Downloaded** identifies a new save and **Offline** indicates a local response. **Blocked** means HTTP 403 and **Not Found** means HTTP 404. Secure traffic shows a destination and connection outcome. **Attempt** indicates that a tunnel could not open. A domain can have several outcomes in the same period.

For example, 2,778 OPTIONS requests and 13 POSTs give 2,791 HTTP requests. If the client also opened 2,791 TLS connections, the request count stays at 2,791. A connection can carry several requests or none.

**Service log** opens the stored `ec.razer.com` row for `/7/servicelog/put`. The count tracks blocked POSTs since server-local midnight. The shortcut hides when the daily count is zero. Older events stay in Network Activity. Opening the shortcut sends no telemetry. **Local Requests** opens the local response filter. Both shortcuts preserve the chart range.

**History** defaults to **14 Days**. **Total Events** includes the first event, every pending repeat and every individually counted response. A domain totals all selected branches, including TLS and tunnel events. Its hover text breaks them down. The 14-day event count covers today and the preceding 13 local dates. Choose **All Time** for all saved observations. AO and W use completed summaries over a rolling 14 days or the full saved period. Older summaries remain available when complete event counts were never recorded.

The tree uses approved hosts and reviewed or verified public paths. Query strings, client addresses, request bodies, raw private paths and credentials are excluded. For 403 responses, a recognized public manifest path, exact root or approved diagnostic endpoint is shown when recorded. **Unknown Path** groups requests whose paths were unavailable, protected or outside the display limits. Historical groups without a path keep their original counts. Each resource host can retain up to 16,384 distinct public paths per worker, each up to 320 characters. Methods, status codes and transports have separate counts and share a single slot for the same path. The tree accepts exact catalog assets under `/profile-migration/` after the server verifies the corresponding delivery, and names exact public 403 and 404 targets from the request. Each of the 17 additional hosts can retain the root and 128 recognized public routes of up to 192 characters each. Extra paths still contribute to counts. DNS lists, dashboard polling and private Vault activity stay outside the statistics. **Secure** covers Avatar, Deals and the other encrypted hosts, excluding the local download hosts `dl.razerzone.com` and `dl.razer.com`. Only successful tunnel openings contribute to the chart.

| Field | What it counts |
|---|---|
| Last Seen · M/D/YYYY and zone | Time of the latest matching observation in the displayed history or today |
| Today | Matching observations since local midnight, including individually logged events |
| Pending Repeats | Additional occurrences already processed in the open window and waiting for the next console summary |
| Total Events | Each event counts when observed and is counted only once. The smaller AO figure shows repeats from completed windows. |
| Total W | Duration of completed windows during the selected period |

For each branch, **Total W** adds the durations in its console summaries. A domain combines the matching reporting intervals and counts any overlap once. Two 10-minute HTTP windows starting five minutes apart give 15 minutes on the domain row. Two consecutive windows give 20 minutes. TLS reporting time stays separate. A dash in the domain’s repeat columns means none of the matching events has grouped summaries.

For example, four matching service-log POSTs give **Today 4**, **Pending Repeats 3** and **Total Events 4** on that branch. When the console closes its window, Pending Repeats returns to zero and AO increases by three. Total Events remains four. TLS handshakes appear in their own branches. A dash indicates that a measurement was unavailable or does not apply.

To check tray activity, select **Service log**, wait for the counts to settle and compare **Today** and **Last Seen** before and after an action. The server sees network traffic only. It cannot identify a mouse button or prove that a particular click caused a request. Background software can generate identical traffic.

### Layout and units

Select **Layout** beside Resource Overview. Drag the Move handle or the lower-right corner to position or resize a panel. Panels can overlap in the draft. Arrow keys work on both handles. Hold Shift for smaller steps. On desktop, **Done** aligns edges and locks panels to the nearest columns. Panels keep their columns and move down only where needed to resolve overlaps. Small screens adapt the order and widths to fit. **Cancel** discards all changes since you entered the editor.

Choose **Auto**, **KB**, **MB** or **GB** for byte measurements. Units use powers of 1,000. **✓ Done** saves the positions, order, sizes and units to the control volume. A full reload reads those settings. Other open dashboards follow the change on their next refresh unless they are being edited. The last successful save wins. Use **Default** and then **Done** to save the standard arrangement. A failed save leaves the editor open so you can retry. Theme and hover preferences remain browser settings.

### Dashboard themes

Choose **Theme** beside the vault button. **Automatic** follows the browser’s local calendar and switches months even while the page stays open. A manual choice is remembered for the current browser and site when local storage is available. Different hostnames, protocols and ports can have different selections. Return to **Automatic** to clear the choice. All 12 monthly illustrations, **Razer** and **Uncle Iroh — Jasmine Tea** are available offline. Theme selection leaves reporting dates, logging, the server and other visitors unchanged.

### Recorded files

The worker replaces three standalone JSON files atomically under `/control/data-farm/`. `activity.sqlite3` holds the underlying daily counters, per-branch event counts, session totals, maintenance measurements and individual reported windows. Leave that database in place across upgrades. These files do not depend on diagnostic log rotation.

Data Farm keeps recorded calendar dates, traffic counters, maintenance passes and completed repeat windows indefinitely. Disk use grows over time. The live chart returns the most recent 31 dates. Network Activity receives aggregated counts for both history periods. Selecting an earlier calendar month requests a read-only summary of that month. At startup, Resource Overview starts a new **This run** session and pending log windows reset. Network Activity reads the saved daily counts. A compatible upgrade or rollback keeps using the control volume. A [full restore](Storage.md) recovers the history saved at backup time.

| File | Contents |
|---|---|
| `repeats.json` | Today’s event groups, pending repeats, per-branch event totals, 14-day repeat counts, all saved repeat totals under `lifetime` and combined reporting time by domain and event type |
| `resources.json` | Current file counts, bytes and suspended resources, lifetime Local Requests, resource delivery and acquisition totals |
| `traffic.json` | Start times, status, maintenance, daily calendar history, HTTP and connection counters, and totals by port for this run and all time. The `0` key holds resource counters that span ports. |

In `traffic.json`, the HTTP counters are `razer_requests`, `razer_local`, `razer_other`, `razer_blocked`, `razer_not_found`, `razer_in` and `razer_out`. The last two measure HTTP bytes. The HTTPS row keeps `bypass_received`, `bypass_sent` and `bypass_tunnels` for Secure history and adds `online_received`, `online_sent` and `online_tunnels` for Avatar and Deals. `razer_tls` counts local TLS handshakes and `razer_online` retains the historical public guide response count. The internal `local_links` key retains historic Local Requests.

To inspect a snapshot from the Docker host, run `docker exec Razer-Synapse4-Docked python -m json.tool /control/data-farm/traffic.json`. Substitute either of the other two filenames as needed. Abrupt termination can lose buffered transfers and the current unfinished event window. A storage warning means measurements may be incomplete.

## DNS filtering lists

Use `./razerctl url` to display HOSTS mappings, optional DNS subscriptions and the Data Farm address. It detects a configured Macvlan, routed IP or specific host binding. Supply the reachable host address when publishing on all interfaces. Changing the displayed address leaves the network configuration unchanged.

Use [central DNS](Networking.md#central-dns-setup) for exact names. A DNS-level block stops traffic before it reaches Network Activity. Review shared services before applying network-wide rules, particularly AWS endpoints used by multiple applications.

### Client redirection options

1. **Windows HOSTS:** follow [Client setup](Client_Setup.md) to back up the file, select valid IP-prefixed mappings, and verify client DNS and CA trust.
2. **Pi-hole (v6+):** add the respective denylist and allowlist separately, refresh with `pihole -g`, and create local DNS A records for selected redirect targets. Client groups can scope filtering but do not necessarily scope local DNS records; use HOSTS or a separate resolver/view if needed.
3. **AdGuard Home:** import the corresponding DNS blocklists and allowlists; create DNS rewrites for selected hosts. Scope filtering and rewrites to authorized clients.

The reference at `http://razer.home.arpa/redirect/razer-hosts.txt` lists one name per line. The private Docker IPv4 works in place of the hostname. Use **Settings → Address** for complete mappings.

### Default filtering subscriptions

| URL | Purpose |
|---|---|
| `http://razer.home.arpa/blocklist/razer-pihole.txt` | Pi-hole exact domain denylist |
| `http://razer.home.arpa/blocklist/razer-adguard.txt` | AdGuard Home exact hostname filtering rules |
| `http://razer.home.arpa/whitelist/razer-pihole.txt` | Pi-hole exact domain allowlist |
| `http://razer.home.arpa/whitelist/razer-adguard.txt` | AdGuard Home exact hostname exception rules |

All four lists share the supported Network Activity inventory. Quiet hosts remain available. Each list contains only rules. With Axon enabled in Secure mode, the 21 allowed names cover ten resource hosts and eleven vendor TLS hosts. The 32 denied names cover 15 diagnostics and 17 blocked destinations. When Axon is disabled or Secure mode is off, the two Axon hosts move to the blocklists. This gives 19 allowed names and 34 denied names. The HOSTS file always covers 54 names including the portal. Reopen Settings after changing the switch. Refresh subscriptions in your DNS service or replace any manually imported lists.

Replace `razer.home.arpa` with the reachable host IPv4 in the fixed HTTP list URLs if local DNS is unavailable. Direct IPv4 allows the HTTP dashboard and static list/reference GET and HEAD routes. Resource hosting, feedback, Secure retain their hostname restrictions. Diagnostics use the canonical service name.

### Keep client DNS redirection separate from Docker acquisition

An allowlist exception leaves DNS resolution unchanged. Select the supported names to redirect in your client DNS. Keep the portal, mirror resources and enabled Secure destinations reachable. Review the client impact before redirecting diagnostics.

Keep Docker’s upstream DNS independent from client rewrites. Verify with `./razerctl dns --check`.

## Defaults

| Key | Default / behavior |
|---|---|
| MIRROR_VOLUME_PREFIX | `razer-synapse4-docked` on fresh installation; retain existing prefix on upgrades |
| MIRROR_RECOVERY_MODE | `automatic` (default), `bypass` (Secure tunnels, public download acquisition and automatic maintenance), `offline`, `discovery` |
| MIRROR_FEEDBACK_ENABLED | `0`; initial intake default; persistent vault preference overrides it |

| MIRROR_DIAGNOSTICS_ENABLED | `0` (extended classification and optional diagnostic files off) |
| MIRROR_AUTO_ACTIVATE | `1` on fresh managed installations (automatically activate validated package/manifest generations and eligible catalog PNG updates); `0` opts out |
| MIRROR_MAINTENANCE_DELAY | 3600 seconds |
| MIRROR_MAINTENANCE_INTERVAL | 86400 seconds |
| MIRROR_RETRY_INTERVAL | 300 seconds |

`offline` requires existing populated volumes and disables acquisition/recovery/maintenance workers, retaining hosting and certificate renewal. It is not a network firewall. `automatic` and `discovery` include bounded proactive recovery of independently declared missing resources during scheduled or manual maintenance. Client-triggered recovery is also available in online modes. Both share storage and integrity limits; client requests retain a separate hourly safety budget. Do not casually edit `.env` on an active installation: the manager checks the running Compose configuration, and rollback refuses configuration drift. Use the console vault commands for feedback changes. Other config changes need deliberate stopped-service planning; retain the private old configuration. The six optional discovery-only domains are not part of the serving allowlist or HOSTS changes.

Fresh `razerctl configure` writes `MIRROR_AUTO_ACTIVATE=1` explicitly, as does the example configuration. Existing deployments keep their explicit setting during upgrades. The unchanged Compose and unconfigured runtime fallbacks remain fail-closed (`0`) for unmanaged invocations. Activation selects a validated overlay generation, preserving original resource bytes and history; unsupported dependency-sensitive revision candidates still require separate review. Recognized complete Workbox precache generations and data-only bundles have a separate coordinated overlay. Independent catalog media, unpinned indexed leaf assets and current public release notes have separately validated overlays.

Maintenance uses absolute wall-clock deadlines; clock jumps may affect the next deadline and logged elapsed times.  Upstream sweep coverage counts attempts, not digest matches or completeness. An unavailable old upstream resource may remain correctly preserved locally. Staging does not overwrite original resources automatically.

## Troubleshooting

Run `status`, `health`, `logs` and `verify` first. If a command fails, inspect the error; do not bypass integrity checks, change Docker tags manually, reset data or prune volumes. Fresh preparation logs are in `TestResults/Release/Unit_Tests.log`; subsequent upgrade test logs are in the corresponding transaction under `State/Lifecycle/`, not necessarily this initial preparation log. A stale `State/command.lock` after an abrupt interruption requires checking that no manager process or cutover is active before any manual recovery. Avoid concurrent Portainer actions and host lifecycle commands. If the service is not ready, `docker logs --tail 100 Razer-Synapse4-Docked` is a read-only fallback. Preserve evidence privately.

## Logs and diagnostics

Run `./razerctl logs --check --tail 2000` to count blank lines, control characters and truncated date prefixes in Docker CLI output. Only counts and line numbers are shown. Compare with `./razerctl logs --tail 2000` in a private terminal. If only Portainer shows the broken timestamp, check its viewer and export path. The check leaves all records intact.

```sh
./razerctl logs
```

The host and Portainer display native console messages with UTC time, severity and descriptive components. Use `docker logs -f Razer-Synapse4-Docked` for continuous viewing; Ctrl+C ends viewing, not the service. HTTP messages report method/status, safe public paths, actual bytes, duration and incomplete transfers. Observed paths are not necessarily verified resource identities. Explicit sensitive routes, credential/header values, suspicious identifiers and unapproved query values remain protected. A public-shaped path may still contain an unmarked identifier; review logs privately. Logging classification never grants serving or acquisition permission.

TLS disconnects are informational; certificate rejection and other handshake failures are warnings. Generic errors do not establish their cause. Individual requests and connections are retained in optional detailed metadata; routine repeated local denials and informational disconnects may be condensed in the console. Incomplete transfers are reported separately. Recovery outcomes distinguish upstream or cached misses, cooldowns and integrity failures. Scheduled certificate checks report completion; actual issuance and initial reuse are visible.

`MIRROR_DIAGNOSTICS_ENABLED=0` (default) disables extended request classification and optional detailed-file writes, not serving protections or integrity checks. If enabled, bounded privacy-filtered records are written to `/feedback/Diagnostics/runtime.jsonl` and `runtime.previous.jsonl` (about 1 MiB per file). Standard four-field request logs and rotation remain active. Detailed logging is independent of feedback intake. Disabling does not erase existing evidence; use deliberate stopped-service configuration changes.

The first event in a group appears immediately. Informational TLS handshake disconnects and repeated Axon SNI rejections use 30-second windows. Diagnostic-host TLS handshakes and completed empty 403 blocks use 10-minute windows. Each group has its own hostname and event type. HTTP groups also distinguish the transport, method, approved endpoint and recognized operation. Unexpected responses and other TLS failures remain visible individually.

`Additional Occurrences` and `Additional Block Request` count only the repeats in the reported window. `Total AO` adds those counts over the preceding 14 days. `Total W` adds the durations of the same windows. The first individually logged event and idle periods contribute nothing to either total. A window leaves the rolling totals exactly 14 days after it closes. It stays in All Time even when no new traffic arrives. Normal shutdown closes partial windows at their elapsed whole seconds. Durations progress from seconds to minutes to hours, preserving the remainder.

Two 10-minute summaries with 160 and 12 repeats for the same TLS group end with these fields.

```text
Additional Occurrences=160 | Total AO=160 | window=10m | Total W=10m
Additional Occurrences=12 | Total AO=172 | window=10m | Total W=20m
```

The [Data Farm](#live-network-activity) table shows the same totals and lists pending counts separately. Optional extended diagnostics retain individual privacy-filtered events under their existing rotation limit. Successful dashboard refreshes leave traffic totals and the grouped console log unchanged.

Acquisition console output remains unchanged, including individual REUSED, CAPTURED and DOWNLOADED records, with detailed acquisition evidence in `/data/Log.txt`. Scheduled and manual maintenance announce the current operation before upstream checks, recovery, update review/activation and integrity verification. Successful proactive recovery entries are summarized after 15 additional attempts or 30 seconds when an attempt completes (either checkpoint resets both counters); the verified recovery records retain individual URL and object evidence. Client-triggered recovery and unsuccessful recovery results, including MIME diagnostics, remain individual messages. Visual and static revision review summaries include a bounded list of changed or staged public resource paths; package activation reports changed resource counts and a bounded privacy-filtered list. A staged candidate is not necessarily active. Docker logs are append-only: each checkpoint is one line, not an in-place terminal redraw.

`/data/Log.txt` retains a rolling 14 days of UTC acquisition records. Each timestamp expires at its exact UTC time plus 14 × 24 hours, including milliseconds. Retention is checked at startup and before acquisition, then scheduled for the next expiration while running (including offline mode); expirations are batched about once per second and the schedule is refreshed at least hourly. Cleanup waits for an active acquisition writer to release its lock. Expired records and their continuation lines are removed by atomic file replacement; unexpired records remain in order. Previous `Log.txt.1` through `Log.txt.5` rotations are consolidated, then removed after publication. Undated leading lines are retained conservatively. There is no fixed size limit for this file; its size depends on acquisition activity during the retention window. Docker console logs retain their separate 10 MiB / five-file policy. Resource integrity records, diagnostic files, feedback archives and certificates are unaffected.

Recovery logs identify eligible independently declared or verified public resources, including content-hashed default media. Sensitive paths and query values remain protected. Log attribution does not authorize acquisition or serving. Review logs privately before sharing.

Lifecycle snapshots and individual regression results are stored in the corresponding test evidence.

## Docker IP mode

This profile gives Razer its own stable **Docker** IPv4 address. Client traffic reaches the container at that address on TCP 80 and 443. The Linux machine forwards that traffic on a dedicated Docker bridge. Its normal LAN address remains the route’s next hop. No router reservation, port forwarding on the router, DNS service changes or new LAN IP are required.

| Endpoint | Purpose |
|---|---|
| `172.30.220.2` on `172.30.220.0/28` | Default Razer container address on the managed bridge |
| `127.0.0.1:18080` and `127.0.0.1:18443` | Linux loopback publications for Docker’s HTTP and HTTPS routing rules |
| `https://razer.home.arpa/` | Dashboard and Vault after client routing and name resolution |
| Original host ports | Released by Razer after the switch. Portainer and DNS containers keep their own bindings. |

Use a local, rootful Linux Docker Engine 28.2 or newer with IPv4 forwarding, iproute2 and Docker’s normal bridge firewall rules. For Compose installations use a release with [`!override` support](https://docs.docker.com/reference/compose-file/merge/#replace-value). The launcher checks the resolved configuration to catch extra publications or networks. The direct Docker launcher uses equivalent arguments. The container remains non-root, drops all capabilities and receives a port setting scoped to its network namespace. Only the selected Linux interface is added to this bridge’s trusted interfaces. Treat that interface as a trust boundary. Restrict inbound routes to authorized PCs with your existing firewall policy. See [Docker direct routing](https://docs.docker.com/engine/network/port-publishing/#direct-routing).

### Switch an existing installation

Keep a verified private backup and the same permanent directory. Check `docker version`, `ip -br -4 address` and `ip -4 route` first. Verify `172.30.220.0/28` is unused on the host and clients, including VPNs. The old address on the default Docker network is dynamically allocated and can change when the service is recreated. This procedure keeps that network available for rollback.

Run the following from the project directory. Replace `LINUX_HOST_IP` with the Linux host address visible to your PC. It must belong to an active local interface.

```sh
./razerctl network --docker-ip 172.30.220.2 --via LINUX_HOST_IP &&
./razerctl health &&
./razerctl verify &&
./razerctl url
```

The launcher checks local routes, network ownership, interface and ports before stopping the current service. Docker also checks its own IP pools. If the range is occupied, choose an unused private /28 and use its second usable host address. Existing networks are never replaced automatically. A switch briefly interrupts service and signs browsers out. The manager attempts to restore the previous binding if startup or listener checks fail. Review `./razerctl paths` for the active address and Windows commands. Site settings live separately in `State/site.json`. Keep this file private with the project’s `.env`. For a new host, select the network again using that host’s own interface address. Do not run a bare `docker compose up` on a managed deployment. It omits the profile selected by the launcher.

For a **fresh installation** use `./razerctl configure --encrypt --docker-ip 172.30.220.2 --via LINUX_HOST_IP`, then run `./razerctl prepare` and `./razerctl up`. To use direct Docker, also pass `--docker-run` at configure time. Retain the existing launcher on upgrades.

### Route one Windows PC

Use the generated route in [client setup](Client_Setup.md#route-to-a-docker-ip) on each participating Windows PC. Test reachability before changing any hostname mappings. Keep the public DNS used by the container independent of client overrides. Other containers can have separate network isolation rules. Confirm access from any subscription service before changing its list URLs.

### Undo the switch

Check that the original host ports are free first. Run `./razerctl network --host-ports` and `./razerctl health`. Restore the previous client mappings and remove only the route you added. An unused external bridge may remain available for reuse. Returning to a release that predates this profile also requires restoring the host binding before `./razerctl rollback`.

## Shared networks and local time

From the permanent project directory, inspect the effective configuration with `./razerctl paths`. A fresh installation accepts `./razerctl configure --encrypt --docker-run` to skip Compose. Both launchers use the same volume names. Pick one launcher at setup. Existing Compose users keep Compose.

For a shared host, compare [Macvlan and the routed Docker bridge](Networking.md). For standard host publication, inspect `ip -br address`, `docker ps` and `ss -ltnp`. An existing listener on all interfaces can conflict even with a specific host binding. This project never publishes a DNS listener.

Once the server is idle, `./razerctl network --timezone America/New_York` sets an example IANA zone. Add `--bind-ip` followed by an assigned IPv4 address to restrict publication. Use `--bind-ip all` to publish on every interface again. This operation recreates the container, briefly interrupts traffic and signs out browsers. It checks port availability and attempts to restore the previous settings if launch fails. The override is in `State/site.json`. Manage it through the launcher.

New calendar totals and Network Activity use local midnight, including daylight saving changes. Existing aggregate dates retain their original labels because individual timestamps are unavailable for splitting them. A change of zone may leave a partial or overlapping date. Timestamped maintenance runs use local start times. Diagnostic logs, archive filenames and underlying timestamp storage retain UTC. The maintenance interval remains elapsed time.

## Recovery and resource availability

### Requested-resource maintenance

```sh
./razerctl recovery
./razerctl recovery list
./razerctl recovery missing
./razerctl recovery review
./razerctl recovery inspect-svg
./razerctl recovery reconcile
./razerctl recovery drivers
./razerctl recovery deferred
./razerctl recovery unresolved
./razerctl recovery audit
./razerctl recovery audit upstream
./razerctl recovery scope requested
./razerctl recovery scope full
./razerctl recovery pause
./razerctl recovery resume
```

**Recovery review** groups the current scope by state and the suspended resources by last failure. Data Farm shows all scopes under **Maintenance → Why resources are suspended**. That expandable list appears when there are suspended items with a matching breakdown. It contains counts and reason labels only.

**Inspect SVG** looks for exact filename matches in the original local resource index, verifies the indexed bytes, and applies the regular SVG checks without rendering images or following references. It reports the original path and digest of each distinct comparison file and whether the rejection matches. The comparison also counts targets with a same-name example that passes local syntax checks. The SVG reader accepts local conic gradients and bounded numeric dash patterns on the parent element. It continues to reject external content, scripting and animation links. A matching filename or error is a lead only. A match against a declared SHA-256 is labeled separately. The scan examines up to 128 suspended SVG targets, 512 reads, 2 MiB per file and 32 MiB total. Missing copies or exceeded limits leave the result unconfirmed. Both review commands work offline and leave retry history, stored files and approval rules unchanged.

**Reconcile** checks the latest recorded maintenance date in the configured time zone. It compares the counts of each pass type and total recovered files with Daily Transfers, then checks Suspended Now and the breakdown against the current declarations across all scopes. Retry counts passes. Recovered includes measured files from background passes. An exit code of 0 reports agreement, 1 reports a difference and 2 means the check is incomplete. Wait for an idle server and a fresh dashboard report. Older passes with no file count remain N/A.

**One optional SVG retry** changes retry state. Review the output of `inspect-svg` before running it.

```sh
./razerctl recovery recheck-svg
./razerctl recovery review
```

This requires automatic acquisition, automatic or Secure mode and idle maintenance. Only currently suspended CSS function or animation failures in the selected scope qualify. Each candidate needs at least one verified same-name example. Every example must pass the current checks without skips or conflicting size or digest information. The command keeps the previous failure record and reopens each eligible declaration once. The next ordinary recovery attempt must fetch and validate the original URL. A recorded failure immediately suspends it again. No example bytes are served for the target. Existing DNS failures, HTTP denials, missing files with 404 responses and external SVG references are unaffected.

The container equivalents are `razer recovery ...`. The default requested scope applies from fresh initialization and to an existing unfinished sweep. Shared program resources and independently declared components for observed device models are acquired in paced windows. Full explicitly enables the catalog-wide sweep. The initial scoped acquisition continues independently of the daily timer. Pause suspends automatic initial acquisition and resume queues maintenance when the service is ready. A completed scoped sweep means its eligible candidates have been attempted, not that every file exists upstream. The recovery report separates missing resources inside the current scope from the catalog-wide total; the in-scope count can include deferred or suspended failures.

All authorized computers share a persistent request inventory: verified public GET/range deliveries and missing public resources admitted by the independent recovery catalog. The verified identity, digest/byte length and last observed UTC day are recorded once per URL; pending requests retain only the public URL and UTC day. No client IP, hostname, user/device serial, credentials, raw query, POST body or opaque Secure traffic is stored. The shared SQLite file is `/control/requested_resources.sqlite3`. Model IDs are derived from admitted public model-specific URLs (including middleware, UI, lighting and device-package paths), not an inventory of physical hardware, attached peripherals or individual PCs. A newly observed model reopens the scoped acquisition automatically, normally within the local scheduler polling/continuation interval; it does not restart earlier recovery attempts. No prior client-log import is performed. The views are `recovery list` (verified/pending), `recovery missing` (every missing candidate in the current scope, including unattempted, requested, suspended and recheck entries), and `recovery deferred` (unused failed, retry-suspended and pending SVG recheck URLs, with current scope membership). The two failure views display the recorded count, reason, outcome, and last attempt in UTC. Requests and dependency-based scope selection follow the maintenance policy; the reporting commands do not download or retry anything. Resources already preserved remain available even when not requested.

**Compatibility observation history.** `recovery unresolved` reads a separate bounded SQLite history (`/control/unresolved_public.sqlite3`, at most 512 groups, oldest group retired on overflow). It records HTTPS GET/HEAD local 404s and independently ineligible worker decisions as distinct categories, with aggregate count and first/last UTC observation. They are observations, not unique resources, upstream results or retries. Prior log files are not imported. The history is independent of optional detailed logging. Only fixed reviewed or bundled public paths may be recorded exactly; other public-shaped paths are grouped by permitted host without storing their path. Raw queries, cookies, credentials, private targets and request bodies are never retained. The shared-index filter is displayed exactly only when it is one of the finite existing public filter spellings; unknown values remain only a category. This history never schedules or authorizes recovery, and the report is read-only. A historic observation may remain after the resource becomes available.

**THX and Streamer Companion audit.** `recovery audit` inspects SHA-256-verified local originals and recovery objects without any network requests. `recovery audit upstream` explicitly compares public vendor responses using validated original TLS and a public IP, with at most eight GET requests, no redirects, no credential or client-header forwarding, a 4 MiB body cap, and no stored payloads, retry changes or activation. Run it when maintenance is idle; upstream audit is unavailable in Offline mode. It checks four fixed Sophie frontend routes, the historical Alisha worker source map, the shared unfiltered index, the exact Streamer Companion filename selector and up to one other already approved public filter spelling (observed exact allowlisted spellings first, then exact literals from verified source). Length-matched selector candidates are reported only as investigation hints, not proof of the client query. The audit records hashes, MIME categories, payload shapes, known historical hash matches, and whether a Sophie HTML response matches a different preserved frontend. It does not manufacture aliases or declare new resources eligible. The independently verified `?filter=synapseAssets.json` request is a local-only alias of the exact 11944-byte shared index (SHA-256 `6043723196e0a1fcf183f8ca1ba63597c7863d5657765169ae4e8ea1ba1e0ef8`). On any size, digest, media or source mismatch it fails closed; the general filtered-index acquisition validator and authorization remain unchanged. Private/encoded responses are not inspected. It cannot prove audio or license activation, and a 200 HTML response alone does not establish that it is the correct THX application.

**Historical source maps.** The existing exact Alisha worker source map has a historical pinned digest and is marked as diagnostic material in missing/deferred reports. Its failure count and the existing retry policies are retained; the map is not treated as evidence that the runtime worker itself is unavailable.

Initial acquisition tries eligible shared resources and components for observed models. Actual admitted requests from multiple PCs extend a single shared model set. Missing resources for other device models remain outside the automatic scope, including during initial acquisition. Previous recovery attempt identities, verified objects and failure counts survive scope changes. An independently admitted client request can make a new device eligible, subject to the existing validation and retry rules. A changed independently declared digest/size/URL is a new declaration. An unchanged missing resource can be attempted at most once per 24 hours, including client-triggered recovery, and automatic attempts stop after 3 recorded failures for that declaration. Successful verification clears its failure history. For an older retry record without counts, a still-missing attempt counts as one failure; unclassified historical SVG attempts receive a one-time validator recheck. The separate retry timer drains eligible requested resources in paced windows without repeating ordinary daily maintenance. Full scope deliberately restores broader recovery and review, but does not bypass the failure limit. Failure reasons and attempt counts persist across restarts and upgrades; repeat identical failures are summarized and the third failure is reported. SVG accepts bounded passive embedded/inline CSS and static XHTML inside foreignObject, while scripts, events, external references and dynamic SVG animation remain excluded. SVG styling-related and unclassified historical failures qualify for one validator recheck without resetting recorded HTTP failures. The retry database preserves prior counts as evidence. Named rejection categories identify why a candidate was not accepted. A stored MIME mismatch describes the last recorded rejection, not necessarily the current upstream content. Handling of validated generic media does not admit HTML error responses or unrelated formats, and does not reset unused failure records.

Requested mode limits independent daily updates to requested public resources, components of observed models, verified dependency relationships and essential shared resources. Shared dashboard declarations alone do not mark every model active. All seven small public device metadata catalogs refresh during ordinary maintenance so newly released models can be recognized, without downloading their components. Fixed signed-manifest package review roots are narrowed to shared/core and observed models, with a compatibility exception for fixed device roots needed by an already active package generation; the complete verified dependencies of a selected transaction remain indivisible. These safeguards prevent withdrawal of already active resources. Full local integrity audits still cover every stored resource. Daily review batches remain bounded. Changed independently recovered resources with supported mutable formats are preserved as candidates (current and two prior distinct candidate revisions) rather than automatically replacing original served bytes.

Recovery status reports stored object bytes and ceiling utilization. Both recovery and refresh stores have fixed 4 GiB ceilings; see [Storage](Storage.md) for disk reserves and retention. The persisted storage-size field is inert for rollback compatibility; active maintenance preferences expose only scope and acquisition.

Normal maintenance attempts reviewed public-origin candidates, including supported release notes, device resources, tray shells and media. Only verified source declarations and reviewed public responses can establish eligible acquisition and serving. Bounded short-lived recovery miss caches suppress repeated confirmed misses without overriding a verified local result. Missing or invalid original responses remain unresolved; there are no speculative replacement aliases, credential exceptions or fabricated API responses. Recovery and upstream verification are independent of local integrity checks.

## WiFi device dialog presentation compatibility

A CSS-only delivery derivative corrects the shared WiFi dialog (maximum 850 × 600 CSS pixels, capped by the viewport) at four exact unqualified `apps.razer.com` paths: `/synapse/alexa/static/css/main.e8d01ff6.css`, `/synapse/dashboard/static/css/App.6bcb6130.chunk.css`, `/synapse/dashboard/static/css/55.9bcecc0b.chunk.css`, and `/synapse/dashboard/static/css/IotPopupRoot.56b22315.chunk.css`. It verifies the original, derives the response in memory and uses its own SHA-256 ETag, length, range handling, `Cache-Control: no-store`, `X-Razer-Mirror-Representation: wifi-dialog-layout-v1` and `X-Razer-Mirror-Original-SHA256`. This is a scoped exception to byte-identical delivery; preserved originals, manifests and query-qualified historical responses are unchanged.

Refresh/reopen the affected application before investigating client caches. Do not delete profiles, feedback or trust stores. Clients requiring original subresource integrity may reject derived CSS. Rollback restores server behavior, not client cache contents. See [Validation](Validation.md) for verification and limitations.

### Missing device installers and images

`./razerctl recovery drivers` reports missing in-scope device installers and other independently declared installers for the same model in the local catalog. It makes no network requests. An upstream 403 means the vendor declined that request. A different version may have different device requirements. The report never substitutes another file.

The static pass counts each eligible resource once. Out-of-scope model URLs are recorded separately in `outside_scope`. The `recovery_holds` count identifies missing static resources held back by the recovery policy. Full maintenance respects suspended declarations and cooldowns while continuing to inspect eligible local content and updated declarations. Previously rejected numeric animations and supported CSS in SVG resources receive one policy review when eligible. The original failure evidence stays in the recovery volume. External references, executable SVG content and invalid digests remain ineligible.

## Deferred resources and current revisions

**Reading the results.** Preserved Resources counts files. Verified Records counts successful integrity checks of index entries, archives and recovery records. Multiple entries can describe the same stored content. Downloaded bytes include comparisons and unsuccessful attempts. A pass can download bytes without activating a change. Detected changes include new candidates and deferred bundles. Activated counts published resources. Deferred changes await a verified dependency, an eligible format or activation. All three describe the current review.

For the public haptic manifest, both the original and candidate must name a versioned hapticFolders ZIP with a SHA-256 digest. The updater checks the version, scope, content, size and archive structure before publishing the manifest and member together. An absent member, version regression, reused filename with changed content, or digest failure keeps the previous active generation. Old Workbox revisions retain their declared digest. A newer version may proceed through the supported generation checks independently.

The default requested-device scope learns public model selectors from admitted client traffic. Unrequested model examples do not seed a user's hardware list. A missing legacy lighting path can use a verified local lighting-engine manifest for the same vendor, product and edition. Other missing images stay missing until verified. A new model may need network access on first use. Prepare each required device before disconnecting.

When the server receives an eligible request for a missing device resource, it starts recovery immediately. Requests for the same original URL share a job. Each client waits up to 20 seconds for the result. If a job is still pending, Docker briefly rechecks local storage and can return HTTP 503 with `Retry-After: 15`. The job can finish after the first client stops waiting. Capacity limits also return a retry response. A 503 can have other causes, including integrity and service errors. No client receives partial, unchecked bytes.

With automatic acquisition enabled and a completed sweep, an idle scheduler checks for a newly observed model every five seconds and schedules a recovery pass two seconds after detecting the change. It retains the daily maintenance schedule. During recovery, eligible dependencies of recently acquired device manifests get priority within the same model. The existing scope, space limits, validation requirements, upstream cooldowns and suspended attempts still apply. These requests never trigger a PDF download.

Historical Workbox revision requests retain their original digest requirements. Maintenance records exact historical failures in `/data/static_candidate_report.json`, distinguishing an unavailable original, a historical digest mismatch and other validation deferrals. A mismatch is not proof of a new legitimate revision. Confirmed historical mismatches and unavailable routes have a 24-hour retry cooldown; verified local bytes are always checked first. Confirmed unavailable public application routes are tracked separately in `/data/package_unavailable.json`.

Each maintenance cycle checks up to eight deferred HTML or web manifest URLs within a 120-second revision-review budget. Verified current declarations, digest checks and format validation govern isolated revision staging. Historical revision staging does not overwrite original resources or activate historical revisions. They are not proof of complete dependency closure or vendor signatures.

Separately, maintenance checks up to eight existing, unversioned catalog resources per cycle (90-second review budget). Eligible independent catalog files are PNG, JPEG, SVG, ICO, GIF, non-animated WebP, WAV, MP3, MP4 and independently validated WebM. GIF, WebP and MP3 use bounded container/frame checks, not complete decoding. The exact indexed public CDN URL, original baseline digest, direct vendor HTTPS, bounded format checks and any supplied vendor SHA-256 must pass. PNG validation includes chunk CRC and decompression checks; JPEG and MP4 use marker/container structure checks, not full pixel or codec decoding. SVG rejects active or external references. Valid changed files are staged in the existing refresh object store; automatic activation selects the separate immutable visual overlay, retaining baseline and preceding objects. Disabled activation stages evidence cumulatively without changing served bytes; when re-enabled, valid upstream changes are promoted as they are revisited. HTTP errors, invalid files and immutable source pins are not replaced. Existing PNG overlay generations remain readable. The package-generation rollback command does not roll back the independent catalog overlay. For visual-only rollback to original catalog resources, use `docker exec Razer-Synapse4-Docked python -B orchestrator.py rollback baseline --visual` while maintenance is idle. Automatic maintenance can subsequently reactivate a valid upstream change. The original resource tree remains unchanged.

Two disjoint indexed rotations check up to 128 independently eligible leaf assets and up to 128 other exact indexed public application resources per maintenance cycle, each with a separate 90-second budget. Actual counts depend on the deadlines and index size. The format checks cover the supported image, media, font, JSON, XML, JWS, HTML, JavaScript and CSS classes where the existing public route policy admits the exact indexed URL. Exact unversioned unpinned indexed public image/audio/video leaves (supported catalog formats) and WOFF/WOFF2/TTF/OTF fonts can be automatically activated where the existing route permits them. Font activation additionally verifies table checksums. Unsupported routes, version/hash-qualified paths, and known revision-pinned assets remain staged or excluded. These checks establish format and known declaration eligibility, not application runtime compatibility. WebM requires a bounded EBML container with supported declared tracks and complete non-laced block coverage; it is not codec decoding. WOFF2 activation uses a time-, memory- and output-bounded isolated fontTools/Brotli reconstruction and checks decoded SFNT table structure and checksums. Original WOFF2 bytes are preserved. Other candidate envelope checks do not establish execution or cryptographic signature verification. The review rejects malformed responses, historical pin conflicts and unverified baselines. Valid changed candidates and previous objects are preserved in `/refresh/indexed_candidates` and `/refresh/objects`; literal dependency declarations are recorded with their indexed/unindexed status. For changed candidates observed in the same review, a bounded local dependency preflight compares up to eight root documents, checks literal transitive dependencies against verified original or current-cycle candidate bytes, and reports missing, excluded or digest-conflicting references. The preflight itself is read-only. A separate bounded acquisition step can preserve up to eight missing explicit public SHA-256 or 32-character Workbox MD5 declarations per review, using direct vendor HTTPS, exact digest/size checks, existing route policies and bounded format validation. It retains content-addressed objects and declaration records under `/refresh/dependency_candidates`; repeat visits reverify and reuse these objects. MD5-only Workbox declarations are staging evidence, not a cryptographic signature or permission to activate code. Dynamic, unhashed, private or unsupported references are not fetched. A literal graph is not proof of dynamic runtime closure; preflight never sets activation readiness. A candidate is **not** a complete application generation. Unsupported HTML, JS, CSS, workers and general dependency-sensitive metadata remain staged. A separate narrowly supported Workbox generation path is described below. A separate data-only bundle path can activate a strictly recognized `resources` manifest (optional version, explicit URL, byte size and SHA-256 for every member), with its complete verified revision-named passive asset set. Both baseline and current manifest must conform; executable code, unknown schemas, cross-scope references, historical pin conflicts and differing bytes at an existing dependency URL cannot enter the bundle. A single immutable generation selects the manifest and all members together; earlier named members and original bytes remain available. The bounded path uses the existing refresh/control volumes and the same automatic-activation setting. It is not a claim that arbitrary Razer application generations are supported. Test fixtures exercise this schema; actual vendor compatibility still requires live evidence. Bundle-only rollback: `docker exec Razer-Synapse4-Docked python -B orchestrator.py rollback baseline --bundle` while maintenance is idle. Automatic maintenance may reactivate valid changes. Independent indexed leaf overlay rollback is available via `docker exec Razer-Synapse4-Docked python -B orchestrator.py rollback baseline --leaf` while maintenance is idle. New URLs require an explicit eligible digest declaration from a freshly verified public candidate; merely appearing in text never authorizes acquisition. Unsupported routes, query-qualified historical aliases and private endpoints remain excluded.

A recognized Workbox 4 generation may activate automatically only when an existing verified, unpinned worker changes solely its single literal precache-manifest import. Other worker imports must remain verified and unchanged. The precache file must be a recognized data assignment, not arbitrary executable code. All declared members must be complete, within the supported public application scope and digest-verified; changed or new HTML, JavaScript, CSS and metadata require explicitly declared SHA-256. MD5-only changed code, null revisions, conflicts, missing dependencies, historical pins and modified worker logic prevent publication. New revision-named members and verified revision-qualified cache aliases remain available in preceding generations. Partial acquisitions are retained in `/refresh/workbox_candidates` and the content-addressed object store. The bundle transaction shares the existing bounded dependency-acquisition budget and activation setting. This recognizes a limited declarative pattern; it is not proof of browser/runtime compatibility or arbitrary dynamic dependency closure. The same bundle rollback command applies.

A separate bounded public API review checks exact indexed, independently declared release-note and public discovery URLs only, excluding the Windows 10 and Windows 11 product catalogs already managed by the package transaction. The independently declared current, unversioned Synapse release-note selector can now activate verified replacements in its own overlay; versioned historical release notes and discovery endpoints remain staged or pinned. The original current response remains archived. Public API overlay rollback is available via `docker exec Razer-Synapse4-Docked python -B orchestrator.py rollback baseline --public` while maintenance is idle. Other valid changed API JSON is preserved in `/refresh/api_candidates` with previous objects. No arbitrary query parameters or client-specific selectors are accepted. JWS envelope checks are structural only; the application still verifies signatures.

Upstream, package, catalog, historical revision, indexed-resource and API reviews print compact routine lines with `attempted` and `changed`. Package changes compare resource SHA-256 and byte length to the previous staged generation (or verified baseline on the first pass), not generation IDs or counts of newly archived baseline objects. Changes count distinct newly staged or activated URLs; previously archived identical candidates do not count again. Activation, coverage and staging details remain in persisted review reports and status. Non-routine counts and stable, privacy-filtered rejection categories are included on the same review line when nonzero. Per-URL categories are retained in `/control/indexed_review.json`, `/control/leaf_review.json` and the relevant review reports. Exact previously verified SHA-256/length matches are classified as reuse before the newer candidate-format gate; TLS, MIME, transfer length and supplied digest checks remain mandatory. Changed bytes still require all format and activation checks. Empty recovery queues report `No eligible resources`; successful optional domain review prints only its own summary. Maintenance fails if active generation integrity cannot be verified. Changed resource names are bounded and privacy-filtered. Individual MIME warnings remain visible, including expected/received labels and a coarse payload hint. Acquisition `REUSED`, `CAPTURED` and `DOWNLOADED` entries remain unchanged.

Missing-resource recovery runs during scheduled or manual maintenance after acquisition and discovery, before revision review and integrity verification. Initial proactive recovery uses a separate budget from the 60-attempt hourly client-request quota. It uses five-minute windows and a five-second pause between completed attempts, with automatic continuation after 60 seconds while the initial sweep remains incomplete. An in-flight transfer may extend the window. Retry identities survive restarts. Unchanged failed candidates may be reconsidered after 24 hours; changed declarations may be reconsidered sooner. Client-triggered recovery retains its own 60-attempt hourly safety budget and shorter cooldown. Both share storage and integrity limits. Offline mode makes no upstream recovery attempts. Preserved resources and verified recovery objects are never overwritten by this pass. For public `apps.razer.com` WAV and ICO recovery only, generic binary MIME headers may be normalized to `audio/wav` or `image/x-icon` after bounded container-structure checks and all existing digest and scoped-format checks pass. Original response MIME evidence is retained in the recovery record; the file bytes are not modified. This does not permit arbitrary MIME substitutions or weaken executable or historical digest requirements. Recovery MIME failures report a bounded expected and received MIME label and a coarse payload signature hint where available. Unknown header values are redacted and raw response bytes and header parameters are never logged. A hint is not full format validation.

Use the host management commands:

```sh
./razerctl status
./razerctl maintenance
./razerctl verify
./razerctl catalog
```

After maintenance, inspect the static review report (read-only):

```sh
docker exec Razer-Synapse4-Docked cat /control/static_review.json
```

The report may be absent until a cycle has eligible historical digest mismatches. `catalog` displays at most 100 candidate rows, even when the internal candidate queue is larger. Staged candidates are not counted as active recovered resources. Do not edit candidate files, replace historical hashes or enable unreviewed aliases.

### Bandwidth-conscious verification

Graph, catalog, independent indexed and staged public resource reviews retain restricted strong ETags only after a full verified response. Subsequent conditional GET requests (`If-None-Match`) may return HTTP 304 without a file body. The cache is bound to the exact URL and verified local or staged SHA-256/length, expires 90 days after the last full verification (to accommodate multi-week indexed rotations), and is discarded on mismatches or invalid evidence. A pending update being promoted requires a fresh body. A graph check reuses a matching local digest and file length verified during the same maintenance pass. Both discovery and the rotating checks can use strong validators. The indexed review reuses matching results from either check. Persisted review reports distinguish `not_modified` and `verified_this_cycle` from downloads; size equality or matching partial bytes alone never establish identity. Servers without usable validators still require full verification. This does not alter package-generation evidence acquisition or every historical review request. Recovery skips already recorded URLs and reports `recovered_reused_object` separately when a new URL maps to an existing verified content object; this is not a new stored copy.
