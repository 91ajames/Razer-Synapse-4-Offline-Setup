# Source layout

Start with `application/web/` for browser changes. The Docker host uses `razerctl`. Inside the container, `application/service.py` starts the workers and `application/mirror` runs the `razer` command.

## Web files

| Folder under `application/web/` | What to edit |
|---|---|
| `dashboard/` | `farm_page.py` assembles the page. `farm_layout.py` controls panel positions and units. `farm_themes.py` supplies seasonal artwork. |
| `dashboard/` | `farm_transfers.py` contains the daily bars, interactive totals, run details and Published Ports. `farm_activity.py` contains domain rows and event help. |
| `dashboard/` | `farm_access.py` handles sign-in and the Vault popup. `farm_backup_panel.py` manages the statistics backup dialog. `dashboard_http.py` authenticates requests and serves the dashboard APIs. |
| `vault/` | `vault_reports.py` prepares stable report numbers and download names. The popup uses the signed-in Data Farm session. |
| `hosting/` | `server.py` and `https_server.py` handle the listeners. `hosting.py` handles resource requests. `host_policy.py`, `dns_lists.py` and `bypass.py` cover allowed names, redirects and encrypted tunnels. |

The browser code and styles are embedded in the dashboard modules. The browser receives only the saved layout and blank panels before sign-in. The dashboard host and resource hosts share port 443. The server validates the host and TLS name before selecting the dashboard. The original Synapse submission endpoint remains independent of the Vault popup.

## Other application folders

| Folder | Responsibilities |
|---|---|
| `acquisition/` | Resource discovery, downloads, compatibility checks and catalog data |
| `maintenance/` | Scheduling, updates, activation, missing-resource recovery and retries |
| `statistics/` | Traffic counters, run history, statistics backup and the dashboard worker |
| `security/` | Local CA, resource certificates and dashboard TLS |
| `management/` | Container commands, host deployment, validation, upgrades and rollback. `macvlan.py` handles LAN discovery, conflict checks and in-container listener verification. `deployment.py` manages saved profiles and launch plans. |
| `storage/` | Resource integrity, volume archives, feedback reception, password verification and encrypted ZIP storage |
| `diagnostics/` | Log messages, diagnostic output and summaries |
| `runtime_logging/` | Python startup hook for coordinated log writes |

`operation.py` coordinates shared state checks. Data Farm and the Vault share the signed-in session. Encrypted report archives have their own passwords.

## Packaging and upgrades

`application/source_layout.py` lists the source groups. The host launcher adds them to its import path. Docker copies modules to stable paths in `/app`. Module filenames must remain unique across groups.

When adding a module, update the source group and check the `Dockerfile` and `.dockerignore` rules. Add regression tests under `validation/`. Verification utilities live in `tools/`. Refresh `SOURCE_SHA256.txt` for a release and compare the container files with the manifest before activation.

The [Docker update manager](Lifecycle.md) records the previous source and image for rollback. Runtime data stays in the installation’s volumes.

## Device & Drivers

The bundled catalog lives in `tools/device_snapshot.py`. The device modules in `tools/` combine this index with connection evidence, observed requests, verified local files and separately labeled unconfirmed references. `device_panel.py` renders the dashboard view. `device_resources.py` prepares the reports. `device_guides.py` and `public_downloads.py` handle saved files.

Each authenticated opening of the popup reads the latest public model request dates from a read-only SQLite transaction. It sends only public model IDs and delivery dates in the server time zone when an exact timestamp is available alongside the ordinary reference. UI searches stay in the browser. The authenticated ZIP route accepts a fixed path with no arguments. It reads the server lists without invoking the queue loader, checks each public URL and rebuilds annotations from known labels, versions and flags. It writes four TXT entries in memory. The first two import lists share a 32 MiB output limit and a 100,000 URL input limit. The observed-model report has its own 32 MiB bound. The browser replaces the empty profile message with the displayed profile fields locally when a profile is open. A single export runs at a time in each dashboard worker.

The signed-in view and container console supplement the packaged index with validated lighting summaries from the local package index. The reader checks public model and edition selectors and only uses files that pass the existing local integrity checks. It extracts bounded numeric dimensions and declared feature flags. It discards the scan if the package index changes. The host console and the offline CSVs read only the bundled reference.

The archive table keys revisions by their full digest. Each Windows model row points to one installer hash and INF member. Only those exact matches count as Windows driver evidence. Model-level resource declarations appear separately. Acquisition continues to read its own original bundled and refreshed device catalogs.

The daily recovered-file total is calculated from existing `farm_runs.recovered` values using each run’s local start day. Trigger counts remain in `days`. `recovered_files` is a separate projection of the same rows. This leaves existing database and backup formats intact.
