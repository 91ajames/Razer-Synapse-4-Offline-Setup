# Razer Synapse 4 Offline Setup

If you're into offline projects like this, check out UnSynapsed and join the community!

Feel free to use this for your own research—it also includes built-in recovery for missing (404) drivers and device files.

### Coming Soon!

[What do you want to see in Docker?](https://github.com/91ajames/Razer-Synapse-4-Offline-Setup/discussions/3)

**Estimated release window:** Christmas 2026 – New Year 2027

<img width="1080" height="3172" alt="image" src="https://github.com/user-attachments/assets/9c9bccad-2859-421a-b07b-65bd55084a8c" />
<img width="1082" height="820" alt="image" src="https://github.com/user-attachments/assets/3cf95d21-4b14-46c3-a5a5-47efcb71a7da" />
<img width="1099" height="822" alt="image" src="https://github.com/user-attachments/assets/e7cf1826-2db2-403b-9fe1-9d3b72507674" />

# Razer Synapse 4 Offline

**Docker v0.20 (Released) · Standalone Python v0.12**

## Version 0.20 — First Official Docker Release

An independent project designed to preserve and locally host the original installation resources required by Razer Synapse 4 and its associated applications.

Unlike traditional offline installation methods that require manually installing individual executable packages, this project allows the original, unmodified Razer installer to retrieve its required resources from a local HTTP/HTTPS server without needing an active internet connection during setup.

**Preserve the original software. Reduce online dependencies. Keep control of your hardware.**

| Edition | Status | Hosting Model |
|---|---|---|
| Razer-Synapse4-Docked v0.20 | Released | Centralized, continuous Docker hosting |
| Standalone Python (v0.11 / v0.12) | Available (Legacy) | Windows, session-based |

**Quick navigation:** [Docker](#docker--razer-synapse4-docked) · [LAN parties](#offline-gaming--lan-parties) · [Why it matters](#why-is-this-docker-project-important) · [Standalone setup](#standalone-python--setup-legacy) · [Preservation status](#current-preservation-status)

---

## Project Overview

This project started in response to the limitations of web-based installers, which depend on external servers remaining online, downloadable packages staying available, and an active internet connection.

By preserving the original server responses, visual resources, and installation packages, it provides an alternative installation environment while retaining the original Razer installation interface and application selection functionality.

---

## Docker — Razer-Synapse4-Docked

### Release Status

**Docker v0.20 — First Official Release**

Docker v0.20 is a full architectural redesign of the standalone Python script. Instead of simply wrapping the old script in a container, I restructured the project into a dedicated, always-running hosting environment that can be deployed via Docker Compose or Portainer.

This release introduces a web administration interface, CLI management (`razerctl`), service configuration (offline, online, and blocked modes), automated file checks, dependency discovery, SHA-256 integrity verification, certificate management, missing file recovery, persistent storage, backup & restore, and a Data Farm dashboard for monitoring.

Unlike the standalone Python script, the Docker edition is built to run continuously in the background, serve multiple computers on your network, and handle routine library maintenance without manual terminal intervention.

### Release Package & Deployment

- **Release:** v0.20
- **Package:** `Razer-Synapse4-Docked_v0.20.zip`
- **SHA-256:**

```text
8aa5feaab1cf42e164ad4c01387178317046306eb334cd1f3a86eaffb9855307
```

Refer to the included documentation inside the release archive and the web UI's integrated guides for Docker Compose / Portainer deployment and certificate setup.

## For anyone running both this Docker Server and UnSynapsed:

### Experimental Firmware Update Workaround

I'm currently testing an experimental command script (UnSynapsed-Firmware-Beta.cmd) to allow firmware updates while using UnSynapsed with Razer services redirected to this Docker server.

Before you run the tool, make sure to rename the downloaded file to UnSynapsed.exe so the setup and scripts recognize it properly.

Because of how Razer handles firmware updates over HTTPS, this workaround has to be handled on the Windows side rather than inside the Docker container. While the rest of the redirected Razer domains remain offline and locally hosted, the script temporarily tunnels the HTTPS firmware check to Razer's live server (apps.razer.com) so the update can be retrieved securely.

Because this requires Windows-side changes, it can't be bundled directly into the Docker container and isn't included in this release.

Port 80 size 28.9KB

---

## Offline Gaming & LAN Parties

Imagine hosting a LAN party with 20 gamers, each bringing their own computer and Razer peripherals. Rather than having every participant independently download gigabytes of installation files from Razer's servers, a single locally hosted Docker instance can serve the required resources to everyone on the network.

- Install supported Razer software without an active internet connection.
- Cut down on external bandwidth consumption and redundant downloads.
- Get faster installs over a high-speed local network.
- Avoid failed setups caused by external server outages or removed files.
- Preserve installation resources for future gaming events.
- Reduce unnecessary external network communication.
- Support isolated gaming environments without requiring public internet access.

Using a 2.24 GiB installation payload as an example, 20 computers would normally require 44.8 GiB of external downloads. With a locally hosted Docker repository, those files are downloaded once and shared across the local network.

| Network Usage | Traditional Online Installation | Local Docker Repository |
|---|---:|---:|
| External downloads | 44.80+ GiB | 2.24 GiB |
| External bandwidth saved | — | **42.56 GiB (95%)** |

By eliminating redundant downloads and unnecessary background traffic during an event, keeping traffic local helps prevent internet congestion and latency spikes while people are gaming or on voice chat.

**Gaming shouldn't have to stop simply because an internet connection or a manufacturer's server becomes unavailable.**

---

## Why Is This Docker Project Important?

This project is about more than simply installing Razer Synapse 4 offline. It is about software preservation, consumer privacy, transparency, and independence from external online services.

As software becomes increasingly dependent on internet connectivity, users gradually lose control over when, how, and for how long their purchased hardware can remain functional.

This Docker implementation is designed to address these concerns through:

- **Software Preservation** — Preserving original software resources and dependencies for future use.
- **Privacy Protection** — Providing greater control over unnecessary external communications and telemetry.
- **Offline Independence** — Reducing reliance on company-operated servers.
- **Resource Integrity** — Maintaining original, unmodified resources through SHA-256 verification.
- **Continuous Availability** — Supporting centralized, automated resource acquisition, verification, recovery, and local hosting.
- **Long-Term Sustainability** — Reducing the potential impact of discontinued software, unavailable servers, and end-of-life hardware support.
- **Consumer Choice** — Giving users greater flexibility over how their software communicates with external services.

This project is not intended to replace Razer's software—it is designed to work alongside the original Razer software while preserving it and giving users greater control.

When a company decides to discontinue its software or shut down its servers, should your perfectly functional hardware become a casualty of that decision?

**Software preservation should not begin when something is already lost. It should begin while it is still available.**

---

## Offline and Online Function

**v0.20 — Hybrid Offline and Online Implementation**

Docker v0.20 includes a hybrid offline and online environment, allowing you to benefit from locally preserved resources while maintaining access to selected online functionality.

Rather than forcing you to choose between a completely offline setup and unrestricted online connectivity, the implementation provides a balance between the two:

- **Local-First Operation** — Prioritizes preserved resources and locally hosted services whenever possible.
- **Online** — Permits selected external connections for supported online functionality.
- **Account Accessibility** — Supports user-authorized Razer account sign-in and associated online services.
- **Automatic Resource Updates** — Continues resource acquisition, discovery, verification, and preservation.
- **Network Transparency** — Identifies online connections through dedicated `[Encrypt]` diagnostic logging.
- **Consumer Privacy** — Maintains greater control over external communications without unnecessarily sacrificing functionality.
- **Flexible Connectivity** — Combines offline resource preservation with selective, user-authorized online connectivity within a single Docker environment.

The objective is not to eliminate online connectivity entirely, but to reduce unnecessary dependence on it while allowing you to access online features when desired.

**Being offline should not mean sacrificing functionality, and being online should not mean surrendering control.**

The choice between offline and online functionality should belong to the consumer, not the software developer.

---

## Standalone Python — Setup (Legacy)

### Features

- Original, unmodified Razer installer support.
- Offline installation through local HTTP and HTTPS hosting.
- Original Discovery and Manifest API response preservation.
- Automatic downloading of missing installation resources.
- Automatic detection and recording of missing files through HTTP 404 responses.
- SHA-256 file integrity verification.
- HTTP HEAD, GET, and partial-content request support.
- Automatic local HTTPS certificate generation.
- Independent CDN availability detection.
- Persistent diagnostic logging.
- Portable, self-contained project directory.

### Applications

| OS | Official Installer Download |
|---|---|
| Windows | [Download Razer Synapse 4 for Windows](https://rzr.to/synapse-4-pc-download) |
| macOS | [Download Razer Synapse 4 for macOS](https://rzr.to/synapse-4-mac-download) |

| Application | Included |
|---|:---:|
| Razer Synapse 4 | Yes |
| Razer Chroma | Yes |
| Razer Cortex | Yes |
| Razer Axon | Yes |
| Razer Streamer Companion App | Yes |
| THX Spatial Audio | Yes |
| 7.1 Surround Sound | Yes |
| Razer Virtual Ring Light | Yes |

Shared installation components, including Razer App Engine, Razer Central, and Razer Game Manager, are also included in the preserved package inventory.

---

## Current Preservation Status

| Resource | Preserved |
|---|---:|
| Original API responses | 5 |
| Original visual resources | 76 |
| Primary executable packages | 11 |
| Total preserved original files | 8,830+ |
| Total resource folders | 305 |
| Total executable package size | 2.24 GiB |
| Total logical resource size | 1.87 GiB |
| Verified resource indexes | 8,766 |
| Verified archives | 30 |
| Razer Domains | 15 |
| Install Certificate | 1 |

All 76 visual resources were independently reconstructed through the original Razer installer.

Version 0.10 successfully demonstrated offline installation on Windows using locally preserved installation resources.

---

## How It Works

```bash
cd <location>
python Razer_Synapse_4_v0.11.py
```

1. The Python script downloads and preserves the required original installation resources from Razer's distribution servers.
2. The Windows HOSTS file is manually configured to redirect the supported Razer server hostnames to localhost.
3. The script hosts the preserved resources through local HTTP and HTTPS servers for up to 12 hours.
4. The original Razer installer is launched as Administrator.
5. The installer retrieves its required resources from the local server.
6. Any eligible missing files are recorded for automatic recovery when their original distribution servers become accessible again.

### Offline Application Launch

After installation, TLS-related EOF connection warnings may occur due to the certificate trust requirements of RazerAppEngine.

To address these connection warnings, keep the hosting server running, fully exit Razer applications, and execute the following command from a separate non-administrator PowerShell window:

```powershell
python Razer_Synapse_4_v0.11.py --launch-offline
```

This launches Synapse with the required session certificate trust while maintaining TLS certificate verification.

### Requirements (Standalone Python)

- Windows (macOS is untested, though it should work)
- Python 3
- Original Razer installer
- Administrator privileges
- Available local ports 80 and 443
- Approximately 2.4 GB of available storage for preserved resources
- Internet connection for initial resource downloading
- Manual Windows HOSTS configuration
- Non-administrator PowerShell session for `--launch-offline` (optional)

> [!IMPORTANT]
> The original Razer installer must be launched as Administrator to ensure proper access to its manifest and download cache directories.

---

## Offline Sources

| Host | URL |
|---|---|
| 127.0.0.1 | cdn.razersynapse.com |
| 127.0.0.1 | manifest-assets.razersynapse.com |
| 127.0.0.1 | discovery.razerapi.com |
| 127.0.0.1 | manifest.razerapi.com |
| 127.0.0.1 | discovery3.razerapi.com |
| 127.0.0.1 | manifest3.razerapi.com |
| 127.0.0.1 | app-assets.razer.com |
| 127.0.0.1 | apps.razer.com |

## Online Sources (Secure)

| Host | URL |
|---|---|
| 127.0.0.1 | id.razer.com |
| 127.0.0.1 | razerid.razer.com |
| 127.0.0.1 | axon-api.razer.com |
| 127.0.0.1 | axon-assets-cdn.razerzone.com |
| 127.0.0.1 | alexa-oauth2.razerapi.com |
| 127.0.0.1 | axon-api.razer.com | 
| 127.0.0.1 | cortex.razer.com |

## Blocked Sources

| Host | URL |
|---|---|
| 127.0.0.1 | ec.razer.com |
| 127.0.0.1 | kinesis-debug-api.razerapi.com |
| 127.0.0.1 | kinesis.eu-central-1.amazonaws.com |
| 127.0.0.1 | kinesis.eu-central-2.amazonaws.com |
| 127.0.0.1 | kinesis.eu-north-1.amazonaws.com |
| 127.0.0.1 | kinesis.eu-south-1.amazonaws.com |
| 127.0.0.1 | kinesis.eu-south-2.amazonaws.com |
| 127.0.0.1 | kinesis.eu-west-1.amazonaws.com |
| 127.0.0.1 | kinesis.eu-west-2.amazonaws.com |
| 127.0.0.1 | kinesis.eu-west-3.amazonaws.com |
| 127.0.0.1 | kinesis.us-east-1.amazonaws.com |
| 127.0.0.1 | kinesis.us-east-2.amazonaws.com |
| 127.0.0.1 | kinesis.us-west-1.amazonaws.com |
| 127.0.0.1 | kinesis.us-west-2.amazonaws.com |
| 127.0.0.1 | u05srooyhc.execute-api.us-east-1.amazonaws.com |
| 127.0.0.1 | silverapi.gold.razer.com |
| 127.0.0.1 | rcd-prod-axon-api-2117876768.us-east-1.elb.amazonaws.com |
| 127.0.0.1 | b6y6lf1s29.execute-api.us-east-1.amazonaws.com |
| 127.0.0.1 | axon-assets-cdn.razerzone.com.gccdn.cn |
| 127.0.0.1 | bespoke-analytics.razerapi.com |
| 127.0.0.1 | appcasts.razer.com |
| 127.0.0.1 | maxineapi.razersynapse.com |
| 127.0.0.1 | pubsub-api.razerapi.com |
| 127.0.0.1 | o72136.ingest.sentry.io #closing razer synapse |
| 127.0.0.1 | fs.razersynapse.com |
| 127.0.0.1 | pubsub.razersynapse.com |
| 127.0.0.1 | e29596.b.akamaiedge.net |

> [!NOTE]
> Consistent reporting of `C:\ProgramData\Razer\Installer2\lwi2_*.log` to these blocked amazonaws URLs was observed during testing; these logs can contain user email information.

---

## Project Structure (Standalone Python)

```text
Razer_Synapse_4/
├── Certificates/
├── Resources/
├── Feedback/
├── Log.txt
├── RazerFiles.txt
├── RazerComponents.txt
└── resource_recovery_urls.txt
```

- **`Certificates/`** — Temporary HTTPS certificates generated for the hosting session.
- **`Resources/`** — Original application resources, executable packages, API responses, manifests, dependencies, and SHA-256 integrity records.
- **`Feedback/`** — Original, unmodified feedback submissions and associated diagnostic ZIP archives generated through the application's feedback interface. All submissions are retained locally and are not transmitted to Razer.
- **`Log.txt`** — Application requests, resource acquisition, verification, and server diagnostics.
- **`RazerFiles.txt`** — Primary application and installation package inventory.
- **`RazerComponents.txt`** — Additional application components, device-specific dependencies, and installation resources.
- **`resource_recovery_urls.txt`** — Eligible resources identified for additional acquisition or recovery.

Project directories and files are generated automatically as required. All standard runtime files are contained within the `Razer_Synapse_4` directory.

---

## Project Objectives

- Preserve original installation resources.
- Reduce dependency on external installation servers.
- Provide a reusable offline installation environment.
- Maintain the original installation experience.
- Support long-term software preservation.

---

### Why Consider an Offline Alternative?

Before downloading or installing Razer's software, consider whether you are comfortable with its online dependencies, background communications, and data collection practices.

This Docker project and its accompanying lightweight script are designed to accommodate users who prefer an offline environment, providing greater control over network communications while preserving software resources and local functionality.

The objective is not to discourage you from using Razer's products, but to provide an alternative that gives you greater control over how their software operates on your computer.

**Your hardware. Your software environment. Your privacy. Your choice.**

---

## Privacy and Consumer Choice

### Why Does Uninstalling Software Need to Be Reported?

How many companies feel the need to know when you uninstall their products? Why does uninstalling software require a background request, tracking identifier, or telemetry event to be sent to a company's servers, sometimes without your knowledge or explicit consent, followed by automatically opening their website in your browser?

You may not even own the computer on which the software is installed. It could be a shared computer, a workplace device, or a system you are simply maintaining for someone else.

What purpose does collecting this information serve? Is it for product improvement, customer retention, statistical analysis, or something beyond what the average consumer realizes?

There is a fundamental difference between voluntarily providing feedback and having your actions automatically reported to a company without a meaningful choice.

Installing software should not automatically mean surrendering your privacy, and uninstalling it should not require notifying its developer.

If you have made the decision to remove a product from a computer, why should that decision be anyone else's business?

---

### Why Should Uninstalling Software Depend on an Internet Connection?

During my testing, uninstalling Razer's software takes approximately 30 additional seconds when its web requests are online.

Why should removing locally installed software require waiting for a connection to an external server?

An internet connection should not be a dependency when removing software from your own computer.

**You shouldn't have to wait for a company to acknowledge your departure before you can remove its product.**

---

### Uninstalling Software or Cancelling a Subscription?

The uninstallation process increasingly resembles a subscription cancellation service that refuses to accept your first decision to leave. After being prompted four separate times with reasons or opportunities to reconsider, one has to question whether this is designed for the user's benefit or the company's retention interests.

Removing software should be a straightforward process, not a negotiation between the consumer and the developer.

How many times should you have to say no before your decision is respected?

---

## Disclaimer

This is an independent, unofficial project and is not affiliated with, endorsed by, or supported by Razer Inc.

All Razer applications, installation packages, trademarks, and associated resources remain the property of their respective owners.

The project does not modify the original Razer installer, bypass software licensing or activation requirements, or provide unauthorized access to paid features. Installation resources are obtained directly from their original distribution servers.

Users are responsible for complying with applicable software license agreements and restoring their original network configuration after using the local hosting environment.
