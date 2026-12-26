# Razer Synapse 4 Offline Setup

[![Downloads](https://img.shields.io/github/downloads/91ajames/Razer-Synapse-4-Offline-Setup/latest/total?style=flat&logo=github&label=Latest%20Downloads&color=44D62C)](https://github.com/91ajames/Razer-Synapse-4-Offline-Setup/releases)

Just goes to show to join other offline creations. Please join [UnSynapsed](https://github.com/remesis/UnSynapsed)!

Use this for your research! Built in recovery 404 drivers & devices.

### Coming Soon!

[What do you want to see in Docker?](https://github.com/91ajames/Razer-Synapse-4-Offline-Setup/discussions/3)

**Estimated release window:** Christmas 2026 – New Year 2027

Here's an update since the last few days just idling.
<img width="1203" height="815" alt="image" src="https://github.com/user-attachments/assets/c36cb887-75fe-439d-bf30-aa04f2bd1515" />

<img width="1080" height="2341" alt="image" src="https://github.com/user-attachments/assets/2c4ca18e-d390-4cc2-8d52-d54d76849beb" />

<img width="1083" height="831" alt="image" src="https://github.com/user-attachments/assets/d7915518-ba39-4ba7-9ec1-2794fd7f6208" />


**Standalone Python · Docker v0.20 (Coming Soon)**

Version 0.10 — First Successful Offline Installation

An independent Python-based project designed to preserve and locally host the original installation resources required by Razer Synapse 4 and its associated applications.

Unlike traditional offline installation methods that require manually installing individual executable packages, this project allows the original, unmodified Razer installer to retrieve its required resources from a local HTTP/HTTPS server without requiring an active internet connection during installation.

> Preserve the original software. Reduce online dependencies. Keep control of your hardware.

| Edition | Status | Hosting model |
|---|---|---|
| Standalone Python | Offline installation demonstrated | Windows, session-based |
| Razer-Synapse4-Docked v0.20 | Active development | Centralized, continuous Docker hosting |

**Quick navigation:** [Docker](#docker--razer-synapse4-docked) · [LAN parties](#offline-gaming--lan-parties) · [Standalone setup](#standalone-python--setup) · [Preservation status](#current-preservation-status) · [Privacy](#privacy-and-consumer-choice)

## Project Overview

The project was developed in response to the limitations of web-based installers, which depend on the continued availability of external servers, downloadable installation packages, and an active internet connection.

By preserving the original server responses, visual resources, and installation packages, the project aims to provide an alternative installation environment while retaining the original Razer installation interface and application selection functionality.


<img width="1280" height="720" alt="RazerOffline" src="https://github.com/user-attachments/assets/3cdff737-c900-4f6d-a6b3-3741bec18a4e" />

---

## Docker — Razer-Synapse4-Docked

### Development Status

**Docker v0.20 — Architectural Redesign | Active Development**

Docker v0.20 represents a comprehensive architectural redesign of the standalone Python v0.12 implementation. Rather than directly converting the existing script into a container, the project has been restructured to provide a dedicated, continuously operating, and independently managed hosting environment.

Development introduces significant improvements in service management, automated resource acquisition, dependency discovery, integrity verification, certificate lifecycle management, resource recovery, persistent storage, and diagnostic monitoring.

The redesigned architecture also introduces hybrid offline and online BYPASS functionality, allowing selected online services to coexist with locally preserved resources.

Unlike the standalone Python implementation, the Docker edition is designed for continuous operation, centralized hosting, automated maintenance, improved reliability, and reduced manual intervention.

Development remains active, with ongoing testing focused on operational stability, application compatibility, resource completeness, and long-term software preservation.

### Offline Gaming & LAN Parties

Imagine hosting a LAN party with 20 gamers, each bringing their own computer and Razer peripherals. Rather than having every participant independently download megabytes of installation resources from Razer's servers, a single locally hosted Docker instance can provide the required installation resources to everyone on the network.

- Install supported Razer software without an active internet connection.
- Reduce external bandwidth consumption and redundant downloads.
- Benefit from faster installation over a high-speed local network.
- Reduce dependency on external server availability and service outages.
- Preserve installation resources for future gaming events.
- Reduce unnecessary external network communication.
- Support isolated gaming environments without requiring public internet access.

Using a 2.24 GiB installation payload as an example, 20 computers could collectively require 44.8 GiB of external downloads. With a locally hosted resource repository, those same resources could be downloaded once and distributed across the local network.

| Network usage | Traditional online installation | Local Docker repository |
|---|---:|---:|
| External downloads | 44.80+ GiB | 2.24 GiB |
| External bandwidth saved | — | 42.56 GiB (95%) |

By reducing redundant downloads and unnecessary background network activity, the local-first approach can help minimize internet congestion and latency spikes during gaming, leaving more network capacity for gameplay, voice communication, and other services. Reducing background work may also lessen system resource usage, although CPU, memory, and latency improvements depend on the workload and have not been benchmarked here.

Gaming should not have to stop simply because an internet connection or a manufacturer's server becomes unavailable.

### Why Is This Docker Project Important?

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

This project is not intended to replace Razer's software, but to preserve it and provide an alternative environment in which users have greater control.

**When a company decides to discontinue its software or shut down its servers, should your perfectly functional hardware become a casualty of that decision?**

Software preservation should not begin when something is already lost. It should begin while it is still available.

### Offline and Online BYPASS

**v0.20 — Hybrid Offline and Online Implementation | Active Development**

The next stage of development introduces a hybrid offline and online environment, allowing users to benefit from locally preserved resources while maintaining access to selected online functionality.

Rather than requiring users to choose between a completely offline environment and unrestricted online connectivity, the BYPASS implementation is designed to provide a balance between the two.

- **Local-First Operation** — Prioritizes preserved resources and locally hosted services whenever possible.
- **Online BYPASS** — Permits selected external connections for supported online functionality.
- **Account Accessibility** — Supports user-authorized Razer account sign-in and associated online services.
- **Automatic Resource Updates** — Continues resource acquisition, discovery, verification, and preservation.
- **Network Transparency** — Identifies online connections through dedicated `[BYPASS]` diagnostic logging.
- **Consumer Privacy** — Maintains greater control over external communications without unnecessarily sacrificing functionality.
- **Flexible Connectivity** — Combines offline resource preservation with selective, user-authorized online connectivity within a single Docker environment.

The objective is not to eliminate online connectivity entirely, but to reduce unnecessary dependence on it while allowing users to access online features when desired.

Being offline should not mean sacrificing functionality, and being online should not mean surrendering control.

**The choice between offline and online functionality should belong to the consumer, not the software developer.**

---

## Standalone Python — Setup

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

| OS | Available |
|---|---|
| Windows | https://rzr.to/synapse-4-pc-download |
| macOS | https://rzr.to/synapse-4-mac-download |

| Application | Included |
|---|---|
| Razer Synapse 4 | Yes |
| Razer Chroma | Yes |
| Razer Cortex | Yes |
| Razer Axon | Yes |
| Razer Streamer Companion App | Yes |
| THX Spatial Audio | Yes |
| 7.1 Surround Sound | Yes |
| Razer Virtual Ring Light | Yes |

Shared installation components, including Razer App Engine, Razer Central, and Razer Game Manager, are also included in the preserved package inventory.

### Current Preservation Status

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

### How It Works
 - cd `location`
  - python Razer_Synapse_4_v0.11.py

1. The Python script downloads and preserves the required original installation resources from Razer's distribution servers.
2. The Windows HOSTS file is manually configured to redirect the supported Razer server hostnames to localhost.
3. The script hosts the preserved resources through local HTTP and HTTPS servers for up to 12 hours.
4. The original Razer installer is launched as Administrator.
5. The installer retrieves its required resources from the local server.
6. Any eligible missing files are recorded for automatic recovery when their original distribution servers become accessible again.

#### Offline Application Launch

After installation, TLS-related EOF connection warnings may occur due to the certificate trust requirements of RazerAppEngine.

To address these connection warnings, keep the hosting server running, fully exit Razer applications, and execute the following command from a separate non-administrator PowerShell window:

```powershell
python Razer_Synapse_4_v0.11.py --launch-offline
```

This launches Synapse with the required session certificate trust while maintaining TLS certificate verification.

---

### Requirements

- Windows
- MacOS - UNTESTED, but should work
- Python 3
- Original Razer installer
- Administrator privileges
- Available local ports 80 and 443
- Approximately 2.4 GB of available storage for preserved resources
- Internet connection for initial resource downloading
- Manual Windows HOSTS configuration
- Non-administrator PowerShell session for `--launch-offline` (optional)

**Important:** The original Razer installer must be launched as Administrator to ensure proper access to its manifest and download cache directories.

### Offline Sources

| Host      | URL                             |
| --------- | ------------------------------- |
| 127.0.0.1 | cdn.razersynapse.com            |
| 127.0.0.1 | manifest-assets.razersynapse.com |
| 127.0.0.1 | discovery.razerapi.com          |
| 127.0.0.1 | manifest.razerapi.com           |
| 127.0.0.1 | discovery3.razerapi.com         |
| 127.0.0.1 | manifest3.razerapi.com          |
| 127.0.0.1 | app-assets.razer.com            |
| 127.0.0.1 | apps.razer.com                  |

### Online Sources (BYPASS)

| Host      | URL                             |
| --------- | ------------------------------- |
| 127.0.0.1 | id.razer.com                    |
| 127.0.0.1 | razerid.razer.com               |
| 127.0.0.1 | axon-api.razer.com              |
| 127.0.0.1 | axon-assets-cdn.razerzone.com   |
| 127.0.0.1 | alexa-oauth2.razerapi.com       |

### Blocked Sources

| Host      | URL                                         |
| --------- | ------------------------------------------- |
| 127.0.0.1 | ec.razer.com                                |
| 127.0.0.1 | kinesis-debug-api.razerapi.com               |
| 127.0.0.1 | kinesis.eu-central-1.amazonaws.com           |
| 127.0.0.1 | kinesis.eu-central-2.amazonaws.com           |
| 127.0.0.1 | kinesis.eu-north-1.amazonaws.com             |
| 127.0.0.1 | kinesis.eu-south-1.amazonaws.com             |
| 127.0.0.1 | kinesis.eu-south-2.amazonaws.com             |
| 127.0.0.1 | kinesis.eu-west-1.amazonaws.com              |
| 127.0.0.1 | kinesis.eu-west-2.amazonaws.com              |
| 127.0.0.1 | kinesis.eu-west-3.amazonaws.com              |
| 127.0.0.1 | kinesis.us-east-1.amazonaws.com              |
| 127.0.0.1 | kinesis.us-east-2.amazonaws.com              |
| 127.0.0.1 | kinesis.us-west-1.amazonaws.com              |
| 127.0.0.1 | kinesis.us-west-2.amazonaws.com              |
| 127.0.0.1 | u05srooyhc.execute-api.us-east-1.amazonaws.com | 
| 127.0.0.1 | silverapi.gold.razer.com                     |
| 127.0.0.1 | 	rcd-prod-axon-api-2117876768.us-east-1.elb.amazonaws.com |
| 127.0.0.1 | b6y6lf1s29.execute-api.us-east-1.amazonaws.com |

### Unknown 
| Host      | URL                                         |
| --------- | ------------------------------------------- |
| 127.0.0.1 | axon-assets-cdn.razerzone.com.gccdn.cn     |
| 127.0.0.1 | axon-api.razer.com                         |
| 127.0.0.1 | bespoke-analytics.razerapi.com             |
| 127.0.0.1 | appcasts.razer.com                         |
| 127.0.0.1 | maxineapi.razersynapse.com                 |
| 127.0.0.1 | pubsub-api.razerapi.com                    |
| 127.0.0.1 | o72136.ingest.sentry.io #closing razer synapse |
| 127.0.0.1 | fs.razersynapse.com                        |
| 127.0.0.1 | pubsub.razersynapse.com                    |
| 127.0.0.1 | e29596.b.akamaiedge.net                    |

Consist reporting C:\ProgramData\Razer\Installer2\lwi2_*.log to these blocked amazonaws urls. These files consist of your email being uploaded through these such practices.

### Project Structure

    Razer_Synapse_4_v0.11.py
    Razer_Synapse_4/
    ├── Certificates/
    │   ├── cert.pem
    │   └── key.pem
    ├── Resources/
    │   ├── cdn.razersynapse.com/
    │   ├── manifest-assets.razersynapse.com/
    │   ├── discovery.razerapi.com/
    │   ├── discovery3.razerapi.com/
    │   ├── manifest.razerapi.com/
    │   ├── manifest3.razerapi.com/
    │   ├── app-assets.razer.com/
    │   ├── apps.razer.com/
    │   ├── application_snapshots/
    │   ├── manifest_snapshots/
    │   ├── api_integrity.json
    │   ├── visual_integrity.json
    │   ├── package_integrity.json
    │   └── resource_recovery_urls.txt
    ├── Feedback/
    ├── Log.txt
    ├── RazerFiles.txt
    └── RazerComponents.txt

- `Certificates/` — Temporary HTTPS certificates generated for the hosting session.
- `Resources/` — Original application resources, executable packages, API responses, manifests, dependencies, and SHA-256 integrity records.
- `Feedback/` — Original, unmodified feedback submissions and associated diagnostic ZIP archives generated through the application's feedback interface. All submissions are retained locally and are not transmitted to Razer.
- `Log.txt` — Application requests, resource acquisition, verification, and server diagnostics.
- `RazerFiles.txt` — Primary application and installation package inventory.
- `RazerComponents.txt` — Additional application components, device-specific dependencies, and installation resources.
- `resource_recovery_urls.txt` — Eligible resources identified for additional acquisition or recovery.

Project directories and files are generated automatically as required. All standard runtime files are contained within the `Razer_Synapse_4` directory.

Feedback reports and diagnostic archives are retained locally and are not transmitted to Razer.

## Project Objectives

- Preserve original installation resources.
- Reduce dependency on external installation servers.
- Provide a reusable offline installation environment.
- Maintain the original installation experience.
- Support long-term software preservation.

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
