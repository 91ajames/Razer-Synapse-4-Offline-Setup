# Razer Synapse 4 Offline Setup

# Why, if your really want to know, scroll down below after Disclaimer.

**Version 0.10 — First Successful Offline Installation**

An independent Python-based project designed to preserve and locally host the original installation resources required by Razer Synapse 4 and its associated applications.

Unlike traditional offline installation methods that require manually installing individual executable packages, this project allows the original, unmodified Razer installer to retrieve its required resources from a local HTTP/HTTPS server without requiring an active internet connection during installation.

## Project Overview

The project was developed in response to the limitations of web-based installers, which depend on the continued availability of external servers, downloadable installation packages, and an active internet connection.

By preserving the original server responses, visual resources, and installation packages, the project aims to provide an alternative installation environment while retaining the original Razer installation interface and application selection functionality.


<img width="1280" height="720" alt="RazerOffline" src="https://github.com/user-attachments/assets/3cdff737-c900-4f6d-a6b3-3741bec18a4e" />

## Features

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

## Applications

The current preserved installation manifest includes the following applications:

| OS | Available |
|---|---|
| Windows | https://rzr.to/synapse-4-pc-download |
| MACOS | https://rzr.to/synapse-4-mac-download |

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

## Current Preservation Status

| Resource | Preserved |
|---|---:|
| Original API responses | 5 |
| Original visual resources | 76 |
| Primary executable packages | 11 |
| Total preserved files | 8,824 |
| Total resource folders | 305 |
| Total executable package size | 5.24 GiB |

All 76 visual resources were independently reconstructed through the original Razer installer and verified against their original SHA-256 hashes.

Version 0.10 successfully demonstrated offline installation on Windows using locally preserved installation resources.

## How It Works
 - cd `location`
  - python Razer_Synapse_4_v0.11.py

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

An internet connection is required for the initial acquisition of missing resources, but not for the validated offline installation workflow once the required resources have been preserved.

## Requirements

- Windows
- Python 3
- Original Razer installer
- Administrator privileges
- Available local ports 80 and 443
- Approximately 6 GB of available storage for preserved resources
- Internet connection for initial resource downloading
- Manual Windows HOSTS configuration
- Non-administrator PowerShell session for `--launch-offline` (optional)

**Important:** The original Razer installer must be launched as Administrator to ensure proper access to its manifest and download cache directories.

| Host      | URL                            |
| --------- | ------------------------------ |
| 127.0.0.1 | cdn.razersynapse.com           |
| 127.0.0.1 | manifest-assets.razersynapse.com |
| 127.0.0.1 | discovery.razerapi.com         |
| 127.0.0.1 | manifest.razerapi.com          |
| 127.0.0.1 | discovery3.razerapi.com        |
| 127.0.0.1 | manifest3.razerapi.com         |
| 127.0.0.1 | app-assets.razer.com           |
| 127.0.0.1 | apps.razer.com                 |


## Recently Found - Not Included 
| Found    | URL             |       Info    |
| --------- | ---------------|--------------- |
| Found | axon-api.razer.com | Axon catalog API
| Found | axon-assets-cdn.razerzone.com | Wallpaper and media distribution
| Found | ec.razer.com | Service connectivity — unverified
| Found | kinesis-debug-api.razerapi.com | Diagnostics or telemetry
| Found | silverapi.gold.razer.com | Razer Silver services


## Project Structure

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

## Development Status

**v0.11 — Major Rework | Development Complete**

Version 0.11 represents a significant expansion of the original proof of concept into a functional offline installation and application hosting solution.

Offline installation has been successfully demonstrated through live Windows testing, with expanded resource preservation, dependency discovery, integrity verification, and improved application compatibility.

Development is now considered complete. Future updates, if necessary, will focus on compatibility, newly discovered resources, and changes to Razer's software infrastructure.

# Coming Soon!

<img width="473" height="309" alt="image" src="https://github.com/user-attachments/assets/b9b540c2-b77b-4cb7-a7e3-c856be8cd184" />

## Project Objectives

- Preserve original installation resources.
- Reduce dependency on external installation servers.
- Provide a reusable offline installation environment.
- Maintain the original installation experience.
- Support long-term software preservation.

## Disclaimer

This is an independent, unofficial project and is not affiliated with, endorsed by, or supported by Razer Inc.

All Razer applications, installation packages, trademarks, and associated resources remain the property of their respective owners.

The project does not modify the original Razer installer, bypass software licensing or activation requirements, or provide unauthorized access to paid features. Installation resources are obtained directly from their original distribution servers.

Users are responsible for complying with applicable software license agreements and restoring their original network configuration after using the local hosting environment.

---

---

---

---

## Why, do you really want to understand the true meaning why this project began despite what I saw 25 years ago??

## Self-Aware

## Knowledge, Awareness, and Digital Freedom

*"Question what you trust, you must. For knowledge without awareness, wisdom it is not."*
— Inspired by Master Yoda

The more frequently we use a product, the more comfortable we become with its presence. Psychologically, familiarity can create a sense of trust, but familiarity does not necessarily justify that trust.

Have you ever questioned what your software does beyond its intended functionality? What information does it collect, where does that information go, and who ultimately benefits from it?

The logs presented throughout this project are not fabricated. They represent observations collected during my research and development. These findings have encouraged me to reconsider my own perspective on corporate practices, software dependency, consumer privacy, and the potential commercial value of user-generated information.

Should using a product grant a company permission to understand how, when, and how frequently we use it? Even when information is described as anonymous, should its transmission occur without meaningful user awareness or consent?

Perhaps the greatest freedom is not simply having access to technology, but understanding what that technology has access to.

**Question everything. Observe carefully. Decide for yourself.**

## The Illusion of Control — Knowledge, Privacy, and Choice

*“…let go of the illusion of control.”*
— Master Oogway, Kung Fu Panda (2008)

*“The hardcore do understand.”*
— Master Tigress, Kung Fu Panda 2 (2011)

*“If you only do what you can do, you'll never be more than you are now.”*
— Master Shifu, Kung Fu Panda 3 (2016)

*“Real change happens from within.”*
— Master Po, Kung Fu Panda 4 (2024)

We often believe that purchasing a product gives us control over it. But how much control do we truly possess when its software remains continuously connected to services operating beyond our immediate awareness?

The logs presented within this project are not fabricated. They represent observations collected throughout extensive research and development, raising questions about corporate transparency, data collection, consumer privacy, and the potential commercialization of our digital behavior.

This research has challenged my own perspective on corporate ethics and the relationship between corporations and their customers.

Should consumers unknowingly participate in data collection simply because they use a product? Does labeling information as anonymous necessarily justify its collection and transmission?

Independent developers and third-party community projects demonstrate that alternatives to conventional online software dependencies can exist.

Knowledge gives us awareness. Awareness gives us choice. Choice gives us independence.

**The greatest illusion of ownership is believing you have control over something you do not fully understand.**

## The Psychology of Digital Dependency

*Familiarity creates comfort. Comfort creates trust. Unquestioned trust creates dependency.*

Every day, millions of people interact with software without fully understanding what occurs beyond its visible interface.

When a product becomes part of our daily routine, we rarely question its underlying behavior. We accept convenience, connectivity, and automation, often without considering what information may be exchanged in return.

The logs presented within this project are not fabricated. They represent documented observations collected throughout my research and development, which have led me to reconsider my perspective on corporate ethics, consumer privacy, and the potential economic value of user behavior.

If information about how frequently we use a product, how we interact with it, and what features we utilize holds commercial value, should consumers have greater control over whether that information is collected?

Anonymity does not necessarily constitute consent, and convenience should not require surrendering awareness.

Independent development is not simply about creating alternatives. It is about restoring the ability to understand, preserve, and exercise greater control over the technology we depend upon.

**Ignorance may provide comfort, but knowledge provides freedom of choice.**

## Developer Statement — Transparency, Privacy, and Consumer Independence

This project extends beyond offline installation and software preservation. It also explores the relationship between software functionality, online dependencies, telemetry, consumer privacy, and corporate transparency.

The logs and observations presented throughout this project are not fabricated. They are derived from research, experimentation, and documented software behavior.

These findings have encouraged me to reconsider my own perspective on corporate data collection practices and the potential commercial value of information generated through everyday product usage.

As consumers, we should have the opportunity to understand:

- What information our software collects.
- Why that information is collected.
- Where that information is transmitted.
- Whether that information holds commercial value.
- Whether its collection and transmission can be independently controlled.

Even when information is classified as anonymous, consumers should have the ability to make informed decisions regarding its transmission.

Independent developers and third-party community projects provide alternative approaches to software accessibility, preservation, functionality, and consumer independence.

This project is not intended to dictate how individuals should use their products, but rather to provide greater awareness and encourage informed decision-making.

**Purchasing a product should not mean surrendering the right to understand, control, or question its behavior.**

Whether you choose to continue using the official software, explore an independent third-party project, or adopt an alternative application that prioritizes offline functionality over online dependency, the decision ultimately belongs to you.
Which interface do you prefer? Which features matter most to you? How much control, privacy, and independence are you willing to exchange for convenience?

This project is not intended to influence your decision, but to provide the knowledge and awareness necessary to make an informed one.

Your hardware. Your software. Your privacy. Your freedom of choice.

The choice is yours.

Do not fear what you discover. Fear what you choose never to question.
