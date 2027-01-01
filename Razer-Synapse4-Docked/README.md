# Razer Synapse 4 Offline · Docker v0.20

Host a shared library of Synapse 4 installation files, device resources and guides on your LAN. The server checks its local copies first. Once it has downloaded and verified an eligible file, another PC can use that same copy.

**First Docker release.** This is a source distribution. You build the image on a Linux host and use the original Synapse installer on each Windows PC. The ZIP contains catalog records and verification tools. The initial build and resource acquisition require internet access.

[Install](#first-time-installation) · [Set up a Windows PC](#client-setup) · [Open Data Farm](#data-farm) · [Browse devices](#device--drivers) · [Verify the installation](docs/Validation.md)

## What works offline

| Request | How the server handles it |
|---|---|
| Installation files and device resources | Serves a verified copy when available. With automatic acquisition enabled, an eligible missing file can be fetched, checked and saved on request. |
| [Guides and public downloads](docs/Networking.md#offline-guides) | Keeps the original URL. Secure mode can save an eligible public file on the first GET. Further requests can use the saved copy offline. |
| [Secure services](docs/Bypass.md) | Relays approved encrypted connections to the vendor. Sign-in and online features still require the vendor’s services. |
| Blocked destinations | Returns a local denial for supported requests that reach the server. DNS filtering can stop a request before it reaches the server. |
| [Feedback Vault](docs/Feedback_Vault.md) | Local feedback intake starts disabled. When enabled, eligible reports stay on the server in encrypted ZIPs. |

Before disconnecting from the internet, test the applications and devices you need. A catalog entry alone does not mean the corresponding file has been saved. This server cannot supply an unavailable file, emulate an account or grant a license.

## Requirements

- Linux or a Linux VM with Docker Engine, Docker administration privileges, Python 3.11 or newer and system time zone data.
- Docker Compose v2 for the default launcher. To use Docker Engine directly, add `--docker-run` to the initial configure command.
- About 20 GiB of disk space to start, with additional space for revisions, device resources and backups.
- A trusted private LAN with access restricted to participating clients. Keep the service off the public internet.

## First-time installation

Download the release ZIP, compare its SHA-256 with the release notes, and extract it into a permanent folder. Open a terminal in the folder containing `razerctl` and `SOURCE_SHA256.txt`. Use a fresh installation with an unused volume prefix.

**Coming from the standalone Python script?** Stop its hosting session before switching a client. Keep its resource folder as a separate backup. The Docker server initializes its own volumes and certificate authority. Use the first-time steps below. The Docker upgrade command expects an existing Docker installation.

### Choose how to publish the service

| Profile | When to use it |
|---|---|
| Standard host ports | The Linux host can dedicate TCP 80 and 443. The default publishes on all interfaces. Add `--bind-ip` with an assigned host IPv4 address to select one interface address. |
| [Macvlan](docs/Networking.md#before-switching) | Another service uses those ports. Give the container a separate reserved LAN address. |
| [Routed Docker bridge](docs/Management.md#docker-ip-mode) | Your clients or gateway already route to the Docker subnet. |

### Build and start

The example below uses standard host ports and enables **Secure** for eligible public downloads and selected vendor services. For automatic resource maintenance without online tunnels, omit `--encrypt`. Choose your [network options](docs/Networking.md) before running `configure`.

```sh
sha256sum -c SOURCE_SHA256.txt &&
chmod +x razerctl &&
./razerctl configure --encrypt &&
BUILDKIT_PROGRESS=quiet ./razerctl prepare &&
./razerctl up
```

Run `up` in an interactive terminal. It prompts for a new Data Farm password and initializes the persistent volumes. The server uses the host time zone when available. You can specify a time zone during configuration with `--timezone America/New_York`.

Use `./razerctl status` and `./razerctl logs` to follow the first acquisition. Let it finish before restarting the service. Then check the deployment.

```sh
./razerctl health &&
./razerctl verify &&
./razerctl dns --check
```

The DNS check tests the container’s upstream answers. Windows routing is a separate step.

### Portainer

Use `./razerctl` on the Linux host for builds, storage and upgrades. In Portainer, open **Containers → Razer-Synapse4-Docked** to view logs or start a `/bin/bash` console. Type `razer help` for container commands. Keep the Docker socket outside the container.

## Client setup

1. Export the public CA with `./razerctl ca`. Check its fingerprint independently before trusting it on a Windows PC you control. Follow [Windows setup and removal](docs/Client_Setup.md).
2. Back up the Windows HOSTS file. Remove conflicting loopback mappings from a standalone session before adding new ones. Run `./razerctl url <Host_IP>` with the address the PC can reach. You can also use **Settings → Address** or [central DNS](docs/Networking.md#central-dns-setup).
3. Apply only the mappings you need. Keep the server’s upstream resolver independent of client redirects. The [Pi-hole and AdGuard lists](docs/Management.md#dns-filtering-lists) control filtering. Redirects require local DNS records or HOSTS entries.
4. Run the original installer on the PC. Confirm requests in **Network Activity**. Verify saved resources and test a repeat request before taking the client offline.

**Never enter vendor credentials into a mirror-issued TLS session.** Approved [Secure connections](docs/Bypass.md) keep the original vendor certificate. Account functions and licensing remain with the vendor.

## Data Farm

Open `http://<Docker_IP>/` on a trusted private LAN. With standard publication, use the Linux host’s reachable private IPv4. Select **I trust this network** and sign in. For HTTPS, configure client DNS and CA trust, then open [Data Farm](https://razer.home.arpa/).

**Plain HTTP exposes passwords, sessions and data to anyone able to monitor the connection.** Use HTTPS on shared networks. The password that protects a feedback ZIP does not protect the login session.

| Panel | What to look for |
|---|---|
| Resource Overview | Compare local deliveries, upstream downloads and Secure traffic for today, this run or all time. |
| Daily Transfers and Published Ports | Select a date for activity. The headline keeps the lifetime request count while the individual ports follow the selected period. |
| Maintenance | Open **View results** to see which checks transferred data, which files changed and why retries paused. An unchanged file can still consume bandwidth during comparison. |
| Network Activity | Expand a destination to see available public paths and response codes. Secure tunnels show connection outcomes and byte counts. |
| Settings | Get the public CA, preview HOSTS mappings, download DNS lists, test resolvers, inspect blocked traffic and manage storage. |
| Backup & Restore | Save dashboard statistics and layout. Use a [full backup](docs/Storage.md#private-backup-optional) to preserve files, certificates and configuration. |

Choose from 24 languages and 14 themes. Use **Settings → Welcome** to reopen the introduction. Run `razer dashboard password` in the container console to change the sign-in password.

## Device & Drivers

Use **All devices** for 516 model groups or **Connections** for 674 IDs. Search by name or PID. For example, `0x02A6` and `678` find the Huntsman V3 Pro.

- **Server-observed** shows models requested across the LAN in the last seven days. A request alone cannot confirm which hardware is attached.
- **Manifests** and **Driver files** show original file locations, versions and available Windows driver evidence. The [firmware view](docs/Device_Inventory.md#firmware-listings) checks published listings without flashing hardware.
- **Guide** opens the original PDF address when a reviewed link is available. **Unconfirmed device references** keeps uncertain associations available for review.
- **Open profile** reads a local profile in the browser. Clear the profile before sharing the four TXT reports if you want to leave out its settings.
- **Storage** separates device history from eligible local copies. Automatic maintenance can remove inactive, unshared device files. Keep a full backup of anything you need to retain.

The catalog describes known resources. A fresh installation builds a library from eligible requests and available sources. See [Device & Drivers](docs/Device_Inventory.md) for search, archive inspection and optional imports.

## Documentation

| Guide | Contents |
|---|---|
| [Management](docs/Management.md) | Host and container commands, maintenance, dashboard, recovery and logs |
| [Networking](docs/Networking.md) · [Windows setup](docs/Client_Setup.md) · [Secure](docs/Bypass.md) | Network profiles, DNS, client trust and online features |
| [Storage](docs/Storage.md) · [Lifecycle](docs/Lifecycle.md) | Volumes, backups, compatible Docker upgrades and rollback |
| [Feedback Vault](docs/Feedback_Vault.md) | Local intake, archive passwords, access and privacy |
| [Validation](docs/Validation.md) · [Architecture](docs/Architecture.md) | Installation checks, limitations and source layout |

## Distribution

This independent project supplies source code, reference data and validation tools. Downloaded Razer installers, a populated library, credentials, private keys, reports and backups are excluded. See the [third-party notices](docs/Third_Party.md).

