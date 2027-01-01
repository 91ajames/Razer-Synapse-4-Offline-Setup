# Device & Drivers

Sign in to Data Farm and open **Resource Overview → Device & Drivers**, beside **Backup & Restore**.

## Browse every device

**All devices** opens with 516 model groups sorted by name. It works with an empty server history. **Connections** lists all 674 identifiers individually. Search by edition, model, PID or decimal number. Select a related ID to see its own settings and Windows entries. The **Back** button returns to the previous record and search. A model can have several names, connections and revisions.

**Discovery** has six sections. Select a total with an arrow to browse the underlying records.

| Section | What to look for |
|---|---|
| Hardware & manifests | 243 hardware IDs, 60 confirmed product directories and 86 additional edition or bundle names across 36 IDs. Browse 301 original files at 300 addresses by their 295 unique contents. |
| Windows drivers | 136 original driver packages, including earlier versions. 33 IDs have multiple packages. Use exact INF entries for connection-specific evidence. |
| Lighting, polling & power | Lighting grids, Chroma definitions, edition IDs and settings. Open a verified local lighting file for the dimensions recorded in that edition. |
| Firmware & libraries | Updaters, observed SDK paths, native libraries, THX, middleware and other records. The SDK paths alone do not establish a local file match. |
| Binary archive | 205 unique URLs and 198 preserved binary contents in the extraction. Manufacturer checksums matched 192 binaries, comprising 181 SHA-256 and 11 application MD5 matches. Three historical firmware files and three quarantined variants account for the other six. |
| RazerAppEngine | The extraction indexed 4,417 JavaScript files and 3,876 source maps. The executable and installer locations appear above the USB, Bluetooth, HID, Lighting and Chroma, and application manifest paths. Those shorter entries are relative to resources/app.asar in the indexed 4.0.896 build. |

The catalog includes identifiers, reference details and file relationships. Original content stays in the server volumes. Expand a device’s resource sections to inspect its files. Use the filter for **All files and gaps** to find shared or unassigned records. The animated marker identifies server-observed models. A model request can come from any PC using this server.

### Records for an individual model

Expand **Manifests** or **Driver files** and select a filename to inspect the full record, including its original URLs, versions and any linked declarations. Use **Back** to return to the device with your search and expanded sections in place. The **Guide** row stays empty when the catalog has no guide for that connection. The catalog links [54 distinct PDFs](Networking.md#offline-guides) across 55 connections. Both `dl.razerzone.com` and `dl.razer.com` also accept other eligible public file URLs. The **Guide** link displays the original Razer URL once. Select it to open the local copy in a new tab. The address bar shows the original Razer hostname, path and filename. If the guide is missing, Docker retrieves and checks it automatically in Secure mode. All PCs mapped to the mirror with its CA installed can then open the local copy, even offline. Browsing and exporting the catalog never downloads guides.

The catalog links archive files to 61 model groups. In the other groups you can still review names, IDs, features, related connections and any recorded local lighting references. A missing record means the available evidence did not establish a link. It says nothing about whether the device works.

- **Manifests** includes UI, middleware, installer and versioned records. Open **Declared packages** inside a manifest to check the JSON field, declared version and exact package URL. From the package, choose **Manifest declarations** to follow the link back. The archive contains 458 field-level declarations. A missing original stays unresolved.
- **Driver files** includes associated records and distinct versions for the model. **Windows driver evidence** uses only the selected connection’s exact INF matches. A related product reference alone never creates a match.
- **Other records** includes associated libraries, middleware and firmware. **Shared and other records** also surfaces files without a product assignment.
- **Documented features** keeps the selected connection separate from related IDs. Use **Features by related connection** to compare them. A product edition or alternate name does not establish that all variants have identical settings.

For example, search for `0521` to open the Kraken Kitty Edition without connecting one to the server. Search for `Faker Edition` to find a Viper V3 Pro name associated with receiver `00C1`. Under **Connections**, compare the separate wired, receiver and Bluetooth entries for `00AA`, `00AB` and `00AC`.

Device-specific details are available for 666 connection IDs. Lighting, polling and power counts include only recorded features for that connection. A missing field means the catalog lacks evidence for it. The server does not infer an installed driver or live reading from a reference entry.

## Connection details and unconfirmed references

In **Device & Drivers**, open **Discovery → Hardware & manifests** or choose **Unconfirmed device references**. The catalog lists uncertain associations beside the relevant connection. These records are available for inspection and text export. They cannot authorize an automatic download.

- The catalog keeps 674 connection IDs across 516 models. Eight additional USB IDs are search aliases. For example, search for `0D01` to find Ripsaw HD `0D03`. An alias cannot create an observation, trigger a download or send a command.
- Connection details include Bluetooth, lighting and power references. A documented capability does not establish that a device performed it. For Basilisk V3 Pro, compare wired `00AA`, receiver `00AB` and Bluetooth `00AC`. The experimental receiver dimming observation applies only to Mouse Dock Pro `00A4`.
- **Guide** links 54 distinct PDFs across 55 entries. Another 38 URLs have uncertain editions and appear as text. Opening the catalog does not download PDFs.
- A published firmware version describes a listing. Only a reading from the hardware can tell you what is installed. Unconfirmed article matches remain separate.
- Lighting references cover grid layouts and revisions. Still images, display panels and cooling settings require separate evidence before treating them as supported features.

## Bluetooth connections

**Connections** keeps each PID and its extracted product name. **All devices** groups the two Orochi pairs by model. In **Documented features**, **External name** shows an alternate product name when one is available. Both names are searchable. A more specific connection already recorded in the extraction takes priority.

| Hex PID | Extracted name | Transport | Related hardware |
|---|---|---|---|
| `0014` | Orochi Wireless | Bluetooth Classic | Wired Orochi `0013` |
| `0056` | Orochi RGB Dock | Bluetooth Low Energy | Wired Orochi RGB `0048` |
| `0049` | Turret Mouse | Bluetooth Low Energy | Turret Dock `004A` |
| `0206` | Turret Keyboard | Bluetooth Low Energy | Turret Dock `004A` |

The original Turret mouse and keyboard remain separate models. Their shared USB receiver has its own entry. The catalog keeps driver matches and documented settings specific to each connection. For example, open `0056` and compare its details with `0048` to see which settings were recorded for the wired connection.

## Firmware listings

Open a model or connection in **Device & Drivers**. The **Firmware** section supports the 60 models with a cataloged middleware manifest and 33 additional models for manual checks. Only the 60 models with a cataloged manifest are eligible for scheduled checks. Browsing reads local records only. A receiver can use its parent model for this lookup. For example, the Basilisk V3 Pro receiver `00AB` maps to `00AA`, decimal 170.

| Field | Meaning |
|---|---|
| Saved manifest | Listing in the verified local file for this model. |
| Last successful check | Most recent valid public listing with the UTC check time. A failed check keeps this result and shows the failure time separately. |
| Listed version | Version from the listing. Separate device and receiver versions appear when Razer supplies them. |
| Requires | Other device IDs named by the listing, whether connected or absent. The server cannot tell which devices are plugged in. |

Use **Check firmware** in Secure mode for an on-demand lookup. The server requests `https://apps.razer.com/synapse/products/170/mw/manifest.json` for this example. It sends only the public request with the model number. A guide opens externally only when selected. No updater is downloaded or run by the check. The displayed version does not establish whether an update is needed.

```sh
./razerctl firmware 00AB
./razerctl firmware check 00AB
./razerctl firmware dec:170
```

The first and third commands read local data. Manual checks for the same model reuse the last attempt for 30 seconds. With automatic acquisition and Secure enabled, each successful regular maintenance cycle can check one model in the configured scope. It chooses the oldest eligible attempt and waits at least 24 hours per model. Recovery retries do no firmware checks. The server records listing metadata under `/control/firmware-listings` and leaves the mirror, device files, delivery history and recovery queue unchanged. Transfer bytes count under **Updates & Checks**.

To give an external application its own encrypted connection, see [Optional application proxy](Bypass.md#optional-application-proxy).

## Open a file

Select an eligible URL under **Original locations**. The dashboard checks the mirror first. For an eligible miss with upstream access enabled, Docker obtains the file and validates it before sending it to the browser. JSON opens inline and driver packages download as files. A guide opens from its local copy or is saved on its first successful click. Merely viewing the list makes no acquisition request.

The displayed address identifies the original source. Following the dashboard link uses the signed-in server. Pasting an original URL into a browser follows that computer’s DNS and trust settings. Independent support and firmware links keep their existing routes. Ambiguous, quarantined or unverified destinations cannot authorize a new download by themselves.

## Server-observed models

**Server-observed** and the device icon use model requests from this LAN over the last seven days. The most recent successful deliveries appear first. New delivery times use the Docker time zone. Older day-only records keep their original calendar date. After at least seven days without a report, models active at the last report get another seven days after restart. Regular restarts keep that deadline. Expiry hides the listing and icon. Storage retains the library and file history. Successful full maintenance can then reclaim eligible device files. Shared objects, guides, baseline resources and the catalog stay in place. Opening a catalog file in the dashboard does not register a device. **Seen by this server** means a model request was recorded. **Last resource served** appears only when a public file was served for that model. Close and reopen the panel to refresh the dates.

Device details combine catalog editions and connection IDs with verified local manifests and recovered lighting grids. The model, vendor and edition must match the recorded device before a lighting grid can fill a gap. Browsing this information makes no upstream request. Automatic acquisition checks existing indexes, archived copies and recovery records before requesting missing resources declared for observed IDs.

The service continues to track individual URLs for maintenance. Use `./razerctl recovery review` for recovery status. The card and the exported model report omit outstanding URL counts and request dates.

Select a model to see its name, decimal and hexadecimal IDs, related connections, documented features and Windows driver evidence. For example, model 170 maps to `0x00AA` for the Basilisk V3 Pro. Its catalog includes receiver `0x00AB` and Bluetooth `0x00AC`. A request for model 170 alone cannot identify the connection in use. Linked IDs appear in the observed list only when there is separate request evidence for them.

Resource requests can persist after a device is unplugged. This view cannot establish physical presence, ownership, the requesting PC or driver installation status. It does not scan clients. An empty history leaves the catalog available through **All connections**.

## Profile and Hardware Readings

1. Choose **Open profile** and select a local `.synapse4` export. This also works on a server with no device history.
2. The panel switches to the exact product ID declared by the file. When several profiles are present, select a profile by number. Only recognized numeric settings and switches appear. An unrecognized model or conflicting product ID clears the previous reading.
3. Compare saved settings with **Documented features** for that connection. The panel can show polling, DPI, lighting, an effect ID and scroll controls when the export contains those fields. A general wireless setting stays labeled wireless. A lighting timer is independent of device sleep.
4. Choose **Clear**, open a different file or close the panel to discard the reading. An export includes the displayed settings of the selected profile, even when another device is on screen. Profile names, macros, serials and raw file contents are omitted. The server never receives the profile.

The reader accepts a UTF-8 Synapse export with a numeric product ID and up to 64 Base64 JSON profiles, up to 8 MiB per file and 4 MiB per encoded payload. It reads the file in this browser. It does not authenticate the export, scan Windows, read live hardware or change Synapse settings. **No hardware reading available** means there is no direct measurement. Unknown power codes remain uninterpreted.

## Download TXT Resources

Choose **Download TXT Resources** to save one ZIP containing four UTF-8 files.

| File | Contents |
|---|---|
| `RazerComponents.txt` | Public component and driver URLs, descriptions, applicable version and request flags, and links to lighting manifests from the product middleware and lighting engine |
| `resource_recovery_urls.txt` | Public recovery URLs, including UI, middleware, installer and versioned device manifests, one URL per line |
| `Server-observed models.txt` | One section per observed model, including IDs, connections, links, features, archive records and Windows evidence. Each connection has its own INF entries, hardware IDs, CAT and SYS paths where recorded. Related records appear at the end of the section. |
| `Device_Details_Profile.txt` | Saved settings visible under **Profile and Hardware Readings** for the selected slot. With no open profile, the entire file reads `No Profile and Hardware Readings was loaded`. |

Every export includes eligible entries from the two server lists. In **Server-observed**, the supplement uses recorded manifest URLs for observed models. In all other views the supplement spans the catalog, even if the server has never seen a model. It includes the 300 original manifest locations, eligible package links and recorded local manifest references. Filtering by a single row does not narrow the ZIP. The line above the search box shows the current scope.

The two import lists deduplicate URLs and skip held, unresolved and quarantined catalog binaries. The readable reports can repeat a link under each relevant device. A URL in a report identifies a recorded location. It does not guarantee availability.

The ZIP omits JSON bodies, installers, profile source data and credentials. The browser fills the fourth entry locally. Neither source list changes, and exporting never starts a download from a vendor. A catalog export remains available if server activity cannot be read.

## Search the catalog

Choose a view and enter a name, setting, PID, filename, URL or SHA-256. The browser filters locally. Each digit narrows the results within the selected view. For example, type `6`, then `67`, then `678` to find the Huntsman V3 Pro. Backspace widens the results. Clear the box to return to all entries in the filter.

A number matches the start of a decimal ID or a hexadecimal PID. Exact matches appear first. Start with `dec:` for decimal only or `0x` for hexadecimal only. Leading zeroes are preserved. When a search returns no server history, **Search all connections** retains the query.

## Find a connection

| Search | Result |
|---|---|
| `00AA`, `0x00AA` or `170` | Basilisk V3 Pro over USB |
| `00AB` | Wireless receiver for the same mouse |
| `00AC` | Bluetooth LE connection for that mouse |
| `00B5` | Naga V2 HyperSpeed Bluetooth LE connection |
| `02A6` or `678` | Huntsman V3 Pro |
| `dec:1234` | Decimal 1234, equivalent to hex `04D2` |
| `sleep after inactivity` | Connections with a documented inactivity timer |

In the command line, four digits select a hexadecimal PID. Use the `dec:` prefix for a four-digit decimal number. Switching connections updates the features, readings and INF matches together. Selecting a related ID clears the current filter so that an alternate connection is always reachable.

## Reading the results

| Information | How to use it |
|---|---|
| Documented features | Look up lighting grids, brightness controls, polling capabilities, battery monitoring, inactivity timers and low-battery warnings. Available controls can depend on the connection, accessories and firmware. |
| Profile and Hardware Readings | Use a local export to check saved settings. Direct hardware measurements require a separate source. |
| Verified local lighting | Inspect the model, edition, grid dimensions, declared features, resource URL and digest where the local server has matching data. |
| Windows driver evidence | Expand an exact model entry to see the hardware ID, INF member, section, line, version and digests. |
| Related model records | Follow declarations for the product. Check the exact connection and file digest before relying on a match. |
| No entry for this connection | This inventory has no documented value for this field. The device may still support it. |

A lighting grid describes addressable positions. The number of occupied LEDs can vary by layout. A model marked non-Chroma can still have individual status lights. A receiver or Bluetooth connection can have different controls from the main model.

## Resource coverage

The coverage bar counts distinct contents once across the model’s connections. **Served resource** identifies an original URL available from a completed device batch. **Stored resource** indicates a retained item with no active archive route. **Held for review** identifies unresolved, historical, quarantined or disputed files. The model view keeps related records separate from the selected connection’s driver evidence.

| Record state | Meaning |
|---|---|
| Indexed on this server | An original or recovery record at an exact URL has the expected digest and length. Use the audit to check stored bytes. |
| Different revision | A recorded location indexes other content. Compare both digests and keep both identities distinct. |
| No matching index entry | There is no usable entry at the recorded locations. Identical bytes can still exist elsewhere. |
| Original URL unavailable | Only historical evidence is available. |
| Recovery history | Last recorded failure count and a limited reason for an unmatched URL. A changed declaration can make old history stale. Use the audit to check active scope. |
| Quarantined variant | A different digest was found for an expected original. The entry stays separate. |

A driver match comes from an exact hardware ID in the sampled Windows model sections. Inspect the interface, enumerator, INF member, section, line, version, CAT and SYS names. Architecture comes from the INF member path. A reference in another product’s manifest alone cannot confirm a driver match. For example, `0266` and `02A6` remain separate even when an older installer appears in more than one declaration.

The firmware view includes two manufacturer-matched records and three historical records associated by filename. Verify prerequisites independently. The archive viewer never runs an updater, installs a driver or uses a different revision to fill a gap.

### Files inside a driver

In **Windows driver evidence**, expand **Hardware IDs and INF files**, then **CAT and SYS paths**. A path identifies an entry in the same installer and directory as the INF. Windows supplies [`mshidkmdf.sys`](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-umdf-hid-minidrivers). The panel labels this INF reference **Windows component**. It makes no claim about the files installed on a particular PC.

All 823 sampled INF entries have CAT and driver SYS listings. For 573 entries the paths occur once, and 250 have repeated paths. The [Windows model table](Device_Inventory/Windows_Models.csv) retains the counts. Repeated paths alone cannot establish byte equality. Across these groups, 85 INF entries also refer to the Windows component. [Publisher checks](Validation.md#client-and-publisher-checks) are separate from matching files by path and checksum.

**Naga V2 HyperSpeed.** The catalog maps `00B4` to HyperSpeed and `00B5` to Bluetooth LE. The latter has two HID entries and one BTHLEDEVICE entry. A previous receiver label conflicts with those entries. The catalog retains `PID00b5Drv_v0.1.2.0.exe` for review and excludes it from automatic device archive delivery.

**Package contents** describes the archived installer listing. EXE files are executables, CAT files are catalogs, INF files describe installation, SYS files are drivers and DLL files are libraries. The server reads the listing without running the installer. Paths include their directories. For example, the Naga V2 HyperSpeed package `PID00b4Drv_v0.1.2.0.exe` lists 24 distinct paths. Five paths end in `RzDev_00b4.sys` in different directories. Of 139 sampled packages, 28 repeat an exact path among the selected file types. Only those records show a repeat count. File contents cannot be compared from the paths alone.

**Shared filenames** shows different contents with the same name. **Nested installers** shows the three THX package listings with the inner file, size and digest. The package view summarizes 139 inspected directories. Names, hashes and directory listings do not establish publisher trust.

## Inventory coverage

| Record | Count |
|---|---:|
| Distinct connection IDs | 674 |
| Connections with lighting information | 322 |
| Models with a lighting grid | 187 |
| Connections with polling information | 171 |
| Connections with power information | 195 |
| Connections matched to Windows INF model entries | 119 |
| Parent models with a driver match | 57 |
| Windows driver packages | 136 |
| INF entries | 823 |
| Windows model rows | 1,132 |
| Distinct hardware ID strings | 598 |
| Bluetooth PIDs with a BTHLEDEVICE entry | 33 |
| Archive records including expected gaps | 497 |

These counts describe the bundled index. A single device can have several connection IDs and a single ID can appear under several features. The [connection list](Device_Inventory/Connections.csv) and [Windows model rows](Device_Inventory/Windows_Models.csv) are available offline. The archive contains references to 295 distinct manifest contents and four unresolved original files. A digest identifies specific content. An INF declaration alone cannot establish installation success, signature status or physical operation.

### Offline reference tables

| Table | Contents |
|---|---|
| [Hardware identifiers](Device_Inventory/Hardware_IDs.csv) | 243 IDs sorted by PID, alternate names, connection roles, confirmed directories and settings |
| [Archive](Device_Inventory/Archive.csv) | 497 file identities sorted by family and product with versions, URLs, hashes, review status and exact INF matches |
| [Manifest declarations](Device_Inventory/Manifest_Declarations.csv) | 458 records sorted by product, source manifest and field, including declared bytes and hashes |

## Terminal

Run the following commands in the extracted project folder.

```bash
./razerctl devices
./razerctl devices 00AB
./razerctl devices --feature lighting
./razerctl devices --feature polling "Basilisk V3"
./razerctl devices --feature power --drivers
./razerctl devices --discovery
./razerctl devices --discovery --json
./razerctl devices --observed
./razerctl devices --family manifest 0521
./razerctl devices 'Faker Edition'
./razerctl devices --local 02A6
./razerctl devices --family firmware
./razerctl devices --family middleware --json
./razerctl devices --audit 02A6
./razerctl devices --audit --json
./razerctl devices --bluetooth --json
```

Ordinary host searches use the bundled inventory. **--observed**, **--local** and **--audit** read the running container. The first reports LAN model requests, the second includes current index evidence and the third hashes files. Inside the container use `razer devices` with the same options. The container command and Data Farm can add details from preserved lighting manifests in the local package index. They never fetch files on demand. The view checks each candidate's public URL, byte count, SHA-256, vendor, model, edition and matrix dimensions. Only explicitly declared features appear in local lighting details.

Each scan reads up to 64 candidates and 32 MiB of content, with a 2 MiB limit per file. Edition zero comes first. Each worker can reuse a result for up to one minute while the index stays unchanged. An absent or unreadable index leaves the bundled view available. A missing local lighting record can also reflect a scan limit.

### Compare an independent archive

Run this command on the Docker host while maintenance is idle. Replace the example path with the directory containing your original resources.

```sh
./razerctl devices --compare /path/to/archive
./razerctl devices --compare /path/to/archive 02A6 --json
```

The server checks the five stores. The host reads regular files of known sizes and verifies SHA-256 digests locally. The archive directory stays on the host. Both inventories are snapshots. Make a fresh comparison whenever files change.

| Decision | Meaning |
|---|---|
| `already_present` | At least one server store contains the exact bytes. A matching body alone cannot establish every URL is served. |
| `review_only` | The folder contains a known digest absent from the stores. Check its original URL, revision, publisher and compatibility before considering use. |
| `source_absent` | The scan found no matching bytes on either side. |
| `name_collision`, `role_review` | Distinct contents share a name or the connection needs confirmation. |
| `incomplete_index`, `check_revision`, `suspended` | Inspect the index, declaration and retry history for the original URL. |
| `historical`, `quarantine`, `unresolved` | Preserve these records separately even when a file matches. |

The report counts each content digest once. It cannot stage a file, change a URL, run an installer, resume a download or activate content.

### Preserve device resources

**Compare first.** The two totals in the report are alternatives. The second includes the first. Add `--json` to inspect the original URLs, hashes and each record’s `preserve` field. A record can be marked `default`, `revision` or `excluded`.

| Choice | Files the server will consider |
|---|---|
| Default | Missing manufacturer packages and manifests with matching bytes and unambiguous names and URLs |
| Include revisions | The default set plus files that share a name but have distinct, unambiguous URLs and digests |
| Held for review | Historical, quarantined, unresolved or disputed records. Neither command copies them. |

Wait for maintenance to finish. Use one of the following commands from the Docker host. For a smaller batch, add a connection ID such as `02A6`.

```sh
./razerctl devices --preserve /path/to/archive
```

```sh
./razerctl devices --preserve /path/to/archive --include-revisions
```

The host verifies the source and streams only the selected bytes to the active container. The server checks all five stores again, verifies a staged copy and checks the inventory just before publishing the complete batch. Only known digests with consistent declarations qualify. Suspended URLs, conflicting declarations and existing copies stay out. A batch is limited to 1 GiB and must leave the configured free space reserve plus 4 MiB. The source directory must contain regular files without symbolic links.

```sh
./razerctl verify
./razerctl devices --compare /path/to/archive
```

A second comparison should propose zero further files for unchanged inputs. If a transfer stops before commit, its staging directory cannot supply a resource.

Open **Stored device resources** to find completed copies or **Served device resources** to inspect eligible URLs. Run `./razerctl devices --serving --json` to list the current routes. The service keeps ordinary indexed and recovered resources first. It uses a stored manifest or manufacturer file only at a unique, exact original URL. It checks the content during delivery. A conflicting declaration, suspended URL, different active revision or unconfirmed association cannot authorize a replacement.

### Verify local storage

Run **--audit** while maintenance is idle. A full review can read several gigabytes. It checks candidates by length and SHA-256 in the data, discovery, graph, recovery and refresh stores. The report lists matching stores for each digest, including duplicates across stores. A byte match alone cannot make a resource eligible to serve. Recovery counts cover the entire current scope even when the archive review is filtered by PID. No acquisition or import occurs.

### Inspect an independent archive

Run this on the Linux Docker host, pointing to a directory of previously preserved files.

```bash
./razerctl devices --inspect /path/to/archive --json
```

The command reads regular files with candidate sizes, checks exact hashes and reports catalog records. It refuses links, changed candidates and trees over 500,000 entries. Use a stable, dedicated directory. Matched packages are examined in a separate process with time and memory limits. The scanner reads PE headers and can list ZIP, MSIX, CAB and 7-Zip directories when the host provides a compatible libarchive. Member listings are bounded. The directory scan stops at 8,192 headers and reports up to 256 selected names per package. No member is extracted to disk. A missing reader, unsupported self-extractor or partial listing leaves the content hash available.

An embedded certificate table is a structural observation. Publisher trust, device installation and physical operation remain unverified. The review only hashes quarantined files and previously unresolved originals. It never promotes them into a live index.

## Razer product specifications

- [Basilisk V3 lighting zones](https://www.razer.com/gaming-mice/razer-basilisk-v3)
- [Basilisk V3 Pro wireless polling accessories](https://www.razer.com/gaming-mice/razer-basilisk-v3-pro)
- [Naga V2 HyperSpeed battery life by connection](https://www.razer.com/gaming-mice/razer-naga-v2-hyperspeed)
- [Huntsman V3 Pro polling rate](https://www.razer.com/p/RZ03-04970100-R3M1)
