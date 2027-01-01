# Persistent storage and backups

For dashboard statistics alone, use [Backup & Restore](Management.md#backup--restore) in Data Farm. It replaces statistics in an existing installation. The Docker host procedure below covers the full installation and its private volumes.

The nine external volumes use the configured prefix and suffixes `resources`, `external_ca`, `external_tls`, `feedback`, `control`, `refresh`, `recovery`, `graph`, `discovery`. The canonical container runs as UID/GID 10001, read-only root filesystem with writable volumes and tmpfs, capabilities dropped and no-new-privileges. All nine volumes share one container identity, not separate security boundaries. Do not edit files behind the running container or reuse volumes in a second writer.

## One predictable project directory

Use the same parent directory you chose for your other container projects. The project includes `compose.yaml`, `.env.example` and `razerctl`. The generated `.env`, `State/` and `TestResults/` stay in the installed directory. Configuration is local to this host. Keep a private record of the launcher, bind address and time zone for a full restore on another machine. Neither launch method requires moving the Docker data root. Avoid manual changes to Docker's volume directories.

Run `./razerctl paths` from the project directory. If you have forgotten its location, Compose users can find it with the following command.

```sh
docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' Razer-Synapse4-Docked
```

For either launcher, Docker can list the active container's volume names and destinations.

```sh
docker inspect --format '{{range .Mounts}}{{println .Name .Destination}}{{end}}' Razer-Synapse4-Docked
```

## Device resources

[Device resources](Device_Inventory.md#preserve-device-resources) use `/discovery/device-archive/` in the existing discovery volume. Each batch is named by the digest of its sorted object identifiers. Files retain their SHA-256 names. Completed batches increase discovery storage and full backup size. Serving an eligible original reuses its existing file. Statistics exports and TXT lists contain no binary payloads.

Run `./razerctl verify` after a transfer or restore. Keep a separate copy of the source archive. A source rollback leaves the volumes in place.

## Private backup (optional)

```sh
./razerctl backup-check /private-storage/mirror-backup
./razerctl backup /private-storage/mirror-backup
./razerctl backup-verify /private-storage/mirror-backup
```

Use a new destination on storage with sufficient room. Backup preflight includes a 2 GiB reserve. Temporary volume helpers disable Docker daemon logging so attached archive streams are not duplicated into container logs. Normal service logging is unchanged. A running idle service is stopped for the consistent snapshot and resumed afterward. A completed backup contains nine TAR archives plus SHA256.txt; incomplete staged directories are not usable backups. Verification and restore require the exact nine archive names, valid SHA-256 entries and matching regular files; symbolic-link manifests and archives are refused. Restore verifies the complete backup before creating target volumes. After extraction, each restored volume is independently compared with its input TAR by a read-only helper: every regular file byte, directory and entry set must match. Restore requires the current state layout; incompatible backups are refused without converting their contents. The original TAR archives remain unchanged. Permission normalization and socket exclusion are intentional; this is not a raw filesystem image. Private backups contain CA signing keys and feedback; store with restrictive permissions and independently encrypted storage, never upload them publicly. A ZIP password is not a replacement for protecting the backup.

Restore is only for a fresh unused deployment with all target volumes absent, configured and prepared on an independent Docker environment. `./razerctl restore PATH` verifies the manifest and streams into newly created volumes; then `./razerctl up` starts the service. It does not restore host `.env` or the lifecycle transaction history. Keep those separately if needed. Do not test on the active production name or volume prefix. Transfer the exact quiescent `TestResults/Release/Backup_*` snapshot directory separately, not just the TAR archives. Before `up`, compare its `Resources.sha256`, `Certificates.sha256`, `Recovery.json` and `Integrity.json` byte-for-byte with the new deployment’s `TestResults/Release/Restored/` outputs. Verify the public CA fingerprint independently. Check feedback integrity and client configuration after restoration. Validate the complete restore workflow in your own environment; backup verification alone is not disaster-recovery certification.

## Storage audit

`./razerctl storage` displays a read-only Docker inventory and identifies linked rollback predecessors; unlinked tags are left for manual review. Keep the active image, two recorded predecessors where available, persistent volumes and private lifecycle records. Do not prune volumes or force-remove images needed by the installation.

## Revision candidates and retries

The refresh volume stores static revision candidates, data-only and Workbox generations, and resumable dependency acquisitions as content-addressed immutable objects and separate candidate records. Confirmed unavailable application and historical-revision retry evidence resides in the resources volume. The recovery volume retains the bounded maintenance recovery retry ledger. These are included in ordinary nine-volume backups; no additional volumes are required. The protected resource and certificate snapshots measure the original data, certificates and published recovery inventory, not a full refresh-store audit. Source rollback does not erase candidate data or undo recovered objects.

## Device discovery and revision retention

The acquisition catalog is separate from the Device & Drivers reference library. Its starting inventory includes 455 distinct IDs from seven verified vendor catalogs; 336 were listed in AvailableDevices.json. A scheduled maintenance pass refreshes the seven fixed public catalog URLs through verified HTTPS. It merges recognized product and edition selectors without removing historical model IDs. The original indexed catalogs remain unchanged. Exact newly observed catalog bytes are retained in the control volume as current and two previous distinct revisions; they do not replace the client-facing catalog automatically. No client request body or account/physical-device identifier participates in the inventory.

The existing recovery worker considers bounded UI, middleware and lighting candidates based on previously observed public URL layouts. Only successful validated originals are published; 403/404 responses remain unavailable. Legacy Synapse 2 and console catalog membership is retained as evidence rather than treated as proof of Synapse 4 device modules. The default initial acquisition automatically continues in paced windows for shared program resources and observed device models until the scoped eligible candidates have been attempted or a safety limit prevents progress. Other public model entries remain lightweight discovery metadata; catalog-wide component acquisition requires explicit full scope. Previously preserved resources are retained, not automatically deleted when narrowing scope. Public device discovery shares the recovery store and 2 GiB disk reserve; its fixed ceiling is 4 GiB, with a 30,000-record safety bound. This ceiling applies to recovered objects, not the entire Docker installation or backup. The separate refresh store also has a fixed 4 GiB ceiling. Neither limit reserves space; existing objects are retained even if the store is already above its ceiling. Budget for the base resources, image layers, feedback, staging, free-space reserve and any backup separately. These limits are not allocated disk space or promises of completeness. The shared requested-resource SQLite inventory and maintenance preferences live in the existing control volume. No names, IP addresses, client identifiers, request bodies or arbitrary query strings are retained by this inventory. No new volume is required. Increase the underlying Docker host filesystem if necessary.

Verified overlays have two previous-generation fallback pointers. Immutable resource objects, original snapshots, dependency chains and discontinued resources are not garbage-collected by this limit. Removing archived objects without proving the complete reference graph could invalidate existing or newer generations.
