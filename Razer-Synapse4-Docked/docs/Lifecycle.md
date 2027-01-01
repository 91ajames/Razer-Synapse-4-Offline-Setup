# Docker updates and rollback

For your first Docker installation, follow the [setup guide](../README.md#first-time-installation). A standalone Python folder cannot serve as the source or rollback target for a Docker update.

## Install a compatible Docker release

1. Keep the permanent project directory, configuration and volume prefix. Save a [verified private backup](Storage.md#private-backup-optional) on separate storage.
2. Check `./razerctl paths` and `./razerctl status`. Allow installations, maintenance and queued work to finish. Avoid changes in Portainer while the manager is running. Connections close when the container restarts.
3. Download the release ZIP separately. Keep it intact and obtain its SHA-256 from the release page. Run these commands from the installed directory in Bash.

```bash
read -r -p 'Full path to the new ZIP > ' ZIP &&
read -r -p 'Published SHA-256 > ' SHA &&
BUILDKIT_PROGRESS=quiet ./razerctl upgrade-zip "$ZIP" "$SHA" &&
./razerctl health &&
./razerctl verify &&
./razerctl paths
```

The manager checks the release digest and source manifest, builds an isolated candidate, compares image files, runs nine regression suites and checks permissions. A failed candidate test stops activation. The existing deployment keeps its network profile and persistent volumes. Use [network configuration](Networking.md) separately.

The manager compares four protected snapshots around activation. Avoid resetting the CA, changing configuration or writing into the volumes during this check. If the service is busy, wait for it to finish. A failed cutover triggers a rollback attempt.

## Inspect a failure

The fresh preparation log is `TestResults/Release/Unit_Tests.log`. Docker update logs are under `State/Lifecycle/<transaction>/Unit_Tests.log`. Read the first failing check and its traceback. Treat logs and transaction records as private.

`prepare` is for a fresh installation. Do not run it over an existing container. If interrupted, check the active container, process and transaction state before retrying. Preserve locks and recorded images until you know which step completed.

## Rollback and failure handling

When a compatible predecessor is available, run the following from the permanent project directory.

```sh
./razerctl rollback &&
./razerctl health &&
./razerctl verify
```

Rollback restores the recorded source and image. Data written after the update stays on the volumes. Recovering older data requires a separate [restore](Storage.md). A fresh deployment has no rollback target. The manager can retain two consecutive predecessors when available. Configuration, source or ownership changes can prevent rollback.

## Source protection

Keep managed files intact. The manager checks source hashes, approved paths, the Compose configuration and potential collisions with unmanaged files. Extract new ZIPs separately when inspecting them. Never unpack a release directly over a running installation.

