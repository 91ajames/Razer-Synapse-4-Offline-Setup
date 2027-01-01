# Verification and limitations

Use these checks after the [first installation](../README.md#first-time-installation) and after a compatible Docker update. Run host commands in the directory containing `razerctl`.

## Deployment verification

From the extracted source directory, verify every managed source file:

```sh
sha256sum -c SOURCE_SHA256.txt
```

The host manager builds from an isolated manifest-verified context, compares packaged image source hashes, runs nine regression suites against the verified image ID, and checks fresh-volume permissions and non-root imports before activation. Compatible upgrades compare four protected integrity snapshots and retain the recorded rollback predecessors. Failed preflight or validation prevents activation; failed cutover attempts recorded rollback.

Full regression output is stored in `TestResults/Release/Unit_Tests.log` for fresh preparation or `State/Lifecycle/<transaction>/Unit_Tests.log` for upgrades. Local regression results and actual Docker deployment checks are distinct. Review errors rather than bypassing the checks.

## Operational verification

Run from the permanent host installation directory:

```sh
./razerctl status
./razerctl health
./razerctl verify
./razerctl catalog
```

| Report | Interpretation |
|---|---|
| Status / health | Service readiness, recorded maintenance results, next scheduled cycle and intake setting |
| Verify | Original and recovery integrity, archive/index verification, unresolved historical revisions and verified aliases |
| Catalog | Independently declared resource candidates, conflicts and eligible missing entries; display is bounded |
| Coverage (in status) | Attempted upstream verification, not download completeness or digest-match percentage |

Zero invalid local files does not establish complete resource availability. An upstream 404 does not invalidate verified preserved bytes. An exhausted candidate queue does not prove permanent unavailability. A 206 response does not prove a complete transfer; incomplete transfers are logged separately. Imported log labels do not independently establish declaration provenance. Inspect unresolved entries and actual maintenance results rather than treating every attempt as success.

## Check the dashboard and delivery

1. Wait for initial acquisition to finish. Check `./razerctl health` and `./razerctl verify`. On a connected installation, `./razerctl dns --check` should return public answers from the container. On a participating PC, the same mapped names should lead to the LAN server.
2. Open Data Farm. Compare **Today** with **All time** and check the Docker and System views in **Settings → Storage**. The Docker view covers this installation’s persistent volumes.
3. In **Device & Drivers**, search for `0x0042` or `0x020E`. Check that the original guide URL is displayed. Opening the catalog alone should leave the guide count unchanged.
4. After [configuring the client](Client_Setup.md), select an eligible guide in Secure mode. The browser should retain its original domain, folder and filename. Check `./razerctl verify` for the saved guide. A new save appears as **Downloaded** in Network Activity.
5. Request the same file from a fresh browser session or a second configured PC. A local replay appears as **Offline** and adds no new upstream download bytes. A browser cache hit may never reach the server. A HEAD request alone will not fetch a missing public download.
6. Compare `./razerctl devices --observed` with **Server-observed** and `./razerctl devices --serving` with the device archive. An empty archive is possible on a fresh installation. Files already in the resource indexes or recovery store take priority.
7. After a scheduled pass, open **Maintenance → View results**. Compare downloads with verified unchanged bytes. Use `./razerctl recovery review` for suspended resources. A successful pass can transfer data without activating a change.

## Test offline use

Let the server finish saving the files you need. Keep local DNS and LAN access working. In a controlled test, disconnect upstream access for both the client and the server. Reopen a saved resource from a new session, then test the specific installer and device features you plan to use. Restore normal network access afterward. Vendor sign-in and other live services still need connectivity.

## Client and storage verification

Use the CA fingerprint checks in [Client setup](Client_Setup.md) and the independent verification procedures below. Verify hostname, certificate trust and actual resource delivery on the authorized client. The optional feedback verifier can create a synthetic archive when explicitly enabled; use a disposable vault for intake tests. Verify encrypted archive checksums, access and password protection without exposing private reports. For a deliberate CA rotation, check that the fingerprint changes, both active TLS chains validate with the new root, and the browser connects after replacing trust and restarting it. Normal leaf renewal retains the root.

Use the backup verification and independent restore procedure in [Storage](Storage.md) to check the nine-volume archive set and compare quiescent integrity snapshots. Backup verification is not a substitute for a restore test. Keep private test evidence out of public distributions.

## Independent client verification

From a healthy, idle server, export the independent resource and recovery integrity reports:

```sh
docker exec Razer-Synapse4-Docked python -B integrity.py resources > Resource_Integrity.json
docker exec Razer-Synapse4-Docked python -B integrity.py recovery > Recovery_Integrity.json
```

Transfer the reports privately, with the complete source distribution and verified public CA. From the extracted source root on the authorized Windows client:

```powershell
$Server = '192.0.2.10' # example only; use the actual Docker-published endpoint
$CAHash = (Get-FileHash .\Razer_CA.crt -Algorithm SHA256).Hash.ToLowerInvariant()
python -m tools.verify_tls --server $Server --ca .\Razer_CA.crt --ca-sha256 $CAHash --baseline .\Resource_Integrity.json
python -m tools.verify_client --server $Server --ca .\Razer_CA.crt --ca-sha256 $CAHash --baseline .\Resource_Integrity.json --recovery .\Recovery_Integrity.json
python -m tools.verify_compatibility --server $Server --ca .\Razer_CA.crt --ca-sha256 $CAHash --baseline .\Resource_Integrity.json
python -m tools.verify_concurrent --server $Server --ca .\Razer_CA.crt --ca-sha256 $CAHash --baseline .\Resource_Integrity.json --seconds 180
```

Use `--check-dns` with the TLS verifier after intentionally configuring client name resolution. All resolved addresses for the tested vendor hostname must belong to the specified mirror endpoint, not necessarily one numeric IP. `--aliases PATH` optionally supplies a verified dynamic alias export to the compatibility verifier. Missing inventory entries, absent recovery objects and empty alias exports are explicitly reported as skipped, never passed. Inspect every skip and failure before claiming full acceptance. Client and compatibility commands return 1 for failures, 2 for incomplete coverage, or 0 when all executed requirements pass without skips. Live tool requests must still be tested. The CA hash must already have been independently verified. No trust-store changes are made by these tools.

For feedback intake verification, `python -m tools.verify_feedback` accepts the same endpoint and verified CA arguments. The `--enabled` option deliberately creates a synthetic report; use only a disposable configured vault.

### Client and publisher checks

On a client, extract the same verified source ZIP and open its top-level project folder. Use Python 3.11 or newer. The checks leave certificate stores, DNS settings, Docker state and the source directory unchanged. Client connections can appear in server activity.

**Local routing.** Replace the example LAN address with the address serving ports 80 and 443.

```powershell
py -3 -B -m tools.device_checks network --server 192.168.1.50 --check-dns --check-blocks
```

The client uses Python’s default TLS trust for the ten public resource names and 17 names blocked by default. Connections go directly to the specified LAN address with the correct hostname. The check does not open an account session or follow redirects.

- Without either flag, the tool checks TLS only.
- `--check-dns` also checks the client resolver. Every name must resolve to only the supplied address. A DNS block or an additional address will fail this single-address test.
- `--check-blocks` also sends one GET to `/api/v1/resources` for each of the 17 names blocked by default. Expect 17 empty local 403 responses and corresponding activity on the server. These are test requests. A failed TLS handshake will prevent the HTTP request.

**Windows publisher evidence.** Point this command at a local folder containing the original manufacturer packages. Keep the original extensions. Redirect the JSON to a separate directory if a record is needed.

```powershell
py -3 -B -m tools.device_checks publishers "D:\RazerArchive"
```

This optional publisher check covers matched local packages only. A signature cannot establish device compatibility.

## Functional limitations

- Initial setup needs upstream access. A fresh server cannot provide files it has never acquired. Missing or withdrawn files can prevent installation.
- Synapse controls what it requests. The catalog cannot identify a physically connected device or establish driver compatibility on its own. A published firmware version does not reveal what is installed.
- Vendor sign-in, entitlement checks, live content and some release notes rely on online services. Encrypted tunnels show connection totals, not private paths.
- Keep client trust checks enabled. Compare the exported CA fingerprint with the server before installation. Never submit vendor credentials to a mirror-issued certificate.
- Local feedback intake starts disabled. Read the [Vault privacy notes](Feedback_Vault.md) before enabling it. Keep logs, private exports and backups out of public bug reports.
- Rollback restores the recorded source and image. A [full backup and restore](Storage.md) covers the persistent volumes. Test recovery separately before relying on a backup.
