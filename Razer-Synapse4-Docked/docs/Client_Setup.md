# Windows client setup and removal

Use a dedicated test Windows client or VM you control. The local CA is a powerful trust root: its private key can sign certificates beyond these domains. Never export the key, trust an unverified CA, install it on unrelated devices, or redirect traffic for others. Never submit vendor credentials to the mirror. The shared Data Farm password belongs only on the verified local HTTPS homepage. The Secure account routes use the original vendor certificate. Consult organizational policy if applicable.

## Central LAN setup

For a server on [Macvlan or published host ports](Networking.md), use local DNS records for participating PCs. Start with `./razerctl dns --dashboard-only` and verify the answer on a LAN client. Review any old HOSTS entries and certificate trust. A same-subnet Macvlan uses the standard ports directly. Skip the Windows route instructions below.

## Route to a Docker IP

This section applies only to the routed Docker bridge. For [Docker IP mode](Management.md#docker-ip-mode), the PC and Docker machine must be able to reach each other directly on their local network. Use `./razerctl paths` on Linux to obtain the addresses. Check `route.exe print -4` on Windows for a conflicting network or VPN route. Use a different free Docker subnet if the address is already in use. Leave unrelated routes alone.

Open PowerShell as Administrator. Substitute the Linux machine’s address for `LINUX_HOST_IP`. If you selected another Docker IP, use it in every step. Add the route once per PC. An existing identical route can be reused.

```powershell
route.exe /p ADD 172.30.220.2 MASK 255.255.255.255 LINUX_HOST_IP
Test-NetConnection 172.30.220.2 -Port 80
Test-NetConnection 172.30.220.2 -Port 443
```

Both checks should return `TcpTestSucceeded : True`. The [persistent Windows route](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/route_ws2008) covers just the container. If either check fails, stop before changing name resolution. Verify the host address, active VPN routes, Docker network, IPv4 forwarding and firewall policy. Do not disable the firewall.

Use `./razerctl url` on Linux to see the selected IP. Back up your Windows HOSTS file. Replace the old address only on the project mappings you already authorized, including `razer.home.arpa`. Leave unrelated domains and Portainer unchanged. Flush the Windows resolver cache with `ipconfig /flushdns`. Open the HTTPS hostname and verify the existing certificate. Keep the current CA if its identity matches.

To reverse a switch, restore the earlier service binding and client mappings first. If you added this route, use `route.exe DELETE 172.30.220.2 MASK 255.255.255.255 LINUX_HOST_IP` and flush the resolver cache. If only the Linux host address changes, update the route and the host’s `--via` setting.

## Export and verify the public CA

Once the server is ready, run the following on the Docker host.

```sh
./razerctl ca
sha256sum Razer_CA.crt
```

Transfer only `Razer_CA.crt` and its SHA-256 through an independently trusted channel. In PowerShell, compare `Get-FileHash .\Razer_CA.crt -Algorithm SHA256` with the host value; stop if they differ. The CA export refuses to overwrite an existing file. Verify the fingerprint before importing: display names are not proof of certificate identity.

The persistent CA signs 365-day hosting certificates and a separate Data Farm certificate for `razer.home.arpa`. Valid matching certificates and keys are reused; the current certificate contract includes the eight resource domains, the 15 local diagnostic names and the existing account-name SAN. The offline server certificate covers `dl.razerzone.com`, `dl.razer.com` and the [17 additional names blocked by default](Networking.md#services-blocked-by-default). All use this same installation CA. A SAN does not authorize routing. A certificate missing required names is reissued by the certificate worker without replacing the valid root CA. See the [feedback vault guide](Feedback_Vault.md).

## Retrieve the public CA in the Portainer console

Open the running container console with `/bin/bash` and run `razer ca`. Copy only the BEGIN/END CERTIFICATE block, including both markers, into a plain ASCII file named `Razer_CA.crt`. Verify its SHA-256 certificate fingerprint (DER) through an independently trusted administrator channel before importing it. The PEM file SHA-256 is also printed; text editors and clipboard line endings may change the PEM file hash without changing the DER fingerprint. This command does not change trust, rotate certificates or expose the private key. Run `razer url` separately for grouped Windows HOSTS entries, optional DNS list URLs, and Data Farm access. Run `razer url <Docker_IP>` with the reachable Docker host IPv4 to print valid IP-prefixed HOSTS mappings and literal-IP HTTP list URLs. This is display-only and never changes DNS or saved settings. Without an address, the command lists hostnames only, not valid HOSTS mappings.

## Explicit CA reset

Ordinary leaf renewal retains the same CA. Use `razer ca reset` in the interactive Portainer console only for deliberate root replacement, with a healthy application and maintenance idle or disabled and not queued. Record the old CA fingerprint so authorized clients can remove the correct trust entry. Do not run concurrent upgrades, restores, backups or maintenance operations.

When prompted, enter the current Data Farm password, even if feedback intake is disabled. Read the warning and type uppercase `RESET` exactly. An incorrect password, invalid configuration, cancellation or noninteractive invocation stops the operation. Never pass a password as a command argument. This prompt helps prevent an accidental reset. Docker administrators can change the files or reset the password.

The command stages and validates a new 10-year root and 365-day hosting and Data Farm leaves before publishing them under the shared certificate lock. Private staging files are permission-restricted. Once the validated reset journal is committed, an interrupted publication is completed from that journal on certificate renewal, Data Farm TLS refresh or restart; it is not automatically rolled back. If the command reports an interruption, restart when idle and inspect certificate readiness before retrying. Normal TLS polling reloads hosting and Data Farm contexts (10 and 60 second intervals); existing connections may retain their old TLS context. A restart when idle ensures both services reload. Archive data, archive passwords, Data Farm password verifier, intake and resource inventories are not reset. Source/image rollback does not undo shared-volume certificate changes. The reset does not promise secure erasure of old keys in backups or legacy storage.

After completion, retrieve the new public CA with `razer ca` or export it using `./razerctl ca` from the host installation. Previously exported `Razer_CA.crt` files are not updated automatically; move or remove the old export before requesting a new host export. Verify the new fingerprint independently. On authorized clients remove only the previously recorded mirror CA from trust and install the verified new CA. The old CA will no longer validate the new leaves. Do not bypass TLS verification or rotate merely to renew the leaf.

After replacing the trusted CA certificate, completely close and reopen your browser to refresh its certificate trust state. Private browsing alone may not refresh certificate trust.

## Alternative CA retrieval

Both HTTPS services present the server certificate followed by the public CA. If your browser offers certificate export, select only the issuing root CA. Verify its CA constraint and SHA-256 certificate fingerprint against an independently trusted administrator channel before importing. Never accept an exception or import an unverified certificate. Use the console or host export if the browser cannot export the root. See [Verification](Validation.md) for independent testing tools.

## Native Razer client (authorized test only)

The tested native Windows installer requires local machine root trust for redirected HTTPS requests. Docker operation does not require installation of the CA in the Linux host trust store. Install the CA on a host only if its own client applications need trusted mirror HTTPS. Standard Windows Schannel curl may reject the private certificates because revocation information is unavailable (observed CRYPT_E_NO_REVOCATION_CHECK). A production client check reached the discovery endpoint with certificate trust retained and best-effort revocation; ordinary strict revocation was not demonstrated. Do not disable system certificate validation. The independent Python verification tools use the independently verified CA without requiring a system-wide trust change. On your dedicated client, after fingerprint verification, run elevated PowerShell:

```powershell
$Cert = Import-Certificate -FilePath .\Razer_CA.crt -CertStoreLocation Cert:\LocalMachine\Root
$Cert.Thumbprint
```

Record the exact thumbprint privately for later removal. Do not import other certificates or disable validation. Back up `C:\Windows\System32\drivers\etc\hosts` and check for conflicting entries. Run `razer url <Docker_IP>` in the container console (replace the argument with your server address). Alternatively, open the displayed quick-copy HOSTS URL at `/redirect/razer-hosts.txt` via the hostname or direct IPv4 address, review the hostname-only reference and generate valid IP-prefixed HOSTS mappings with the console command; never paste bare hostnames into the Windows HOSTS file. The complete template includes the local resource hosts, the dashboard, Secure hosts and exact denial names. For public downloads and guides, map both `dl.razerzone.com` and `dl.razer.com` to this server. Both use the same CA. Verify downloaded CA fingerprints independently before installing, especially when using the private HTTP address.

Run `ipconfig /flushdns`. In PowerShell, check that each mapped name resolves to your server. For example, use `[System.Net.Dns]::GetHostAddresses('apps.razer.com')`. If using Pi-hole or AdGuard, follow [central DNS setup](Networking.md#central-dns-setup). The server needs independent public answers for upstream requests.

Start with the required resource hosts. For online features, review [Secure services](Bypass.md). The two download hosts use [local file serving](Networking.md#offline-guides). Both use the installation CA. The diagnostic names and additional blocked destinations receive local denials where configured. Shared AWS services can affect other applications. Restrict these rules to participating clients.

Never enter vendor credentials into a mirror-issued TLS session. To test offline delivery, preserve the LAN route and local name resolution while disconnecting upstream access.

For verified HTTPS, map `razer.home.arpa` and trust the verified CA. For the portal alone on a private LAN, `http://<Docker_IP>/` opens the sign-in page without a redirect. See [dashboard access and precautions](Management.md#data-farm).

## Remove redirection and CA

Close Razer apps. Remove only the marked HOSTS lines you added, preserve unrelated edits, and run `ipconfig /flushdns`. In elevated PowerShell, use the exact recorded CA thumbprint (never remove certificates by a broad subject match):

```powershell
$Thumbprint = 'REPLACE_WITH_RECORDED_CA_THUMBPRINT'
Get-Item "Cert:\LocalMachine\Root\$Thumbprint"
# After verifying the certificate is the dedicated mirror CA:
Remove-Item "Cert:\LocalMachine\Root\$Thumbprint" -Confirm
```

If trusted separately in a browser or another store, remove that exact CA there as well. Verify DNS returns normal results and no unintended trust remains. Keep private feedback and backups separate from public evidence.
