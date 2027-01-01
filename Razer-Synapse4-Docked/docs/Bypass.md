# Secure services in Docker v0.20

Use [the installation guide](../README.md#first-time-installation) to choose how your server handles incoming requests.

## Routing and privacy

`./razerctl configure --encrypt` enables Secure mode, which adds the approved vendor tunnels and on-demand public downloads to automatic resource maintenance. The corresponding setting is `MIRROR_RECOVERY_MODE=bypass`. Plain `./razerctl configure` selects automatic maintenance without the tunnels.

| Route | Behavior in Secure mode |
|---|---|
| Eight normal mirror resource domains | Trusted local HTTPS, verified local resources, independently eligible public recovery and automatic maintenance |
| `id.razer.com`, `razerid.razer.com`, `cortex.razer.com`, `alexa-oauth2.razerapi.com` | **Secure** · Account, Cortex and Alexa OAuth traffic uses original vendor TLS |
| `avatar.razerzone.com`, `deals.razer.com`, `deals-assets-cdn.razerzone.com`, `deals-images-cdn.razerzone.com` | **Secure** · Original vendor TLS, independent of the Axon preference |
| `rzr.to` | **Secure** · The browser follows a short link with the original vendor TLS. Redirect destinations use their own DNS and routing. |
| [17 services blocked by default](Networking.md#services-blocked-by-default) | Local 403 responses with recognized public paths in Network Activity. |
| [`dl.razerzone.com` and `dl.razer.com`](Networking.md#offline-guides) | **Offline** · Public file links keep the original URL. Docker serves saved bytes and can retrieve missing files anonymously in Secure mode. |
| `kinesis-debug-api.razerapi.com` | Application usage telemetry; optional local TLS; empty HTTP 403; no forwarding |
| `ec.razer.com` | Account-linked service activity reporting; optional local TLS; empty HTTP 403; no forwarding |
| `u05srooyhc.execute-api.us-east-1.amazonaws.com` | Installer telemetry credential retrieval (Windows log evidence); optional local TLS; empty HTTP 403; no forwarding |
| `kinesis.us-east-1.amazonaws.com` | Shared AWS Kinesis data streaming; optional local TLS; empty HTTP 403; no forwarding; dedicated client only (Virginia observed; eleven additional names are precautionary) |
| Feedback submission on the mirror | Local-only, disabled by default; rejected submissions return 403 |
| `axon-api.razer.com` and `axon-assets-cdn.razerzone.com` | **Secure** · Enabled by default in this mode. The Axon switch controls just these two hosts. |
| Other domains | Not admitted to the tunnels |

The public catalog worker may independently acquire declared resources without forwarding client cookies, authorization, query values or POST bodies. A privacy or integrity denial is not converted into an upstream fetch. Vendor 403 responses are not overridden. A trusted local CA is required for redirected resource HTTPS. Certificate failures never authorize a resource tunnel.

Secure tunnels preserve the encrypted connection between the client and the vendor. Applications may send sign-in, upload or diagnostic data directly to the vendor. Docker records the destination, outcome and byte counts. It cannot read paths inside these tunnels. Connections outside your redirects remain outside this policy. The server does not emulate authentication, licensing or entitlements.

## Optional application proxy

Start with [the local firmware listing](Device_Inventory.md#firmware-listings). The optional proxy is only needed for a separate program that checks the public listing itself. It starts **off**. It requires Secure mode, an application that supports HTTP CONNECT and a trusted LAN where the container sees the actual client IPv4 address. Avoid shared NAT or proxy addresses. An approved address authorizes **any process on that PC** that uses this proxy. Reserve the address or switch the proxy off when done.

1. Keep `apps.razer.com` redirected to your mirror. Keep the Docker resolver on public upstream DNS. Do not change the normal Windows proxy or certificate store.
2. Run these commands in the installation directory. Enter the actual Windows PC address when prompted.

```bash
./razerctl firmware proxy status
read -rp 'Windows PC IPv4: ' CLIENT && ./razerctl firmware proxy allow "$CLIENT"
```

3. Fully exit the program, including its tray process. For this launch only, use the HTTP proxy URL `http://<Docker_IP>:80` for HTTPS, replacing the address with the Docker LAN address. If the application accepts a per-host proxy rule, apply it only to `apps.razer.com`. An application that ignores proxy settings will continue to reach the normal mirror.
4. Run the firmware check. Look for `apps.razer.com` under **Secure**. A recorded connection establishes that a tunnel opened. Confirm the actual listing in the application. Normal requests on port 443 retain the mirror certificate.
5. Disable access with `./razerctl firmware proxy off` and restart the client normally. The client rule persists across restarts until removed. Disabling access stops new sessions. Existing sessions expire within 60 seconds.

Only `CONNECT apps.razer.com:443` with the matching TLS server name is admitted. The original client validates Razer’s certificate. The tunnel allows all paths on that hostname, including paths outside the firmware directory. The server cannot see the path or restrict it to firmware. Other proxy destinations are rejected. A process-wide HTTPS proxy can therefore interrupt other online functions in that program. This route has its own limit of three concurrent sessions, a 20-second idle timeout and a 60-second lifetime. Never expose the listener to the internet.

## Native HTTPS account access

Keep the resource redirects you need and trust the independently verified local CA for those resources. In Secure mode, select the optional Secure entries printed by `razer url`. See [Client setup](Client_Setup.md). The gateway reads the visible TLS ClientHello server name and routes the encrypted connection to a checked public IP on port 443. The client verifies the vendor certificate. Never submit credentials through a mirror-issued TLS session. Unknown names and unavailable destinations fail closed. The native routes listen on port 443. The optional application proxy uses a separate explicit request on port 80.

Private functions using mixed-use hosts (including `apps.razer.com`) may fail because encrypted HTTPS cannot switch destinations later based on a request path or HTTP status. Do not remove mirror redirects to bypass a denial: doing so permits direct traffic outside the local policy.

## Optional Axon online content

Axon installation files can be served locally. Spotlight, Browse, Series, Creators and new wallpaper downloads use online services. Both Axon destinations are enabled by default in Secure mode. Run one of the following commands from the Linux host to inspect or change the setting.

```sh
docker exec Razer-Synapse4-Docked razer status
docker exec Razer-Synapse4-Docked razer axon enable
# To turn off Axon while keeping the other routes open
docker exec Razer-Synapse4-Docked razer axon disable
```

An explicit enabled or disabled preference persists on the control volume across restarts and upgrades; disable Axon if live vendor access is not desired. Invalid, linked or inaccessible preference files and unavailable control storage fail closed. Other operating modes never enable Axon TLS routing. It applies to new connections immediately; established connections may finish within normal timeouts. If the two exact names are redirected to the Docker host (as listed by `razer url`), native TLS on port 443 is relayed to the real vendor using the original certificate. No other domain, wildcard, arbitrary URL or alternate port is admitted. Axon content is not decrypted, indexed or cached by the tunnel. As with account TLS, its actual payload or purpose cannot be verified by the mirror. Disabling the route does not delete any existing preserved resource. No CA reset is needed.

## Logs and transport limits

```sh
./razerctl status
docker logs --since 0s -f Razer-Synapse4-Docked
```

Status reports application health, mode and configured routing; a configured route does not establish successful login or live listener health.

**Secure** includes every vendor tunnel. New events use `[ENCRYPT] | connection`. Use the random connection ID to pair opens with closes. Progress is cumulative. Use the final totals once per connection.

- `received`: upstream-to-client bytes accepted by the destination socket.
- `sent`: client-to-upstream bytes accepted by the destination socket.
- `duration_ms`: elapsed time after the upstream connection was established.

These are encrypted stream bytes, including TLS overhead, not verified resource sizes, HTTP responses, login success or completed downloads. Partial writes count only bytes accepted by the destination socket. Network framing is excluded. The exact-host routes share 32 concurrent TLS sessions (at most 24 combined across Avatar, Deals, short links, downloads and Axon, leaving capacity for account, Cortex and Alexa TLS), with 120-second inactivity, 15-second socket I/O and 3600-second session limits. Idle closure is not proof of a failed application operation.

Events contain fixed host/outcome labels, random connection IDs and numeric counters only. No URL paths, credentials, client IPs or TLS payloads are recorded by the tunnel. Console logging is immediate; persistent events queue for the locked 0600 `/data/Log.txt` with rolling 14-day retention. Acquisition lock contention may delay file writes; bounded queue overflow or abrupt shutdown may lose queued events. Account, Cortex, Alexa, downloads, short links, Avatar, Deals and Axon tunnel traffic is not submitted to acquisition. The fixed route label is `account-host`, `avatar`, `deals`, `download` or `axon`, indicating the destination class only, never a verified intent.

## Local compatibility and diagnostic denial

- Exact evidence-pinned public resources can be served locally despite Cookie or Authorization headers, without forwarding or persisting their values. Proxy authorization and private queries remain prohibited. Hash and media checks still apply; no private API grant is implied.
- Macro and Profile Migration aliases require recognized bounded query shapes and preserved digests; unknown/duplicate keys, mismatched revisions and private identifiers are not stripped. Logs show approved query-key categories, not private values.
- Exact public release-note tuples retain their acquired bytes and app/version routing. The shared-payload marker identifies the observed identical digest; it is not proof of app-specific content correctness.
- WiFi presentation-only derivatives retain a fixed marker and preserve original revision-qualified resources. Legacy manifest POST, Silver account data, private session handoffs and Amazon login remain blocked on the mirror. Unknown root favicon and typed resources remain subject to the ordinary declaration and integrity rules.
- The 15 diagnostic names are covered by the hosting leaf, not the Data Farm certificate. A valid existing CA is retained, and the new leaf is issued with the exact additions. Redirect only on a dedicated authorized Windows test client. The 12 shared AWS Kinesis hostnames are included in that optional group: us-east-1, us-east-2, us-west-1, us-west-2, eu-central-1, eu-west-1, eu-west-2, eu-west-3, eu-south-1, eu-south-2, eu-north-1, eu-central-2. Unrelated applications may require those services; only Virginia was observed in the Razer client evidence.
- Diagnostic requests are denied at the header stage, including Expect: 100-continue and conflicting Host/SNI values. They never enter feedback intake, acquisition or either tunnel group. No request bodies, credential values, arbitrary headers, or unknown paths/queries are processed or retained. The transport may already have received bytes from a client that sent its body without waiting for a response.
- Only an actually observed exact bare root or the verified service-log POST path `/7/servicelog/put` can be displayed. If EC's exact path is not observed, its known Windows evidence is explicitly distinguished from the live request. Other paths remain protected. For an exact AWS Kinesis root POST, the only recognized operation selectors are documented PutRecord and PutRecords values; unknown or duplicate selectors are not displayed. Native and optional detailed diagnostics contain safe metadata only. Source hints use `Reference:` and identify prior Windows log evidence, not live file access. Local TLS completion does not confirm HTTP acceptance. A missing HTTP response is reported separately from a completed 403; its path is not displayed. No Windows payload records are included.
- Unsupported optional hostnames can produce a privacy-filtered SNI-rejected diagnostic. Their purpose is not inferred from the rejection. For the two Axon hosts only, identical callback rejections are shown immediately once per host, then additional occurrences are reported in a bounded 30-second window, including on graceful shutdown. A forced termination can lose pending repeats. Both console and optional structured diagnostic summaries count occurrences rather than confusing one aggregate line with one connection. Other diagnostic-host and EOF aggregation, error visibility and optional individual record retention are detailed in [Management](Management.md#logs-and-diagnostics). The three observed legacy manifest POST routes still return 403 with an explicit local-block label; neither the POST body nor the request is forwarded.

## Feedback

Feedback is never forwarded by the mirror. A signed-in session does not enable intake; see the [feedback vault](Feedback_Vault.md#local-feedback-policy) for local-only acceptance, rejection and consent requirements.

## Preservation and interpretation

Tunnel byte counts cannot identify a file or confirm playback. A local HEAD checks availability without transferring a body. A local denial, a TLS connection failure and an upstream HTTP 404 have different causes. Use [Network Activity](Management.md#live-network-activity) and the [verification checks](Validation.md) to distinguish them.

## Validation

Run `./razerctl status` and `./razerctl verify` from the Linux project folder. Confirm that you can open a saved file locally, then test each online feature you plan to use. Restarting the service closes active tunnels.
