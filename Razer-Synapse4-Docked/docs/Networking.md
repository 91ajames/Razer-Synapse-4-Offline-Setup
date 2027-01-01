# Sharing a Linux Docker host

A PC can use Pi-hole or AdGuard Home for DNS, contact the Razer mirror on its own LAN address, and reach ordinary websites through the normal internet gateway. Docker services can listen on the same TCP or UDP port when their client-facing IPs differ. Razer uses TCP 80 and 443. It leaves DNS port 53 to your resolver.

## Choose a network

| Profile | Address clients use | Linux host ports | When to choose it |
|---|---|---|---|
| Standard publication, the default | A reachable Linux host IP | 80 and 443 | The host has those ports free |
| Macvlan | A reserved LAN IPv4 for Razer | None | Several services need the same ports and PCs should use ordinary local DNS |
| [Routed Docker bridge](Management.md#docker-ip-mode) | A private Docker IPv4 | Loopback 18080 and 18443 | Your network or clients already route to a private Docker subnet |

A normal source upgrade preserves the current profile. Network changes are separate and briefly restart the service. Keep a verified backup, the same permanent directory and the existing nine volumes. Use the host manager for both Compose and direct Docker installations.

### One machine with DNS and web services

A Raspberry Pi or other Linux machine can have one host IP and a second LAN address belonging to the Razer container. Keep the existing network profile if clients already reach Razer on its own address.

| Service | Client-facing address | Ports |
|---|---|---|
| Pi-hole or AdGuard Home | Linux LAN address | TCP and UDP 53 for DNS. Its web interface can use 80 and 443. |
| Razer on Macvlan | A separate, reserved LAN address | TCP 80 and 443 on the container. No host port publication. |
| Unbound | Internal address reachable by the DNS service | Its configured resolver port, often 5335. No public web port needed. |

If you use **both DNS filters**, expose one to clients and put the second behind it on a private Docker network, or give each a separate LAN address. Do not publish both on the same address and port. Keep forwarding one way toward Unbound. When clients can use either filter, both must give the same local answers. Use the actual container or service address for an internal resolver. Loopback inside a container refers to that container.

**With just one reachable LAN IP**, reserve TCP 80 and 443 for Razer and move any other HTTP, HTTPS or DNS-over-HTTPS listeners to distinct bindings. DNS can remain on TCP and UDP 53. Ordinary Docker bridge addresses do not separate services that publish the same host port.

#### What the PC and server should resolve

1. The PC asks its DNS filter for a selected Razer name. A local record or exact rewrite returns the Razer LAN address.
2. The PC connects to Razer on 80 or 443 using the original hostname. The container handles the request according to its local, Secure or block policy. A resolver-level block would stop the request before it arrived.
3. The filter sends other lookups to its upstream resolver. The Razer container also needs a reachable resolver that returns original public answers for maintenance and Secure. See [Independent upstream DNS](#independent-upstream-dns).

A Linux host normally cannot connect directly to its Macvlan child. This also matters when a filter on the same machine tries to download a list from the mirror. Answering a DNS query with the Razer address requires no connection to the mirror. Test access from a separate LAN client. If the host itself must connect, plan a separate reachable network path as described in [Docker’s Macvlan guide](https://docs.docker.com/engine/network/drivers/macvlan/).

Razer does not operate a DNS server or manage the filters. The optional DNS lists and local records have different jobs. See the [central DNS setup](#central-dns-setup).

## Before switching

Use rootful Docker Engine on Linux with iproute2. Compose installations need version 2.24.4 or newer for the port override. With a VM use a bridged network that passes multiple MAC addresses. Wi-Fi adapters, managed switches, hypervisors and some hosting services restrict this. Check the network policy before using Macvlan. Keep Razer on a trusted private network. Macvlan traffic can reach the container directly, so restrict access at the LAN or VLAN boundary.

```sh
./razerctl paths
./razerctl networks
```

On a fresh system, skip `paths` until configuration exists. To include **saved** static IPs from a trusted Compose project, add `--stack /path/to/compose.yaml` to `networks`, `network --macvlan` or `configure --macvlan`. Repeat for additional projects. This optional check requires Compose. It checks all service profiles from the supplied project directory and prints only the service, network and static IPv4 assignments. It never starts that project or saves the supplied path. Do not share the full configuration or its environment file.

Select an address reserved for Razer in the actual LAN subnet. Exclude it from DHCP and any automatic Docker pool. Avoid addresses assigned to other devices, offline hosts or saved containers. An empty network or neighbor table does not prove an address is unused. The tool checks Linux addresses, gateways, known neighbors, selected Compose files and Docker assignments. It cannot check the DHCP server or devices that are absent.

### Reuse a network

Use the existing Docker network name, including any Compose prefix. A single Macvlan in bridge mode can serve several independent projects. It must have an active parent and one private IPv4 subnet with a gateway. Confirm the network and Linux subnet agree. Reuse does not relabel, recreate or delete the network. Keep it available when administering its original Compose project.

Set `LAN` and `IP` to your own values. These two commands ask for them without suggesting an unused address.

```sh
read -r -p 'Existing Docker Macvlan name > ' LAN
read -r -p 'Reserved IPv4 for Razer > ' IP
./razerctl network --macvlan "$LAN" --ip "$IP" --check
```

Preview reads the proposed settings and, for an installed Compose deployment, validates the merged plan. It leaves the current container running. For an existing installation, switch after a successful preview and reservation check.

```sh
./razerctl network --macvlan "$LAN" --ip "$IP" &&
./razerctl health &&
./razerctl verify &&
./razerctl paths
```

For a **fresh** installation, use `./razerctl configure --encrypt --macvlan "$LAN" --ip "$IP"` instead of the switch command. Then follow [prepare and up](../README.md#first-time-installation). Add `--docker-run` to configure when running without Compose. Omit `--encrypt` to leave account, Cortex, Alexa, downloads, short links, Avatar, Deals and Axon tunnels off.

### Create a network when none exists

Choose an active, numbered Linux parent interface. Use the name of a new dedicated network and a reserved IP. Example shell variables are read interactively.

```sh
read -r -p 'Linux LAN interface > ' IFACE
read -r -p 'Reserved IPv4 for Razer > ' IP
./razerctl network --macvlan razer-lan --ip "$IP" --create --parent "$IFACE" --check
```

For an existing deployment, repeat without `--check` after review. For a fresh installation use `configure --encrypt` in place of `network` and omit `--check`. The manager derives one subnet and gateway from the interface and its default route. For a multihomed host or a VLAN with no default route, supply both `--subnet CIDR` and `--gateway GATEWAY_IP`. The parent must already be up with the matching IPv4 prefix.

Creation is explicit. The new network has a single-address allocation pool for this service. If the parent is already in use, inspect the existing network first. The manager keeps all networks, including a newly created network after a failed launch. It never changes a router, DHCP, firewall or Linux interface. A missing external network must be restored or explicitly reselected.

### Independent upstream DNS

By default the mirror uses Docker's resolver settings. To set one reachable IPv4 DNS server for the mirror, add `--upstream-dns RESOLVER_IP` to the preview and the actual command. You can also apply it separately with `./razerctl network --upstream-dns RESOLVER_IP`. This setting persists across profiles until you use `--upstream-dns auto`. Do not use the mirror's own IP, an unreachable private backend, or a loopback address. A Macvlan child normally cannot reach its parent host directly.

Run `./razerctl dns --check` from the Linux host when online. This checks the running container's DNS answers for public resource domains, active Secure destinations. Investigate missing, private or blocked answers before enabling redirects. A public IP alone does not verify a service or prove the answer came from the expected provider. Check again after updating client DNS. Skip this online check for an intentionally disconnected installation.

## Central DNS setup

For access before DNS setup, open `http://<Docker_IP>/` from a trusted private IPv4 LAN. The login and Vault share this origin. See [the access precautions](Management.md#data-farm).

Use the resolver your authorized PCs already query. DHCP can distribute it centrally. Old HOSTS entries, cached responses, alternate DNS servers, IPv6 answers or application-specific encrypted DNS may change the result. Limit overrides to participating clients. Use a separate resolver or DNS view if the DNS product applies local records globally.

1. Check that Razer is healthy and [verify the public CA](Client_Setup.md#export-and-verify-the-public-ca) on a test PC. Keep the private key on the server.
2. Run `./razerctl dns --dashboard-only`. Add this one local record, then test [Data Farm](https://razer.home.arpa/) from the LAN. Do not install a Windows route for a same-subnet Macvlan.
3. Choose the smallest appropriate export below. For standard publication on all interfaces, supply the reachable private host IP, for example `./razerctl dns 192.168.1.50`. For Macvlan the selected LAN IP is automatic.
4. For Pi-hole v6, add each IP and hostname as a local DNS record. The output also uses the HOSTS syntax accepted by `dns.hosts`. For AdGuard Home, add exact DNS rewrites, or review the exported lines as HOSTS-style custom rules. Preserve existing records. A Pi-hole adlist is a filtering list and cannot install these records.
5. Verify the answer from a participating PC before rolling out to other clients. Keep unmodified public DNS for the mirror's upstream work.

| Host command | Exact records printed |
|---|---|
| `./razerctl dns --dashboard-only` | Only `razer.home.arpa` |
| `./razerctl dns` | Dashboard and ten local resource names including both download hosts |
| `./razerctl dns --blocked` | 17 additional names with local HTTP 403 responses once their certificate is verified |
| `./razerctl dns --diagnostics` | Covered Razer diagnostics and the additional names blocked by default with verified coverage |
| `./razerctl dns --policy` | Dashboard, resource hosts, enabled Secure routes and certificate-covered diagnostic and blocked names. |

The policy export keeps Axon hostnames local in Secure mode even when Axon is disabled, so the server can enforce that switch. It uses exact records, including two service-specific AWS names in the additional block group. General websites, regional Kinesis names and wildcard zones stay outside the policy export. Review the exact output after changes to your operating mode or certificates. These commands only print records. They never alter a DNS service.

### When does Razer see a blocked request?

| Final DNS answer used by the PC | What the PC does | Evidence |
|---|---|---|
| No usable answer, such as NXDOMAIN or a blocked address | No connection to the mirror for that lookup | DNS query log only |
| Public vendor address | Connects directly to the vendor if allowed | No Razer mirror event |
| Razer LAN address | Connects to the mirror using the original hostname | The local server applies its own policy |

An allowlist can remove a DNS block. The **local DNS answer** sends a connection to Razer. Separate the two decisions. Keep DNS denial for services you never want to contact. For local diagnostics, install an exact local record for a covered name on an authorized client network and resolve any conflicting block for that name only. The normal blocklists already include telemetry domains. Avoid a broad exception or an interval in which the client could receive a public address. If local answers cannot be guaranteed, leave the DNS block in place. Restore DNS denial before removing a diagnostic override.

For `ec.razer.com` and `kinesis-debug-api.razerapi.com`, a supported request that reaches the HTTP handler receives a local 403. The mirror never forwards these reports. Failed TLS negotiation may produce only a connection event. DNS queries, connections and HTTP requests have different counts. The mirror does not read Pi-hole logs or generate synthetic HTTP blocks. Optional account, Cortex, Alexa, downloads, short links, Avatar, Deals and Axon tunnels retain vendor TLS. Never enter vendor credentials into a mirror-issued TLS session.

### Test and reverse a switch

From a separate authorized Windows PC, check a selected hostname in PowerShell. For diagnostics, check only names you deliberately mapped. Inspect both IPv4 and IPv6 answers. The IPv4 answer should equal the Razer address. Unexpected public IPv6 answers can let a client bypass the local route.

```powershell
Resolve-DnsName razer.home.arpa -Type A -DnsOnly -NoHostsFile
Resolve-DnsName razer.home.arpa -Type AAAA -DnsOnly -NoHostsFile
Test-NetConnection razer.home.arpa -Port 443
Test-NetConnection razer.home.arpa -Port 80
```

Open the dashboard by name and verify its certificate. VM host isolation is expected on Macvlan. The manager checks the redirect and HTTPS certificate inside the container when switching profiles. That check cannot establish whether your switch or hypervisor passes LAN traffic. If LAN clients fail, check the VM adapter and network's multiple-MAC policy before changing any DNS records. For a same-LAN Pi-hole downloading Razer lists, verify access from that container too.

To return to host ports use `./razerctl network --host-ports`. Check that TCP 80 and 443 are available first. To bind a single assigned host address use `./razerctl network --bind-ip HOST_IP`. To restore the previous routed bridge, reuse its saved `--docker-ip` and `--via` values. Restore the matching client DNS records and recheck health. A failed manager launch attempts to restore the previous profile. If the container is healthy but a LAN client cannot reach it, reverse the switch explicitly. Restore a supported profile before rolling back to older software.

## Cortex, Alexa, Avatar and Deals

The Secure group includes `avatar.razerzone.com`, `deals.razer.com`, `deals-assets-cdn.razerzone.com` and `deals-images-cdn.razerzone.com`. These destinations keep vendor TLS independently of the Axon switch.

To send short links through Docker, map `rzr.to` to the Razer LAN address in client DNS or HOSTS. Secure covers the whole hostname on port 443. A link can redirect your browser to a different host. Leave support websites on normal DNS. Two local 403 names are `alexa-927410827.us-east-1.elb.amazonaws.com` and `o72136.ingest.us.sentry.io`. Refresh filter lists and keep the hosting certificate worker enabled. With Axon enabled and all certificates ready, `./razerctl dns --policy` lists 54 unique names. The upstream check covers 21 public names.

Review [Secure services](Bypass.md) before mapping any online destinations. Refresh any manually imported filtering lists after changing Axon. The filtering rules and client address mappings are separate.

## Services blocked by default

The server uses a separate certificate for the following exact names under the same installation CA. Existing client trust can stay in place when that CA remains valid. The normal resource and dashboard certificates keep their own names. The existing Axon switch still controls `axon-api.razer.com` and `axon-assets-cdn.razerzone.com`.

- `alexa-927410827.us-east-1.elb.amazonaws.com`
- `app-assets.razer.com.ow23c.com`
- `appcasts.razer.com`
- `appsbeta.razer.com`
- `axon-assets-cdn.razerzone.com.gccdn.cn`
- `b6y6lf1s29.execute-api.us-east-1.amazonaws.com`
- `bespoke-analytics.razerapi.com`
- `dl.razerzone.com.gccdn.cn`
- `e29596.b.akamaiedge.net`
- `fs.razersynapse.com`
- `gors.razerapi.com`
- `maxineapi.razersynapse.com`
- `o72136.ingest.sentry.io`
- `o72136.ingest.us.sentry.io`
- `pubsub-api.razerapi.com`
- `pubsub.razersynapse.com`
- `rcd-prod-axon-api-2117876768.us-east-1.elb.amazonaws.com`

These 17 names receive a local 403 for requests that reach the handler. The list includes `dl.razerzone.com.gccdn.cn`. The exact download hosts `dl.razerzone.com` and `dl.razer.com` serve saved public files locally.

Certificate coverage alone does not change any DNS record, HOSTS file or upstream resolver. Both default blocklists and the HOSTS template include all 17 names. If a client already resolves them to this server, keep that mapping. An NXDOMAIN reply prevents any HTTP request from reaching the server. A client that resolves a name publicly can still contact that public service directly. Keep any local routing specific to the exact names and intended clients. Shared provider domains can also serve unrelated applications. Never enter credentials through a mirror-issued connection.

### Offline guides

Map both `dl.razerzone.com` and `dl.razer.com` to the mirror on participating clients and trust this installation’s verified CA. The server renews the local hosting leaf with the same CA. Leave the Docker upstream resolver able to find the public address. The portal itself remains available by private IPv4 without a certificate.

1. Open **Device & Drivers** and find `0042`. Merely opening the panel never fetches a PDF.
2. Select **Guide**. The browser keeps `https://dl.razerzone.com/master-guides/Abyssus2014/Abyssus2014OMG-ENG.pdf`. On a miss in Secure mode, Docker downloads the requested PDF, validates it and saves it before delivery. A HEAD request or a prefetch never starts acquisition.
3. Reopen the link while offline. A stored copy supports HEAD and byte ranges. Devices `003C` and `0020` share one original URL. Existing signed-in portal bookmarks still work.

The catalog links 54 distinct PDF addresses across 55 entries. Another 38 URLs appear as unconfirmed text. You can also open eligible public file paths directly on either host. A normal GET checks local storage first. On a miss, Secure mode can fetch the file over verified HTTPS, save it and return the saved bytes. A later GET can repeat that process after a removal. Requests from multiple clients can share an in-progress download. A HEAD or prefetch checks existing storage only. A missing local file can therefore return 404 to HEAD and then 200 to GET.

Docker validates PDFs up to 24 MiB and serves them inline. Other public files up to 2 GiB are stored with a SHA-256 digest and served as attachments. The digest checks the saved copy against what arrived. Verify the publisher before running downloaded software. Only share this mirror with trusted clients. A client that can reach this route can request new public files and consume storage.

The original address stays in the browser. During acquisition, Docker can follow one HTTPS redirect from `dl.razer.com` to `dl.razerzone.com` if the entire path stays the same. Both hosts must pass the public address and TLS checks. The server rejects authenticated requests, query strings, unsafe paths and account routes. It never forwards client cookies or credentials. It rejects all other redirects, HTML, responses marked private or no-store and incomplete downloads. Unsupported requests return 403, missing files can return 404, and a failed transfer or file check can return 503. The portal still requires sign-in.

**Network Activity** shows **Downloaded** for a new save and **Offline** when the server reads an existing file. Initial Download counts upstream bytes. Locally Served counts each delivered body. A browser cache hit that never contacts Docker creates no new event.

### Custom DNS Resolver

Select **Settings → Custom DNS Resolver**. Enter one upstream address per line. The default port is 53. Examples include `9.9.9.9:9953`, `192.168.1.53#53`, `2620:fe::fe` and `[2620:fe::fe]:9953`. Add a port to an IPv6 address using brackets or a # separator. The saved list accepts 64 KiB of ASCII text and removes duplicates. LAN and public resolver addresses work if reachable from the container. IPv6 transport requires a working route.

**Save** tests each proposed resolver from the container using `axon-api.razer.com`, `dl.razerzone.com`, `dl.razer.com` and `apps.razer.com`. A timeout or a local redirect on a probe leaves the previous settings in force. On a Macvlan network a DNS server published on the parent’s LAN address may be unreachable from the container even when clients can use it. Select **Use Docker DNS**, then **Save** to restore the default without a probe.

When the list is empty, the existing Docker DNS configuration applies. Otherwise the application queries A and AAAA records over DNS, retrying truncated UDP replies over TCP. It tries servers in order on failure within an eight-second lookup budget. A negative answer or an address pointing back inside the network stops the lookup. It never silently falls back to system DNS with a custom list. Save an empty list to restore the configured Docker default.

These settings affect outbound mirror lookups, including release checks, for new connections. They do not open port 53 or edit local DNS, Pi-hole, AdGuard, router settings or Docker Engine. Run `./razerctl dns --check` after saving and confirm all required names resolve publicly. Check that the client resolves the same names to the mirror as intended.

### Reading Secure activity

**Secure** records encrypted connection outcomes and byte counts by destination. A local public file request can display its path because the mirror handles that request directly.

### Checking the blocked request tree

Print just the additional names with `./razerctl dns --blocked`. On a host bound to all interfaces, supply the reachable IPv4 address as in `./razerctl dns 192.168.1.50 --blocked`. Only configure exact records for participating clients. Never redirect an entire provider domain.

Select **Blocked Requests · 403** in Network Activity and expand the host. A request for `/api/v1/resources?lang=en` appears as `/api/v1/resources`. The blocked CDN alias recognizes catalog guide paths. The main download host shows successful public file paths and the existing guide history. Earlier encrypted sessions keep their original counts. The exact alias `app-assets.razer.com.ow23c.com` is blocked while `app-assets.razer.com` remains a resource host. Queries, unknown identifiers and private account routes stay hidden. The tree only shows HTTP events the service actually received. A client can stop during TLS before sending a path.

## References

- [Docker Macvlan, including parent isolation](https://docs.docker.com/engine/network/drivers/macvlan/)
- [Docker static addresses and allocation ranges](https://docs.docker.com/reference/cli/docker/network/connect/)
- [Compose override support](https://docs.docker.com/reference/compose-file/merge/)
- [Pi-hole local DNS records](https://docs.pi-hole.net/ftldns/configfile/#hosts)
- [AdGuard Home DNS rule syntax](https://adguard-dns.io/kb/general/dns-filtering-syntax/)
