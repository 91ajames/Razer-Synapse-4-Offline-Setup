# Optional encrypted feedback storage

Open `https://razer.home.arpa/` or `http://<Docker_IP>/` on a trusted LAN and sign in. Choose **Razer Feedback Vault**. This popup uses the dashboard session. **Sign Out** clears the report list and ends the session.

**Use plain HTTP only on a trusted private LAN.** Anyone who can observe or alter the connection can capture the dashboard password, session or data. An encrypted ZIP protects its contents only. Keep these ports off the public internet. Use the HTTPS hostname on shared networks and verify the CA independently before installing it.

Anyone signed in can view statistics, restore a backup, download an encrypted report and delete a confirmed report. Use the archive password to open the ZIP locally. Feedback reception defaults to disabled.

One mandatory WinZip AES-256 ZIP per accepted report contains the exact original submission (JSON or multipart), original diagnostic ZIP if actually provided, metadata and SHA-256 manifest. No plaintext payload staging files are written. The archive is read back and verified against all original bytes before acknowledgment. The library used is Debian libarchive, not custom encryption. File names within a ZIP are visible without the password. Use a current AES ZIP-compatible extractor, e.g. 7-Zip. Windows built-in ZIP support may not support AES ZIP.

Archive passwords use a qualifying report-specific identifier: an explicit serial consistent with structured device records (or a valid explicit serial when no records exist), otherwise a unique mouse serial, then a unique keyboard serial, then a valid submitted email. A valid email in the first line of the supported extra-data format may also be used. Serial case is preserved; email passwords are lowercase. Structurally valid reports without a qualifying identifier receive HTTP 422 (Unprocessable Content) and are rejected without being stored. Malformed submissions still receive HTTP 400. An attachment-free report is eligible if it contains a qualifying explicit serial or email; signing in does not supply one automatically. No universal fallback password or password-free archive is created, and serials and email addresses are excluded from ordinary logs and archive names. Original submission bytes remain unchanged. Changing the dashboard password leaves existing archive passwords unchanged.

Email and serial passwords are low-entropy identifiers that may be guessed or known to others. AES-256 alone does not guarantee strong protection. The Data Farm password is independently salted and scrypt-hashed. An administrator controlling the Docker host can inspect incoming plaintext and modify the handler, so this is not end-to-end encryption or protection against a malicious administrator. Keep backups and feedback volumes private. No secure erasure of prior copies is promised.

Archive names are generated using received UTC and the unique report ID; the current protocol does not provide a reliable original diagnostic archive filename. No arbitrary client filenames are accepted. Incoming reports without attachments are not given invented diagnostics. No forwarding to the vendor. Data Farm has a 30-minute idle timeout, 5 failed logins/minute, strict Host/Origin checks and no public listing or plaintext preview. The archive hash is checked on each download. The feedback quota and disk reserve cover all stored reports. Keep existing reports private. Vault configuration and intake changes do not rotate the CA or modify acquisition or maintenance. An explicit `razer ca reset` requires the configured portal password regardless of intake status; it replaces TLS certificates, not archived reports or passwords. See [Client setup](Client_Setup.md).

The container records a successful Data Farm sign-in, an authenticated Vault listing and a completed encrypted ZIP response write as separate events. These messages omit client IPs, cookies, passwords, report identifiers, archive names and contents. A completed write cannot confirm receipt or extraction. These events stay outside the Razer traffic totals.

## Local feedback policy

Feedback requests received by the mirror HTTP handler are never forwarded. Resource TLS tunneling and mixed-host upstream forwarding are prohibited. With local intake disabled (the default), or with a rejected credential-bearing request, the production endpoint responds with HTTP 403 and `Feedback is offline. Online submission is not available.` No report is saved in these rejected cases; original application wording may differ. The fixed public submission route is labeled feedback blocked locally in the console, with the existing privacy reason preserved. The HTTP byte count measures the returned response body, not an uploaded archive. Successful local intake is labeled `feedback saved locally`, HTTP 422 is labeled `feedback no archive password`, and malformed intake is labeled `feedback invalid request`. For a success or missing-password rejection, the console also states whether a structurally validated diagnostic ZIP was included. No attachment claim is made for malformed intake. These fixed labels appear even with optional diagnostic file logging disabled. A signed-in session does not authorize local intake or change this policy. Authorized vault reception still saves eligible reports locally only. The original interface is not modified. This policy does not control direct client network traffic or content inside opaque account tunnels or optional Axon tunnels; keep redirects and network controls in place.

## Setup and management

### 1. Set the Data Farm password

On a fresh deployment, run `./razerctl up` in an interactive terminal. It prompts for a password before resource downloads begin. Upgrades retain the previous sign-in. If a container started directly with no password, it waits until you set one.

To create or change the password, open the running container's `/bin/bash` console as the default `razer` user. Run `razer dashboard password`. From the Docker host, the equivalent command is `./razerctl dashboard-password`.

Enter and confirm a unique password of 8–128 printable ASCII characters with no leading or trailing whitespace. Input stays hidden. The feedback volume holds a salted password verifier. A change ends existing web sessions and preserves the intake setting, reports and ZIP passwords. Never pass a password as a command argument.

### 2. Open the Vault in Data Farm

For HTTPS, obtain the public CA and verify client trust using [Client setup](Client_Setup.md). If you see a certificate signature or trust error, verify that the browser trusts the exact current CA fingerprint, not a previous CA with the same name. After CA replacement, completely close and reopen the browser. Do not bypass certificate verification.

For HTTPS, point `razer.home.arpa` to the server using local DNS or HOSTS. Open [Data Farm](https://razer.home.arpa/), sign in and select **Razer Feedback Vault**.

### 3. Enable local feedback reception if needed

Vault access works while reception is disabled. Enable only after obtaining informed consent from users whose feedback will be received. In the running container console:

```sh
razer vault enable
razer status
```

To disable new submissions while preserving existing archives:

```sh
razer vault disable
```

No restart or Linux host shell is required. In-flight submissions may finish. The intake setting persists independently of the password verifier. An explicit configuration setting applies until a console preference is saved. New deployments default to disabled. A malformed preference fails closed. Never mount the Docker socket into the container.

## Encrypted downloads

The Vault provides metadata and encrypted downloads. Extract the archive locally using the original ZIP password. There is no universal archive password or recovery service.

The authenticated table lists encrypted reports with persistent sequential numbers and receipt times in the configured time zone. Downloads use `Feedback_<number>_<UTC-timestamp>_<id>.zip`; archive bytes and SHA-256 remain unchanged. Report numbering metadata is included in feedback backups. Existing fallback-encrypted archives require their original archive password. No identity is included in filenames. Keep reports and archive passwords private.

## Vault popup

**Delete** asks you to confirm the specific report by name. This permanently removes its encrypted ZIP and index together after verification. The report number stays reserved. Other reports and existing backup copies keep their original contents and passwords. A dashboard statistics backup excludes Vault files. Save any report you need before deletion.

The **Razer Feedback Vault** button opens a dialog over the dashboard. A green **Vault Enabled** or red **Vault Disabled** indicator reports the intake setting. Choose **Refresh** to update it and the report list. Disabling intake leaves sign-in and archive downloads available. The table scrolls horizontally on narrow screens. **Forgot your password?** on the dashboard explains how to reset the local password.
