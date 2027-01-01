# Third-party notices

Razer Synapse 4 Offline is an independent project. Razer names identify compatible software and devices. Razer does not sponsor or endorse this project.

The source ZIP includes reference URLs, catalog information and content hashes. It excludes downloaded vendor installers, private archives, resource directories, certificates, credentials and a prebuilt Docker image.

## Build and runtime dependencies

| Component | Information |
|---|---|
| Python 3.13 and `python:3.13-slim-trixie` | [Python license and notices](https://docs.python.org/3.13/license.html) · [Official image source](https://github.com/docker-library/python) |
| Debian packages and dependencies | [Debian copyright information](https://www.debian.org/legal/licenses/) |
| OpenSSL | [License](https://github.com/openssl/openssl/blob/master/LICENSE.txt) |
| libarchive (`libarchive13t64`) | [COPYING](https://github.com/libarchive/libarchive/blob/master/COPYING) · ZIP processing |
| fontTools 4.63.0 and Brotli 1.2.0 | MIT licenses · WOFF2 decoding. Retain the notices included with the installed Python packages. |

The Dockerfile installs these components during the build. Base image and Debian package versions can change. Docker Engine, Compose and optional Portainer are installed separately.

## Distribution

No project-wide source license is included in this release. This package grants no permission to redistribute vendor files. Review the applicable terms and retain the relevant notices before distributing files or a built image. Keep your configuration, keys, feedback, logs and backups private.

