FROM python:3.13-slim-trixie
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 RAZER_DATA_DIR=/data
RUN apt-get update && apt-get install -y --no-install-recommends openssl libarchive13t64 tzdata poppler-utils && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 razer && useradd -u 10001 -g 10001 -M -d /app -s /bin/bash razer \
    && install -d -m 0700 -o 10001 -g 10001 /data /ca /tls /feedback /control /refresh /recovery /graph /discovery \
    && install -d -m 0755 /app/runtime_logging /app/validation
# Bounded WOFF2 reconstruction for independently verified font updates.
RUN python -m pip install --no-cache-dir --only-binary=:all: fonttools==4.63.0 brotli==1.2.0
# Use explicit folders and stable /app module names for worker entry points.
COPY --chmod=644 application/*.py \
    application/web/dashboard/*.py application/web/vault/*.py application/web/hosting/*.py \
    application/acquisition/*.py application/acquisition/*.json application/maintenance/*.py \
    application/statistics/*.py application/security/*.py application/management/*.py \
    application/storage/*.py application/diagnostics/*.py /app/
COPY --chmod=644 validation/*.py /app/validation/
COPY --chmod=644 tools/*.py /app/tools/
COPY --chmod=644 application/runtime_logging/sitecustomize.py /app/runtime_logging/sitecustomize.py
COPY --chmod=755 application/mirror /usr/local/bin/razer
RUN chmod 0755 /app /app/runtime_logging /app/validation /app/tools
# Interactive Bash only: project help by default, native Bash help on request.
RUN printf '%s\n' '' 'PS1="\u@ducked:\w\$ "' 'help() {' '    if [ "$#" -eq 0 ] || { [ "$#" -eq 1 ] && [ "$1" = --all ]; }; then razer help' '    else builtin help "$@"; fi' '}' >> /etc/bash.bashrc
ENV PYTHONPATH=/app/runtime_logging MIRROR_ATOMIC_LOGGING=1
USER 10001:10001
RUN python -S -B -c "import sys; sys.path.insert(0, '/app/runtime_logging'); import sitecustomize; assert sitecustomize.__file__ == '/app/runtime_logging/sitecustomize.py'"
RUN python -B -c "import os,pathlib,validation,validation.runtime,validation.firmware,acquisition,validation.acquisition; p=pathlib.Path('/app/validation'); assert os.getuid()==10001 and os.getgid()==10001; assert os.access(p,os.R_OK|os.X_OK); assert pathlib.Path(validation.__file__)==p/'__init__.py'; assert pathlib.Path(validation.runtime.__file__)==p/'runtime.py'; assert pathlib.Path(validation.firmware.__file__)==p/'firmware.py'; assert acquisition is not validation.acquisition; print('PASS: non-root validation package imports')"
RUN MIRROR_ATOMIC_LOGGING=0 python -B -m unittest validation.management.Management.test_validation_package_layout validation.runtime.Logging -v
RUN python -B -c "import os,pathlib; assert all(os.access(p,os.R_OK) for p in pathlib.Path('/app').rglob('*.py')); import service, console, management, dns_lists, vault, dashboard_http, dashboard_worker, tools.verify_tls, tools.verify_client, tools.verify_compatibility, tools.verify_concurrent, tools.verify_feedback, tools.verify_discovery"
RUN bash --noprofile -ic 'set -e; set -o pipefail; case "$PS1" in *@ducked:*) true;; *) exit 1;; esac; help | grep -F "razer status"; help | grep -F "razer url"; help --all | grep -F "razer settings"; help cd | grep -F "cd:"; builtin help | grep -F "GNU bash"'
EXPOSE 8080 8443
CMD ["python","-B","service.py","serve"]
