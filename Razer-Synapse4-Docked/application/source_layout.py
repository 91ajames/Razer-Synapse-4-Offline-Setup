"""Managed source layout for candidate builds and retained rollback manifests."""

ROOT_FILES={'Dockerfile','compose.yaml','.dockerignore','.env.example','razerctl','razerctl.py','README.md'}

# Required application components for verified source manifests.
CANONICAL_REQUIRED = frozenset((
    'application/acquisition.py',
    'application/bypass.py',
    'application/activation.py',
    'application/certificates.py',
    'application/compatibility.py',
    'application/compatibility_rules.json',
    'application/console.py',
    'application/diagnostics.py',
    'application/discovery.py',
    'application/download.py',
    'application/dynamic_compatibility.py',
    'application/external_tls.py',
    'application/feedback.py',
    'application/graph_discovery.py',
    'application/historical_sources.py',
    'application/host.py',
    'application/host_policy.py',
    'application/hosting.py',
    'application/https_server.py',
    'application/integrity.py',
    'application/lifecycle.py',
    'application/log_display.py',
    'application/management.py',
    'application/management_display.py',
    'application/mirror',
    'application/operation.py',
    'application/optional_domains.py',
    'application/orchestrator.py',
    'application/recovery.py',
    'application/refresh.py',
    'application/resource_history.py',
    'application/runtime_logging/sitecustomize.py',
    'application/scheduler.py',
    'application/server.py',
    'application/service.py',
    'application/storage.py',
    'application/summarize.py',
    'application/vault.py',
    'application/vault_portal.py',
    'application/vault_zip.py',
    'application/volume_archive.py',
))

VALIDATION_REQUIRED = frozenset("validation/"+n+".py" for n in ("__init__", "acquisition", "discovery", "compatibility", "hosting", "certificates", "diagnostics", "recovery", "runtime", "management", "storage", "feedback", "vault"))

# Additional required components for candidate builds.
DEVICE_CATALOG_FILES = frozenset(('application/device_catalog.py', 'application/device_catalog.json'))
TOOLS_REQUIRED = frozenset('tools/'+n+'.py' for n in (
    '__init__', 'verify_tls', 'verify_client', 'verify_compatibility',
    'verify_concurrent', 'verify_feedback', 'verify_discovery', 'evidence',
))
# Folders organize the editable project. Each module has a unique runtime name.
# Keep the older flat layout readable for retained rollback snapshots.
GROUPS = {
    'web/dashboard': ('farm_access', 'farm_activity', 'farm_backup_panel', 'farm_layout',
                      'farm_page', 'farm_themes', 'farm_transfers', 'dashboard_http'),
    'web/vault': ('vault_reports',),
    'web/hosting': ('hosting', 'server', 'https_server', 'host_policy', 'dns_lists', 'bypass'),
    'acquisition': ('acquisition', 'download', 'discovery', 'graph_discovery', 'historical_sources',
                    'optional_domains', 'device_catalog', 'compatibility', 'compatibility_audit',
                    'dynamic_compatibility', 'orchestrator'),
    'maintenance': ('scheduler', 'activation', 'recovery', 'refresh', 'retry_state', 'unresolved', 'usage'),
    'statistics': ('data_farm', 'farm_maintenance', 'farm_backup', 'dashboard_worker'),
    'security': ('certificates', 'external_tls', 'home_tls'),
    'management': ('deployment', 'macvlan', 'console', 'host', 'lifecycle', 'management', 'management_display'),
    'storage': ('storage', 'volume_archive', 'resource_history', 'integrity', 'feedback', 'vault', 'vault_zip'),
    'diagnostics': ('diagnostics', 'log_display', 'summarize'),
}
GROUPED_FILES = frozenset(
    'application/'+folder+'/'+name+'.py' for folder,names in GROUPS.items() for name in names
) | {'application/acquisition/compatibility_rules.json','application/acquisition/device_catalog.json'}
CURRENT_APPLICATION = GROUPED_FILES | {
    'application/service.py', 'application/operation.py', 'application/source_layout.py',
    'application/mirror','application/runtime_logging/sitecustomize.py',
}
BRIDGE_APPLICATION = CURRENT_APPLICATION - {'application/management/macvlan.py'}
PREVIOUS_APPLICATION = BRIDGE_APPLICATION - {'application/management/deployment.py'}
DEVICE_TOOLS = frozenset(('tools/device_inventory.py', 'tools/device_snapshot.py', 'tools/device_panel.py'))
# Keep the shared minimum readable for existing installations and rollback snapshots.
CURRENT_REQUIRED = (DEVICE_TOOLS | {'tools/recovery_review.py','tools/device_resources.py','tools/device_archive.py','tools/device_inspect.py','tools/device_preserve.py','tools/device_checks.py','tools/device_catalogue.py','tools/device_delivery.py','tools/device_icons.py','tools/device_details.py'} | frozenset(ROOT_FILES) | CURRENT_APPLICATION | VALIDATION_REQUIRED | TOOLS_REQUIRED |
                    {'validation/firmware.py', 'tools/device_references.py', 'tools/device_firmware.py', 'tools/device_guides.py', 'tools/public_downloads.py', 'tools/device_links.py', 'tools/portal_settings.py', 'tools/resolvers.py', 'tools/storage_panel.py', 'tools/firmware_proxy.py', 'tools/farm_languages.py'} |
                    {'docs/macvlan.yaml', 'docs/upstream-dns.yaml', 'docs/docker-ip.yaml'})
# A move is allowed only from a verified predecessor path to its reviewed replacement.
RELOCATIONS = {'application/'+p.rsplit('/',1)[1]:p for p in GROUPED_FILES
               if not p.endswith(('/home_tls.py','/dashboard_worker.py','/vault_reports.py','/dashboard_http.py'))}
RELOCATIONS['application/vault_portal.py']='application/web/dashboard/dashboard_http.py'


def relocation_set(oldrows, newrows):
    if not CURRENT_REQUIRED.issubset(newrows) or GROUPED_FILES.intersection(oldrows):
        return frozenset()
    return frozenset(old for old,new in RELOCATIONS.items()
                     if old in oldrows and old not in newrows and new in newrows)
