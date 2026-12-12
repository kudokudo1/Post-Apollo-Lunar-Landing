libephysync_sources = [
  'debug/ephy-sync-debug.c',
  'ephy-history-manager.c',
  'ephy-history-record.c',
  'ephy-open-tabs-manager.c',
  'ephy-open-tabs-record.c',
  'ephy-password-export.c',
  'ephy-password-import.c',
  'ephy-password-manager.c',
  'pa-bitwarden-crypto.c',
  'pa-bitwarden-records.c',
  'pa-bitwarden-preview.c',
  'pa-bitwarden-preview-adapter.c',
  'pa-bitwarden-envelope.c',
  'pa-bitwarden-snapshot.c',
  'pa-bitwarden-current-snapshot.c',
  'pa-bitwarden-write.c',
  'ephy-password-record.c',
  'ephy-sync-crypto.c',
  'ephy-sync-service.c',
  'ephy-synchronizable-manager.c',
  'ephy-synchronizable.c',
  'ephy-tabs-catalog.c'
]

libephysync_deps = [
  ephymisc_dep,
  glib_dep,
  gmp_dep,
  hogweed_dep,
  json_glib_dep,
  libsecret_dep,
  libsoup_dep,
  nettle_dep,
  dependency('libgcrypt'),
]

libephysync_includes = include_directories(
  '.',
  '..',
  '../history',
  '../..',
  'debug'
)

libephysync = shared_library('ephysync',
  libephysync_sources,
  dependencies: libephysync_deps,
  include_directories: libephysync_includes,
  install: true,
  install_dir: pkglibdir,
  install_rpath: pkglibdir
)

ephysync_dep = declare_dependency(
  link_with: libephysync,
  dependencies: libephysync_deps,
  include_directories: libephysync_includes
)
