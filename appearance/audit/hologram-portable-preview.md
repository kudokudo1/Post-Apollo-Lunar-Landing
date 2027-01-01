# Hologram portable palette preview
The existing portable Hologram v1 contract is exactly twelve named semantic
color roles: red, orange, yellow, green, omnitrix, cyan, blue, magenta,
purple, white, black, dark. The wider desktop Loadout may have Rose, geometry,
materials, fonts, modules and other properties. None of those is claimed by
this adapter or silently interpreted as browser-native styling.

Theme Studio > Library > Paste Hologram v1 palette JSON > Preview Hologram
Palette is an explicit local preview through the existing browser owner.
Paste the compact JSON artifact produced by a reviewed Loadout projection.
The strict v1 parser refuses additional fields and browser-local v2–8 records.
The browser's own committed palette is the base, not a new arbitrary profile.
Existing effective role-to-slot mappings are retained. If two different roles
share a local slot but request differing colors, preview is refused rather
than choosing a winner. Components already linked to an affected slot follow
that slot; independent extra slots, names, geometry and mappings stay intact.
The built-in palette remains protected; changed colors become the usual local
custom draft. The source Loadout revision is not used as the browser revision.

Preview is unavailable during another pending local draft or recovery.
Preview does not read external paths, persist a profile or apply globally.
Cancel or closing the editor restores the committed browser styling. The
existing explicit Apply/Save As remain browser-owned separate actions.
No wallpaper, GTK-global settings, browser security/credentials, web content
injection, independent assets, profile synchronization or cross-app runtime
authority is provided. Exact source provenance belongs to the desktop
consumer preview receipt; the portable JSON is only the appearance payload.
