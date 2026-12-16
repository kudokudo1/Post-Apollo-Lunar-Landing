# Permanent Security Lab portal regression fixtures

These repository-owned opt-in tests are derived from the qualified P5c.15c4, P5c.15c5 and P5c.15d harnesses. They require Fedora, Flatpak GNOME SDK/runtime 51, bwrap, the restricted Security build, an available graphical session for GUI cases, and an unused Security app identity. They never target a production identity.

Run from a clean source checkout (or immediately after installing this untracked suite):

```sh
/usr/bin/bash tests/pa-security-regression/run.sh native
/usr/bin/bash tests/pa-security-regression/run.sh rename
/usr/bin/bash tests/pa-security-regression/run.sh recovery
```

The default binary is the P5c.15c4 qualified artifact and is accepted only when all 44 tracked source hashes match. For a new independently built restricted candidate use `run.sh native --candidate /absolute/build-dir LIB_SHA256 BROWSER_SHA256` (likewise rename/recovery). Record the source revision and build provenance separately; supplied binary digests alone do not prove the binary came from that revision. The suite checks exact binary digests before staging and after finalization. No prior qualification log is required.

Native: synthetic import, missing/empty attributes, replacement, PREPARED rollback, COMMIT, malformed journal, legacy compatibility, independent persistence. Rename: seeded GUI edit and independent verification. Recovery: three browser openings with independent readback that does not recover itself. GUI actions are still manual.

This is an opt-in real portal suite, not a Meson/CI registration. The separate `run.sh contention` test checks a same-process second manager and an independently launched process against a held credential mutation reservation, then verifies successful rename after release and fresh-process persistence. It does not replace all historical concurrency tests. No actual power-loss claim. The portal may retain a temporary app key. Never run against real credentials or an existing Security app install.

P5c.16d: recovery additionally requires the blocked presentation to hide the normal empty-list view, show its persistent status label and keep the workspace insensitive. Successful recovery must restore the visible, sensitive list. Use the explicit candidate arguments for the new source checkpoint. The historical default P5c.15c4 binary is not sufficient for these new assertions.
