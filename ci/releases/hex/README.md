# Signed AshVault releases

After cutover, merge the [paired version bump](../../../ash_vault_rustler/README.md#releasing-both-packages)
to Forgejo `main`. The Homelab tagger checks first-parent history every five
minutes and tags the merge commit, even if a later commit has landed.
It ignores unchanged versions and rejects downgrades or mismatched versions.
The lightweight native tag and the signed version tag must point at the same
commit. Only the signed tag starts a Margo release.

Margo prepares both packages in separate pods with pinned tools. The Rustler
build runs against the parent checkout. It waits for the GitHub tag workflow
for that commit, checks the native tag and release digests, and compares all
six public downloads with the tested archives. The package depends on the
exact parent version on Hex. Both builds must succeed before the parent
publisher runs. The publisher verifies both packages before
uploading either. The parent's public checksum and version must match before it uploads Rustler.

## Cutover

Keep the Margo hook disabled while GitHub owns Hex publication. Confirm that
the Fleet bindings, signed tag receiver, per-package storage and credentials
are ready. Pin the tagger's public signing key in Margo and Fleet. Verify two builds of each package without publishing credentials.
Run `python3 -B ci/releases/hex/test_native.py` and compare package and docs
checksums between builds. Do not replay an existing tag.

Drain GitHub releases, set the GitHub repository variable `HEX_PUBLISHER` to
`margo`, remove the GitHub Hex credential and then enable the Margo hook.
Confirm webhook delivery is enabled before starting the tagger.
GitHub continues building and testing the native archives. Confirm one
ReleaseRun and both publication receipts on the next signed version.
If a step fails, inspect staged and public checksums before retrying. Never
move a published tag. Disable delivery and drain Margo before changing writers.
