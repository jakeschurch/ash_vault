"""Wait for the tested native archives for the exact signed revision."""
import json
import re
import sys
import time
from urllib.request import urlopen

API = "https://api.github.com/repos/jakeschurch/ash_vault"


def github(path):
    with urlopen(API + path, timeout=30) as response:
        return json.load(response)


def manifest(version, revision):
    tag = "ash_vault_rustler-v" + version
    for _ in range(25):
        runs = github("/actions/workflows/release.yml/runs?event=push&head_sha=" + revision)
        matches = [run for run in runs["workflow_runs"]
                   if run["head_sha"] == revision and run["head_branch"] == "v" + version]
        if matches and matches[0]["status"] == "completed":
            if matches[0]["conclusion"] != "success":
                raise SystemExit("Native release checks failed")
            break
        time.sleep(60)
    else:
        raise SystemExit("Timed out waiting for the native release")

    ref = github("/git/ref/tags/" + tag)["object"]
    if ref["type"] != "commit" or ref["sha"] != revision:
        raise SystemExit("Native tag does not match signed commit")
    release = github("/releases/tags/" + tag)
    expected = {f"libashvault_nif-v{version}-nif-2.16-{arch}-{os}.so.tar.gz"
                for arch in ("x86_64", "aarch64")
                for os in ("apple-darwin", "unknown-linux-gnu", "unknown-linux-musl")}
    assets = release["assets"]
    if release["draft"] or len(assets) != 6 or {a["name"] for a in assets} != expected:
        raise SystemExit("Unexpected native asset set")
    lines = []
    for asset in sorted(assets, key=lambda item: item["name"]):
        digest = asset["digest"].removeprefix("sha256:")
        if not re.fullmatch("[0-9a-f]{64}", digest):
            raise SystemExit("Invalid native digest")
        lines.append(f"{digest}  {asset['name']}")
    if release["body"].splitlines() != lines:
        raise SystemExit("Native digests differ from the tested checksums")
    return "\n".join(lines)


if __name__ == "__main__":
    print(manifest(*sys.argv[1:]))
