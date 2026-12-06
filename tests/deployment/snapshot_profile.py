"""Write a deployment profile for the newest Elastic Stack snapshot, pinned to today's image digests."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
VERSIONS_URL = "https://artifacts-api.elastic.co/v1/versions"
KIBANA_BUILD_URL = VERSIONS_URL + "/{version}/builds/latest/projects/kibana"
FLEET_PACKAGES_URL = "https://raw.githubusercontent.com/elastic/kibana/{commit}/fleet_packages.json"
PACKAGE_URL = "https://epr.elastic.co/epr/{name}/{filename}"
IMAGES = {
    "ES_IMAGE": "docker.elastic.co/elasticsearch/elasticsearch",
    "KIBANA_IMAGE": "docker.elastic.co/kibana/kibana",
    "AGENT_IMAGE": "docker.elastic.co/elastic-agent/elastic-agent",
}


def release(version):
    return tuple(int(part) for part in version.removesuffix("-SNAPSHOT").split("."))


def newest_snapshot(versions):
    snapshots = [version for version in versions if version.endswith("-SNAPSHOT")]
    if not snapshots:
        raise RuntimeError("No snapshot versions published")
    return max(snapshots, key=release)


def newest_profile():
    profiles = [json.loads(path.read_text()) for path in (HERE / "profiles").glob("*.json")]
    return max(profiles, key=lambda profile: release(profile["version"]))


def fetch(url):
    return subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location", "--max-time", "120", url],
                          check=True, capture_output=True).stdout


def digest(image, tag):
    return json.loads(subprocess.run(
        ["docker", "buildx", "imagetools", "inspect", f"{image}:{tag}", "--format", "{{json .Manifest.Digest}}"],
        check=True, capture_output=True, text=True).stdout)


def bundled_packages(text):
    """Parse Kibana's fleet_packages.json, which is JSON with /* */ and // line comments."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    entries = json.loads("\n".join(line for line in text.splitlines() if not line.lstrip().startswith("//")))
    return {entry["name"]: entry["version"] for entry in entries}


def snapshot_profile(version, base, resolve=digest, bundled=None, download=fetch):
    """Kibana installs its bundled packages during Fleet setup and refuses an older version afterwards,
    so a package the snapshot bundles is locked to the bundled version instead of the base profile's."""
    profile = json.loads(json.dumps(base))
    profile["version"] = version
    profile["images"].update({name: f"{image}@{resolve(image, version)}" for name, image in IMAGES.items()})
    for name, pinned in base["packages"].items():
        wanted = (bundled or {}).get(name, pinned)
        if wanted == pinned:
            continue
        profile["packages"][name] = wanted
        for suffix in ["zip", "zip.sig"]:
            del profile["package_sha256"][f"{name}-{pinned}.{suffix}"]
            filename = f"{name}-{wanted}.{suffix}"
            body = download(PACKAGE_URL.format(name=name, filename=filename))
            profile["package_sha256"][filename] = hashlib.sha256(body).hexdigest()
    return profile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--version", help="Snapshot version; defaults to the newest published one")
    args = parser.parse_args()
    if args.version is None:
        args.version = newest_snapshot(json.loads(fetch(VERSIONS_URL))["versions"])
    commit = json.loads(fetch(KIBANA_BUILD_URL.format(version=args.version)))["project"]["commit_hash"]
    bundled = bundled_packages(fetch(FLEET_PACKAGES_URL.format(commit=commit)).decode())
    profile = snapshot_profile(args.version, newest_profile(), bundled=bundled)
    args.output.write_text(json.dumps(profile, indent=2) + "\n")
    print(json.dumps({"kibana_commit": commit, "images": profile["images"], "packages": profile["packages"]}, indent=2))


if __name__ == "__main__":
    sys.exit(main())
