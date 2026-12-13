#!/usr/bin/env python3
"""Publish only the completely verified, current-main desktop release.

Run by the final GitHub Actions job. No PAT or stored credentials are needed:
the job provides its short-lived, repository-scoped GITHUB_TOKEN as GH_TOKEN.
"""
import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener


REPOSITORY = "iluvcashnhash/fastikdrop"
ROOT = Path(__file__).resolve().parents[1]
VERSION_PATTERN = r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?"


def archive_names(version):
    if not re.fullmatch(VERSION_PATTERN, version):
        raise ValueError("invalid release version")
    return [f"FastikDrop-{version}-{system}-{arch}.zip"
            for system in ("Windows", "macOS") for arch in ("x64", "arm64")]


def source_version():
    match = re.search(r'^const Version = "(' + VERSION_PATTERN + r')"$',
                      (ROOT / "server.go").read_text(encoding="utf-8"), re.MULTILINE)
    if match is None:
        raise ValueError("server.go must declare one semantic Version constant")
    return match.group(1)


def release_context(env):
    if env.get("GITHUB_EVENT_NAME") not in {"push", "workflow_dispatch"}:
        raise ValueError("only a main push or explicit workflow dispatch can publish")
    if env.get("GITHUB_REF") != "refs/heads/main":
        raise ValueError("only main can publish")
    if env.get("GITHUB_REPOSITORY") != REPOSITORY:
        raise ValueError("unexpected release repository")
    sha = env.get("GITHUB_SHA", "")
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", sha):
        raise ValueError("missing or invalid checked-out commit")
    return sha


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward an installation token to a redirect target.
        return None


class GitHub:
    def __init__(self, token):
        if not token:
            raise ValueError("GH_TOKEN is required")
        self.token = token
        self.opener = build_opener(NoRedirect())

    def request(self, method, path, data=None, *, binary=None, content_type=None):
        if path.startswith("/"):
            url = f"https://api.github.com/repos/{REPOSITORY}{path}"
        else:
            parsed = urlparse(path)
            if parsed.scheme != "https" or parsed.netloc != "uploads.github.com" or not parsed.path.startswith(
                    f"/repos/{REPOSITORY}/releases/"):
                raise ValueError("unexpected upload endpoint")
            url = path
        headers = {"Authorization": "Bearer " + self.token,
                   "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2026-03-10",
                   "User-Agent": "FastikDrop-release"}
        body = binary
        if data is not None:
            body = json.dumps(data).encode("utf-8")
            content_type = "application/json"
        if content_type:
            headers["Content-Type"] = content_type
        request = Request(url, data=body, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=120) as response:
                raw = response.read()
                return json.loads(raw) if raw else None
        except HTTPError as error:
            if error.code == 404 and method == "GET" and (
                    path.startswith("/git/ref/tags/") or path.startswith("/releases/tags/")):
                return None
            raise RuntimeError(f"GitHub {method} returned HTTP {error.code}; release left unchanged or in draft") from None


def check_main(api, sha):
    head = api.request("GET", "/commits/main")
    if not head or head.get("sha") != sha:
        raise ValueError("main moved since this workflow started; publish its new fully verified commit instead")


def check_tag(api, tag, sha):
    ref = api.request("GET", "/git/ref/tags/" + quote(tag, safe=""))
    if ref is None:
        return False
    obj = ref["object"]
    for _ in range(5):
        if obj.get("type") == "commit":
            if obj.get("sha") != sha:
                raise ValueError("existing release tag points at another commit; bump Version instead of replacing it")
            return True
        if obj.get("type") != "tag":
            break
        obj = api.request("GET", "/git/tags/" + obj["sha"])["object"]
    raise ValueError("release tag does not resolve to the expected commit")


def release_notes(version, sha):
    return f"""# FastikDrop {version}

Своя утилита для передачи фото, видео и файлов с iPhone на ноутбук по локальной сети.

| Устройство | Архив |
| --- | --- |
| Windows, Intel или AMD | FastikDrop-{version}-Windows-x64.zip |
| Windows, Snapdragon / ARM | FastikDrop-{version}-Windows-arm64.zip |
| Mac, Intel | FastikDrop-{version}-macOS-x64.zip |
| Mac, Apple Silicon | FastikDrop-{version}-macOS-arm64.zip |

Распакуйте архив и запустите FastikDrop.exe или FastikDrop.app. На iPhone откройте ссылку из QR-кода в Safari. Подробности первого подключения и локального сертификата находятся в [README](https://github.com/{REPOSITORY}/blob/{sha}/README.md) и комплектном START-HERE.html.

Передача идёт по HTTPS напрямую на ноутбук. Есть проверка SHA-256, очередь и возобновление передачи. Облачное хранилище и учётная запись не нужны. Во время отправки Safari должен оставаться открытым.

macOS 13 или новее. Сборки macOS имеют локальную ad-hoc подпись, без Developer ID и нотариализации Apple. Сборки Windows не имеют коммерческой подписи издателя. Порядок первого запуска описан в README; отключать защиту системы не требуется.

SHA256SUMS.txt содержит контрольные суммы всех четырёх архивов. Исходный код доступен в автоматических архивах GitHub ниже. Сборки созданы для коммита `{sha}` после успешных автоматических тестов; реальный iPhone и скорость конкретной Wi-Fi сети этими тестами не проверяются.
"""


def find_release(api, tag):
    # The by-tag endpoint promises published releases only. Authenticated list
    # requests also include drafts, which makes interrupted uploads resumable.
    result = api.request("GET", "/releases/tags/" + tag)
    if result is not None:
        return result
    page = 1
    matches = []
    while True:
        batch = api.request("GET", f"/releases?per_page=100&page={page}")
        matches.extend(item for item in batch if item.get("tag_name") == tag)
        if len(batch) < 100:
            break
        page += 1
    if len(matches) > 1:
        raise ValueError("multiple releases use this tag; inspect them before publishing")
    return matches[0] if matches else None


def publication_needed(api, version):
    archive_names(version)  # Validate before using a version in a URL.
    result = find_release(api, "v" + version)
    if result is None:
        return True
    if result.get("tag_name") != "v" + version or "draft" not in result:
        raise ValueError("unexpected release metadata")
    return result["draft"]


def publish(api, dist, version, sha):
    dist = Path(dist)
    names = archive_names(version)
    files = {}
    for name in names:
        path = dist / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise ValueError("missing or invalid release archive: " + name)
        files[name] = path.read_bytes()
    sums = "".join(hashlib.sha256(files[name]).hexdigest() + "  " + name + "\n" for name in names)
    (dist / "SHA256SUMS.txt").write_text(sums, encoding="utf-8", newline="\n")
    files["SHA256SUMS.txt"] = sums.encode("utf-8")
    tag = "v" + version
    check_main(api, sha)
    check_tag(api, tag, sha)
    result = find_release(api, tag)
    if result is None:
        result = api.request("POST", "/releases", {
            "tag_name": tag, "target_commitish": sha, "name": "FastikDrop " + tag,
            "body": release_notes(version, sha), "draft": True,
            "prerelease": "-" in version, "generate_release_notes": False})
    elif result.get("draft") and result.get("target_commitish") != sha:
        raise ValueError("existing draft targets another commit; do not overwrite it")

    assets_path = f"/releases/{result['id']}/assets?per_page=100"
    assets = api.request("GET", assets_path)
    by_name = {item["name"]: item for item in assets}
    if len(by_name) != len(assets) or set(by_name) - set(files):
        raise ValueError("unexpected or duplicate release assets; inspect draft manually")

    def verify_asset(name, asset):
        expected = "sha256:" + hashlib.sha256(files[name]).hexdigest()
        if asset.get("state") != "uploaded" or asset.get("size") != len(files[name]) or asset.get("digest") != expected:
            raise ValueError("release asset does not match this build: " + name)

    for name, body in files.items():
        if name in by_name:
            verify_asset(name, by_name[name])
            continue
        if not result.get("draft"):
            raise ValueError("published release is missing an asset; published releases are immutable")
        upload = result["upload_url"].split("{", 1)[0] + "?" + urlencode({"name": name})
        asset = api.request("POST", upload, binary=body,
                            content_type="application/zip" if name.endswith(".zip") else "text/plain")
        verify_asset(name, asset)

    # Re-read server state. An upload response alone must not publish a partial release.
    final_assets = api.request("GET", assets_path)
    if len(final_assets) != len(files) or {item["name"] for item in final_assets} != set(files):
        raise ValueError("release asset set is incomplete")
    for asset in final_assets:
        verify_asset(asset["name"], asset)
    if result.get("draft"):
        check_main(api, sha)
        check_tag(api, tag, sha)
        result = api.request("PATCH", f"/releases/{result['id']}", {"draft": False})
    if not check_tag(api, tag, sha):
        raise ValueError("published release tag is missing")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, default=ROOT / "dist")
    parser.add_argument("--check-needed", action="store_true", help="read-only workflow preflight")
    args = parser.parse_args()
    sha = release_context(os.environ)
    api = GitHub(os.environ.get("GH_TOKEN"))
    version = source_version()
    if args.check_needed:
        check_main(api, sha)
        needed = publication_needed(api, version)
        output_path = os.environ.get("GITHUB_OUTPUT")
        if output_path:
            with open(output_path, "a", encoding="utf-8") as output:
                output.write("needed=" + str(needed).lower() + "\n")
        print("New release or draft needs publication" if needed else
              f"v{version} is already published; leaving it unchanged. Bump Version for a new release.")
        return
    result = publish(api, args.dist, version, sha)
    print("Verified release: " + result["html_url"])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        print("Release stopped: " + str(error), file=sys.stderr)
        sys.exit(1)
