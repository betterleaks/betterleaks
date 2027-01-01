import hashlib
import io
import json
import tarfile

import pytest

import betterleaks_sdk as sdk

CONFIG = """[[rules]]
id = "custom"
regex = 'INLINE_[A-Z]{6}'
"""


def tar(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        for name, data in entries.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return buf.getvalue()


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


@pytest.fixture
def image(tmp_path):
    layer = tar({"settings.env": b"INLINE_ABCDEF\n"})
    config = json.dumps(
        {
            "os": "linux",
            "architecture": "amd64",
            "rootfs": {"type": "layers", "diff_ids": [digest(layer)]},
        }
    ).encode()
    archive = tmp_path / "image.tar"
    manifest = [{"Config": "config.json", "Layers": ["layer.tar"]}]
    archive.write_bytes(
        tar(
            {
                "config.json": config,
                "manifest.json": json.dumps(manifest).encode(),
                "layer.tar": layer,
            }
        )
    )
    layout = tmp_path / "layout"
    blobs = layout / "blobs" / "sha256"
    blobs.mkdir(parents=True)

    def store(data, media_type):
        (blobs / hashlib.sha256(data).hexdigest()).write_bytes(data)
        return {
            "size": len(data),
            "digest": digest(data),
            "mediaType": "application/vnd.oci.image." + media_type,
        }

    (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    content = json.dumps(
        {
            "schemaVersion": 2,
            "config": store(config, "config.v1+json"),
            "layers": [store(layer, "layer.v1.tar")],
        }
    ).encode()
    (layout / "index.json").write_text(
        json.dumps(
            {"schemaVersion": 2, "manifests": [store(content, "manifest.v1+json")]}
        )
    )
    return archive, layout


def test_container_provenance_and_limits(image):
    archive, layout = image
    with sdk.Scanner(config_toml=CONFIG, redact=True) as scanner:
        for target in [{"archive": archive}, {"oci_layout": layout}]:
            (finding,) = scanner.scan_container(**target, platforms=["linux/amd64"])
            assert finding.file == "/settings.env"
            assert finding.secret == "REDACTED"
            assert finding.attributes["container.platform"] == "linux/amd64"
            assert finding.attributes["container.diff_id"].startswith("sha256:")
            with pytest.raises(sdk.BetterleaksError, match="platform"):
                scanner.scan_container(**target, platforms=["linux/arm64"])
            with pytest.raises(sdk.BetterleaksError, match="max-file-size"):
                scanner.scan_container(**target, max_file_bytes=4)
        with pytest.raises(sdk.BetterleaksError, match="max-archive-size"):
            scanner.scan_container(archive=archive, max_archive_bytes=512)
        seen = []
        result = scanner.scan_container_report(archive=archive, on_finding=seen.append)
        assert len(seen) == result["summary"]["findings"] == 1
        assert result["findings"] == []


def test_explicit_target(image):
    archive, layout = image
    for options in [
        {},
        {"archive": archive, "oci_layout": layout},
        {"oci_layout": layout, "use_local_credentials": True},
        {"archive": archive, "daemon_host": "unix:///does/not/exist"},
        {"archive": archive, "max_archive_depth": -1},
    ]:
        with pytest.raises(sdk.BetterleaksError) as error:
            sdk.scan_container(**options)
        assert error.value.status == 1
    with pytest.raises(sdk.BetterleaksError) as error:
        sdk.scan_container(archive="does-not-exist.tar")
    assert error.value.status == 3


def test_daemon_export(image):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from socketserver import TCPServer
    from threading import Thread

    archive, _ = image
    requests = []

    class Engine(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "application/x-tar")
            self.end_headers()
            self.wfile.write(archive.read_bytes())

    class LocalHTTPServer(HTTPServer):
        def server_bind(self):
            TCPServer.server_bind(self)
            host, port = self.server_address[:2]
            self.server_name = host
            self.server_port = port

    with LocalHTTPServer(("127.0.0.1", 0), Engine) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with sdk.Scanner(config_toml=CONFIG) as scanner:
                for daemon in ["docker", "podman"]:
                    findings = scanner.scan_container(
                        **{daemon: "sample:v1"},
                        daemon_host="http://127.0.0.1:%d" % server.server_port,
                        timeout_ms=5000,
                    )
                    assert findings[0].attributes["container.platform"] == "linux/amd64"
        finally:
            server.shutdown()
            thread.join()
    assert requests == ["/images/sample:v1/get"] * 2
