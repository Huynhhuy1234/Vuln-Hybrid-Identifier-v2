"""Docker adapter tests use only in-memory SDK fakes and MockTransport."""

from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from docker.errors import DockerException

from module_sandbox.sandbox.docker_runtime import DockerRuntime, DockerRuntimeError
from module_sandbox.sandbox.lab_registry import get_lab


class FakeContainer:
    """Owned container reference with loopback mapping."""

    def __init__(
        self,
        container_id: str = "container-primary",
        *,
        fail_start: bool = False,
    ) -> None:
        """Initialize synthetic loopback port mapping and lifecycle state."""
        self.id = container_id
        self.fail_start = fail_start
        self.started = False
        self.removed = False
        self.log_calls: list[tuple[int, bool, bool]] = []
        self.events: list[str] = []
        self.attrs = {
            "NetworkSettings": {
                "Ports": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "4321"}]}
            }
        }

    def start(self) -> None:
        """Simulate starting an already created container."""
        self.events.append("container.start")
        if self.fail_start:
            raise DockerException("synthetic container start failure")
        self.started = True

    def reload(self) -> None:
        """Mimic SDK refresh."""
        self.events.append("container.reload")

    def logs(
        self,
        tail: int,
        stream: bool,
        follow: bool = True,
        since: object = None,
    ) -> list[bytes]:
        """Return finite logs only when non-following mode is requested."""
        self.log_calls.append((tail, stream, follow))
        self.last_since = since
        assert follow is False
        return [b"test-", b"log"]

    def remove(self, force: bool = False) -> None:
        """Record owned resource removal."""
        assert force is True
        self.removed = True


class FakeNetwork:
    """Owned network reference."""

    def __init__(self, network_id: str = "network-primary") -> None:
        """Initialize removal state."""
        self.id = network_id
        self.name = "vh3-owned"
        self.removed = False

    def remove(self) -> None:
        """Record owned resource removal."""
        self.removed = True


class FakeClient:
    """SDK-shaped fake that captures restrictive options and label queries."""

    def __init__(
        self,
        *,
        fail_build: bool = False,
        fail_container_start: bool = False,
    ) -> None:
        """Initialize SDK fakes."""
        self.events: list[str] = []
        self.container = FakeContainer(fail_start=fail_container_start)
        self.container.events = self.events
        self.network = FakeNetwork()
        self.extra_containers: list[FakeContainer] = []
        self.extra_networks: list[FakeNetwork] = []
        self.fail_build = fail_build
        self.network_kwargs: dict[str, object] = {}
        self.create_options: dict[str, object] = {}
        self.container_list_filters: list[dict[str, object]] = []
        self.network_list_filters: list[dict[str, object]] = []
        self.networks = SimpleNamespace(
            create=self.create_network,
            list=self.list_networks,
        )
        self.images = SimpleNamespace(build=self.build_image, get=self.get_image)
        self.containers = SimpleNamespace(
            create=self.create_container,
            list=self.list_containers,
        )

    def ping(self) -> bool:
        """Simulate Docker daemon ping."""
        self.events.append("daemon.ping")
        return True

    def create_network(self, *args: object, **kwargs: object) -> FakeNetwork:
        """Capture network creation."""
        self.events.append("network.create")
        self.network_kwargs = kwargs
        return self.network

    def build_image(self, *args: object, **kwargs: object) -> tuple[object, list[object]]:
        """Mimic local image build or failure."""
        self.events.append("image.build")
        if self.fail_build:
            raise RuntimeError("synthetic build failure")
        assert Path(str(kwargs["path"])).is_dir()
        return SimpleNamespace(id="sha256:synthetic"), []

    def get_image(self, image_ref: str) -> object:
        """Mimic prebuilt local image resolution."""
        self.events.append("image.get")
        if self.fail_build:
            from docker.errors import NotFound

            raise NotFound(f"missing {image_ref}")
        return SimpleNamespace(id=f"sha256:prebuilt:{image_ref}")

    def create_container(self, *args: object, **kwargs: object) -> FakeContainer:
        """Capture container isolation settings before start()."""
        self.events.append("container.create")
        self.create_options = kwargs
        return self.container

    def list_containers(
        self,
        *,
        all: bool = False,
        filters: dict[str, object] | None = None,
    ) -> list[FakeContainer]:
        """Return matching labeled containers for fallback cleanup."""
        assert all is True
        self.container_list_filters.append(filters or {})
        items = [self.container, *self.extra_containers]
        return [item for item in items if not item.removed]

    def list_networks(
        self,
        *,
        filters: dict[str, object] | None = None,
    ) -> list[FakeNetwork]:
        """Return matching labeled networks for fallback cleanup."""
        self.network_list_filters.append(filters or {})
        items = [self.network, *self.extra_networks]
        return [item for item in items if not item.removed]


def test_isolation_hardening_logs_and_cleanup() -> None:
    """The adapter enforces all hardening flags, non-following logs, and cleanup."""
    client = FakeClient()
    runtime = DockerRuntime(client)
    lab = get_lab("php-mini-lab")
    assert runtime.start(lab, "synthetic") == "http://127.0.0.1:4321"
    assert client.events == [
        "network.create",
        "image.build",
        "container.create",
        "container.start",
        "container.reload",
    ]
    expected_labels = {"vuln-hybrid.module": "3", "vuln-hybrid.run-id": "synthetic"}
    assert client.network_kwargs["driver"] == "bridge"
    assert client.network_kwargs["internal"] is False
    assert client.network_kwargs["labels"] == expected_labels

    opts = client.create_options
    assert opts["user"] == "10001:10001"
    assert opts["read_only"] is True
    assert opts["cap_drop"] == ["ALL"]
    assert opts["security_opt"] == ["no-new-privileges:true"]
    assert opts["mem_limit"] == "128m"
    assert opts["nano_cpus"] == 500_000_000
    assert opts["pids_limit"] == 64
    assert opts["tmpfs"] == {"/tmp": "rw,noexec,nosuid,size=8m"}
    assert opts["init"] is True
    assert opts["labels"] == expected_labels
    assert opts["ports"] == {"8080/tcp": ("127.0.0.1", None)}
    assert "privileged" not in opts
    assert "volumes" not in opts

    assert runtime.metadata(lab).image_digest == "sha256:synthetic"
    assert runtime.logs(4) == b"-log"
    assert client.container.log_calls == [(20, True, False)]
    runtime.stop()
    assert client.container.removed and client.network.removed


def test_partial_start_and_orphan_container_cleanup() -> None:
    """Build or container.start failures clean up all allocated resources."""
    build_fail_client = FakeClient(fail_build=True)
    build_runtime = DockerRuntime(build_fail_client)
    with pytest.raises(DockerRuntimeError):
        build_runtime.start(get_lab("php-mini-lab"), "build-fail")
    build_runtime.stop()
    assert build_fail_client.network.removed

    start_fail_client = FakeClient(fail_container_start=True)
    start_runtime = DockerRuntime(start_fail_client)
    with pytest.raises(DockerRuntimeError):
        start_runtime.start(get_lab("php-mini-lab"), "start-fail")
    start_runtime.stop()
    assert start_fail_client.container.removed
    assert start_fail_client.network.removed


def test_label_scoped_fallback_cleanup() -> None:
    """stop() removes residual run-labeled containers and networks via label filters."""
    client = FakeClient()
    orphan_container = FakeContainer("container-orphan")
    orphan_network = FakeNetwork("network-orphan")
    client.extra_containers.append(orphan_container)
    client.extra_networks.append(orphan_network)
    runtime = DockerRuntime(client)
    runtime.start(get_lab("php-mini-lab"), "label-run")
    runtime._container = None
    runtime._network = None
    runtime.stop()

    expected_filter = {"label": ["vuln-hybrid.module=3", "vuln-hybrid.run-id=label-run"]}
    assert client.container_list_filters == [expected_filter]
    assert client.network_list_filters == [expected_filter]
    assert client.container.removed and orphan_container.removed
    assert client.network.removed and orphan_network.removed


def test_healthy_polling_newline_retry_wrong_body_and_timeout() -> None:
    r"""Health check retries non-200 responses, accepts 'ok\n', and rejects bad bodies."""
    attempts = 0

    def retry_then_ok_newline(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        assert request.url == httpx.URL("http://127.0.0.1:4321/health.php")
        if attempts == 1:
            return httpx.Response(503, content=b"starting")
        return httpx.Response(200, content=b"ok\n")

    ok_runtime = DockerRuntime(
        FakeClient(),
        health_transport=httpx.MockTransport(retry_then_ok_newline),
    )
    ok_runtime.start(get_lab("php-mini-lab"), "health-ok")
    assert ok_runtime.healthy("/health.php", 2.0) is True
    assert attempts == 2
    ok_runtime.stop()

    wrong_runtime = DockerRuntime(
        FakeClient(),
        health_transport=httpx.MockTransport(
            lambda request: httpx.Response(200, content=b"unhealthy")
        ),
    )
    wrong_runtime.start(get_lab("php-mini-lab"), "health-wrong")
    assert wrong_runtime.healthy("/health.php", 0.05) is False
    wrong_runtime.stop()

    def connect_error(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    timeout_runtime = DockerRuntime(
        FakeClient(),
        health_transport=httpx.MockTransport(connect_error),
    )
    timeout_runtime.start(get_lab("php-mini-lab"), "health-timeout")
    assert timeout_runtime.healthy("/health.php", 0.05) is False
    timeout_runtime.stop()


def test_lazy_docker_init_converts_daemon_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DockerRuntime connects lazily inside start() and wraps DockerException."""
    calls: list[dict[str, object]] = []

    def fake_from_env(**kwargs: object) -> object:
        calls.append(kwargs)
        raise DockerException("daemon stopped")

    monkeypatch.setattr("docker.from_env", fake_from_env)
    runtime = DockerRuntime(client_timeout=15)
    assert calls == []
    runtime.stop()
    assert calls == []
    with pytest.raises(DockerRuntimeError, match="Docker daemon unavailable"):
        runtime.start(get_lab("php-mini-lab"), "lazy-run")
    assert calls == [{"timeout": 15}]


def test_wp_mini_lab_uses_prebuilt_image_and_preserves_hardening() -> None:
    """wp-mini-lab resolves its prebuilt image with bounded overrides and full hardening."""
    client = FakeClient()
    runtime = DockerRuntime(client)
    lab = get_lab("wp-mini-lab")
    assert runtime.start(lab, "wp-run") == "http://127.0.0.1:4321"
    assert client.events == [
        "network.create",
        "image.get",
        "container.create",
        "container.start",
        "container.reload",
    ]
    opts = client.create_options
    assert opts["user"] == "10001:10001"
    assert opts["read_only"] is True
    assert opts["cap_drop"] == ["ALL"]
    assert opts["security_opt"] == ["no-new-privileges:true"]
    assert opts["mem_limit"] == "512m"
    assert opts["tmpfs"] == {"/tmp": "rw,noexec,nosuid,size=32m"}
    assert opts["init"] is True
    runtime.stop()
    assert client.container.removed and client.network.removed


def test_wp_plugin_lab_read_only_mount_ping_since_and_health_expect(tmp_path: Path) -> None:
    """wp-plugin-lab mounts source :ro, records digest, and supports ping/since/health_expect."""
    plugin_dir = tmp_path / "collapsing-categories"
    plugin_dir.mkdir()
    (plugin_dir / "collapscat.php").write_text("<?php /* Plugin Name: Demo */", encoding="utf-8")

    client = FakeClient()
    runtime = DockerRuntime(
        client,
        health_transport=httpx.MockTransport(
            lambda request: httpx.Response(200, content=b'{"status":"UP"}')
        ),
    )
    runtime.ping()
    assert "daemon.ping" in client.events

    lab = get_lab("wp-plugin-lab")
    assert runtime.start(lab, "wp-plugin-run", mount_source=plugin_dir) == "http://127.0.0.1:4321"
    opts = client.create_options
    assert opts["volumes"] == {
        str(plugin_dir.resolve()): {
            "bind": "/var/www/html/wp-content/plugins/target-plugin",
            "mode": "ro",
        }
    }
    assert opts["pids_limit"] == 64
    meta = runtime.metadata(lab)
    assert meta.mounted_source_sha256 is not None
    assert meta.isolation_boundary == "container_namespace_hardened_not_absolute"
    assert runtime.healthy("/health.php", 1.0, health_expect="UP") is True
    assert runtime.logs(4, since=1700000000) == b"-log"
    assert client.container.last_since == 1700000000
    runtime.stop()

    # Non-allow_mount lab rejects mount_source.
    other_runtime = DockerRuntime(FakeClient())
    with pytest.raises(DockerRuntimeError, match="does not allow mounting"):
        other_runtime.start(get_lab("php-mini-lab"), "bad-mount", mount_source=plugin_dir)
