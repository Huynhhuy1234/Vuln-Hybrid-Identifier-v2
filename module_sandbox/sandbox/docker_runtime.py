"""Docker SDK adapter for the owned, isolated PHP lab."""

from __future__ import annotations

import time
from typing import Any

import httpx
from docker.errors import DockerException, NotFound

from module_sandbox.sandbox.lab_registry import LabConfig, get_lab
from module_sandbox.schemas.contracts import SandboxMetadata


class DockerRuntimeError(RuntimeError):
    """Docker infrastructure cannot satisfy the execution contract."""


class DockerRuntime:
    """Build and run only the registered lab with restricted Docker flags.

    Args:
        client: Injected Docker SDK client for tests. If absent, connect lazily
            to the configured local Docker daemon inside ``start()``.
        client_timeout: Socket timeout in seconds for Docker daemon API calls.
        health_transport: Optional custom httpx transport for offline health tests.

    """

    def __init__(
        self,
        client: Any = None,
        *,
        client_timeout: int = 30,
        health_transport: httpx.BaseTransport | None = None,
    ) -> None:
        """Configure lazy Docker SDK options without contacting the daemon."""
        self._client = client
        self._client_timeout = client_timeout
        self._health_transport = health_transport
        self._container: Any = None
        self._network: Any = None
        self._base_url: str | None = None
        self._image_digest: str | None = None
        self._run_id: str | None = None

    def _ensure_client(self) -> Any:
        """Connect lazily to the local Docker daemon with a bounded timeout."""
        if self._client is None:
            try:
                import docker
            except ImportError as exc:
                raise DockerRuntimeError("Docker SDK is not installed") from exc
            try:
                self._client = docker.from_env(timeout=self._client_timeout)
            except (DockerException, OSError) as exc:
                raise DockerRuntimeError(
                    f"Docker daemon unavailable: {type(exc).__name__}"
                ) from exc
        return self._client

    def start(self, lab: LabConfig, run_id: str) -> str:
        """Create a private bridge network and bounded container for the lab.

        The caller must invoke ``stop`` in ``finally`` even if this raises.
        """
        if self._run_id is not None:
            raise DockerRuntimeError("runtime already started")
        if lab != get_lab(lab.lab_id):
            raise DockerRuntimeError("runtime received an untrusted lab configuration")
        self._run_id = run_id
        client = self._ensure_client()
        labels = {"vuln-hybrid.module": "3", "vuln-hybrid.run-id": run_id}
        try:
            self._network = client.networks.create(
                f"vh3-{run_id}", driver="bridge", internal=False, labels=labels
            )
            if lab.prebuilt:
                try:
                    image = client.images.get(lab.image_ref)
                except NotFound as exc:
                    raise DockerRuntimeError(
                        f"prebuilt lab image not found: {lab.image_ref}"
                    ) from exc
            else:
                image, _ = client.images.build(
                    path=str(lab.build_context), tag=lab.image_ref, rm=True
                )
            self._image_digest = image.id
            self._container = client.containers.create(
                image.id,
                detach=True,
                name=f"vh3-{run_id}-app",
                labels=labels,
                network=self._network.name,
                ports={f"{lab.container_port}/tcp": ("127.0.0.1", None)},
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                read_only=True,
                tmpfs={"/tmp": f"rw,noexec,nosuid,size={lab.tmpfs_size}"},
                mem_limit=lab.mem_limit,
                nano_cpus=500_000_000,
                pids_limit=64,
                user="10001:10001",
                init=True,
            )
            self._container.start()
            self._container.reload()
            bindings = self._container.attrs["NetworkSettings"]["Ports"][
                f"{lab.container_port}/tcp"
            ]
            if not bindings or bindings[0]["HostIp"] != "127.0.0.1":
                raise DockerRuntimeError("Docker did not bind the target to loopback")
            port = int(bindings[0]["HostPort"])
            self._base_url = f"http://127.0.0.1:{port}"
            return self._base_url
        except DockerRuntimeError:
            raise
        except (DockerException, OSError, KeyError, TypeError, ValueError, RuntimeError) as exc:
            raise DockerRuntimeError(f"sandbox startup failed: {type(exc).__name__}") from exc

    def healthy(self, health_path: str, timeout_seconds: float) -> bool:
        """Poll only the owned loopback health endpoint until deadline."""
        if self._base_url is None:
            raise DockerRuntimeError("sandbox has no loopback endpoint")
        if timeout_seconds <= 0:
            return False
        deadline = time.monotonic() + timeout_seconds
        client_kwargs: dict[str, Any] = {
            "trust_env": False,
            "follow_redirects": False,
        }
        if self._health_transport is not None:
            client_kwargs["transport"] = self._health_transport
        with httpx.Client(**client_kwargs) as client:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    with client.stream(
                        "GET",
                        self._base_url + health_path,
                        timeout=min(1.0, remaining),
                    ) as response:
                        body = bytearray()
                        for chunk in response.iter_bytes():
                            body.extend(chunk[: 16 - len(body)])
                            if len(body) >= 16:
                                break
                        if response.status_code == 200 and bytes(body).strip() == b"ok":
                            return True
                except httpx.HTTPError:
                    pass
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(0.2, remaining))
        return False

    def logs(self, max_bytes: int) -> bytes:
        """Fetch only a short non-following tail from this run's container."""
        if self._container is None:
            return b""
        try:
            tail = bytearray()
            for chunk in self._container.logs(tail=20, stream=True, follow=False):
                tail.extend(chunk)
                if len(tail) > max_bytes:
                    del tail[:-max_bytes]
        except (DockerException, OSError) as exc:
            raise DockerRuntimeError("application log retrieval failed") from exc
        return bytes(tail)

    def metadata(self, lab: LabConfig) -> SandboxMetadata:
        """Return trusted lab configuration and resolved image identity."""
        return SandboxMetadata(
            runtime="docker",
            image_ref=lab.image_ref,
            image_digest=self._image_digest,
            lab_config_sha256=lab.config_sha256,
        )

    def stop(self) -> None:
        """Remove references and any run-labeled resources created by this instance."""
        failures: list[str] = []
        removed_containers: set[Any] = set()
        removed_networks: set[Any] = set()
        if self._container is not None:
            container_ref = self._container
            self._container = None
            try:
                container_ref.remove(force=True)
                removed_containers.add(getattr(container_ref, "id", id(container_ref)))
            except NotFound:
                removed_containers.add(getattr(container_ref, "id", id(container_ref)))
            except (DockerException, OSError, RuntimeError) as exc:
                failures.append(f"container cleanup: {type(exc).__name__}")
        if self._client is not None and self._run_id is not None:
            label_filters = {
                "label": ["vuln-hybrid.module=3", f"vuln-hybrid.run-id={self._run_id}"]
            }
            list_containers = getattr(self._client.containers, "list", None)
            if callable(list_containers):
                try:
                    for item in list_containers(all=True, filters=label_filters):
                        key = getattr(item, "id", id(item))
                        if key in removed_containers:
                            continue
                        try:
                            item.remove(force=True)
                            removed_containers.add(key)
                        except NotFound:
                            removed_containers.add(key)
                        except (DockerException, OSError, RuntimeError) as exc:
                            failures.append(f"container label cleanup: {type(exc).__name__}")
                except (DockerException, OSError, RuntimeError) as exc:
                    failures.append(f"container list cleanup: {type(exc).__name__}")
        if self._network is not None:
            network_ref = self._network
            self._network = None
            try:
                network_ref.remove()
                removed_networks.add(getattr(network_ref, "id", id(network_ref)))
            except NotFound:
                removed_networks.add(getattr(network_ref, "id", id(network_ref)))
            except (DockerException, OSError, RuntimeError) as exc:
                failures.append(f"network cleanup: {type(exc).__name__}")
        if self._client is not None and self._run_id is not None:
            label_filters = {
                "label": ["vuln-hybrid.module=3", f"vuln-hybrid.run-id={self._run_id}"]
            }
            list_networks = getattr(self._client.networks, "list", None)
            if callable(list_networks):
                try:
                    for item in list_networks(filters=label_filters):
                        key = getattr(item, "id", id(item))
                        if key in removed_networks:
                            continue
                        try:
                            item.remove()
                            removed_networks.add(key)
                        except NotFound:
                            removed_networks.add(key)
                        except (DockerException, OSError, RuntimeError) as exc:
                            failures.append(f"network label cleanup: {type(exc).__name__}")
                except (DockerException, OSError, RuntimeError) as exc:
                    failures.append(f"network list cleanup: {type(exc).__name__}")
        if failures:
            raise DockerRuntimeError("; ".join(failures))
