from collections import deque
from pathlib import Path
import selectors
import subprocess
import sys

from .domain import SERVICES


class Supervisor:
    def __init__(self, settings):
        self.settings = settings
        self.children = {}
        self.states = dict.fromkeys(SERVICES, "stopped")

    def pid(self, service: str) -> int | None:
        child = self.children.get(service)
        return child.pid if child and child.poll() is None else None

    def logs(self, service: str, lines: int) -> list[str]:
        path = self.settings.data_dir / "logs" / f"{service}.jsonl"
        if not path.exists():
            return []
        with path.open(errors="replace") as stream:
            return [
                line.rstrip()[:1024] for line in deque(stream, maxlen=lines)
            ]

    def start(self, service: str) -> None:
        if self.pid(service) is not None:
            return
        self.stop(service)
        command = [
            sys.executable, "-m", "secmod.worker", service,
            "--data-dir", str(self.settings.data_dir),
            "--source-dir", str(self.settings.source_dir),
        ]
        error_log = self.settings.data_dir / "logs" / f"{service}.stderr"
        try:
            with error_log.open("ab") as errors:
                child = subprocess.Popen(
                    command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=errors, cwd=Path(__file__).resolve().parent.parent,
                )
            self.children[service] = child
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                ready = selector.select(5)
                if not ready or child.stdout.readline() != b"READY\n":
                    self.stop(service)
                    raise OSError("Worker did not become ready")
            child.stdout.close()
            self.states[service] = "running"
        except OSError:
            self.states[service] = "failed"
            raise

    def stop(self, service: str) -> None:
        child = self.children.get(service)
        if child:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
            for stream in (child.stdin, child.stdout):
                if stream and not stream.closed:
                    stream.close()
            self.children.pop(service, None)
        self.states[service] = "stopped"

    def perform(self, action: str, service: str) -> None:
        if action == "restart":
            self.stop(service)
            self.start(service)
        elif action == "start":
            self.start(service)
        elif action == "stop":
            self.stop(service)
        else:
            raise ValueError("Unknown process operation")

    def poll(self) -> list[str]:
        exited = []
        for service, child in self.children.items():
            if self.states[service] == "running" and child.poll() is not None:
                self.states[service] = "failed"
                exited.append(service)
        return exited

    def close(self) -> None:
        for service in SERVICES:
            self.stop(service)
