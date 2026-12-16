import argparse
import fcntl
import os
from pathlib import Path
import signal
import socket
import sqlite3
import stat
import struct
import threading

from .application import Application
from .config import Settings
from .domain import Rejection
from .protocol import MAX_REQUEST, decode, encode
from .storage import Storage
from .supervisor import Supervisor


class Server:
    def __init__(self, application: Application, settings: Settings):
        self.application = application
        self.settings = settings

    def serve(self, stopped: threading.Event) -> None:
        path = self.settings.socket_path
        with (path.parent / "daemon.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.application.storage.interrupt_pending()
            if path.exists() or path.is_symlink():
                info = path.lstat()
                if (
                    not stat.S_ISSOCK(info.st_mode)
                    or info.st_uid != os.getuid()
                ):
                    raise OSError("Unsafe socket path")
                path.unlink()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(str(path))
                os.chown(path, -1, self.settings.client_gid)
                path.chmod(0o660)
                listener.listen(16)
                listener.settimeout(0.2)
                print(f"Listening: {path}", flush=True)
                try:
                    while not stopped.is_set():
                        self.application.refresh()
                        try:
                            connection, _ = listener.accept()
                        except TimeoutError:
                            continue
                        with connection:
                            self.handle(connection)
                finally:
                    path.unlink(missing_ok=True)

    def handle(self, connection: socket.socket) -> None:
        uid = struct.unpack(
            "3i",
            connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
        )[1]
        connection.settimeout(5)
        try:
            with connection.makefile("rb") as stream:
                data = stream.readline(MAX_REQUEST + 1)
            try:
                request = (
                    decode(data) if len(data) <= MAX_REQUEST
                    and data.endswith(b"\n") else None
                )
            except Rejection:
                request = None
            response = self.application.handle(request, uid)
            connection.sendall(encode(response))
        except (OSError, sqlite3.Error):
            return


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--config", type=Path, default=Path("/etc/secmod/stand.json")
    )
    args = parser.parse_args()
    os.umask(0o077)
    settings = Settings.load(args.config)
    storage = Storage(settings.database)
    supervisor = Supervisor(settings)
    stopped = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stopped.set())
    try:
        app = Application(storage, supervisor)
        Server(app, settings).serve(stopped)
    finally:
        supervisor.close()
        storage.close()


if __name__ == "__main__":
    main()
