from dataclasses import dataclass
import json
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    source_dir: Path
    socket_path: Path
    client_gid: int

    @property
    def database(self) -> Path:
        return self.data_dir / "state.db"

    @classmethod
    def load(cls, path: Path):
        data = json.loads(path.read_text())
        return cls(
            Path(data["data_dir"]), Path(data["source_dir"]),
            Path(data["socket_path"]), data["client_gid"],
        )
