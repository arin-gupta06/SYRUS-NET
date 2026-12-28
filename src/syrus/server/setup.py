"""First-run provisioning of a control-plane data directory."""
from __future__ import annotations

import json
import secrets
import shutil
import socket
from importlib import resources
from pathlib import Path

from ..common import crypto
from ..common.security import secure_path, write_secret

# Files in a control-plane data directory that must be readable by their owner only.
SERVER_SECRET_FILES = ("admin_token", "control_ed25519.pem", "tls/ca.key", "tls/server.key")


def init_data_dir(data_dir: Path, extra_hosts: list[str] | None = None, port: int = 8443) -> dict:
    data_dir = Path(data_dir)
    if (data_dir / "config.json").exists():
        raise FileExistsError(f"{data_dir} is already initialised")
    data_dir.mkdir(parents=True, exist_ok=True)
    # Lock the directory first so nothing created below ever inherits broader access.
    protected = secure_path(data_dir)

    hosts = ["localhost", "127.0.0.1", "::1", socket.gethostname(), *(extra_hosts or [])]
    crypto.generate_tls(data_dir / "tls", hosts)

    key = crypto.generate_identity()
    crypto.save_private_key(key, data_dir / "control_ed25519.pem")

    write_secret(data_dir / "admin_token", "adm_" + secrets.token_urlsafe(32))

    policy_src = resources.files("syrus").joinpath("policy.default.yaml")
    with resources.as_file(policy_src) as p:
        shutil.copyfile(p, data_dir / "policy.yaml")

    models_src = resources.files("syrus").joinpath("models.default.json")
    with resources.as_file(models_src) as p:
        shutil.copyfile(p, data_dir / "models.json")

    cfg = {"port": port, "hosts": hosts, "ollama_url": "http://127.0.0.1:11434", "model": "qwen3:8b",
           "allow_remote_models": False, "model_registry": "models.json",
           "approval_timeout_s": 900, "max_attempts": 3, "max_target_concurrency": 1,
           "scheduler_poll_interval_s": 1.0, "scheduler_breaker_threshold": 3}
    (data_dir / "config.json").write_text(json.dumps(cfg, indent=2))
    protected = secure_path(data_dir) and protected
    return {"data_dir": str(data_dir), "hosts": hosts,
            "control_fingerprint": crypto.fingerprint(crypto.public_b64(key)),
            "data_protected": protected}
