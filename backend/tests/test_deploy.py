"""compose.yaml、nginx、.gitignoreの設定。nginxとコンテナは起動せず、設定の内容を調べる。"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest
from test_inputs import all_routes

ROOT = Path(__file__).parents[2]


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def logged_path(path: str) -> str:
    """nginx.confのmap $uri $log_uriと同じ順で調べて、アクセスログに出る値を返す。"""
    block = re.search(r"map \$uri \$log_uri \{(.*?)\n    \}", read("nginx/nginx.conf"), re.S)
    assert block
    for pattern, value in re.findall(r'"~(.+)" (\S+);', block.group(1)):
        if re.search(pattern, path):
            return path if value == "$uri" else value
    return "(other)"


def test_nginx_logs_every_api_route() -> None:
    values = {
        "{channel_id}": "12",
        "{message_id}": "345",
        "{user_id}": "6",
        "{batch_id}": "7",
        "{kind}": "like",
        "{file_id}": "0123456789abcdef" * 2,
    }
    for route in all_routes():
        path = route.path
        for name, value in values.items():
            path = path.replace(name, value)
        assert logged_path(path) == path


@pytest.mark.parametrize(
    "path",
    [
        "/api/CANARY",
        "/api/users/CANARY",
        "/api/users?q=CANARY",
        "/api/channels/CANARY/messages",
        "/api/channels/1/CANARY",
        "/api/files/CANARY",
        "/api/admin/audit/CANARY",
        "/CANARY",
    ],
)
def test_nginx_does_not_log_other_paths(path: str) -> None:
    assert logged_path(path) == "(other)"
    assert logged_path("/assets/CANARY.js") == "/assets/*"
    assert logged_path("/_files/CANARY") == "/_files/*"


def test_nginx_logs_neither_request_lines_nor_free_text() -> None:
    conf = read("nginx/nginx.conf")
    http = conf[conf.index("http {") :]
    # リクエストに紐づくエラーの行には、クエリを含むリクエスト行が付く
    assert re.findall(r"^\s*error_log (.+);", http, re.M) == ["/dev/null"]
    log_format = re.search(r"log_format main (.*?);", conf, re.S)
    assert log_format
    used = set(re.findall(r"\$\w+", log_format.group(1)))
    assert used == {
        "$remote_addr",
        "$time_iso8601",
        "$log_method",
        "$log_uri",
        "$status",
        "$body_bytes_sent",
        "$request_time",
    }


def start_nginx(tmp_path: Path, allowed: str) -> subprocess.CompletedProcess[str]:
    fake = tmp_path / "bin" / "nginx"
    fake.parent.mkdir()
    fake.write_text("#!/bin/sh\necho started\n")
    fake.chmod(0o755)
    env = {"PATH": f"{fake.parent}{os.pathsep}{os.environ['PATH']}", "ALLOWED_HOSTS": allowed}
    return subprocess.run(
        ["sh", str(ROOT / "nginx" / "start.sh"), str(tmp_path)],
        env=env,
        capture_output=True,
        text=True,
    )


def test_every_host_is_accepted_by_default(tmp_path: Path) -> None:
    assert start_nginx(tmp_path, "").stdout == "started\n"
    assert (tmp_path / "server_name.conf").read_text() == ""
    assert (tmp_path / "default_server.conf").read_text() == ""


def test_other_hosts_are_refused_when_names_are_given(tmp_path: Path) -> None:
    result = start_nginx(tmp_path, "chat.example.internal, 192.0.2.20,[2001:db8::1]")
    assert result.stdout == "started\n"
    assert (tmp_path / "server_name.conf").read_text() == (
        "server_name chat.example.internal 192.0.2.20 [2001:db8::1] 127.0.0.1 localhost nginx;\n"
    )
    default = (tmp_path / "default_server.conf").read_text()
    assert "listen 8080 default_server;" in default
    assert "return 444;" in default


@pytest.mark.parametrize("name", ["chat:8080", "a;return", "a{b}", "*"])
def test_wrong_host_names_stop_startup(tmp_path: Path, name: str) -> None:
    result = start_nginx(tmp_path, name)
    assert result.returncode == 1
    assert result.stdout == ""


def test_nginx_includes_the_generated_files() -> None:
    conf = read("nginx/nginx.conf")
    assert "include /tmp/default_server.conf;" in conf
    assert "include /tmp/server_name.conf;" in conf
    assert "ALLOWED_HOSTS: ${ALLOWED_HOSTS:-}" in read("compose.yaml")


def test_port_is_published_only_over_ipv4() -> None:
    ports = re.findall(r"^\s*ports: \[(.*)\]", read("compose.yaml"), re.M)
    assert ports == ['"0.0.0.0:${HTTP_PORT:-8080}:8080"']


def test_libclamav_warnings_are_not_logged(tmp_path: Path) -> None:
    command = re.search(r'- "(clamd --config-file.*)"', read("compose.yaml"))
    assert command
    fake = tmp_path / "clamd"
    fake.write_text(
        "#!/bin/sh\n"
        "echo 'LibClamAV Warning: CANARY' >&2\n"
        "echo '[LibClamAV] instream: CANARY'\n"
        "echo 'instream: Eicar FOUND'\n"
    )
    fake.chmod(0o755)
    env = {"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}
    result = subprocess.run(
        ["sh", "-c", command.group(1)], env=env, capture_output=True, text=True, check=True
    )
    assert result.stdout == "instream: Eicar FOUND\n"
    assert result.stderr == ""


def test_keys_and_evidence_are_not_committed() -> None:
    ignored = read(".gitignore").splitlines()
    assert {"keys-copy/", "evidence/", "compose.override.yaml"} <= set(ignored)
