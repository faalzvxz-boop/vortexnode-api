import asyncio
import fcntl
import os
import platform
import pty
import re
import secrets
import shutil
import signal
import struct
import subprocess
import tarfile
import termios
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

import asyncssh
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# ==========================================
# KONFIGURASI SERVER & BATAS KEAMANAN
# ==========================================
SSH_INTERNAL_PORT = 2222
MAX_ACTIVE_SESSIONS = int(os.getenv("MAX_SESSIONS", "5"))
SESSION_TTL_MINUTES = int(os.getenv("SESSION_TTL_MINUTES", "120"))
API_KEY = os.getenv("PROVISION_API_KEY", "")

BASE_DIR = Path("/tmp/vortexnode")
WORKSPACES_DIR = BASE_DIR / "workspaces"
BIN_DIR = BASE_DIR / "bin"
HOST_KEY_PATH = BASE_DIR / "ssh_host_ed25519_key"

BASE_DIR.mkdir(parents=True, exist_ok=True)
WORKSPACES_DIR.mkdir(parents=True, exist_ok=True)
BIN_DIR.mkdir(parents=True, exist_ok=True)

TIER_SPECS = {
    "nano": "1 vCPU / 512 MB RAM",
    "standard": "1 vCPU / 512 MB RAM",
    "pro": "1 vCPU / 512 MB RAM",
}

OS_LABELS = {
    "ubuntu": "ubuntu",
    "debian": "debian",
    "alpine": "alpine",
}

active_sessions: Dict[str, dict] = {}
ssh_server_started = False


# ==========================================
# HELPER BINARY BORE (CADANGAN TUNNEL)
# ==========================================
def ensure_bore_binary() -> Optional[str]:
    existing = shutil.which("bore")
    if existing:
        return existing

    local_bore = BIN_DIR / "bore"
    if local_bore.exists() and os.access(local_bore, os.X_OK):
        return str(local_bore)

    arch = platform.machine().lower()
    if arch in ("x86_64", "amd64"):
        url = "https://github.com/ekzhang/bore/releases/download/v0.5.1/bore-v0.5.1-x86_64-unknown-linux-musl.tar.gz"
    elif arch in ("aarch64", "arm64"):
        url = "https://github.com/ekzhang/bore/releases/download/v0.5.1/bore-v0.5.1-aarch64-unknown-linux-musl.tar.gz"
    else:
        return None

    tar_path = BASE_DIR / "bore.tar.gz"
    try:
        urllib.request.urlretrieve(url, tar_path)
        with tarfile.open(tar_path, "r:gz") as tf:
            tf.extractall(BIN_DIR)
        tar_path.unlink(missing_ok=True)
        if local_bore.exists():
            local_bore.chmod(0o755)
            return str(local_bore)
    except Exception as exc:
        print(f"[VortexNode] Gagal mengunduh bore: {exc}")
    return None


# ==========================================
# EMBEDDED SSH & SFTP SERVER (RINGAN ~45MB)
# ==========================================
class VortexSFTPServer(asyncssh.SFTPServer):
    def __init__(self, chan):
        username = chan.get_extra_info("username")
        session = get_session_by_username(username)
        root_dir = session["workspace"] if session else str(WORKSPACES_DIR)
        super().__init__(chan, chroot=root_dir)


class VortexSSHServer(asyncssh.SSHServer):
    def connection_made(self, conn):
        self._conn = conn

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        session = get_session_by_username(username)
        if not session:
            return False
        return secrets.compare_digest(session["password"], password)


def get_session_by_username(username: str) -> Optional[dict]:
    for s in active_sessions.values():
        if s["username"] == username:
            return s
    return None


def set_pty_size(fd: int, rows: int, cols: int, xpix: int = 0, ypix: int = 0):
    try:
        winsize = struct.pack("HHHH", max(rows, 1), max(cols, 1), xpix, ypix)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
    except Exception:
        pass


async def handle_ssh_process(process: asyncssh.SSHServerProcess):
    username = process.get_extra_info("username")
    session = get_session_by_username(username)
    if not session:
        process.exit(1)
        return

    workspace = session["workspace"]
    os.makedirs(workspace, exist_ok=True)

    env = os.environ.copy()
    env["HOME"] = workspace
    env["USER"] = username
    env["LOGNAME"] = username
    env["SHELL"] = "/bin/bash"
    env["TERM"] = process.get_terminal_type() or "xterm-256color"
    env["PS1"] = f"\\[\\e[1;36m\\]{username}@vortex\\[\\e[0m\\]:\\[\\e[1;34m\\]\\w\\[\\e[0m\\]\\$ "

    if process.command:
        proc = await asyncio.create_subprocess_shell(
            process.command,
            cwd=workspace,
            env=env,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        async def forward_in():
            try:
                while True:
                    data = await process.stdin.read(4096)
                    if not data:
                        break
                    proc.stdin.write(data)
                    await proc.stdin.drain()
            except Exception:
                pass
            finally:
                if proc.stdin:
                    proc.stdin.close()

        async def forward_out(stream, writer):
            try:
                while True:
                    chunk = await stream.read(4096)
                    if not chunk:
                        break
                    writer.write(chunk)
                    await writer.drain()
            except Exception:
                pass

        await asyncio.gather(
            forward_in(),
            forward_out(proc.stdout, process.stdout),
            forward_out(proc.stderr, process.stderr),
        )
        code = await proc.wait()
        process.exit(code)
        return

    master_fd, slave_fd = pty.openpty()
    cols, rows, xpix, ypix = process.get_terminal_size()
    set_pty_size(master_fd, rows or 24, cols or 80, xpix, ypix)

    child = subprocess.Popen(
        ["/bin/bash", "--noprofile", "--norc", "-i"],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        cwd=workspace,
        env=env,
        preexec_fn=os.setsid,
        close_fds=True,
    )
    os.close(slave_fd)

    loop = asyncio.get_running_loop()
    pty_closed = asyncio.Event()

    async def pty_to_ssh():
        try:
            while not pty_closed.is_set():
                data = await loop.run_in_executor(None, os.read, master_fd, 4096)
                if not data:
                    break
                process.stdout.write(data)
                await process.stdout.drain()
        except Exception:
            pass
        finally:
            pty_closed.set()

    async def ssh_to_pty():
        try:
            while not pty_closed.is_set():
                try:
                    data = await process.stdin.read(4096)
                    if not data:
                        break
                    os.write(master_fd, data)
                except asyncssh.TerminalSizeChanged as exc:
                    set_pty_size(master_fd, exc.height, exc.width, exc.pixwidth, exc.pixheight)
                    try:
                        os.killpg(os.getpgid(child.pid), signal.SIGWINCH)
                    except Exception:
                        pass
        except Exception:
            pass
        finally:
            pty_closed.set()

    reader_task = asyncio.create_task(pty_to_ssh())
    writer_task = asyncio.create_task(ssh_to_pty())

    await pty_closed.wait()
    reader_task.cancel()
    writer_task.cancel()

    try:
        os.killpg(os.getpgid(child.pid), signal.SIGKILL)
    except Exception:
        pass
    try:
        child.wait(timeout=1)
    except Exception:
        pass
    try:
        os.close(master_fd)
    except Exception:
        pass

    process.exit(0)


async def ensure_embedded_ssh_server():
    global ssh_server_started
    if ssh_server_started:
        return
    if not HOST_KEY_PATH.exists():
        key = asyncssh.generate_private_key("ssh-ed25519")
        HOST_KEY_PATH.write_bytes(key.export_private_key())
        HOST_KEY_PATH.chmod(0o600)

    await asyncssh.create_server(
        VortexSSHServer,
        "127.0.0.1",
        SSH_INTERNAL_PORT,
        server_host_keys=[str(HOST_KEY_PATH)],
        process_factory=handle_ssh_process,
        sftp_factory=VortexSFTPServer,
        encoding=None,
    )
    ssh_server_started = True
    print(f"[VortexNode SSH] Embedded SSH/SFTP aktif di 127.0.0.1:{SSH_INTERNAL_PORT}")


# ==========================================
# TCP TUNNEL PUBLIK (UTAMA: PINGGY PORT 443)
# ==========================================
ANSI_ESCAPE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


async def open_pinggy_tunnel(local_port: int) -> Optional[dict]:
    if not shutil.which("ssh"):
        return None

    master_fd, slave_fd = pty.openpty()
    proc = subprocess.Popen(
        [
            "ssh",
            "-tt",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ServerAliveInterval=30",
            "-p", "443",
            f"-R0:127.0.0.1:{local_port}",
            "a.pinggy.io",
        ],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        preexec_fn=os.setsid,
        close_fds=True,
    )
    os.close(slave_fd)

    loop = asyncio.get_running_loop()
    buffer = ""

    async def read_until_match():
        nonlocal buffer
        while True:
            chunk = await loop.run_in_executor(None, os.read, master_fd, 2048)
            if not chunk:
                break
            clean = ANSI_ESCAPE.sub("", chunk.decode("utf-8", errors="ignore"))
            buffer += clean
            m = re.search(r"tcp://([a-zA-Z0-9.-]+):(\d+)", buffer)
            if m:
                return {
                    "host": m.group(1),
                    "port": int(m.group(2)),
                    "provider": "pinggy.io",
                    "process": proc,
                    "pty_fd": master_fd,
                }
        return None

    try:
        result = await asyncio.wait_for(read_until_match(), timeout=14.0)
        if result:
            # Drain PTY background output so buffer doesn't block
            async def drain_pty():
                try:
                    while proc.poll() is None:
                        await loop.run_in_executor(None, os.read, master_fd, 2048)
                except Exception:
                    pass
                finally:
                    try:
                        os.close(master_fd)
                    except Exception:
                        pass

            asyncio.create_task(drain_pty())
            return result
    except Exception:
        pass

    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        pass
    try:
        os.close(master_fd)
    except Exception:
        pass
    return None


async def open_bore_tunnel(local_port: int) -> Optional[dict]:
    bore_bin = ensure_bore_binary()
    if not bore_bin:
        return None

    bore_proc = await asyncio.create_subprocess_exec(
        bore_bin,
        "local",
        str(local_port),
        "--to",
        "bore.pub",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    async def read_bore():
        for stream in (bore_proc.stdout, bore_proc.stderr):
            if not stream:
                continue
            while True:
                line = await stream.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="ignore")
                m = re.search(r"remote_port=(\d+)", text) or re.search(r"bore\.pub:(\d+)", text)
                if m:
                    return {
                        "host": "bore.pub",
                        "port": int(m.group(1)),
                        "provider": "bore.pub",
                        "process": bore_proc,
                    }
        return None

    try:
        result = await asyncio.wait_for(read_bore(), timeout=8.0)
        if result:
            return result
    except Exception:
        pass

    try:
        bore_proc.kill()
    except Exception:
        pass
    return None


async def open_tcp_tunnel(local_port: int) -> dict:
    # Prioritas 1: Pinggy via Port 443 (selalu terbuka di semua Free Cloud PaaS)
    pinggy = await open_pinggy_tunnel(local_port)
    if pinggy:
        return pinggy

    # Prioritas 2: bore.pub
    bore = await open_bore_tunnel(local_port)
    if bore:
        return bore

    raise RuntimeError("Gagal membuka TCP tunnel publik. Silakan klik Deploy sekali lagi.")


async def destroy_session(session_id: str) -> bool:
    session = active_sessions.pop(session_id, None)
    if not session:
        return False

    timer = session.get("ttl_task")
    if timer and not timer.done():
        timer.cancel()

    proc = session.get("tunnel_process")
    if proc:
        try:
            if hasattr(proc, "pid"):
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    pty_fd = session.get("pty_fd")
    if pty_fd is not None:
        try:
            os.close(pty_fd)
        except Exception:
            pass

    shutil.rmtree(session["workspace"], ignore_errors=True)
    return True


async def ttl_worker(session_id: str, delay_seconds: int):
    await asyncio.sleep(delay_seconds)
    await destroy_session(session_id)


# ==========================================
# FASTAPI ENDPOINTS (KOMPATIBEL VORTEXNODE v1.4)
# ==========================================
app = FastAPI(title="VortexNode Provisioner API", version="1.4.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ProvisionRequest(BaseModel):
    os: str = "ubuntu"
    tier: str = "nano"


def check_api_key(x_api_key: Optional[str]):
    if API_KEY and x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Unauthorized: Invalid x-api-key")


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


@app.get("/")
async def root_status():
    return {
        "service": "VortexNode Provisioner API",
        "version": "1.4.0",
        "status": "online",
        "mode": "cloud-paas-free",
        "activeSessions": len(active_sessions),
        "maxSessions": MAX_ACTIVE_SESSIONS,
    }


@app.get("/api/health")
async def api_health():
    await ensure_embedded_ssh_server()
    return {
        "success": True,
        "status": "healthy",
        "mode": "cloud-paas-free",
        "activeSessions": len(active_sessions),
        "maxSessions": MAX_ACTIVE_SESSIONS,
        "ttlMinutes": SESSION_TTL_MINUTES,
    }


@app.post("/api/provision", status_code=201)
async def api_provision(
    payload: ProvisionRequest,
    request: Request,
    x_api_key: Optional[str] = Header(default=None),
):
    check_api_key(x_api_key)
    await ensure_embedded_ssh_server()
    client_ip = get_client_ip(request)

    if len(active_sessions) >= MAX_ACTIVE_SESSIONS:
        raise HTTPException(
            status_code=429,
            detail=f"Kapasitas server penuh ({MAX_ACTIVE_SESSIONS}/{MAX_ACTIVE_SESSIONS} VPS aktif). Coba beberapa saat lagi.",
        )

    for s in active_sessions.values():
        if s["client_ip"] == client_ip:
            raise HTTPException(
                status_code=429,
                detail="Kamu sudah memiliki 1 VPS aktif. Hapus sesi lama terlebih dahulu sebelum membuat baru.",
            )

    session_id = secrets.token_hex(3)
    username = f"vps_{session_id}"
    password = secrets.token_urlsafe(10)[:14]
    os_key = payload.os if payload.os in OS_LABELS else "ubuntu"
    tier_key = payload.tier if payload.tier in TIER_SPECS else "nano"

    workspace = str(WORKSPACES_DIR / session_id)
    os.makedirs(workspace, exist_ok=True)
    Path(workspace, "README.txt").write_text(
        f"Welcome to VortexNode VPS ({username})\n"
        f"Workspace: {workspace}\n"
        "Python 3, curl, git, dan SFTP siap digunakan.\n",
        encoding="utf-8",
    )

    try:
        tunnel = await open_tcp_tunnel(SSH_INTERNAL_PORT)
    except Exception as exc:
        shutil.rmtree(workspace, ignore_errors=True)
        raise HTTPException(status_code=500, detail=str(exc))

    created_at = time.time()
    ttl_seconds = SESSION_TTL_MINUTES * 60
    expires_at = created_at + ttl_seconds
    expires_iso = datetime.fromtimestamp(expires_at, tz=timezone.utc).isoformat()

    ttl_task = asyncio.create_task(ttl_worker(session_id, ttl_seconds))

    active_sessions[session_id] = {
        "id": session_id,
        "mode": "cloud-paas-free",
        "os": os_key,
        "tier": tier_key,
        "specs": TIER_SPECS[tier_key],
        "host": tunnel["host"],
        "port": tunnel["port"],
        "username": username,
        "password": password,
        "tunnel_provider": tunnel["provider"],
        "tunnel_process": tunnel["process"],
        "pty_fd": tunnel.get("pty_fd"),
        "workspace": workspace,
        "client_ip": client_ip,
        "created_at": created_at,
        "expires_at": expires_at,
        "ttl_task": ttl_task,
    }

    return {
        "success": True,
        "vps": {
            "id": session_id,
            "mode": "cloud-paas-free",
            "os": os_key,
            "specs": TIER_SPECS[tier_key],
            "host": tunnel["host"],
            "port": tunnel["port"],
            "username": username,
            "password": password,
            "tunnelProvider": tunnel["provider"],
            "sshCommand": f"ssh {username}@{tunnel['host']} -p {tunnel['port']}",
            "expiresAt": expires_iso,
            "ttlMinutes": SESSION_TTL_MINUTES,
        },
    }


@app.get("/api/sessions/{session_id}")
async def api_get_session(session_id: str, x_api_key: Optional[str] = Header(default=None)):
    check_api_key(x_api_key)
    session = active_sessions.get(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Sesi VPS tidak ditemukan atau sudah kedaluwarsa.")

    remaining = max(0, int(session["expires_at"] - time.time()))
    return {
        "success": True,
        "vps": {
            "id": session["id"],
            "status": "running",
            "host": session["host"],
            "port": session["port"],
            "username": session["username"],
            "password": session["password"],
            "remainingSeconds": remaining,
            "expiresAt": datetime.fromtimestamp(session["expires_at"], tz=timezone.utc).isoformat(),
        },
    }


@app.delete("/api/sessions/{session_id}")
async def api_delete_session(session_id: str, x_api_key: Optional[str] = Header(default=None)):
    check_api_key(x_api_key)
    deleted = await destroy_session(session_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Sesi VPS tidak ditemukan.")
    return {"success": True, "message": f"Sesi VPS {session_id} berhasil dihentikan dan dihapus."}


@app.on_event("startup")
async def on_startup():
    await ensure_embedded_ssh_server()
