import asyncio
import ipaddress
import platform
import socket
import subprocess
from typing import List, Optional
import os
import uuid
from fastapi import FastAPI, Query
from pydantic import BaseModel
from fastapi.staticfiles import StaticFiles
import logging
from fastapi.middleware.cors import CORSMiddleware

# --- Logging setup ---
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("AutoRTSP")

try:
    from wsdiscovery import WSDiscovery
except Exception:
    WSDiscovery = None
    log.warning("WSDiscovery not installed — skipping ONVIF discovery")

try:
    from onvif import ONVIFCamera
except Exception:
    ONVIFCamera = None
    log.warning("ONVIF not installed — skipping ONVIF scanning")


HLS_FOLDER = "hls_streams"
STATIC_FOLDER = "static"

os.makedirs(HLS_FOLDER, exist_ok=True)
os.makedirs(STATIC_FOLDER, exist_ok=True)

app = FastAPI(title="Auto RTSP Finder")

# ---- CHANGE THIS PATH ----
FFPROBE_PATH = r"C:\Users\Manoj\AppData\Local\Microsoft\WinGet\Links\ffprobe.exe"
# ---------------------------
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # or specific domains
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/hls_streams", StaticFiles(directory=HLS_FOLDER), name="hls")
app.mount("/", StaticFiles(directory=STATIC_FOLDER, html=True), name="static")

COMMON_RTSP_PATTERNS = [
    "rtsp://{creds}{ip}:{port}/live",
    "rtsp://{creds}{ip}:{port}/h264",
    "rtsp://{creds}{ip}:{port}/stream1",
    "rtsp://{creds}{ip}:{port}/onvif1",
    "rtsp://{creds}{ip}:{port}/cam/realmonitor?channel=1&subtype=0",
    "rtsp://{creds}{ip}:{port}/Streaming/Channels/101/",
    "rtsp://{creds}{ip}:{port}/Streaming/Channels/102/",
    "rtsp://{creds}{ip}:{port}/user=admin_password={password}_channel=1_stream=0.sdp",
    "rtsp://{creds}{ip}:{port}/live/ch00_0",
]

COMMON_RTSP_PORTS = [554, 5543, 8554, 8555, 10554, 8550, 7070, 5541]


class HostResult(BaseModel):
    ip: str
    alive: bool
    open_ports: List[int] = []
    rtsp_candidates: List[str] = []
    rtsp_working: List[str] = []
    note: Optional[str] = None


# ----------------- Utilities -----------------

def get_local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        log.info(f"Local IP detected: {ip}")
    except Exception as e:
        ip = "127.0.0.1"
        log.error(f"Failed to detect local IP: {e}")
    finally:
        s.close()
    return ip


def cidr_from_ip(local_ip: str) -> str:
    parts = local_ip.split(".")
    cidr = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    log.info(f"Using subnet: {cidr}")
    return cidr


def ping_host(ip: str, timeout_s: int = 1) -> bool:
    system = platform.system().lower()
    cmd = ["ping", "-n", "1", "-w", str(int(timeout_s * 1000)), ip] if "windows" in system else ["ping", "-c", "1", "-W", str(timeout_s), ip]
    try:
        res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return res.returncode == 0
    except Exception:
        return False


def ffprobe_validate(rtsp_url: str, timeout_sec: int = 5) -> bool:
    log.info(f"Validating RTSP URL: {rtsp_url}")
    try:
        cmd = [
            FFPROBE_PATH,
            "-v", "error",
            "-rtsp_transport", "tcp",
            "-timeout", str(timeout_sec * 1000000),
            "-i", rtsp_url,
            "-show_entries", "stream=codec_name",
            "-of", "default=nokey=1:noprint_wrappers=1"
        ]
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout_sec)
        log.info(f"ffprobe stdout: {res.stdout.decode(errors='ignore')}")
        log.error(f"ffprobe stderr: {res.stderr.decode(errors='ignore')}")
        return (res.returncode == 0 and b"264" in res.stdout)
    except Exception as e:
        log.error(f"ffprobe failed: {e}")
        return False


async def check_port_open(ip: str, port: int, timeout: float = 0.5) -> bool:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        writer.close()
        await writer.wait_closed()
        log.info(f"Port open: {ip}:{port}")
        return True
    except Exception:
        return False


# ----------------- API Endpoints -----------------

@app.get("/discover")
async def discover(subnet: Optional[str] = None):
    if subnet is None:
        local_ip = get_local_ip()
        subnet = cidr_from_ip(local_ip)

    log.info(f"Starting discovery on {subnet}")
    net = ipaddress.ip_network(subnet, strict=False)
    hosts = [str(ip) for ip in net.hosts()]
    alive = []

    loop = asyncio.get_event_loop()
    tasks = [loop.run_in_executor(None, ping_host, h, 1) for h in hosts]
    results = await asyncio.gather(*tasks)
    for h, ok in zip(hosts, results):
        if ok:
            alive.append(h)

    log.info(f"Alive hosts: {alive}")

    return {"subnet": subnet, "alive_count": len(alive), "alive_hosts": alive}


@app.get("/get_rtsp")
async def get_rtsp(ip: str, username: Optional[str] = "", password: Optional[str] = ""):
    log.info(f"Checking camera at {ip} with user={username}")
    result = HostResult(ip=ip, alive=True)
    creds = f"{username}:{password}@" if username else ""

    open_ports = []
    for port in COMMON_RTSP_PORTS:
        ok = await check_port_open(ip, port)
        if ok:
            open_ports.append(port)
    result.open_ports = open_ports
    log.info(f"Open ports on {ip}: {open_ports}")

    # Try common RTSP URLs
    for port in (open_ports or COMMON_RTSP_PORTS):
        for pat in COMMON_RTSP_PATTERNS:
            url = pat.format(creds=creds, ip=ip, port=port, password=password)
            result.rtsp_candidates.append(url)
            ok = await asyncio.get_event_loop().run_in_executor(None, ffprobe_validate, url)
            if ok:
                result.rtsp_working.append(url)
                log.info(f"✅ Working RTSP found: {url}")

    result.note = "✅ Found working RTSP stream" if result.rtsp_working else "❌ No working RTSP found"
    return result.dict()


@app.get("/start_stream")
async def start_stream(rtsp_url: str):
    log.info(f"Starting FFmpeg HLS for {rtsp_url}")
    stream_id = str(uuid.uuid4())
    output_path = os.path.join(HLS_FOLDER, stream_id)
    os.makedirs(output_path, exist_ok=True)

    hls_file = os.path.join(output_path, "index.m3u8")

    cmd = [
        "ffmpeg",
        "-i", rtsp_url,
        "-c:v", "copy",
        "-c:a", "aac",
        "-f", "hls",
        "-hls_time", "2",
        "-hls_list_size", "5",
        "-hls_flags", "delete_segments",
        hls_file
    ]

    try:
        subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        log.info(f"FFmpeg started: {cmd}")
    except Exception as e:
        log.error(f"Failed to start FFmpeg: {e}")
        return {"error": str(e)}

    return {"hls_url": f"/hls_streams/{stream_id}/index.m3u8"}


if __name__ == "__main__":
    import uvicorn
    log.info("🚀 Starting Auto RTSP Finder Backend on http://localhost:8000")
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
