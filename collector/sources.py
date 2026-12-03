"""Downloads of the public data the feed is built from, cached under `feeds/.cache/`."""
import csv
import gzip
import io
import json
import os
import shutil
import subprocess
import time
import zipfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path


def parse_kev(data: bytes) -> set:
    return {v["cveID"] for v in json.loads(data).get("vulnerabilities", [])}


def parse_epss(data: bytes) -> dict:
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    lines = [line for line in io.StringIO(data.decode()) if not line.startswith("#")]
    return {row["cve"]: float(row["epss"]) for row in csv.DictReader(lines)}


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URLS = ["https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
             "https://epss.cyentia.com/epss_scores-current.csv.gz"]
USER_AGENT = "Freshlock-feeds/1"
KEPT_FIELDS = ["id", "published", "lastModified", "vulnStatus", "cveTags", "configurations"]
KEPT_METRICS = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]
PAGE = 2000
WINDOW_DAYS = 120


def trim(item: dict) -> dict:
    """The parts of an NVD record the build reads: about a third of its size."""
    cve = item["cve"]
    out = {k: cve[k] for k in KEPT_FIELDS if k in cve}
    out["descriptions"] = [d for d in cve.get("descriptions", []) if d.get("lang") == "en"]
    out["references"] = [{"url": r["url"]} for r in cve.get("references", []) if r.get("url")]
    out["metrics"] = {}
    for key in KEPT_METRICS:
        for m in (cve.get("metrics") or {}).get(key, []):
            data = m.get("cvssData", {})
            out["metrics"].setdefault(key, []).append({
                "type": m.get("type"), "baseSeverity": m.get("baseSeverity"),
                "cvssData": {k: data[k] for k in ("baseSeverity", "baseScore") if k in data}})
    return {"cve": out}


def merge(chunks) -> list:
    """Records by CVE ID, later chunks (deltas) replacing earlier ones."""
    merged = {}
    for chunk in chunks:
        for item in chunk:
            merged[item["cve"]["id"]] = item
    return list(merged.values())


def github_headers(environ=None) -> dict:
    """GitHub's API limits anonymous calls per IP, and runners share IPs: use the workflow's token if there is one."""
    token = (os.environ if environ is None else environ).get("GITHUB_TOKEN")
    return {"Authorization": f"Bearer {token}"} if token else {}


def _get(url, headers=None, timeout=120, attempts=5):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            if attempt == attempts - 1:
                raise
        except OSError:  # URLError, connection resets, and socket.timeout (not a TimeoutError before 3.10)
            if attempt == attempts - 1:
                raise
        time.sleep(10 * (attempt + 1))
    return None


class NVD:
    """The whole NVD CVE set, downloaded once in pages and then kept current with last-modified windows."""

    def __init__(self, cache: Path, api_key=None, log=print):
        self.dir = Path(cache) / "nvd"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.api_key, self.log = api_key, log
        self.spacing = 0.7 if api_key else 6.5
        self.last = 0.0

    def _query(self, **params):
        wait = self.spacing - (time.time() - self.last)
        if wait > 0:
            time.sleep(wait)
        self.last = time.time()
        headers = {"apiKey": self.api_key} if self.api_key else {}
        return json.loads(_get(f"{NVD_API}?{urllib.parse.urlencode(params)}", headers))

    def _state(self):
        path = self.dir / "state.json"
        return json.loads(path.read_text()) if path.exists() else {}

    def _save_state(self, state):
        (self.dir / "state.json").write_text(json.dumps(state))

    @staticmethod
    def _write(path, items):
        path.write_bytes(gzip.compress(json.dumps([trim(i) for i in items]).encode()))

    def sync(self):
        state = self._state()
        started = datetime.now(timezone.utc)
        if not state.get("complete"):
            index = state.get("next", 0)
            while True:
                page = self._query(startIndex=index, resultsPerPage=PAGE)
                self._write(self.dir / f"page-{index:07d}.json.gz", page["vulnerabilities"])
                total = page["totalResults"]
                index += PAGE
                self.log(f"NVD: {min(index, total)}/{total}")
                self._save_state({"next": index, "startedAt": state.get("startedAt", started.isoformat())})
                if index >= total:
                    break
            state = {"complete": True, "syncedAt": self._state().get("startedAt", started.isoformat())}
            self._save_state(state)
        since = datetime.fromisoformat(state["syncedAt"])
        while since < started:
            until = min(since + timedelta(days=WINDOW_DAYS), started)
            items, index = [], 0
            while True:
                page = self._query(lastModStartDate=since.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                                   lastModEndDate=until.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                                   startIndex=index, resultsPerPage=PAGE)
                items += page["vulnerabilities"]
                index += PAGE
                if index >= page["totalResults"]:
                    break
            stamp = until.strftime("%Y%m%dT%H%M%S")
            self._write(self.dir / f"delta-{stamp}.json.gz", items)
            self.log(f"NVD: {len(items)} changed up to {stamp}")
            since = until
            self._save_state({"complete": True, "syncedAt": until.isoformat()})

    def items(self):
        def load(path):
            return json.loads(gzip.decompress(path.read_bytes()))
        files = sorted(self.dir.glob("page-*.json.gz")) + sorted(self.dir.glob("delta-*.json.gz"))
        return merge(load(p) for p in files)


class CVEList:
    """cvelistV5 records for the CVEs NVD hasn't analysed, read from the project's nightly archive (one ~700 MB
    download a day, instead of tens of thousands of requests). The asset is a zip holding `cves.zip`."""

    RELEASES = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"
    MAX_AGE = 20 * 3600

    def __init__(self, cache: Path, offline=False, log=print):
        self.dir = Path(cache) / "cvelist"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.offline, self.log = offline, log
        self.archive = None
        self.names = None

    def _download(self):
        release = json.loads(_get(self.RELEASES, github_headers()))
        asset = next(a for a in release["assets"] if "all_CVEs_at_midnight" in a["name"])
        part = self.dir / "all.zip.part"
        self.log(f"CVE List: downloading {asset['name']} ({asset['size'] // 1_000_000} MB)")
        subprocess.run(["curl", "-fsSL", "--retry", "8", "--retry-all-errors", "--retry-delay", "10", "-C", "-",
                        "-A", USER_AGENT, "-o", str(part), asset["browser_download_url"]], check=True)
        part.replace(self.dir / "all.zip")
        (self.dir / "cves.zip").unlink(missing_ok=True)

    def _open(self):
        if self.names is not None:
            return
        self.names = {}
        outer = self.dir / "all.zip"
        stale = not outer.exists() or time.time() - outer.stat().st_mtime > self.MAX_AGE
        if stale and not self.offline:
            self._download()
        if not outer.exists():
            self.log("CVE List: no archive; unanalysed CVEs are left out")
            return
        inner = self.dir / "cves.zip"
        if not inner.exists():
            with zipfile.ZipFile(outer) as z:
                nested = [n for n in z.namelist() if n.endswith(".zip")]
                if nested:
                    with z.open(nested[0]) as source, open(inner, "wb") as target:
                        shutil.copyfileobj(source, target)
                else:
                    shutil.copyfile(outer, inner)
        self.archive = zipfile.ZipFile(inner)
        for name in self.archive.namelist():
            base = name.rsplit("/", 1)[-1]
            if base.startswith("CVE-") and base.endswith(".json"):
                self.names[base[:-5]] = name

    def prefetch(self, ids):
        self._open()
        self.log(f"CVE List: {len(ids)} records wanted, {sum(i in self.names for i in ids)} in the archive")

    def get(self, cve_id, default=None):
        self._open()
        name = self.names.get(cve_id)
        return json.loads(self.archive.read(name)) if name else default


def fetch_kev(cache: Path) -> set:
    data = _get(KEV_URL)
    (Path(cache) / "kev.json").write_bytes(data)
    return parse_kev(data)


def fetch_epss(cache: Path) -> dict:
    for url in EPSS_URLS:
        try:
            data = _get(url, attempts=2)
        except OSError:
            continue
        if data:
            (Path(cache) / "epss.csv.gz").write_bytes(data)
            return parse_epss(data)
    raise RuntimeError("EPSS scores could not be downloaded")
