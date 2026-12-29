"""Downloads a public Windows event dataset to data/public/, which is not in git.

    venv\\Scripts\\python.exe tests\\get_public_data.py dev      the file the parser was built with
    venv\\Scripts\\python.exe tests\\get_public_data.py final    the first final file. Seen since then, so a development file now
    venv\\Scripts\\python.exe tests\\get_public_data.py unseen1  opened only after the three new rules were frozen
    venv\\Scripts\\python.exe tests\\get_public_data.py unseen2  the same

Source: github.com/OTRF/Security-Datasets, MIT licence, fixed at one commit. The SHA-256 of each zip is checked before it is opened.
"""
import hashlib
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

COMMIT = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
URL = f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{COMMIT}/datasets/atomic/windows/"
FILES = {"dev": ("lateral_movement/host/empire_wmic_add_user_backdoor", "88502d9a8d90f17aa638d7331120d52e7295480ea5fc4a156463399181d1c6e1"),
         "final": ("lateral_movement/host/purplesharp_ad_playbook_I", "2a2d80e7b8d8ee6821a1754118f3ab908b4bac84cf4ed3d018e281f631bd2870"),
         "unseen1": ("discovery/host/empire_find_localadmin_smb_svcctl_OpenSCManager", ""),
         "unseen2": ("lateral_movement/host/empire_smbexec_dcerpc_smb_svcctl", "")}
FOLDER = Path(__file__).resolve().parent.parent / "data" / "public"
MOST = 100 * 1024 * 1024


def download(which):
    name, expected = FILES[which]
    with urllib.request.urlopen(f"{URL}{name}.zip", timeout=60) as answer:
        data = answer.read(MOST)
    if hashlib.sha256(data).hexdigest() != expected:
        sys.exit("The download is not the expected file. Nothing was saved.")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        inside = [x for x in archive.infolist() if x.filename.endswith(".json")]
        if len(inside) != 1 or inside[0].file_size > MOST:
            sys.exit("The zip does not hold one JSON file of the expected size. Nothing was saved.")
        FOLDER.mkdir(parents=True, exist_ok=True)
        path = FOLDER / f"{name.rpartition('/')[2]}.json"  # our own name, never a path from the zip
        path.write_bytes(archive.read(inside[0]))
    print(f"Saved {path} ({path.stat().st_size:,} bytes)")


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in FILES:
        sys.exit(__doc__)
    download(sys.argv[1])
