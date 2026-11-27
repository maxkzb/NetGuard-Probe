"""Build a self-contained portable Windows dashboard and SSH lab executable."""

import argparse
import importlib.metadata
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Build this artifact on Windows")
    output = args.output.resolve()
    work = args.work.resolve()
    output.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--onefile",
            "--name",
            "NetGuard",
            "--distpath",
            str(output),
            "--workpath",
            str(work / "build"),
            "--specpath",
            str(work),
            "--add-data",
            str(ROOT / "triage/web") + ";triage/web",
            "--add-data",
            str(ROOT / "netlab/sample_attack.pcap") + ";netlab",
            str(ROOT / "netguard.py"),
        ],
        cwd=ROOT,
        check=True,
    )
    for name in ["Start-NetGuard.cmd", "Start-Honeypot-Lab.cmd"]:
        shutil.copy2(ROOT / name, output / name)
    shutil.copy2(ROOT / "docs/HONEYPOT-QUICKSTART-PL.md", output / "START-TUTAJ.md")
    licenses = output / "third-party-licenses"
    licenses.mkdir(exist_ok=True)
    notices = [
        "NetGuard Triage portable build: bundled third-party software.",
        "",
        "Python runtime: https://www.python.org/",
        "Paramiko source (LGPL): https://github.com/paramiko/paramiko/tree/3.5.1",
        "PyInstaller bootloader: https://pyinstaller.org/ (GPL with distribution exception).",
        "",
    ]
    for package in [
        "paramiko",
        "cryptography",
        "bcrypt",
        "PyNaCl",
        "cffi",
        "pycparser",
        "pyinstaller",
    ]:
        distribution = importlib.metadata.distribution(package)
        notices.append(f'{distribution.metadata["Name"]} {distribution.version}')
        for file in distribution.files or []:
            if ".dist-info" in str(file) and (
                "license" in file.name.lower() or "copying" in file.name.lower()
            ):
                source = distribution.locate_file(file)
                if source.is_file():
                    shutil.copy2(source, licenses / (package + "-" + file.name))
    python_license = Path(sys.base_prefix) / "LICENSE.txt"
    if python_license.is_file():
        shutil.copy2(python_license, licenses / "Python-LICENSE.txt")
    (output / "THIRD-PARTY.txt").write_text("\n".join(notices) + "\n", encoding="utf-8")
    print(f"Portable application ready: {output}", flush=True)


if __name__ == "__main__":
    main()
