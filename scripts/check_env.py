#!/usr/bin/env python3
"""Standalone environment checker using only Python standard library.

Can be run immediately without pip installing dependencies:
    python3 scripts/check_env.py
"""

import shutil
import subprocess
import sys


TOOLS = [
    ("nmap", "Port Scanning & Service Enumeration", "-V", 1, "sudo apt install -y nmap"),
    ("httpx", "HTTP Fingerprinting & Tech Stack", "-version", 2, "brew install httpx"),
    ("ffuf", "Vhost & Directory Fuzzing", "-V", 3, "brew install ffuf"),
    ("feroxbuster", "Fast Directory Fuzzing", "--version", 3, "brew install feroxbuster"),
    ("katana", "Crawl & JS Endpoint Extraction", "-version", 3, "brew install katana"),
    ("nuclei", "Targeted Vulnerability Scanner", "-version", 3, "brew install nuclei"),
]


def main():
    print("=" * 80)
    print("🔍 KIỂM TRA MÔI TRƯỜNG & BINARY DEPENDENCIES (Standard Library Mode)")
    print("=" * 80)
    print(f"{'Tool':<15} | {'Vai trò trong pipeline':<35} | {'Trạng thái':<12} | {'Phiên bản'}")
    print("-" * 80)

    all_ready = True
    for name, role, vflag, phase, hint in TOOLS:
        path = shutil.which(name)
        if path:
            status = "✓ TÌM THẤY"
            try:
                res = subprocess.run([path, vflag], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=3)
                out = res.stdout.strip()
                if "The httpx command line client" in out:
                    status = "⚠️  XUNG ĐỘT"
                    version = "Phát hiện Python httpx (Cần ProjectDiscovery httpx)"
                    all_ready = False
                else:
                    status = "✓ SẴN SÀNG"
                    version = out.split("\n")[0][:35]
            except Exception:
                version = "Found (Unknown ver)"
        else:
            status = "✗ CHƯA CÀI"
            version = f"Cài đặt: {hint}"
            if phase == 2:
                all_ready = False

        print(f"{name:<15} | {role:<35} | {status:<12} | {version}")

    print("=" * 80)
    print("\n📦 KIỂM TRA PYTHON PACKAGES (requirements.txt):")
    for pkg in ["typer", "rich", "pydantic", "yaml"]:
        try:
            __import__(pkg)
            print(f"  ✓ {pkg:<12}: Đã cài đặt")
        except ImportError:
            print(f"  ✗ {pkg:<12}: Chưa cài đặt (chạy: pip install -r requirements.txt)")

    print("\n" + "=" * 80)
    if all_ready:
        print("🎉 Môi trường tối thiểu cho Giai đoạn 2 (httpx) đã sẵn sàng!")
    else:
        print("⚠️  Cần cài đặt 'httpx' trước khi bước sang Giai đoạn 2.")
    print("=" * 80)


if __name__ == "__main__":
    main()
