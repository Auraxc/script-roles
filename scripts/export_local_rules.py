#!/usr/bin/env python3
"""Export all 12 rules/*.list files into a single ready-to-paste Loon [Rule] block.

Useful while `script-roles` is local or a private GitHub repository (where Loon's
[Remote Rule] cannot fetch raw URLs directly without public access or auth proxy).

Usage:
  python3 scripts/export_local_rules.py
  python3 scripts/export_local_rules.py --output dist/loon-local-rules.conf
"""

from __future__ import annotations

import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"

DEFAULT_POLICIES: dict[str, str] = {
    "01_Apple_APNs.list": "🔔 Apple APNs",
    "02_Apple_Music.list": "🎵 Apple Music",
    "03_Apple_News.list": "📰 Apple News",
    "04_Apple_TV.list": "📺 Apple TV+",
    "05_Apple_AI_Relay.list": "🤖 Apple AI",
    "06_Apple_AppStore.list": "🛍️ App Store",
    "07_Apple_iCloud_CN.list": "🇨🇳 iCloud CN",
    "08_Apple_iCloud.list": "☁️ iCloud",
    "09_Apple_Account_Pay.list": "🔐 Apple 账号与支付",
    "10_Apple_Maps_Weather.list": "🗺️ Apple 地图与天气",
    "11_Apple_System_CDN.list": "📦 Apple 系统与CDN",
    "12_Apple_Common.list": "🍎 Apple 兜底",
}


def format_inline_rule(line: str, policy: str) -> str:
    """Convert a no-policy remote .list rule into a Loon inline [Rule] line."""
    first_token = line.split(",", 1)[0].strip()
    if first_token in {"IP-CIDR", "IP-CIDR6"}:
        parts = [p.strip() for p in line.split(",")]
        if len(parts) == 3 and parts[2] == "no-resolve":
            return f"{parts[0]},{parts[1]},{policy},no-resolve"
        return f"{parts[0]},{parts[1]},{policy}"
    return f"{line},{policy}"


def build_rules_text() -> str:
    files = sorted(RULES_DIR.glob("*.list"))
    out_lines: list[str] = [
        "# ==============================================================================",
        "# Auto-generated Loon inline [Rule] block from script-roles/rules/*.list",
        "# 请粘贴到 Loon 配置文件 [Rule] 顶部（GEOIP,CN 和 FINAL 之前）",
        "# ==============================================================================",
        "",
    ]

    for path in files:
        policy = DEFAULT_POLICIES.get(path.name, "🍎 Apple 兜底")
        out_lines.append(f"# --- {path.name} -> {policy} ---")
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue
            out_lines.append(format_inline_rule(stripped, policy))
        out_lines.append("")

    return "\n".join(out_lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Export local Loon inline [Rule] block.")
    parser.add_argument(
        "-o",
        "--output",
        type=pathlib.Path,
        help="Optional file path to write the generated rules (defaults to stdout).",
    )
    args = parser.parse_args()

    content = build_rules_text()
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(content, encoding="utf-8")
        print(f"Exported inline Loon rules to {args.output}", file=sys.stderr)
    else:
        print(content)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
