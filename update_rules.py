"""
OpenScan Glass-Box — Community YARA Rules Downloader & Validator
Downloads curated, high-signal open-source YARA rules from Neo23x0/signature-base
(Apache-2.0 / Detection Rule License) and validates every file with yara-python
before saving into rules/community/.
"""
from __future__ import annotations

import os
import sys
import urllib.request
import yara

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
COMMUNITY_DIR = os.path.join(BASE_DIR, "rules", "community")

# Curated high-signal, standalone YARA rule files from Neo23x0/signature-base
COMMUNITY_SOURCES = {
    "sigbase_webshells.yar": "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_webshells.yar",
    "sigbase_mal_scripts.yar": "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_mal_scripts.yar",
    "sigbase_encoded_ps.yar": "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_powershell_susp.yar",
    "sigbase_mimikatz.yar": "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_mimikatz.yar",
    "sigbase_susp_office.yar": "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_maldoc.yar",
    "sigbase_loaders.yar": "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_loaders.yar",
}


def update_community_rules(target_dir: str = COMMUNITY_DIR) -> dict:
    os.makedirs(target_dir, exist_ok=True)
    updated = []
    skipped = []

    for filename, url in COMMUNITY_SOURCES.items():
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "OpenScan-GlassBox/2.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                content = resp.read().decode("utf-8", errors="replace")

            # Validate compilation with yara-python (providing common external variables used by signature-base)
            try:
                yara.compile(
                    source=content,
                    externals={
                        "filepath": "",
                        "filename": "",
                        "extension": "",
                        "filetype": "",
                        "owner": "",
                    },
                )
            except Exception as comp_err:
                skipped.append({"file": filename, "reason": f"Compile failed: {comp_err}"})
                continue

            out_path = os.path.join(target_dir, filename)
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(content)
            rule_cnt = sum(1 for ln in content.splitlines() if ln.strip().startswith("rule "))
            updated.append({"file": filename, "rules": rule_cnt, "source": url})
        except Exception as exc:
            skipped.append({"file": filename, "reason": str(exc)})

    return {"updated": updated, "skipped": skipped, "target_dir": target_dir}


if __name__ == "__main__":
    print("Updating community YARA rules from Neo23x0/signature-base...")
    res = update_community_rules()
    for u in res["updated"]:
        print(f"  [OK]   {u['file']} ({u['rules']} rules)")
    for s in res["skipped"]:
        print(f"  [SKIP] {s['file']} -> {s['reason']}")
    print(f"\nDone! {len(res['updated'])} rule files saved to {res['target_dir']}")
