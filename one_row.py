"""Keep only the newest version of each package and save it to a new CSV.

Usage:
    python latest_versions.py input.csv output.csv [--by date|semver]

--by date   (default) newest = most recently published (published_at)
--by semver           newest = highest version number (1.10.0 > 1.9.3);
                      stable releases rank above pre-releases (2.0.0 > 2.0.0-beta);
                      ties or unparseable versions fall back to published_at
"""
import argparse
import re

import pandas as pd


def purl_without_version(purl_col: pd.Series) -> pd.Series:
    """'pkg:npm/@scope/name@1.2.3?x=y' -> 'pkg:npm/@scope/name'."""
    text = purl_col.astype(str).str.split("#").str[0].str.split("?").str[0]
    return text.str.rsplit("@", n=1).str[0]


def version_of(purl_col: pd.Series) -> pd.Series:
    """'pkg:npm/@scope/name@1.2.3?x=y' -> '1.2.3'."""
    text = purl_col.astype(str).str.split("#").str[0].str.split("?").str[0]
    return text.str.rsplit("@", n=1).str[1]


def semver_key(text):
    """'1.2.3' -> (1, 2, 3, 1); '2.0.0-beta' -> (2, 0, 0, 0); junk -> (-1, -1, -1, -1)."""
    m = re.match(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(.*)$", str(text).strip())
    if not m:
        return (-1, -1, -1, -1)
    major, minor, patch, rest = m.groups()
    is_stable = 0 if re.search(r"[A-Za-z]", rest) else 1
    return (int(major), int(minor or 0), int(patch or 0), is_stable)


def latest_per_package(df: pd.DataFrame, by: str = "date") -> pd.DataFrame:
    work = df.copy()
    work["_package"] = purl_without_version(work["purl"])
    work["_published"] = pd.to_datetime(work["published_at"], errors="coerce", utc=True)

    if by == "semver":
        keys = version_of(work["purl"]).map(semver_key)
        work[["_v1", "_v2", "_v3", "_stable"]] = pd.DataFrame(keys.tolist(), index=work.index)
        order = ["_package", "_v1", "_v2", "_v3", "_stable", "_published"]
    else:
        order = ["_package", "_published"]

    work = work.sort_values(order, na_position="first")
    latest = work.groupby("_package", sort=False).tail(1)
    return latest.drop(columns=[c for c in latest.columns if c.startswith("_")]).reset_index(drop=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input")
    ap.add_argument("output")
    ap.add_argument("--by", choices=["date", "semver"], default="date")
    args = ap.parse_args()

    data = pd.read_csv(args.input, low_memory=False)
    result = latest_per_package(data, by=args.by)
    result.to_csv(args.output, index=False)
    print(f"{len(data)} rows -> {len(result)} packages (newest by {args.by}) saved to {args.output}")