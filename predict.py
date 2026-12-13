import math
import re
import sys
import warnings

import joblib
import pandas as pd

from features import build_model_inputs

ARTIFACT_FILE = "Model/vuln_count_models.joblib"
MIN_RATE = 1e-8  # never exactly 0

# Output columns, in the order of the returned five-tuple
OUTPUT_COLUMNS = (
    "target_ghsa_low_count_90d",
    "target_ghsa_moderate_count_90d",
    "target_ghsa_high_count_90d",
    "target_ghsa_critical_count_90d",
    "target_ghsa_unknown_count_90d",
)


# ---------------------------------------------------------------- versions
def version_text(rows):
    """Version per row: 'version' column if present, else the part after '@' in purl."""
    if "version" in rows.columns:
        return rows["version"].astype(str)
    if "purl" in rows.columns:
        return rows["purl"].astype(str).str.extract(r"@([^?#]+)", expand=False)
    return pd.Series([None] * len(rows), index=rows.index)


def semver_key(text):
    """'1.2.3' -> (is_stable, 1, 2, 3). Pre-releases (2.0.0-beta, 1.0rc1, 3.0.0.dev1)
    are marked unstable. Anything that does not start with a number -> None."""
    if text is None or (isinstance(text, float) and math.isnan(text)):
        return None
    m = re.match(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(.*)$", str(text).strip())
    if not m:
        return None
    major, minor, patch, rest = m.groups()
    rest = rest.split("+", 1)[0]               # build metadata (+build.5) does not matter
    is_stable = not re.search(r"[A-Za-z]", rest)
    return (is_stable, int(major), int(minor or 0), int(patch or 0))


def select_row(rows):
    """Pick the highest STABLE semantic version. If the package has no stable
    version, fall back to the highest pre-release (with a warning).
    Ties (same version listed twice) are broken by the newest published_at."""
    keys = [semver_key(v) for v in version_text(rows)]
    stable = [i for i, k in enumerate(keys) if k and k[0]]
    candidates = stable or [i for i, k in enumerate(keys) if k]

    if not stable:
        warnings.warn("No stable version found; using the highest version available.")
    if candidates:
        best = max(keys[i][1:] for i in candidates)          # compare (major, minor, patch)
        tied = [i for i in candidates if keys[i][1:] == best]
    else:
        warnings.warn("No parsable version found; using the last row.")
        tied = list(range(len(rows)))

    if "published_at" in rows.columns:
        dates = pd.to_datetime(rows["published_at"].iloc[tied], errors="coerce", utc=True)
        if dates.notna().any():
            return rows.iloc[[tied[int(dates.reset_index(drop=True).idxmax())]]]
    return rows.iloc[[tied[-1]]]


# ---------------------------------------------------------------- model
_BUNDLE = None


def _load_bundle():
    global _BUNDLE
    if _BUNDLE is None:                      # load the models once, reuse on later calls
        _BUNDLE = joblib.load(ARTIFACT_FILE)
    return _BUNDLE


def poisson_breakdown(lam):
    p = [math.exp(k * math.log(lam) - lam - math.lgamma(k + 1)) * 100 for k in range(3)]
    return f"P(0)={p[0]:5.1f}%  P(1)={p[1]:5.1f}%  P(2)={p[2]:5.1f}%  P(>=3)={max(0, 100 - sum(p)):5.1f}%"


def predict_rates(rows: pd.DataFrame) -> pd.DataFrame:
    """One-row DataFrame out: the five predicted counts (floats) for the chosen version."""
    if rows is None or rows.empty:
        raise ValueError("Input DataFrame is empty.")

    bundle = _load_bundle()
    row = select_row(rows.reset_index(drop=True))
    X = build_model_inputs(row).reindex(columns=bundle["input_columns"])

    print(f"Selected version: {version_text(row).iloc[0]}", file=sys.stderr)
    record = {}
    missing = [t for t in OUTPUT_COLUMNS if t not in bundle["models"]]
    if missing:
        raise KeyError(f"Models missing for {missing}; available: {list(bundle['models'])}")
    for target in OUTPUT_COLUMNS:
        rate = float(bundle["models"][target].predict(X)[0])
        record[target] = round(max(rate, MIN_RATE), 8)
    return pd.DataFrame([record])


def predict(rows: pd.DataFrame) -> tuple:
    """CSV rows of ONE package (several versions) -> five-tuple of predicted counts (floats)
    in the order of OUTPUT_COLUMNS (low, moderate, high, critical, unknown)
    for its highest stable semantic version."""
    rates = predict_rates(rows)
    return tuple(float(rates[t].iloc[0]) for t in OUTPUT_COLUMNS)


# ---------------------------------------------------------------- CLI
if __name__ == "__main__":
    in_file = sys.argv[1] if len(sys.argv) > 1 else "xz.csv"
    out_file = sys.argv[2] if len(sys.argv) > 2 else "result.csv"

    result = predict_rates(pd.read_csv(in_file))   # one row, the five float columns
    result.to_csv(out_file, index=False)

    for target in OUTPUT_COLUMNS:
        rate = float(result[target].iloc[0])
        print(f"{target:32s} {rate:.6f} | {poisson_breakdown(rate)}")
    print(f"\n(low, moderate, high, critical, unknown) = {tuple(float(result[t].iloc[0]) for t in OUTPUT_COLUMNS)}")