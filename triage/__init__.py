"""Log-agnostic severity triage. Entry point: analyze(filename, bytes)."""
from .formats import load_any
from .engine import triage


def analyze(name: str, data: bytes, seed: int = 42):
    """Returns (lines DataFrame, incidents DataFrame, info dict) for any supported log file."""
    if not data or not data.strip():
        raise ValueError("the file is empty")
    kind, df, info = load_any(name, data)
    if len(df) == 0:
        raise ValueError("no log lines could be read from this file")
    if kind == "beth":
        from . import beth
        if not beth.available():
            raise RuntimeError("BETH model not trained yet: run  python train_beth_model.py --data <BETH csv folder>")
        lines, inc = beth.triage_beth(df)
        info["engine"] = "Isolation Forest trained on BETH"
    else:
        lines, inc = triage(df, seed)
        info["engine"] = "Rules + per-file Isolation Forest"
    info["lines"] = len(lines)
    return lines, inc, info
