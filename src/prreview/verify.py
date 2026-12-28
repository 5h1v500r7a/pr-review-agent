"""Deterministic checks on model findings.

A small model will sometimes invent a bug, quote code that is not in the diff, or cite the wrong
line. Instead of trusting it, every finding must be anchored to a real changed line:
  * the quoted evidence has to appear in the file's diff (whitespace-insensitive);
  * the line number is corrected to the line where the evidence actually is;
  * findings we cannot anchor are dropped, with the reason kept for the report.
"""
from pydantic import ValidationError

from .diffparse import FileDiff, normalize
from .models import SEVERITY_ORDER, Finding

MAX_LINE_DRIFT = 15
LINE_SNAP = 2  # an uncited-evidence finding may be this many lines off a changed line


def _cmp(s: str) -> str:
    """Comparison form: normalized whitespace, no backslashes. Models often double-escape quotes when
    they put code inside JSON (\\" instead of "), which would otherwise make real quotes look fake."""
    return normalize(s).replace("\\", "")


def _candidates(fd: FileDiff, ev: str) -> tuple[list[int], bool]:
    """Lines whose text contains the evidence. Prefer changed lines over context lines."""
    ev = _cmp(ev)
    for table, changed in ((fd.added, True), (fd.visible, False)):
        hits = [n for n, t in table.items() if ev in _cmp(t) or (len(_cmp(t)) >= 8 and _cmp(t) in ev)]
        if hits:
            return hits, changed
    return [], False


def verify_findings(raw: list[dict], diffs: dict[str, FileDiff]) -> tuple[list[dict], list[dict]]:
    verified: list[Finding] = []
    dropped: list[dict] = []

    def drop(item, reason):
        dropped.append({"finding": item, "reason": reason})

    for item in raw:
        try:
            f = Finding(**item)
        except (ValidationError, TypeError):
            drop(item, "malformed finding")
            continue
        fd = diffs.get(f.file)
        if fd is None:
            drop(item, "file is not part of this pull request")
            continue
        ev = normalize(f.evidence)
        if len(ev) < 3:
            # No quote. Small models often leave it out even when the finding is right, so anchor on the
            # cited line instead: it must be a line this PR added, or within LINE_SNAP lines of one (models
            # are often off by a line or two). The real text of that line is filled in as the evidence.
            near = sorted((abs(n - f.line), n) for n in fd.added if abs(n - f.line) <= LINE_SNAP)
            if near:
                line = near[0][1]
                verified.append(f.model_copy(update={"line": line, "evidence": fd.added[line].strip()[:500]}))
            else:
                drop(item, "no quoted evidence and the cited line is not near a changed line")
            continue
        hits, _changed = _candidates(fd, ev)
        if not hits:
            drop(item, "quoted evidence does not appear in the diff")
            continue
        line = min(hits, key=lambda n: abs(n - f.line))
        if abs(line - f.line) > MAX_LINE_DRIFT:
            drop(item, "cited line is far from where the evidence appears")
            continue
        verified.append(f.model_copy(update={"line": line}))

    # De-duplicate: same file+line+category keeps the most severe.
    best: dict[tuple, Finding] = {}
    for f in verified:
        key = (f.file, f.line, f.category)
        if key not in best or SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[best[key].severity]:
            best[key] = f
    out = sorted(best.values(), key=lambda f: (f.file, f.line))
    return [{**f.model_dump(), "id": f"{f.file}:{f.line}:{f.category}"} for f in out], dropped
