"""Parse unified diffs and render them with new-file line numbers for the model."""
import re
from dataclasses import dataclass, field

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass
class DiffLine:
    kind: str  # '+', '-', ' '
    old: int | None
    new: int | None
    text: str


@dataclass
class FileDiff:
    path: str
    lines: list[DiffLine] = field(default_factory=list)

    @property
    def added(self) -> dict[int, str]:
        return {l.new: l.text for l in self.lines if l.kind == "+" and l.new is not None}

    @property
    def visible(self) -> dict[int, str]:
        """New-side lines the reviewer can see: added lines plus context."""
        return {l.new: l.text for l in self.lines if l.kind in "+ " and l.new is not None}


def parse_file_diff(path: str, text: str) -> FileDiff:
    fd = FileDiff(path=path)
    old = new = None
    for raw in text.splitlines():
        m = HUNK_RE.match(raw)
        if m:
            old, new = int(m.group(1)), int(m.group(2))
            continue
        if old is None:  # still in the header (diff --git, index, ---, +++)
            continue
        if raw.startswith("\\"):  # "\ No newline at end of file"
            continue
        kind, body = (raw[:1], raw[1:]) if raw[:1] in "+- " else (" ", raw)
        if kind == "+":
            fd.lines.append(DiffLine("+", None, new, body))
            new += 1
        elif kind == "-":
            fd.lines.append(DiffLine("-", old, None, body))
            old += 1
        else:
            fd.lines.append(DiffLine(" ", old, new, body))
            old += 1
            new += 1
    return fd


def render_numbered(fd: FileDiff, max_lines: int = 500) -> str:
    """Render like `L  12 + code` so the model can cite exact new-file line numbers."""
    out = []
    for i, l in enumerate(fd.lines):
        if i >= max_lines:
            out.append(f"[diff truncated: {len(fd.lines) - max_lines} more lines not shown]")
            break
        if l.kind == "-":
            out.append(f"       - {l.text}")
        else:
            out.append(f"L{l.new:>4} {l.kind} {l.text}")
    return "\n".join(out)


_PREFIX_RE = re.compile(r"^\s*L\s*\d+\s*[+\- ]\s")  # "L  12 + " copied from our rendering


def normalize(text: str) -> str:
    """Whitespace-insensitive form for comparing model evidence with real code."""
    text = _PREFIX_RE.sub("", text.strip().splitlines()[0] if text.strip() else "")
    return re.sub(r"\s+", " ", text).strip()
