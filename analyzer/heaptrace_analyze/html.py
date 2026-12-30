"""Generation of the standalone HTML page (day 3, task 12).

The page is assembled from three files in the viewer/ directory:
  template.html   page structure
  viewer.css      styles
  viewer.js       behavior (no library)
Their contents and the data (JSON, see export.py) are inserted into the template at
generation time: the produced file needs no external resource and opens
offline. To change the appearance, just edit viewer/ and rerun
`heaptrace analyze <log> --html <file>`.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from .analysis import Analysis
from .export import MAX_EVENTS, build_page_data, to_json

#: viewer/ directory of the repository (next to analyzer/).
VIEWER_DIR = Path(__file__).resolve().parents[2] / "viewer"

_TOKEN = re.compile(r"__HEAPTRACE_(CSS|JS|DATA)__")


def render_html(
    analysis: Analysis,
    name: str = "",
    max_events: int = MAX_EVENTS,
    viewer_dir: Optional[Path] = None,
) -> str:
    """Returns the text of the complete page."""
    directory = Path(viewer_dir) if viewer_dir else VIEWER_DIR
    template = (directory / "template.html").read_text(encoding="utf-8")
    parts = {
        "CSS": (directory / "viewer.css").read_text(encoding="utf-8"),
        "JS": (directory / "viewer.js").read_text(encoding="utf-8"),
        "DATA": to_json(build_page_data(analysis, name, max_events)),
    }
    # Single pass: the inserted content is never reinterpreted as a token.
    return _TOKEN.sub(lambda m: parts[m.group(1)], template)


def write_html(
    path: str,
    analysis: Analysis,
    name: str = "",
    max_events: int = MAX_EVENTS,
    viewer_dir: Optional[Path] = None,
) -> None:
    """Writes the page to `path`. Raises OSError if the file cannot be written."""
    page = render_html(analysis, name, max_events, viewer_dir)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(page)
