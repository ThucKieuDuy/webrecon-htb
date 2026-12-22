"""Defensive JSONL streaming reader shared across external tool output parsers."""

import json
import logging
from pathlib import Path
from typing import Any, Dict, Iterator, Tuple

logger = logging.getLogger("recon.parsers")


def iter_jsonl_records(jsonl_file: Path) -> Iterator[Tuple[int, Dict[str, Any]]]:
    """Yield (line_number, parsed_dict) for each valid JSON object line in a JSONL file.

    Skips blank lines, truncated/malformed JSON lines, and non-dict records,
    logging a warning with filename and line number instead of crashing.
    """
    if not jsonl_file.is_file():
        return

    with open(jsonl_file, "r", encoding="utf-8", errors="ignore") as f:
        for line_no, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line:
                continue

            try:
                data = json.loads(line)
            except json.JSONDecodeError as exc:
                logger.warning(
                    "Skipping malformed JSONL line in %s at line %d: %s",
                    jsonl_file.name,
                    line_no,
                    exc,
                )
                continue

            if not isinstance(data, dict):
                logger.warning(
                    "Skipping non-object JSONL record in %s at line %d (got %s)",
                    jsonl_file.name,
                    line_no,
                    type(data).__name__,
                )
                continue

            yield line_no, data
