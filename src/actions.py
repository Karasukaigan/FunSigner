import json
from typing import List, Optional, Tuple, Union
from pathlib import Path


def parse_actions(file_or_str: Union[str, Path]) -> Tuple[List[int], List[int]]:
    """Parse the top-level actions array from JSON, extracting at and pos lists."""
    if isinstance(file_or_str, Path) or (
        isinstance(file_or_str, str) and Path(file_or_str).is_file()
    ):
        with open(file_or_str, "r", encoding="utf-8") as f:
            data = json.load(f)
    else:
        data = json.loads(file_or_str)

    actions = data.get("actions", [])
    ats = [a["at"] for a in actions]
    poses = [a["pos"] for a in actions]
    return ats, poses


def write_actions(
    file_or_str: Union[str, Path],
    ats: Optional[List[int]] = None,
    poses: Optional[List[int]] = None,
    compact: bool = False,
):
    """Overwrite at and/or pos values in the top-level actions array of a JSON file or string."""
    is_file = isinstance(file_or_str, Path) or (
        isinstance(file_or_str, str) and Path(file_or_str).is_file()
    )

    if is_file:
        with open(file_or_str, "r", encoding="utf-8") as f:
            data = json.load(f)
    else:
        data = json.loads(file_or_str)

    actions = data.get("actions", [])
    n = len(actions)

    if ats is not None and len(ats) != n:
        raise ValueError(f"ats length {len(ats)} does not match actions count {n}")
    if poses is not None and len(poses) != n:
        raise ValueError(f"poses length {len(poses)} does not match actions count {n}")

    for i, action in enumerate(actions):
        if ats is not None:
            action["at"] = ats[i]
        if poses is not None:
            action["pos"] = poses[i]

    kwargs = {"ensure_ascii": False}
    if compact:
        kwargs["separators"] = (",", ":")
    else:
        kwargs["indent"] = 2

    if is_file:
        with open(file_or_str, "w", encoding="utf-8") as f:
            json.dump(data, f, **kwargs)
    else:
        return json.dumps(data, **kwargs)
