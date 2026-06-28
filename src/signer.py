import json
import re
from pathlib import Path
from typing import List, Optional, Tuple

from .actions import parse_actions
from .encoder import encode_to_arrays
from .decoder import decode_from_arrays

VERSION = "1.0.0"
SUPPORTED_EXTENSIONS = {".json", ".funscript"}


def validate_file(file_path: str) -> Tuple[bool, str]:
    """Check file extension, JSON validity, and actions array structure."""
    path = Path(file_path)
    if not path.is_file():
        return False, f"File not found: {file_path}"
    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        return False, f"Unsupported extension: {path.suffix}"
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        return False, f"Invalid JSON: {e}"
    if not isinstance(data, dict):
        return False, "JSON root is not an object"
    if "actions" not in data:
        return False, 'Missing "actions" field'
    actions = data["actions"]
    if not isinstance(actions, list):
        return False, '"actions" is not an array'
    if len(actions) == 0:
        return False, '"actions" array is empty'
    for i, item in enumerate(actions):
        if not isinstance(item, dict):
            return False, f"actions[{i}] is not an object"
        if "at" not in item or "pos" not in item:
            return False, f'actions[{i}] missing "at" or "pos"'
        if not isinstance(item["at"], (int, float)) or not isinstance(item["pos"], (int, float)):
            return False, f"actions[{i}] has non-numeric at/pos"
    return True, ""


def collect_files(path: str, recursive: bool = False) -> List[str]:
    """Collect all .json/.funscript files from a path (file or directory)."""
    p = Path(path)
    if p.is_file():
        if p.suffix.lower() in SUPPORTED_EXTENSIONS:
            return [str(p)]
        return []
    if p.is_dir():
        pattern = "**/*" if recursive else "*"
        files = []
        for ext in SUPPORTED_EXTENSIONS:
            files.extend(p.glob(f"{pattern}{ext}"))
        return sorted(str(f) for f in files if f.is_file())
    return []


def parse_path_input(input_str: str) -> List[str]:
    """Parse multi-path input (quoted, comma-separated) into a list of paths."""
    input_str = input_str.strip()
    if not input_str:
        return []
    if input_str.startswith('"'):
        parts = re.findall(r'"([^"]*)"', input_str)
        return parts if parts else []
    return [input_str]


def sign_file(
    file_path: str,
    text: str,
    overwrite: bool = True,
    fill_creator: bool = False,
    compress: bool = False,
) -> Tuple[bool, str]:
    """Sign a file by embedding text into its actions array. Returns (success, output_path_or_error)."""
    valid, err = validate_file(file_path)
    if not valid:
        return False, err
    try:
        ats, poses = parse_actions(file_path)
        encoded_ats, encoded_poses = encode_to_arrays(text, ats, poses)

        output_path = file_path
        if not overwrite:
            p = Path(file_path)
            output_path = str(p.parent / f"{p.stem}_signed{p.suffix}")

        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        actions = data["actions"]
        for i, action in enumerate(actions):
            action["at"] = encoded_ats[i]
            action["pos"] = encoded_poses[i]

        if fill_creator:
            _fill_creator_fields(data, text)

        with open(output_path, "w", encoding="utf-8") as f:
            if compress:
                json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
            else:
                json.dump(data, f, ensure_ascii=False, indent=2)

        return True, output_path
    except Exception as e:
        return False, str(e)


def decrypt_file(file_path: str) -> Tuple[bool, str]:
    """Extract hidden text from a file's actions array. Returns (success, text_or_error)."""
    valid, err = validate_file(file_path)
    if not valid:
        return False, err
    try:
        ats, poses = parse_actions(file_path)
        result = decode_from_arrays(ats, poses)
        if result:
            return True, result
        return False, "No signature found"
    except Exception as e:
        return False, str(e)


def _fill_creator_fields(data, text: str):
    if isinstance(data, dict):
        for key in list(data.keys()):
            if key in ("creator", "topic_creator"):
                data[key] = text
            else:
                _fill_creator_fields(data[key], text)
    elif isinstance(data, list):
        for item in data:
            _fill_creator_fields(item, text)
