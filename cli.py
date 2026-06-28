import sys
import argparse
from pathlib import Path

from src.signer import VERSION, validate_file, collect_files, sign_file, decrypt_file


def main():
    parser = argparse.ArgumentParser(
        prog="FunSigner",
        description="Sign or decrypt funscript/JSON files with hidden text steganography.",
    )
    parser.add_argument(
        "-v", "--version",
        action="version",
        version=f"FunSigner {VERSION}",
    )
    parser.add_argument(
        "path",
        help="File or directory path to process",
    )
    parser.add_argument(
        "-m", "--mode",
        choices=["s", "sign", "d", "decrypt"],
        default="sign",
        nargs="?",
        const="sign",
        help="Operation mode: sign/s (default) or decrypt/d",
    )
    parser.add_argument(
        "-t", "--text",
        help="Signature text (required for sign mode)",
    )
    parser.add_argument(
        "-r", "--recursive",
        action="store_true",
        help="Process subdirectories recursively",
    )
    parser.add_argument(
        "-no", "--no-overwrite",
        action="store_true",
        help="Save as *_signed.ext instead of overwriting original",
    )
    parser.add_argument(
        "-fc", "--fill-creator",
        action="store_true",
        help="Fill creator/topic_creator fields with signature text",
    )
    parser.add_argument(
        "-co", "--compress",
        action="store_true",
        help="Compress output JSON (remove whitespace, indent, newlines)",
    )

    args = parser.parse_args()

    mode_map = {"s": "sign", "sign": "sign", "d": "decrypt", "decrypt": "decrypt"}
    args.mode = mode_map[args.mode]

    if args.mode == "sign" and not args.text:
        parser.error("--text/-t is required for sign mode")

    p = Path(args.path)

    if p.is_file():
        files = [str(p)]
    elif p.is_dir():
        files = collect_files(str(p), recursive=args.recursive)
    else:
        print(f"Error: path not found: {args.path}", file=sys.stderr)
        sys.exit(1)

    if not files:
        print("No .json or .funscript files found.", file=sys.stderr)
        sys.exit(1)

    success_count = 0
    fail_count = 0

    for file_path in files:
        fname = Path(file_path).name
        if args.mode == "sign":
            orig_size = Path(file_path).stat().st_size if args.compress else 0
            ok, msg = sign_file(
                file_path,
                args.text,
                overwrite=not args.no_overwrite,
                fill_creator=args.fill_creator,
                compress=args.compress,
            )
            if ok:
                print(f"[OK] {fname} -> {Path(msg).name}")
                if args.compress:
                    new_size = Path(msg).stat().st_size
                    pct = (1 - new_size / orig_size) * 100
                    print(f"  [COMPRESS] {orig_size:,} -> {new_size:,} bytes ({pct:.1f}% saved)")
                success_count += 1
            else:
                print(f"[SKIP] {fname}: {msg}")
                fail_count += 1
        else:
            ok, msg = decrypt_file(file_path)
            if ok:
                print(f"[OK] {fname}: {msg}")
                success_count += 1
            else:
                print(f"[FAIL] {fname}: {msg}")
                fail_count += 1

    print(f"\nDone: {success_count} succeeded, {fail_count} failed, {len(files)} total.")
    sys.exit(0 if fail_count == 0 else 1)


if __name__ == "__main__":
    main()
