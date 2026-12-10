"""Friday backup for the Finance Director.
Copies the (already encrypted) state file to a dated file with a SHA-256 checksum.
Put the output on an external drive, disconnect it, and lock it in the fireproof safe.
Usage: python scripts/backup.py /path/to/external-drive
"""
import sys, shutil, hashlib, datetime, pathlib, os
src = pathlib.Path(os.environ.get("BUILDMARK_STATE", pathlib.Path(__file__).parent.parent / "api" / "data" / "state.json"))
dest = pathlib.Path(sys.argv[1]); dest.mkdir(parents=True, exist_ok=True)
stamp = datetime.datetime.now().strftime("%Y-%m-%d_%H%M")
out = dest / f"buildmark-state-{stamp}.bak"
shutil.copy2(src, out)
digest = hashlib.sha256(out.read_bytes()).hexdigest()
(dest / f"buildmark-state-{stamp}.sha256").write_text(f"{digest}  {out.name}\n")
print("Backup written:", out, "\nSHA-256:", digest, "\nNow unplug the drive and lock it in the safe.")
