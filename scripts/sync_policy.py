"""Rewrite the Command Centre's screening patterns from api/policy.py so the two never drift."""
import re, pathlib, sys
root = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(root / "api"))
import policy
f = root / "command-center" / "index.html"
html = f.read_text(encoding="utf8")
new = re.sub(r"const FORBIDDEN=\[.*?\];\nconst hits", lambda m: "const FORBIDDEN=" + policy.js_array() + ";\nconst hits", html, flags=re.S)
f.write_text(new, encoding="utf8"); print("synced", len(policy.FORBIDDEN_PATTERNS), "patterns")
