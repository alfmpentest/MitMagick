"""Regenerate the fixtures that contain control characters / binary data, so they
are reproducible and reviewable (the bytes themselves are awkward to edit by
hand). Run:  python3 tests/fixtures/_gen_binary_fixtures.py

Produces:
  svn_entries   — old pre-1.7 .svn/entries (\\x0c-separated records)
  git_index     — a real DIRC v2 .git/index with two tracked paths
"""
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))


def write_svn_entries():
    # Records are form-feed separated. First record = the directory itself
    # (empty name → skipped). A bare version-header record (kind not file/dir)
    # is also excluded. Children carry name on line 1, kind on line 2.
    self_dir = "\n" "dir\n" "\n" "https://svn.example.com/repo/trunk/webapp\n"
    version_header = "12\n" "unknown\n"          # kind != file/dir → excluded
    child_dir = "admin\n" "dir\n"
    child_file = "config.php\n" "file\n"
    text = "\x0c".join([self_dir, version_header, child_dir, child_file])
    with open(os.path.join(HERE, "svn_entries"), "w", encoding="utf-8") as f:
        f.write(text)


def _dirc_entry(name: bytes) -> bytes:
    stat = b"\x00" * 40                 # 10 x uint32 stat fields (zeroed)
    sha = b"\x11" * 20                  # fake object id
    flags = struct.pack(">H", len(name) & 0x0FFF)
    base = stat + sha + flags + name    # 60 + 2 + len(name)
    entry_len = (len(base) + 8) & ~7    # NUL-pad to mult of 8, ≥1 NUL
    return base + b"\x00" * (entry_len - len(base))


def write_git_index():
    names = [b"app.py", b"templates/index.html"]
    body = b"".join(_dirc_entry(n) for n in names)
    header = b"DIRC" + struct.pack(">II", 2, len(names))
    with open(os.path.join(HERE, "git_index"), "wb") as f:
        f.write(header + body)


if __name__ == "__main__":
    write_svn_entries()
    write_git_index()
    print("wrote svn_entries, git_index")
