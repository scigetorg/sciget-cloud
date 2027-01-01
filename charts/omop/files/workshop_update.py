"""Update the three changed, public CDM 5.5 workshop files in place."""

from hashlib import sha256
import os
from pathlib import Path
import stat
import tempfile


# The previous and new bytes are both checked. Write the version marker last.
UPDATES = [('Longitudinal exercises.ipynb',
  'b13c4635ad826666ed5fff223a1a82c604e24551a171b0818628a7ee07354e08',
  'ec9a8b72409a1e06877580123660a6262382775d96b4df412a6b70281662d57e',
  [(b'    "**Select the `OMOP (Python 3.13)` kernel** (which includes `psycopg`). The\\n",\n',
    b'    "This notebook uses the **`OMOP (Python 3.13)`** kernel, which includes `psycopg`. The\\n",\n'),
   (b'   "display_name": "Python 3",\n', b'   "display_name": "OMOP (Python 3.13)",\n'),
   (b'   "name": "python3"\n', b'   "name": "omop"\n')]),
 ('START_HERE.md',
  '003e56a8c72b2c2b0cf20f93eb73c7eb64f992a5f9ce5658944cd1829dc7c894',
  'e189442db647b8d3ac441e687910af3148ae84cb9d4d754278a0dd9e3cc82280',
  [(b'  `training_longitudinal`, the notebook detects that cleanly and explains why.\n',
    b'  `training_longitudinal`, the notebook detects that cleanly and explains why.\n  The notebook selects **'
    b'OMOP (Python 3.13)** for its PostgreSQL driver.\n  If you have an older copy, use the separate folder opt'
    b'ion in step 1 to open\n  the updated notebook and keep your previous work.\n')]),
 ('WORKSHOP_VERSION',
  'a4278a13d6191ae03e196dedf71d9dba720bd9d6b5f71e9f7275018645585eed',
  'a8a8f2634d6f846dbd5c078e00642f34c95882d96bb0c945670bd57215968447',
  [(b'2026.12.1\n', b'2027.01.1\n')])]


def digest(data):
    return sha256(data).hexdigest()


def read_regular(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            info.st_size > 1024 * 1024 or stat.S_IMODE(info.st_mode) != 0o644 or
            info.st_uid != os.getuid() or info.st_gid != os.getgid()):
        raise ValueError(f"Refusing unexpected ownership, mode or type for {path.name}")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        current = os.fstat(stream.fileno())
        if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
            raise ValueError("Workshop changed while reading")
        return stream.read(1024 * 1024 + 1)


def publish(folder):
    pending = []
    for name, previous, wanted, replacements in UPDATES:
        path = folder / name
        content = read_regular(path)
        if digest(content) == wanted:
            continue
        if digest(content) != previous:
            raise ValueError(f"Refusing unrecognized workshop file {name}")
        for before, after in replacements:
            if not before or content.count(before) != 1:
                raise ValueError(f"Ambiguous input for {name}")
            content = content.replace(before, after, 1)
        if digest(content) != wanted:
            raise ValueError(f"Unexpected output for {name}")
        pending.append((path, previous, content))

    # Prepare all replacements on the same volume before switching any file.
    staged = []
    try:
        for path, previous, content in pending:
            with tempfile.NamedTemporaryFile(dir=folder, prefix=".omop-workshop-tmp-",
                                             delete=False) as stream:
                temp = Path(stream.name)
                staged.append((temp, path, previous))
                stream.write(content)
                stream.flush()
                os.fchmod(stream.fileno(), 0o644)
                os.fsync(stream.fileno())
            if read_regular(temp) != content:
                raise ValueError("Staged content verification failed")
        for temp, path, previous in staged:
            if digest(read_regular(path)) != previous:
                raise ValueError("Workshop changed after validation")
            os.replace(temp, path)
        for name, _, wanted, _ in UPDATES:
            if digest(read_regular(folder / name)) != wanted:
                raise ValueError("Published file verification failed")
    finally:
        for temp, _, _ in staged:
            temp.unlink(missing_ok=True)
    return len(pending)


if __name__ == "__main__":
    import fcntl

    folder = Path("/workshop")
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        changed = publish(folder)
        os.fsync(fd)
        print(f"Verified workshop 2027.01.1. Updated {changed} release files.")
    finally:
        os.close(fd)
