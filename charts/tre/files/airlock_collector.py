"""The collector of a run: sends the files in /out to the TRE database, once.

Submitted code wrote what is in /out, so nothing there is trusted, neither a name nor the kind of
an entry. It ends with status 3 if a file is not allowed, and then no connection was made. Any
other error is another status. It never says what it found, not even in an error, because the text
of one can carry a part of a file. Contract: docs/tre-airlock.md, "The pod".

The parser of the evidence accepts these four statements, byte for byte, and no other.
"""

import io
import os
import re
import signal
import stat
import sys

import psycopg2

OUT = "/out"
MOST_FILES = 10
MOST_BYTES = 262144
NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}[.](csv|json)")
NOT_ALLOWED = 3


class NotAllowed(Exception):
    pass


def read_outputs(path):
    """{name: content} of every file in the directory, or NotAllowed."""
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        return read_directory(directory)
    finally:
        os.close(directory)


def read_directory(directory):
    # Neither follows a link nor waits for the other end of a pipe.
    def opener(name, _):
        return os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)

    names = []
    with os.scandir(directory) as entries:
        for entry in entries:
            if len(names) == MOST_FILES:
                raise NotAllowed
            names.append(entry.name)
    if not names or not all(map(NAME.fullmatch, names)):
        raise NotAllowed
    outputs, left = {}, MOST_BYTES
    for name in sorted(names):
        try:
            # A buffer would read beyond what is asked of it.
            opened = open(name, "rb", buffering=0, opener=opener)
        except OSError:
            raise NotAllowed from None
        with opened:
            found = os.fstat(opened.fileno())
            # A second name is a link as well.
            if not stat.S_ISREG(found.st_mode) or found.st_nlink != 1:
                raise NotAllowed
            content = b""
            # One read may return less than there is.
            while piece := opened.read(left + 1 - len(content)):
                content += piece
        if not 0 < len(content) <= left:
            raise NotAllowed
        outputs[name] = content
        left -= len(content)
    return outputs


def send(outputs, pod_uid):
    """One transaction, on a connection of its own. Address, role and password are in the environment."""
    # The text form of COPY, in which a backslash is written twice. A name has nothing to escape.
    lines = "".join(f"{name}\t\\\\x{content.hex()}\n" for name, content in outputs.items())
    connection = psycopg2.connect("")
    # Or it would send a BEGIN of its own.
    connection.autocommit = True
    with connection.cursor() as cursor:
        cursor.execute("BEGIN")
        cursor.execute(f"INSERT INTO airlock.collection (pod_uid, files) VALUES ('{pod_uid}', {len(outputs)})")
        cursor.copy_expert("COPY airlock.output (name, content) FROM STDIN", io.StringIO(lines))
        cursor.execute("COMMIT")
    connection.close()


def say_nothing():
    """As the launcher. psycopg2 prints some errors by itself, and one can have a part of a file."""
    nothing = os.open(os.devnull, os.O_RDWR)
    try:
        for stream in range(3):
            os.dup2(nothing, stream)
    finally:
        if nothing > 2:
            os.close(nothing)


def main():
    try:
        send(read_outputs(OUT), os.environ["TRE_POD_UID"])
    except NotAllowed:
        sys.exit(NOT_ALLOWED)
    except Exception:
        sys.exit(1)
    # The address stays that of this pod until the controller has read the evidence and deletes the pod.
    while True:
        signal.pause()


if __name__ == "__main__":
    say_nothing()
    main()
