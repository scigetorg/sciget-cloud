"""What the tests of the printer use to look for a leak, without being one: each of them says how much it found, and never what."""
import base64
import subprocess

MARKER = "PLAINTEXT-marker-0123456789"
FORMS = (MARKER, MARKER[:12], MARKER[-10:], base64.b64encode(MARKER.encode()).decode()[:20], MARKER.encode().hex()[:20])


def without(test, text, words=FORMS, what="what was printed"):
    """`assertNotIn` would print the text and the word when it fails. This says how many there are."""
    if found := sum(word in text for word in words):
        test.fail(f"{what} has {found} of {len(words)} words that it must not have, in {len(text)} characters")


def has(test, text, *wanted, words=FORMS):
    """These fixed words are in it. First that nothing else is, and never the text, which `assertIn` would print."""
    without(test, text, words)
    if missing := [word for word in wanted if word not in text]:
        test.fail(f"{len(text)} characters do not have {missing}")


def measured(done):
    """The same for a program that ended: its status, and whether it wrote to stderr."""
    return done.returncode, "nothing on stderr" if not done.stderr else f"{len(done.stderr)} characters on stderr"


def run_apart(*command, **options):
    """A program of its own. The error of one that takes too long would have its whole command."""
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=60, check=False, **options)
    except subprocess.TimeoutExpired:
        raise AssertionError("the program did not end within 60 seconds") from None
