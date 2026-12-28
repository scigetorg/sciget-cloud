"""What the page of the airlock shows, as HTML. Pure functions: no login, no database.

Contract: docs/tre-airlock.md, "The page". Text from outside goes through `visible` and nothing
else. What `reviewed` returns is the part of a bundle that a decision is bound to, so it has
nothing in it that changes with time or with the reader.
"""

import hashlib
import json
import re
from dataclasses import dataclass
from html import escape

OTHER_SIGN = re.compile("[^\x20-\x7e]")
# The Latin letters that the check allows. A reader sees them, and their number.
LETTER = re.compile("[\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u017f]")

STATES = {
    "in progress": "It has not run yet, it runs, or it ended within this hour.",
    "in review": "It passed the check and waits for a reviewer.",
    "approved": "A reviewer approved it.",
    "released": "A download of a file was authorised. Whether it arrived is not on record.",
    "rejected": "A reviewer rejected it.",
    "withdrawn": "It was approved, and then rejected.",
    "failed": "It ended before a review.",
    "expired": "Its time ended.",
    "void": "The records were recovered after it was taken in. Submit it again.",
}
REJECTIONS = {
    "small-cells": "a small group can be recognised or calculated",
    "dates": "dates or periods are too fine",
    "identifiers": "something points at a person",
    "too-many-rows": "more detail than the purpose needs",
    "purpose-unclear": "the purpose does not explain the output",
    "ask-the-reviewer": "anything else: ask a reviewer, and name the id",
}
FAILURES = {
    "code": "the code or the purpose has a character or a line that is not allowed",
    "code-failed": "the program ended with a status other than 0. A restart or a cleanup of the database at that time is one cause: then submit it again",
    "time-limit": "the program reached its time limit",
    "files": "no output, too many, too large, or a name or a kind of file that is not allowed",
    "form": "a file is no table that the check knows",
    "columns": "the name of a column is not one that the check knows",
    "values": "a cell has a value that is not allowed in its column",
    "small-count": "a count is below 10",
    "evidence": "the run sent something that is not supported, or its log is not complete",
    "data-changed": "data was loaded after the run was reserved",
    "system": "anything on the airlock's side. Submit it again",
}
TOO_LARGE = "<p>A form can have 16 KiB. This one is larger, so nothing of it was taken.</p>"
NO_LENGTH = "<p>A form has to say how long it is. This one does not, so nothing of it was taken.</p>"
REASON_LENGTH = range(10, 2001)
# Characters that are escaped, hashed and sent at once. One can become a marker of forty.
PART = 8192


@dataclass(frozen=True)
class Bundle:
    """What a reviewer decides on, from the records."""

    export: str
    requester: str
    entrypoint: str
    # {what happened: when, as PostgreSQL writes it in JSON, in UTC}
    times: dict
    purpose: str
    data: dict
    image: str
    code: bytes
    flags: list
    statements: list
    # (number, name, content) by number
    outputs: list


def marker(sign):
    number = f"U+{ord(sign):04X}"
    return f'<span class="mark">\u27e6{f"{sign} {number}" if LETTER.fullmatch(sign) else number}\u27e7</span>'


def visible_parts(text):
    """A text from outside: each line an item of a list, and each sign that is no printable ASCII as a marker.

    The markup keeps the spaces, also without the style sheet. A last line without a line feed ends
    with a marker, so what is visible has exactly one original. It comes in parts, because a line of
    a few megabytes can become a hundred.
    """
    yield '<ol class="text">'
    begin = 0
    while begin < len(text) or not begin:
        feed = text.find("\n", begin)
        end = len(text) if feed < 0 else feed
        yield "<li><pre>"
        for place in range(begin, end, PART):
            yield OTHER_SIGN.sub(lambda sign: marker(sign[0]), escape(text[place:min(place + PART, end)]))
        yield f'<span class="mark">{"\u27e6end\u27e7" if feed < 0 else "\u23ce"}</span></pre></li>'
        begin = end + 1
    yield "</ol>"


def visible(text):
    return "".join(visible_parts(text))


def gathered(parts):
    """The same text in fewer parts, each of bounded length."""
    held, length = [], 0
    for part in parts:
        held.append(part)
        length += len(part)
        if length >= PART:
            yield "".join(held)
            held, length = [], 0
    yield "".join(held)


def sha256(content):
    return f'<p>SHA-256: <code>{hashlib.sha256(content).hexdigest()}</code></p>'


def moment(text):
    """A time of the database's JSON, such as 2030-01-01T10:00:00.123456+00:00."""
    return escape(text.replace("T", " ").replace("+00:00", " UTC"))


def list_parts(items, otherwise):
    """A list, of which each item comes in parts."""
    before = "<ul><li>"
    for item in items:
        yield before
        yield from item
        before = "</li><li>"
    yield f"<p>{otherwise}</p>" if before == "<ul><li>" else "</li></ul>"


def statement_parts(number, statement):
    yield f"<h3>Statement {number}</h3>"
    yield from visible_parts(statement.text)
    if statement.rows is None:
        yield "<p>No query, so it has no plan and no rows.</p>"
        return
    yield f"<h4>Rows</h4><p>{statement.rows}</p><h4>Returns</h4>"
    if statement.returns is None:
        yield "<p>The plan does not list the returned expressions.</p>"
    else:
        yield from list_parts(map(visible_parts, statement.returns), "None.")
    yield "<h4>Tables</h4>"
    yield from list_parts(map(visible_parts, statement.tables), "None.")
    yield "<h4>Functions in FROM</h4>"
    yield from list_parts((("a function for which the plan has no name",) if name is None else visible_parts(name) for name in statement.functions), "None.")


def reviewed(bundle):
    """Parts 2 to 7 of a bundle, which the hash of a view covers, as parts of a text."""
    times = "".join(f"<dt>{escape(what)}</dt><dd>{moment(when)}</dd>" for what, when in bundle.times.items())
    yield (f"<section><h2>Request</h2><dl><dt>Export</dt><dd><code>{escape(bundle.export)}</code></dd>"
           f"<dt>Requester</dt><dd>{escape(bundle.requester)}</dd>{times}</dl><h3>Purpose</h3>")  # fmt: skip
    yield from visible_parts(bundle.purpose)
    yield "<h3>Data</h3>"
    yield from visible_parts(json.dumps(bundle.data, ensure_ascii=False, indent=1, sort_keys=True))
    yield f"<h3>Image that ran</h3>{visible(bundle.image)}</section><section><h2>Flags</h2><p>A flag stops nothing. It says what to look at first.</p>"
    # A place has the name of a file or of a column, which the requester chose.
    yield from list_parts(((f"<strong>{escape(flag.name)}</strong>: {escape(flag.meaning)}", *map(visible, flag.places)) for flag in bundle.flags),
                          "No flag was raised.")  # fmt: skip
    yield f"</section><section><h2>Code, for {escape(bundle.entrypoint)}</h2>{sha256(bundle.code)}"
    yield from visible_parts(bundle.code.decode())
    yield ("</section><section><h2>Statements</h2><p>All that the program sent to the database, in the order in which it arrived."
           " Rows are those of the top node of the plan. The log does not show whether the program read them all,"
           " nor how many rows were read to make them.</p>")  # fmt: skip
    for number, statement in enumerate(bundle.statements, 1):
        yield from statement_parts(number, statement)
    if not bundle.statements:
        yield "<p>It sent none.</p>"
    yield "</section><section><h2>Outputs</h2>"
    for number, name, content in bundle.outputs:
        yield f"<h3>File {number}</h3><h4>Name</h4>{visible(name)}<h4>Content, {len(content)} bytes</h4>{sha256(content)}"
        yield from visible_parts(content.decode())
    yield "</section><section><h2>Review agent</h2><p>No automated review</p></section>"


def page_parts(title, person, body):
    """A whole document around the parts of its body. `person` is who is logged in, or None."""
    who = f"<p>Logged in as {escape(person)}</p>" if person else ""
    yield (
        f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{escape(title)}</title>'
        '<meta name="viewport" content="width=device-width"><link rel="stylesheet" href="/style.css"></head>'
        f'<body><header><p><a href="/exports">Exports</a></p>{who}</header><main><h1>{escape(title)}</h1>'
    )  # fmt: skip
    yield from body
    yield "</main></body></html>\n"


def page(title, person, body):
    return "".join(page_parts(title, person, (body,)))


def form(action, token, button, fields=""):
    return (f'<form method="post" action="{escape(action)}" accept-charset="utf-8" autocomplete="off">'
            f'<input type="hidden" name="token" value="{escape(token)}">{fields}<button>{button}</button></form>')


def table(names, rows):
    head = "".join(f"<th>{name}</th>" for name in names)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join('<tr>' + ''.join(f'<td>{cell}</td>' for cell in row) + '</tr>' for row in rows)}</tbody></table>"


def word_of(state, word):
    """The one word that a requester sees, with its meaning."""
    if not word:
        return ""
    return f"<strong>{escape(word)}</strong>: {escape((FAILURES if state == 'failed' else REJECTIONS)[word])}"


def own_exports(exports):
    if not exports:
        return "<p>There is none. An export is listed from the next full hour on.</p>"
    return table(
        ("Export", "Received (UTC)", "State", "Why"),
        ((f'<a href="/exports/{escape(each.id)}"><code>{escape(each.id)}</code></a>', each.received, each.state, word_of(each.state, each.word))
         for each in exports))  # fmt: skip


def own_files(export, token):
    """The files of an export whose window is open."""
    return (f"<section><h2>Files</h2><p>Downloads end {moment(export.window_until)}.</p>"
            + table(("File", "Name", "Bytes", ""), (
                (each.number, f"<code>{escape(each.name)}</code>", each.size, form(f"/exports/{export.id}/files/{each.number}", token, "Download"))
                for each in export.files)) + "</section>")  # fmt: skip


def own_export(export, token):
    why = f"<dt>Why</dt><dd>{word}</dd>" if (word := word_of(export.state, export.word)) else ""
    return (f"<dl><dt>Export</dt><dd><code>{escape(export.id)}</code></dd><dt>Received (UTC)</dt><dd>{export.received}</dd>"
            f"<dt>State</dt><dd><strong>{export.state}</strong>: {STATES[export.state]}</dd>{why}</dl>"
            "<p>A run, its failure and its step into review show from the next full hour on.</p>"
            f"{own_files(export, token) if export.files else ''}")


def end_of(standing):
    """The end of the review or of the window, also when that is why the export is where it is."""
    if standing.may_withdraw:
        return f"window until {moment(standing.window_until)}"
    if standing.state == "in review":
        return f"review until {moment(standing.review_until)}"
    if standing.state == "expired":
        # An export with an approval has no end of the review.
        return f"window ended {moment(standing.window_until)}" if standing.window_until else f"review ended {moment(standing.review_until)}"
    return ""


def review_list(standings, token):
    """Exports with a bundle, and only facts about them."""
    if not standings:
        return "<p>There is none.</p>"
    return table(
        ("Export", "Requester", "Received (UTC)", "State", "Decided", "Ends", ""),
        ((f"<code>{escape(each.export)}</code>", escape(each.requester), each.received, each.state,
          "<br>".join(f"{done.verdict}, {escape(done.reviewer)}, {moment(done.at)}" for done in each.decisions), end_of(each),
          form(f"/reviews/{each.export}", token, "Open")) for each in standings))  # fmt: skip


def last_backup(seconds):
    """`seconds` since the last backup that counts began, or None."""
    if seconds is None:
        return "<p>Last backup: there is none.</p>"
    hours, minutes = divmod(int(seconds) // 60, 60)
    return f"<p>Last backup: began {hours} h {minutes} min ago.</p>"


def standing_of(standing, earlier, token):
    """Part 1 of a bundle: where it stands, which changes with time."""
    decisions = "".join(
        f"<li>{done.verdict}, {escape(done.reviewer)}, {moment(done.at)}{f', {escape(done.word)}' if done.word else ''}{visible(done.reason)}</li>"
        for done in standing.decisions)
    ends = f"<dt>Ends</dt><dd>{end}</dd>" if (end := end_of(standing)) else ""
    return (f"<section><h2>Where it stands</h2><dl><dt>State</dt><dd><strong>{standing.state}</strong></dd>{ends}</dl>"
            f"<h3>Decisions</h3>{f'<ul>{decisions}</ul>' if decisions else '<p>There is none.</p>'}"
            f"<h3>Earlier exports of this requester</h3>{review_list(earlier, token)}</section>")


def decision_form(view, standing, token):
    """Part 8 of a bundle: what the state allows, and once for each view."""
    if standing.state != "in review" and not standing.may_withdraw:
        body = "<p>Nothing can be decided about this export any more.</p>"
    elif any(done.view == view for done in standing.decisions):
        body = ("<p>This view carries a decision. Another one needs a new view.</p>"
                + form(f"/reviews/{standing.export}", token, "Open a new view"))
    else:
        # No length in the markup: a browser counts other units, and before the reason is trimmed.
        reason = (f'<p><label>Reason, {REASON_LENGTH[0]} to {REASON_LENGTH[-1]} characters<br>'
                  '<textarea name="reason" rows="5" cols="80" required></textarea></label></p>')  # fmt: skip
        words = "".join(f'<option value="{word}">{word}: {meaning}</option>' for word, meaning in REJECTIONS.items())
        rejection = (
            f'<p><label>Word <select name="word" required><option value="">Choose one</option>{words}</select></label></p>'
            f"{reason}<p>The requester sees only the word, and not the reason.</p>")  # fmt: skip
        if standing.state == "in review":
            body = ("<h3>Approve</h3><p>The requester can then download every file above, for 14 days.</p>"
                    + form(f"/views/{view}/approve", token, "Approve", f"{reason}<p>The requester sees that it was approved, and not the reason.</p>")
                    + "<h3>Reject</h3>")  # fmt: skip
        else:
            body = "<h3>Reject</h3><p>It is approved. A rejection withdraws that, and stops every download that has not begun.</p>"
        body += form(f"/views/{view}/reject", token, "Reject", rejection)
    return f"<section><h2>Decision</h2>{body}</section>"
