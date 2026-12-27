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
    "released": "A file of it was downloaded.",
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
    "code-failed": "the program ended with a status other than 0",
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
REASON_LENGTH = range(10, 2001)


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


def visible(text):
    """A text from outside: each line an item of a list, and each sign that is no printable ASCII as a marker.

    The markup keeps the spaces, also without the style sheet. A last line without a line feed ends
    with a marker, so what is visible has exactly one original.
    """
    lines = text.split("\n")
    ends = ["\u23ce"] * (len(lines) - 1) + ["\u27e6end\u27e7"]
    if text.endswith("\n"):
        del lines[-1], ends[-1]
    items = (
        "<li><pre>" + OTHER_SIGN.sub(lambda sign: marker(sign[0]), escape(line)) + f'<span class="mark">{end}</span></pre></li>'
        for line, end in zip(lines, ends))  # fmt: skip
    return f'<ol class="text">{"".join(items)}</ol>'


def sha256(content):
    return f'<p>SHA-256: <code>{hashlib.sha256(content).hexdigest()}</code></p>'


def moment(text):
    """A time of the database's JSON, such as 2030-01-01T10:00:00.123456+00:00."""
    return escape(text.replace("T", " ").replace("+00:00", " UTC"))


def a_list(items, otherwise):
    items = list(items)
    return f"<ul>{''.join(f'<li>{item}</li>' for item in items)}</ul>" if items else f"<p>{otherwise}</p>"


def of_statement(number, statement):
    if statement.rows is None:
        return f"<h3>Statement {number}</h3>{visible(statement.text)}<p>No query, so it has no plan and no rows.</p>"
    if statement.returns is None:
        returns = "<p>The plan does not list the returned expressions.</p>"
    else:
        returns = a_list(map(visible, statement.returns), "None.")
    functions = ("a function for which the plan has no name" if name is None else visible(name) for name in statement.functions)
    return (
        f"<h3>Statement {number}</h3>{visible(statement.text)}"
        f"<h4>Rows</h4><p>{statement.rows}</p>"
        f"<h4>Returns</h4>{returns}"
        f"<h4>Tables</h4>{a_list(map(visible, statement.tables), 'None.')}"
        f"<h4>Functions in FROM</h4>{a_list(functions, 'None.')}")  # fmt: skip


def reviewed(bundle):
    """Parts 2 to 7 of a bundle, which the hash of a view covers."""
    times = "".join(f"<dt>{escape(what)}</dt><dd>{moment(when)}</dd>" for what, when in bundle.times.items())
    flags = a_list(
        (f"<strong>{escape(flag.name)}</strong>: {escape(flag.meaning)} Here: {escape('; '.join(flag.places))}." for flag in bundle.flags),
        "No flag was raised.")  # fmt: skip
    outputs = "".join(
        f"<h3>File {number}: <code>{escape(name)}</code></h3><p>{len(content)} bytes</p>{sha256(content)}{visible(content.decode())}"
        for number, name, content in bundle.outputs)
    return (
        f"<section><h2>Request</h2><dl><dt>Export</dt><dd><code>{escape(bundle.export)}</code></dd>"
        f"<dt>Requester</dt><dd>{escape(bundle.requester)}</dd>{times}</dl>"
        f"<h3>Purpose</h3>{visible(bundle.purpose)}"
        f"<h3>Data</h3>{visible(json.dumps(bundle.data, ensure_ascii=False, indent=1, sort_keys=True))}"
        f"<h3>Image that ran</h3>{visible(bundle.image)}</section>"
        f"<section><h2>Flags</h2><p>A flag stops nothing. It says what to look at first.</p>{flags}</section>"
        f"<section><h2>Code, for {escape(bundle.entrypoint)}</h2>{sha256(bundle.code)}{visible(bundle.code.decode())}</section>"
        "<section><h2>Statements</h2><p>All that the program sent to the database, in the order in which it arrived."
        " Rows are those of the top node of the plan. The log does not show whether the program read them all,"
        " nor how many rows were read to make them.</p>"
        + ("".join(of_statement(*each) for each in enumerate(bundle.statements, 1)) or "<p>It sent none.</p>")
        + f"</section><section><h2>Outputs</h2>{outputs}</section>"
        "<section><h2>Review agent</h2><p>No automated review</p></section>")  # fmt: skip


def page(title, person, body):
    """A whole document. `person` is who is logged in, or None."""
    who = f"<p>Logged in as {escape(person)}</p>" if person else ""
    return (
        f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{escape(title)}</title>'
        '<meta name="viewport" content="width=device-width"><link rel="stylesheet" href="/style.css"></head>'
        f'<body><header><p><a href="/exports">Exports</a></p>{who}</header><main><h1>{escape(title)}</h1>{body}</main></body></html>\n'
    )  # fmt: skip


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


def own_export(export):
    why = f"<dt>Why</dt><dd>{word}</dd>" if (word := word_of(export.state, export.word)) else ""
    return (f"<dl><dt>Export</dt><dd><code>{escape(export.id)}</code></dd><dt>Received (UTC)</dt><dd>{export.received}</dd>"
            f"<dt>State</dt><dd><strong>{export.state}</strong>: {STATES[export.state]}</dd>{why}</dl>"
            "<p>A run, its failure and its step into review show from the next full hour on.</p>")


def end_of(standing):
    if standing.window_open:
        return f"window until {moment(standing.window_until)}"
    if standing.state == "in review":
        return f"review until {moment(standing.review_until)}"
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
    if standing.state != "in review" and not standing.window_open:
        body = "<p>Nothing can be decided about this export any more.</p>"
    elif any(done.view == view for done in standing.decisions):
        body = ("<p>This view carries a decision. Another one needs a new view.</p>"
                + form(f"/reviews/{standing.export}", token, "Open a new view"))
    else:
        words = "".join(f'<option value="{word}">{word}: {meaning}</option>' for word, meaning in REJECTIONS.items())
        fields = (
            f'<p><label>Word <select name="word" required><option value="">Choose one</option>{words}</select></label></p>'
            f'<p><label>Reason, {REASON_LENGTH[0]} to {REASON_LENGTH[-1]} characters<br><textarea name="reason" rows="5" cols="80" required'
            f' minlength="{REASON_LENGTH[0]}" maxlength="{REASON_LENGTH[-1]}"></textarea></label></p>'
            "<p>The requester sees only the word, and not the reason.</p>")  # fmt: skip
        body = (form(f"/views/{view}/reject", token, "Reject", fields)
                + "<p>This version of the airlock has no approval.</p>")
    return f"<section><h2>Decision</h2>{body}</section>"
