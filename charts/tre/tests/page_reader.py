"""Reads the page of the airlock as a program would, by the rules of docs/tre-airlock.md, "The page", and nothing else.

Only the standard library: the unit tests, the browser cases and the live tests share it.
"""

import html.parser
import re


class Document(html.parser.HTMLParser):
    """The elements of a page and its visible text: of each item of a list of lines, of each section and of each cell of a table."""

    EMPTY = {"meta", "link", "input", "br", "!DOCTYPE"}

    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.elements, self.open, self.lines, self.text = [], [], [], ""
        # [(the heading before it, its lines)] for each text from outside, in the order of the page.
        self.texts = []
        # [(section, hash)] as the page says them.
        self.hashes = []
        # [(the number of a file, its texts as above, its hashes)] of the section "Outputs".
        self.outputs = []
        # {title: its text} and {title: rows of cells}. What is in no section has the title "".
        self.sections, self.tables = {"": ""}, {}
        # [(term, [[dd_text, [strong_texts]], ...])] of definition lists (<dl>), in document order.
        self.definitions = []
        self.header, self.heading, self.title = "", "", ""
        self.feed(text)
        self.close()
        assert not self.open, "an element is not closed"

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))
        if tag not in self.EMPTY:
            self.open.append(tag)
        if tag == "ol" and dict(attrs).get("class") == "text":
            self.texts.append((self.heading, []))
            if self.title == "Outputs":
                self.outputs[-1][1].append(self.texts[-1])
        if self.open[-2:] == ["li", "pre"]:
            self.lines.append("")
            self.texts[-1][1].append("")
        if re.fullmatch("h[1-6]", tag):
            self.heading = ""
        if tag == "section":
            self.title = ""
        if tag == "tr":
            self.tables.setdefault(self.title, []).append([])
        if tag == "td":
            self.tables[self.title][-1].append("")
        if tag == "dt":
            self.definitions.append(["", []])
        if tag == "dd":
            if self.definitions:
                self.definitions[-1][1].append(["", []])
            else:
                self.definitions.append([None, [["", []]]])
        if tag == "strong" and "dd" in self.open and self.definitions and self.definitions[-1][1]:
            self.definitions[-1][1][-1][1].append("")

    def handle_endtag(self, tag):
        assert self.open.pop() == tag
        if tag == "h2":
            self.title = self.heading
            self.sections.setdefault(self.title, "")
        if tag == "h3" and self.title == "Outputs":
            self.outputs.append((int(re.fullmatch("File ([1-9][0-9]*)", self.heading)[1]), [], []))
        if tag == "section":
            self.title = ""

    def handle_data(self, data):
        self.text += data
        if self.open[-2:] == ["p", "code"]:
            self.hashes.append((self.title, data))
            if self.title == "Outputs":
                self.outputs[-1][2].append(data)
        if "pre" in self.open:
            self.lines[-1] += data
            self.texts[-1][1][-1] += data
        if self.open and re.fullmatch("h[1-6]", next((tag for tag in reversed(self.open) if tag != "code"), "")):
            self.heading += data
        elif "td" in self.open:
            self.tables[self.title][-1][-1] += data
        if "dt" in self.open:
            self.definitions[-1][0] += data
        elif "dd" in self.open and self.definitions and self.definitions[-1][1]:
            self.definitions[-1][1][-1][0] += data
            if "strong" in self.open and self.definitions[-1][1][-1][1]:
                self.definitions[-1][1][-1][1][-1] += data
        if "header" in self.open:
            self.header += data
        elif self.open and self.open[-1] != "h2":
            self.sections[self.title] += data

    def code(self):
        """The hash that the page says the code has."""
        [digest] = [digest for title, digest in self.hashes if title.startswith("Code, for ")]
        return digest

    def files(self):
        """[(number, name, bytes, hash)] of the outputs, in the order of the page: the bytes as they are visible, and the hash as the page says it."""
        found = []
        for number, texts, hashes in self.outputs:
            assert [heading.partition(",")[0] for heading, _ in texts] == ["Name", "Content"] and len(hashes) == 1, "a file without its name, its content or its hash under its number"
            (_, name), (content, lines) = texts
            data = read_back(lines).encode()
            assert content == f"Content, {len(data)} bytes", "a file of another length"
            found.append((number, read_back(name), data, hashes[0]))
        return found

    def reasons(self):
        """What each decision on the page says why."""
        return [read_back(lines) for heading, lines in self.texts if heading == "Decisions"]

    def forms(self):
        """{action: its fields} with the names in the order of the page."""
        found = {}
        for tag, attrs in self.elements:
            if tag == "form":
                fields = found.setdefault(attrs["action"], [])
            elif tag in ("input", "select", "textarea"):
                fields.append(attrs["name"])
        return found


def read_back(lines):
    """The original of what is visible."""
    text = ""
    for number, line in enumerate(lines):
        last = number == len(lines) - 1
        if line.endswith("\u23ce"):
            line, end = line[:-1], "\n"
        else:
            assert last and line.endswith("\u27e6end\u27e7"), "a line without an end"
            line, end = line.removesuffix("\u27e6end\u27e7"), ""
        parts = re.split("\u27e6(?:(.) )?U\\+([0-9A-F]{4,6})\u27e7", line)
        assert re.fullmatch("[\x20-\x7e]*", "".join(parts[::3])), "a sign that is no ASCII and no marker"
        for plain, letter, sign in zip(parts[::3], [*parts[1::3], None], [*parts[2::3], None]):
            assert letter in (None, chr(int(sign, 16)) if sign else None), "a marker with another letter"
            text += plain + (chr(int(sign, 16)) if sign else "")
        text += end
    return text
