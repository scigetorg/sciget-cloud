"""What Chromium and Firefox do with the page of the airlock. verify_airlock_page.py runs this in the image of Playwright.

Each person has a browser context of their own, logs in at the other hub as a person would, and comes back.
airlock_page_world.py stands in for the Ingress, and does here what the page cannot do or see.
"""
import contextlib
import hashlib
import http.client
import json
import pathlib
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, urlencode, urlsplit

import safe
from page_reader import Document, read_back
from playwright.sync_api import TimeoutError as Late
from playwright.sync_api import sync_playwright

HUB, PAGE, LOGIN, SIBLING = "https://tre.example.org", "https://tre-airlock.example.org", "https://hub.example.org", "https://notebooks.example.org"
COOKIE = "__Host-service-tre-airlock"
# With spaces, markup, and the signs of the markers. A browser changes none of it.
REASON = "The <b>groups</b> are\n   too small,\tfür 2 of \u27e6U+0009\u27e7  &amp; \u23ce\n\nof them."
RECORDED = "SELECT (SELECT count(*) FROM airlock.bundle_view), (SELECT count(*) FROM airlock.decision), (SELECT count(*) FROM airlock.delivery)"
DECISIONS = "SELECT reviewer, verdict, code, reason FROM airlock.decision WHERE export_id = %s ORDER BY at"
NOWHERE = "00000000-0000-4000-8000-000000000000"
# The limit of each single wait here, in seconds: for one page, one click, one answer, or one condition. Under a load of 18 to 49 on 8 processors, the slowest step of a browser took 3.
LIMIT = 60
# The page's Cross-Origin-Opener-Policy moves a navigation into another process of Firefox, and the Firefox of Playwright
# loses about 1 in 100 of these: the page is there, and Playwright waits for it for ever. So Firefox runs without this
# policy, but for the one check that is about it. Chromium always has it.
WITHOUT_OPENER_POLICY = {"firefox": {"firefox_user_prefs": {"browser.tabs.remote.useCrossOriginOpenerPolicy": False}}}

failures = []


def check(what, passed, found=""):
    safe.write(safe.line(what, passed, found))
    failures.extend([] if passed else [what])


def world(command, *values, **options):
    request = urllib.request.Request(f"http://world:9000/{command}", json.dumps({"values": values, "options": options}).encode())
    with urllib.request.urlopen(request, timeout=LIMIT) as answer:
        return json.load(answer)["answer"]


def sql(text, *values):
    return world("sql", text, *values)


def wait_for(what, condition, pause=time.sleep):
    until = time.monotonic() + LIMIT
    while not condition():
        if time.monotonic() > until:
            raise safe.Failed(f"timed out: {what}")
        pause(0.1)


def new_context(browser, **options):
    context = browser.new_context(ignore_https_errors=True, **options)
    context.set_default_timeout(LIMIT * 1000)
    return context


def quoted(what):
    """The markup of the hosts that attack. Nothing in it has a quote."""
    return what.replace("&", "&amp;").replace("<", "&lt;")


class Person:
    """One person in one browser."""

    def __init__(self, browser, name):
        self.name, self.context = name, new_context(browser)
        self.page = self.context.new_page()
        self.callbacks = []
        self.context.on("request", lambda request: self.callbacks.append(request.url) if request.url.startswith(f"{PAGE}/oauth_callback") else None)
        self.page.on("dialog", lambda dialog: check("the page runs no script", False))

    def visit(self, url):
        """The status and the text of the page, wherever the browser is led."""
        answer = self.page.goto(url if url.startswith("https:") else PAGE + url)
        return answer.status, self.text()

    def text(self):
        return self.page.inner_text("body")

    def path(self):
        found = urlsplit(self.page.url)
        return f"{found.scheme}://{found.netloc}", found.path

    def log_in(self, path="/exports"):
        """The way of a person: to the page, over the hub to the other hub, and back."""
        self.visit(path)
        if self.path() == (HUB, "/hub/login"):
            self.page.click("a[href*=oauth_login]")
        if self.path()[0] == LOGIN and "/hub/login" in self.path()[1]:
            self.page.fill("input[name=username]", self.name)
            self.page.fill("input[name=password]", "x")
            self.page.click("input[type=submit], button[type=submit]")
        if self.path()[0] == LOGIN:
            # The other hub asks for consent, once.
            self.page.click("form[method=POST] [type=submit]")
        self.page.wait_for_url(f"{PAGE}/**")
        return self

    def cookies(self, *urls):
        return {cookie["name"]: cookie for cookie in self.context.cookies(list(urls or (PAGE,)))}

    def fetch(self, path, **form):
        """The status without a redirect, with the cookies of this browser and as a program, not as a page."""
        if form:
            return self.context.request.post(PAGE + path, form=form, headers={"Origin": PAGE}, max_redirects=0).status
        return self.context.request.get(PAGE + path, max_redirects=0).status

    def click(self, selector):
        with self.page.expect_navigation() as moved:
            self.page.click(selector)
        return moved.value.status

    def open(self, export):
        """Opens a view from the review list, and returns its id."""
        self.visit("/exports")
        self.click(f"form[action='/reviews/{export}'] button")
        return self.path()[1].removeprefix("/views/")

    def decide(self, word="dates", reason=REASON, meanwhile=None):
        """Fills the form in and sends it. `meanwhile` is what happens before the answer comes."""
        self.page.select_option("select[name=word]", word)
        self.page.fill("textarea[name=reason]", reason)
        with self.page.expect_navigation() as moved:
            self.page.click("form[action$='/reject'] button", no_wait_after=True)
            if meanwhile:
                meanwhile()
        return moved.value.status

    def forms(self):
        return Document(self.page.content()).forms()

    def send(self, path, fields=None):
        """The status of a form of the page itself, sent by the browser to a path that has none."""
        with self.page.expect_navigation() as moved:
            self.page.evaluate(
                """([path, fields]) => { const form = document.createElement("form"); form.method = "post"; form.action = path;
                   for (const [name, value] of Object.entries(fields)) { const field = document.createElement("input"); field.name = name; field.value = value; form.append(field); }
                   document.body.append(form); form.submit(); }""", [path, fields or {}])  # fmt: skip
        return moved.value.status

    def token(self):
        return self.page.locator("input[name=token]").first.get_attribute("value")

    def lines(self):
        """What each line of a text from outside shows, after the style sheet and the browser did their part."""
        return self.page.locator(".text li pre").all_inner_texts()


def ids(where, *values):
    return {row[0] for row in sql(f"SELECT s.id FROM airlock.export_state s LEFT JOIN airlock.bundle b ON b.export_id = s.id WHERE {where}", *values)}


def linked(person, prefix):
    """The ids to which the page leads."""
    page = Document(person.page.content())
    places = [attrs.get("href") or attrs.get("action") or "" for _, attrs in page.elements]
    return {place.removeprefix(prefix) for place in places if place.startswith(prefix)}


# --- the login


def login(browser, exports):
    alice = Person(browser, "alice")
    alice.visit("/exports")
    check("a visitor is led to the login of the hub", alice.path() == (HUB, "/hub/login"))
    alice.log_in()
    check("after the login the browser is back on the page", alice.path() == (PAGE, "/exports") and "Logged in as alice" in alice.text())
    cookies = alice.cookies()
    check("the login has one cookie, which no other host can set", COOKIE in cookies and all(
        name.startswith("__Host-") or name == "_xsrf" for name in cookies), sorted(cookies))  # fmt: skip
    cookie = cookies[COOKIE]
    check("the cookie is Secure, HttpOnly and SameSite=Lax, for this host, and gone with the browser",
          (cookie["secure"], cookie["httpOnly"], cookie["sameSite"], cookie["domain"], cookie["path"], cookie["expires"])
          == (True, True, "Lax", "tre-airlock.example.org", "/", -1))  # fmt: skip
    check("no login cookie of the page goes to the hub", COOKIE not in alice.cookies(HUB, LOGIN))

    [callback] = alice.callbacks
    status, _ = alice.visit(callback)
    check("a callback that is used twice is refused", status == 403, status)
    check("and the login stays as it is", alice.visit("/exports")[0] == 200 and alice.cookies()[COOKIE] == cookie)

    hidden = f"/exports/{exports['failed']}"
    deep = Person(browser, "alice").log_in(f"{hidden}?next=https://notebooks.example.org/")
    check("the login leads back to the path that was asked for, without its query", deep.page.url == PAGE + hidden, deep.path() == (PAGE, hidden))

    old = alice.context.storage_state()
    alice.visit(f"{HUB}/hub/logout")
    stale = new_context(browser, storage_state=old | {"cookies": [
        cookie for cookie in old["cookies"] if "tre-airlock" in cookie["domain"]]})  # fmt: skip
    answer = stale.request.get(f"{PAGE}/exports", max_redirects=0)
    check("after a logout at the hub the page knows the old cookie no more",
          answer.status == 302 and answer.headers["location"].startswith(f"{HUB}/hub/api/oauth2/authorize?"), answer.status)  # fmt: skip
    answer = stale.request.post(f"{PAGE}/reviews/{NOWHERE}", form={"token": "x"}, headers={"Origin": PAGE}, max_redirects=0)
    check("and a form of the old login is refused, and leads to no login", answer.status == 403 and "location" not in answer.headers, answer.status)
    for visitor, what in ((alice, "by the same browser"), (Person(browser, "eve"), "by another browser")):
        status, _ = visitor.visit(callback)
        check(f"a callback that is used again after the logout, {what}, is refused", status == 403, status)
        check(f"and it logs nobody in, {what}", visitor.fetch("/exports") == 302)
    stale.close()


def planted(browser, exports):
    """Another host of the domain sets cookies for all of it."""
    carol = Person(browser, "carol")
    # The end of a login of carol that never reached the page: carol wants somebody else to finish it.
    world("stop", "/oauth_callback")
    carol.log_in()
    world("stop", None)
    [callback] = carol.callbacks
    [state] = parse_qs(urlsplit(callback).query)["state"]
    states = {name: cookie["value"] for name, cookie in carol.cookies().items() if "oauth-state" in name}
    check("the state of a login has a cookie that no other host can set", states and all(name.startswith("__Host-") for name in states), sorted(states))

    alice = Person(browser, "alice")
    plant = "&".join(f"cookie={name}%3D{value}" for name, value in {
        COOKIE: "planted", "service-tre-airlock": "planted", "_xsrf": "planted", **states, "service-tre-airlock-oauth-state": state}.items())  # fmt: skip
    alice.visit(f"{SIBLING}/plant?{plant}")
    found = alice.cookies()
    check("the browser takes what the sibling plants, but nothing with the prefix",
          {"service-tre-airlock", "_xsrf"} <= set(found) and not any(name.startswith("__Host-") for name in found), sorted(found))  # fmt: skip
    status, _ = alice.visit(callback)
    check("nobody can be logged in as the attacker", status == 403 and alice.fetch("/exports") == 302, status)
    alice.log_in()
    check("the login works beside the planted cookies, as the person who logged in", "Logged in as alice" in alice.text())
    alice.visit(f"{SIBLING}/plant?{plant}")
    check("and stays theirs when they are planted again", alice.visit("/exports")[0] == 200 and "Logged in as alice" in alice.text())


# --- what is seen


def lists(alice, bob, exports):
    alice.visit("/exports")
    shown, others = linked(alice, "/exports/"), ids("s.requester <> 'alice'")
    hour = "s.requester = 'alice' AND s.received_at < date_trunc('hour', now())"
    check("a requester sees their exports from the next full hour on", shown == ids(hour) and exports["new"] not in shown, (len(shown), len(ids(hour))))
    check("and nothing of others, and no review list", not shown & others and not linked(alice, "/reviews/") and "For review" not in alice.text())
    said = dict(sql("SELECT id, state || coalesce(' ' || word, '') FROM airlock.own_exports('alice')"))
    rows = [row.inner_text().split() for row in alice.page.locator("tbody tr").all()]
    check("each with the state and the word that own_exports gives",
          {row[0]: " ".join(row[2:]).split(":")[0] for row in rows} == said, len(rows))  # fmt: skip
    for what in ("new", "of bob"):
        status, _ = alice.visit(f"/exports/{exports[what]}")
        check(f"404 for the export that is {what}", status == 404, status)

    bob.visit("/exports")
    shown = linked(bob, "/reviews/")
    check("a reviewer sees each export of others with a bundle, and none of their own", shown == ids("b.at IS NOT NULL AND s.requester <> 'bob'") and exports["of bob"] not in shown)
    check("404 for a reviewer on an export of somebody else", bob.visit(f"/exports/{exports['failed']}")[0] == 404)
    bob.visit("/exports")
    token = bob.token()
    check("and for a review of their own", bob.send(f"/reviews/{exports['of bob']}", {"token": token}) == 404)


def bundle(browser, alice, bob, carol, exports, given):
    """What is visible is the text of the records, with the style sheet and without."""
    export, rich = exports["open"], given["open"]
    before = sql(RECORDED)
    view = bob.open(export)
    check("a view is opened, and is on record for this reviewer", sql(
        "SELECT export_id, reviewer FROM airlock.bundle_view WHERE id = %s", view) == [[export, "bob"]])  # fmt: skip
    [[views, *rest]] = sql(RECORDED)
    for path in (f"/views/{view}", "/exports", f"/views/{view}"):
        bob.visit(path)
    check("no visit writes a record", views == before[0][0] + 1 and sql(RECORDED) == [[views, *rest]])

    check("404 for everybody else on this view", [person.visit(f"/views/{view}")[0] for person in (alice, carol)] == [404, 404])

    plain = new_context(browser, storage_state=bob.context.storage_state())
    bare = plain.new_page()
    missed = []
    bare.route("**/style.css", lambda route: (missed.append(1), route.abort()))
    bare.goto(f"{PAGE}/views/{view}")
    wanted = [rich["purpose"], rich["code"], *rich["statements"], *(content for _, content in rich["outputs"]), rich["image"]]
    for page, what in ((bob.page, "with the style sheet"), (bare, "without the style sheet")):
        lines, whole = page.locator(".text li pre").all_inner_texts(), Document(page.content()).lines
        check(f"{what}, the browser shows each line as it is in the page", lines == whole, (len(lines), len(whole)))
        shown = [read_back(part.locator("li pre").all_inner_texts()) for part in page.locator("ol.text").all()]
        check(f"{what}, each text comes back from what is visible", all(text in shown for text in wanted), [text in shown for text in wanted])
        boxes = [line.bounding_box() for line in page.locator(".text li").all()]
        check(f"{what}, each line has a place of its own", all(box and box["height"] >= 10 for box in boxes) and len(
            {(round(box["x"]), round(box["y"])) for box in boxes}) == len(boxes))  # fmt: skip
        # The width of a line is that of its signs in one font: spaces are among them.
        widths = page.evaluate("""() => { const pre = document.createElement("pre"); const list = document.querySelector("ol.text");
          const width = text => { const span = document.createElement("span"); span.textContent = text; pre.replaceChildren(span); return span.getBoundingClientRect().width; };
          const item = document.createElement("li"); item.append(pre); list.append(item);
          const found = [width("ab"), width("a    b"), width("    b"), width("fi"), width("WW")]; item.remove(); return found; }""")
        one = widths[0] / 2
        check(f"{what}, each space keeps its width, and each sign has the same", all(
            abs(width - one * count) < 0.5 for width, count in zip(widths, (2, 6, 5, 2, 2))), widths)  # fmt: skip
        check(f"{what}, the page runs nothing of the text", page.title() == "Review" and page.locator("main script, main img, main b").count() == 0)
    check("the style sheet was asked for and did not load", missed)
    # Each file by itself: two of them have the same bytes, so that a text is somewhere on the page says nothing about the second one.
    files = [(number, name, content.encode(), hashlib.sha256(content.encode()).hexdigest()) for number, (name, content) in enumerate(rich["outputs"], 1)]
    for page, what in ((bob.page, "with the style sheet"), (bare, "without the style sheet")):
        shown = Document(page.content())
        check(f"{what}, each file has its number, its name, its bytes and their hash, in the order of the records", shown.files() == files, len(files))
        check(f"{what}, the code has its hash", shown.code() == hashlib.sha256(rich["code"].encode()).hexdigest())
        names = [page.locator("section", has_text="Outputs").last.locator("ol.text").nth(2 * place).inner_text() for place in range(len(files))]
        check(f"{what}, the name of a file is visible as any other text", names == [f"{name}\u27e6end\u27e7" for _, name, *_ in files], names)
    cut = bob.page.evaluate("() => [...document.querySelectorAll('.text pre')].filter(line => line.scrollWidth > line.clientWidth + 1).length")
    wrapped = bob.page.evaluate("() => { const lines = [...document.querySelectorAll('.text pre')].map(line => line.clientHeight); return Math.max(...lines) > 1.9 * Math.min(...lines); }")
    check("with the style sheet, a long line wraps and none is cut", cut == 0 and wrapped, cut)
    colours = bob.page.evaluate("() => ['.text', '.mark'].map(name => getComputedStyle(document.querySelector(name)).backgroundColor)")
    check("the markers have a background of their own", colours[0] != colours[1])
    text = bob.text()
    check("the image is the one that ran, and not that of the chart", rich["image"] in text and given["chart image"] not in text)
    check("a reviewer sees that there was no automated review", "No automated review" in text)
    plain.close()


# --- decisions


def earlier(bob, export):
    """The other exports of the same requester that this view lists: what came before, and nothing newer."""
    bob.open(export)
    listed = linked(bob, "/reviews/")
    before = ids("s.requester = 'alice' AND b.at IS NOT NULL AND s.received_at < (SELECT at FROM airlock.export WHERE id = %s)", export)
    newer = ids("s.requester = 'alice' AND b.at IS NOT NULL AND s.received_at > (SELECT at FROM airlock.export WHERE id = %s)", export)
    check("a view lists the earlier exports of its requester, and no later one", before and newer and listed == before, (len(listed), len(before), len(newer)))


def tampered(bob, export, own):
    """The rows of the records are changed by hand. A bundle whose rows do not give its manifest is not shown, and nobody can decide on it."""
    def change(table, key, values, export=export):
        done = sql(f"SET session_replication_role = replica; UPDATE airlock.{table} SET {values} WHERE {key} = '{export}'; SET session_replication_role = origin")
        if done:
            raise safe.Failed(f"the test could not change {table}: {done}")

    view = bob.open(export)
    before, path = sql(RECORDED), f"/views/{view}"
    for what, table, key, column, more, less in (
        ("the code", "export", "id", "code", "code || '\\x20'", "substr(code, 1, length(code) - 1)"),
        ("the purpose", "export", "id", "purpose", "purpose || 'x'", "left(purpose, -1)"),
        ("an output", "output", "export_id", "content", "content || '\\x20'", "substr(content, 1, length(content) - 1)"),
        ("the log of the run", "result", "export_id", "log", "log || '\\x20'", "substr(log, 1, length(log) - 1)"),
        # JSON has one number for both, and so has Python. The text of the manifest has two.
        ("the data after the run, by the form of a number,", "result", "export_id", "data_after", "jsonb_set(data_after, '{generation}', '7.0')", "jsonb_set(data_after, '{generation}', '7')"),
        ("the image", "execution", "export_id", "image", "replace(image, '.org', '.net')", "replace(image, '.net', '.org')"),
    ):
        change(table, key, f"{column} = {more}")
        shown, text = bob.visit(path)
        change(table, key, f"{column} = {less}")
        check(f"a view is not shown after {what} was changed on record", shown == 500 and "Purpose" not in text, shown)
        # The control: it was the change.
        check("and is shown when that is undone", bob.visit(path)[0] == 200)
    token = bob.token()
    change("export", "id", "purpose = purpose || 'x'")
    statuses = [bob.send(where, fields) for where, fields in ((f"/reviews/{export}", {"token": token}), (f"{path}/reject", {"token": token, "word": "dates", "reason": REASON}))]
    check("nor can anybody open a new view of it, or decide in the one that is open", statuses == [500, 500] and sql(RECORDED) == before, statuses)
    change("export", "id", "purpose = left(purpose, -1)")
    # For its requester there is no bundle at all, so the page has not looked at it.
    change("export", "id", "purpose = purpose || 'x'", own)
    bob.visit("/exports")
    status = bob.send(f"/reviews/{own}", {"token": token})
    change("export", "id", "purpose = left(purpose, -1)", own)
    check("404 for a review of an own export, also when its rows were changed", status == 404 and sql(RECORDED) == before, status)
    # The rows and the manifest fit each other again, but they are not what this view was opened on. The page shows nothing of this value.
    change("result", "export_id", "job_uid = gen_random_uuid()")
    change("bundle", "export_id", "manifest = airlock.manifest(export_id)")
    statuses = [bob.visit(path)[0], bob.send(f"{path}/reject", {"token": token, "word": "dates", "reason": REASON})]
    check("a view is bound to the manifest on which it was opened", statuses == [500, 500] and sql(RECORDED) == before, statuses)
    bob.visit("/exports")


def refused_by_the_page(bob, export):
    """No approval and no download before unit 7."""
    view, before = bob.open(export), sql(RECORDED)
    forms = bob.forms()
    check("a view has one decision, the rejection", [path for path in forms if path.startswith(f"/views/{view}")] == [f"/views/{view}/reject"]
          and forms[f"/views/{view}/reject"] == ["token", "word", "reason"], len(forms))  # fmt: skip
    check("and says that there is no approval", "This version of the airlock has no approval." in bob.text())
    fields = {"token": bob.token(), "reason": REASON}
    status = bob.send(f"/views/{view}/approve", fields)
    check("an approval is refused", status == 404 and sql(RECORDED) == before, status)
    cookie = bob.cookies()[COOKIE]["value"]
    check("with the same answer as a path that nobody has", asked(cookie, "POST", f"/views/{view}/approve", **fields) == asked(cookie, "POST", f"/views/{view}/other", **fields)
          and sql(RECORDED) == before)  # fmt: skip
    for role, call in (("approve", "airlock.approve(%s, 'bob', '', 'A reason in words')"), ("deliver", "airlock.deliver(%s, 'alice', 1)")):
        found = world("sql", f"SELECT {call}", view, role="airlock_web")
        check(f"the records refuse the role of the page: {role}", found == "42501", found)

    bob.visit(f"/views/{view}")
    status = bob.decide(reason=" \n" * 6)
    check("a reason of spaces decides nothing, and the page says so", status == 400 and "Nothing was decided." in bob.text() and sql(RECORDED) == before, status)


def asked(cookie, method, path, **fields):
    """(status, headers without the date, body) as the page itself sends them."""
    connection = http.client.HTTPConnection("page", 8080, timeout=LIMIT)
    with contextlib.closing(connection):
        connection.request(method, path, urlencode(fields) or None, {"Origin": PAGE, "Cookie": f"{COOKIE}={cookie}", "Content-Type": "application/x-www-form-urlencoded"})
        answer = connection.getresponse()
        return answer.status, sorted((name, value) for name, value in answer.getheaders() if name != "Date"), answer.read()


def no_download(alice, bob, export, own, content):
    """Of an approved export, for its requester. One of them is a reviewer, who has a form token."""
    status, text = alice.visit(f"/exports/{export}")
    check("an approved export shows its state, and no file", status == 200 and "approved" in text and not alice.forms()
          and "a.csv" not in alice.page.content(), status)  # fmt: skip
    before = sql(RECORDED)
    check("the output of the test is on record", sql("SELECT count(*) FROM airlock.output WHERE export_id IN (%s, %s) AND content = %s::bytea", export, own, content) == [[2]])
    bob.visit("/exports")
    token = bob.token()
    for person, target, fields in ((alice, export, {"token": "x"}), (bob, own, {"token": token})):
        cookie = person.cookies()[COOKIE]["value"]
        control = asked(cookie, "POST", f"/exports/{target}/other/1", **fields)
        check("a path that nobody has is 404", control[0] == 404 and not any(name == "Location" for name, _ in control[1]), control[0])
        for path in (f"/exports/{target}/files/1", f"/exports/{target}/files/1/", f"/exports/{target}/files/99"):
            for method in ("POST", "GET"):
                answer = asked(cookie, method, path, **(fields if method == "POST" else {}))
                check(f"a download by {method} is refused, with the same answer as that path", answer == control and content.encode() not in answer[2]
                      and sql(RECORDED) == before, answer[0])  # fmt: skip
        person.visit(f"/exports/{target}")
        status = person.send(f"/exports/{target}/files/1", fields)
        check("and the browser gets no file from it", status == 404 and content.split()[1] not in person.page.content() and sql(RECORDED) == before, status)
        person.visit("/exports")


def rejection(alice, bob, export):
    view = bob.open(export)
    status = bob.decide("small-cells", f"\n  {REASON}  \n")
    check("a rejection leads back to the view", status == 200 and bob.path() == (PAGE, f"/views/{view}"), status)
    check("it is on record as it was written, without the spaces around it", sql(DECISIONS, export) == [["bob", "reject", "small-cells", REASON]])
    text = bob.text()
    check("the view shows it, and has no form for another", "rejected" in text and "small-cells" in text
          and not any(path.startswith("/views/") for path in bob.forms()))  # fmt: skip
    check("and the whole reason, sign by sign", Document(bob.page.content()).reasons() == [REASON])
    status, text = alice.visit(f"/exports/{export}")
    check("the requester sees the state and the word, and not the reason", status == 200 and "rejected" in text and "small-cells" in text
          and "too small" not in alice.page.content() and "bob" not in text)  # fmt: skip


def waits(count=1):
    return lambda: sql("SELECT count(*) FROM pg_stat_activity WHERE usename = 'airlock_web' AND wait_event_type = 'Lock'")[0][0] == count


def lost_replies(alice, bob, carol, exports):
    def blocked(then):
        def meanwhile():
            wait_for("the decision waits for the lock", waits())
            then()
        return meanwhile

    # The decision is still at work when the connection is gone.
    export = exports["at work"]
    view = bob.open(export)
    world("lock", export)

    def goes_on():
        world("cut")
        wait_for("the page waits for the same lock", waits(2))
        check("the decision is not on record yet", sql(DECISIONS, export) == [])
        world("unlock")

    status = bob.decide(meanwhile=blocked(goes_on))
    check("a lost reply, while the decision is still at work: the page waits for it", status == 200 and bob.path()[1] == f"/views/{view}"
          and "rejected" in bob.text() and len(sql(DECISIONS, export)) == 1, status)  # fmt: skip

    # It is on record, and only the answer is lost.
    export = exports["on record"]
    view = bob.open(export)
    world("lock", export)

    def loses_the_answer():
        world("hold")
        world("unlock")
        wait_for("the decision is on record", lambda: sql(DECISIONS, export))
        world("cut")

    status = bob.decide(meanwhile=blocked(loses_the_answer))
    check("a lost reply to a decision that is on record: the page finds it", status == 200 and bob.path()[1] == f"/views/{view}"
          and "rejected" in bob.text() and len(sql(DECISIONS, export)) == 1, status)  # fmt: skip

    # It was never taken.
    export = exports["not taken"]
    view = bob.open(export)
    ends = "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = 'airlock_web' AND wait_event_type = 'Lock'"
    world("lock", export)
    status = bob.decide(meanwhile=blocked(lambda: (sql(ends), wait_for("the page waits for the same lock", waits()), world("unlock"))))
    check("a decision that the database did not take: the page says so", status == 409 and "did not take this decision" in bob.text()
          and "in review" in bob.text() and sql(DECISIONS, export) == [], status)  # fmt: skip
    status = bob.decide()
    check("and the form that it shows works", status == 200 and len(sql(DECISIONS, export)) == 1, status)

    # Meanwhile the other reviewer decided the same.
    export = exports["the same"]
    of_carol, view = carol.open(export), bob.open(export)
    world("lock", export)
    same = "SELECT airlock.reject(id, 'carol', page_sha256, 'dates', %s) FROM airlock.bundle_view WHERE id = %s"

    def carol_was_first():
        sql(ends)
        wait_for("the page waits for the same lock", waits())
        world("behind_the_lock", same, REASON, of_carol)
        world("unlock")

    status = bob.decide(meanwhile=blocked(carol_was_first))
    check("a lost reply, and the other reviewer decided the same: it is not taken for this decision", status == 409
          and "did not take this decision" in bob.text() and sql(DECISIONS, export) == [["carol", "reject", "dates", REASON]], status)  # fmt: skip
    check("the page shows whose decision it is", "reject, carol" in bob.text())
    bob.visit("/exports")

    # Meanwhile the same reviewer decided the same, in the view of another tab.
    export = exports["twice"]
    second, view = bob.open(export), bob.open(export)
    world("lock", export)
    same = "SELECT airlock.reject(id, 'bob', page_sha256, 'dates', %s) FROM airlock.bundle_view WHERE id = %s"

    def the_other_tab_was_first():
        sql(ends)
        wait_for("the page waits for the same lock", waits())
        world("behind_the_lock", same, REASON, second)
        world("unlock")

    status = bob.decide(meanwhile=blocked(the_other_tab_was_first))
    check("a lost reply, and the same reviewer decided the same in another view: it is not taken for this decision", second != view and status == 409
          and "did not take this decision" in bob.text() and sql("SELECT view_id FROM airlock.decision WHERE export_id = %s", export) == [[second]], status)  # fmt: skip
    bob.visit("/exports")

    # Nobody answers any more.
    export = exports["away"]
    view = bob.open(export)
    world("lock", export)
    status = bob.decide(meanwhile=blocked(lambda: (world("refuse", True), world("cut"))))
    check("without an answer of the records the page says that it does not know", status == 503 and "Whether your decision is on record" in bob.text(), status)
    status, text = alice.visit("/exports")
    check("without the records nothing is shown", status == 503 and "Your exports" not in text, status)
    world("unlock")
    world("refuse", False)
    bob.click("main a")
    check("and the way back to the view shows what became of it", bob.path()[1] == f"/views/{view}" and len(sql(DECISIONS, export)) == 1
          and "rejected" in bob.text())  # fmt: skip


def decided_by_another(bob, carol, export):
    bob.open(export)
    carol.open(export)
    carol.decide("identifiers")
    status = bob.decide()
    check("a decision that comes second is refused, and the page shows the first", status == 409 and "The records refused this decision." in bob.text()
          and "reject, carol" in bob.text() and sql(DECISIONS, export) == [["carol", "reject", "identifiers", REASON]], status)  # fmt: skip


def approved(alice, bob, export, own, content):
    """The approval is made as unit 7 will make it. A view that carries it leads to a new one, which can reject."""
    view = bob.open(export)
    sql("SELECT airlock.approve(id, 'bob', page_sha256, 'The counts are large') FROM airlock.bundle_view WHERE id = %s", view)
    bob.visit(f"/views/{view}")
    check("a view that carries a decision has no form for another", "This view carries a decision." in bob.text() and not any(
        path.startswith("/views/") for path in bob.forms()))  # fmt: skip
    sql("SELECT airlock.approve(airlock.open_view(%s, 'carol', sha256('page')), 'carol', sha256('page'), 'The counts are large')", own)
    # Without both, a download would be refused for want of an approval.
    check("the exports of both requesters are approved, each by somebody else", sql("SELECT id::text, state FROM airlock.export_state WHERE id IN (%s, %s) ORDER BY id::text", export, own)
          == [[name, "approved"] for name in sorted((export, own))] and [row[:2] for name in (export, own) for row in sql(DECISIONS, name)] == [["bob", "approve"], ["carol", "approve"]])  # fmt: skip
    no_download(alice, bob, export, own, content)
    bob.visit(f"/views/{view}")
    bob.click("section:last-of-type form button")
    new = bob.path()[1].removeprefix("/views/")
    check("but a button that opens a new one", new != view and bob.path()[1].startswith("/views/"))
    status = bob.decide("identifiers")
    check("an approved export can be rejected in it", status == 200 and "withdrawn" in bob.text() and [
        row[1] for row in sql(DECISIONS, export)] == ["approve", "reject"], status)  # fmt: skip
    check("and the requester sees it", "withdrawn" in alice.visit(f"/exports/{export}")[1])


# --- another host of the domain


def sibling(kind, bob, export):
    """A page there sends what the browser of a reviewer who is logged in gives it."""
    view = bob.open(export)
    before, token = sql(RECORDED), bob.token()

    def form(path, **fields):
        inputs = "".join(f'<input name="{name}" value="{quoted(value)}">' for name, value in fields.items())
        return f'<title>attack</title><form method="post" action="{PAGE}{path}">{inputs}<button>go</button></form>'

    for what, page in (
        ("open a view", form(f"/reviews/{export}", token=token)),
        ("decide", form(f"/views/{view}/reject", token=token, word="dates", reason="A reason in words")),
    ):  # fmt: skip
        world("page", "attack", page)
        bob.visit(f"{SIBLING}/attack")
        with bob.page.expect_request(lambda request: request.method == "POST") as sent:
            status = bob.click("button")
        cookie = sent.value.all_headers().get("cookie", "")
        # Also with the right token: it is the Origin that stops it, because SameSite does not.
        check(f"a page on another host of the domain cannot {what}", status == 403 and COOKIE in cookie and sql(RECORDED) == before, (status, COOKIE in cookie))
    framed(bob, view)
    world("page", "opener", f'<title>opener</title><button onclick="opened = window.open(\'{PAGE}/views/{view}\')">go</button>')
    # A browser as it is delivered, with the login of bob.
    with contextlib.closing(kind.launch()) as browser:
        check("a window that it opens is not its own", *opened_by(browser, bob.context.storage_state(), f"{PAGE}/views/{view}"))


def framed(bob, view):
    """The browser asks for the view with the login, gets it, and does not show it. Beside it is a frame that it does show."""
    address, answers, failed, said = f"{PAGE}/views/{view}", [], [], []
    world("page", "inner", "<title>inner</title><p>the control</p>")
    world("page", "frame", f'<title>frame</title><iframe src="{SIBLING}/inner"></iframe><iframe src="{address}" width="900" height="900"></iframe>')
    page = bob.context.new_page()
    page.on("response", lambda answer: answers.append(answer) if answer.url == address else None)
    page.on("requestfailed", lambda request: failed.append(request.url))
    page.on("console", lambda message: said.append(message.text))
    page.goto(f"{SIBLING}/frame")
    refused = lambda: address in failed and any("frame-ancestors 'none'" in text.replace("\u201c", "").replace("\u201d", "") for text in said)  # noqa: E731
    with contextlib.suppress(safe.Failed):
        wait_for("the browser refuses to show it", refused, lambda seconds: page.wait_for_timeout(seconds * 1000))
    control, frame = page.frames[1:]
    asked = [(answer.status, COOKIE in answer.request.all_headers().get("cookie", "")) for answer in answers]
    shown = frame.locator("body").inner_text()
    check("nor show it in a frame: it got the view, and the browser refuses to show it", asked == [(200, True)] and refused() and control.locator("body").inner_text() == "the control"
          and "Export" not in shown and "Reject" not in shown, (asked, refused(), len(shown)))  # fmt: skip
    page.close()


def opened_by(browser, state, address):
    """(whether the other host opens this address in a window that it then has no hold on, what was seen). The request is sent once, whatever comes of it.

    Firefox may lose the window for Playwright, see WITHOUT_OPENER_POLICY. The page that opened it does not depend on that:
    for it a window without a common opener is closed, as soon as the browser takes the answer. So this is asked in both browsers,
    and what the window shows is asked if Playwright has it.
    """
    context, answers, ended, failed = new_context(browser, storage_state=state), [], [], []
    context.on("response", lambda answer: answers.append(answer) if answer.url == address else None)
    context.on("requestfinished", lambda request: ended.append(True) if request.url == address else None)
    context.on("requestfailed", lambda request: failed.append(True) if request.url == address else None)
    page = context.new_page()
    page.goto(f"{SIBLING}/opener")
    with context.expect_page() as opened:
        page.click("button")
    window, crashed = opened.value, []
    window.on("crash", lambda _: crashed.append(True))
    with contextlib.suppress(safe.Failed):
        wait_for("the answer ends", lambda: ended or failed, lambda seconds: page.wait_for_timeout(seconds * 1000))
    let_go = "the window was not let go"
    with contextlib.suppress(Late):
        page.wait_for_function("opened.closed", timeout=LIMIT * 1000 / 3)
        let_go = ""
    with contextlib.suppress(Late):
        window.wait_for_url(lambda url: url != "about:blank", timeout=LIMIT * 1000 / 3 if not let_go else 1000)
    is_there = not window.is_closed() and not crashed
    is_lost = is_there and window.url == "about:blank" and browser.browser_type.name == "firefox"
    shows = is_there and window.url == address and "Decision" in window.inner_text("body") and window.evaluate("window.opener === null")
    asked = [(answer.status, COOKIE in answer.request.all_headers().get("cookie", "")) for answer in answers]
    return asked == [(200, True)] and ended == [True] and not failed and not let_go and (shows or is_lost), (asked, len(ended), len(failed), let_go, is_there, is_lost, shows)


# --- what changes while a view is open


def restarted(**changes):
    """A change of the mounted files. The page ends by itself, and Docker starts it again."""
    world("configure", **changes)


def is_back(person):
    """The keys of the process are new, so the old login is unknown."""
    wait_for("the page starts again", lambda: person.fetch("/exports") == 302)


def another_version(people, exports):
    """`people` has (name of the browser, bob, carol) for each browser."""
    before = {}
    for name, bob, _ in people:
        before[name] = bob.open(exports[name]["version"])
    restarted(**{"airlock_style.css": "\n/* another version */\n", "config.json": {"another": "version"}})
    for name, bob, _ in people:
        is_back(bob)
        view, export = before[name], exports[name]["version"]
        status = bob.decide()
        check(f"{name}: after a restart an open form is refused, and leads to no login", status == 403 and bob.path()[0] == PAGE, status)
        bob.log_in(f"/views/{view}")
        check(f"{name}: a view that another version of the page opened is not shown", "Open it again" in bob.text() and "Purpose" not in bob.text()
              and not any(path.startswith("/views/") for path in bob.forms()))  # fmt: skip
        bob.click("main form button")
        check(f"{name}: a new view can be opened from there", bob.path()[1] not in (f"/views/{view}", "/exports") and "Purpose" in bob.text())
        status = bob.decide()
        check(f"{name}: and decided", status == 200 and len(sql(DECISIONS, export)) == 1, status)


def removed(people, exports):
    """carol is no reviewer any more, while a view is open."""
    views = {}
    for name, _, carol in people:
        carol.log_in()
        views[name] = carol.open(exports[name]["removed"])
    restarted(**{"config.json": {"reviewers": ["bob"]}})
    before = sql(RECORDED)
    for name, _, carol in people:
        is_back(carol)
        status = carol.decide()
        check(f"{name}: a reviewer who was removed cannot send the form that is open", status == 403, status)
        carol.log_in()
        status, _ = carol.visit(f"/views/{views[name]}")
        check(f"{name}: nor see the view after a new login", status == 404, status)
        carol.visit("/exports")
        check(f"{name}: nor the review list", "Your exports" in carol.text() and not linked(carol, "/reviews/"))
    check("nothing of it is on record", sql(RECORDED) == before)


def heavy(people, exports):
    """The largest bundles that a run can leave: one statement of three million tabs. Four are asked for at the same time, as often as the page renders at once.

    verify_airlock_page.py looks at the memory that this took.
    """
    name, bob, _ = people[0]
    bob.log_in()
    export, cookie, token = exports[name]["heavy"], bob.cookies()[COOKIE]["value"], bob.token()
    status, headers, _ = asked(cookie, "POST", f"/reviews/{export}", token=token)
    view = dict(headers).get("Location", "")
    check("a view of a large bundle is opened", status == 303 and view.startswith("/views/"), status)

    def read(_):
        connection, length, digest, last = http.client.HTTPConnection("page", 8080, timeout=LIMIT), 0, hashlib.sha256(), b""
        with contextlib.closing(connection):
            connection.request("GET", view, headers={"Cookie": f"{COOKIE}={cookie}"})
            answer = connection.getresponse()
            while part := answer.read(1 << 20):
                length, last = length + len(part), (last + part)[-2000:]
                digest.update(part)
        return answer.status, length, digest.hexdigest(), b"No automated review" in last or b"</html>" in last

    with ThreadPoolExecutor(4) as pool:
        found = set(pool.map(read, range(4)))
    [(status, length, _, whole)] = found if len(found) == 1 else [(0, 0, "", False)]
    check("four browsers get the whole of it at the same time, and each the same", status == 200 and length > 100_000_000 and whole, (len(found), status, length))


def backups(people):
    """The last one of all, because a recovery voids what the others need."""
    _, bob, _ = people[0]
    last = lambda: re.search("Last backup: .*", bob.visit("/exports")[1])[0]  # noqa: E731
    generation = "(SELECT max(id) FROM airlock.generation)"
    bob.log_in()
    check("the review list says that there is no backup", last() == "Last backup: there is none.")
    for ago in ("5 hours 7 minutes 30 seconds", "3 hours 4 minutes 30 seconds"):
        noted = sql(f"SELECT airlock.note_backup(sha256('{ago}'), {generation}, now() - interval '{ago}')")
        check("a backup is noted", noted == [[""]] or noted == [[None]], noted)
    check("it says when the newest one began", last() == "Last backup: began 3 h 4 min ago.")
    sql(f"SELECT airlock.recover({generation}, 'a test')")
    check("one from before a recovery does not count", last() == "Last backup: there is none.")


def main():
    safe.catch_all()
    given = json.loads(pathlib.Path("/work/cases.json").read_text())
    exports, people = given["exports"], []
    with sync_playwright() as playwright:
        for name in sys.argv[1:]:
            safe.write(f"--  {name}")
            kind, started = getattr(playwright, name), time.monotonic()
            browser = kind.launch(**WITHOUT_OPENER_POLICY.get(name, {}))
            login(browser, exports[name])
            planted(browser, exports[name])
            alice, bob, carol = (Person(browser, person).log_in() for person in ("alice", "bob", "carol"))
            lists(alice, bob, exports[name])
            bundle(browser, alice, bob, carol, exports[name], given)
            earlier(bob, exports[name]["open"])
            tampered(bob, exports[name]["tampered"], exports[name]["of bob"])
            refused_by_the_page(bob, exports[name]["open"])
            sibling(kind, bob, exports[name]["open"])
            rejection(alice, bob, exports[name]["rejected"])
            approved(alice, bob, exports[name]["approved"], exports[name]["of bob"], given["short output"])
            decided_by_another(bob, carol, exports[name]["second"])
            lost_replies(alice, bob, carol, exports[name])
            people.append((name, bob, carol))
            safe.write(f"--  {name}: {time.monotonic() - started:.0f} seconds")
        another_version(people, exports)
        removed(people, exports)
        heavy(people, exports)
        backups(people)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
