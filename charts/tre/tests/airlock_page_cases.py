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

    def decide(self, word="dates", reason=REASON, meanwhile=None, verdict="reject"):
        """Fills the form in and sends it. `meanwhile` is what happens before the answer comes. An approval has no word."""
        form = f"form[action$='/{verdict}']"
        if verdict == "reject":
            self.page.select_option(f"{form} select[name=word]", word)
        self.page.fill(f"{form} textarea[name=reason]", reason)
        return self.press(f"{form} button", meanwhile)

    def approve(self, reason=REASON, meanwhile=None):
        return self.decide(None, reason, meanwhile, "approve")

    def press(self, button, meanwhile=None):
        """The status of the page that comes."""
        with self.page.expect_navigation() as moved:
            self.page.click(button, no_wait_after=True)
            if meanwhile:
                meanwhile()
        return moved.value.status

    def download(self, number=1):
        """(name, bytes) of the file that the browser saves after a click, on the page of an export. The page stays where it is."""
        with self.page.expect_download() as saved:
            self.page.click(f"form[action$='/files/{number}'] button", no_wait_after=True)
        return saved.value.suggested_filename, pathlib.Path(saved.value.path()).read_bytes()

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


def requesters_list(alice, exports):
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


def lists(alice, bob, exports):
    with in_its_hour(exports["new"]):
        requesters_list(alice, exports)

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


def by_hand(command):
    """What no role can do, and no function of the records."""
    if done := sql(f"SET session_replication_role = replica; {command}; SET session_replication_role = origin"):
        raise safe.Failed(f"the test could not change the records: {done}")


def tampered(bob, export, own):
    """The rows of the records are changed by hand. A bundle whose rows do not give its manifest is not shown, and nobody can decide on it."""
    def change(table, key, values, export=export):
        by_hand(f"UPDATE airlock.{table} SET {values} WHERE {key} = '{export}'")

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
    statuses = [bob.send(where, fields) for where, fields in ((f"/reviews/{export}", {"token": token}), (f"{path}/reject", {"token": token, "word": "dates", "reason": REASON}),
                                                                 (f"{path}/approve", {"token": token, "reason": REASON}))]  # fmt: skip
    check("nor can anybody open a new view of it, or decide in the one that is open", statuses == [500, 500, 500] and sql(RECORDED) == before, statuses)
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
    statuses = [bob.visit(path)[0], bob.send(f"{path}/reject", {"token": token, "word": "dates", "reason": REASON}), bob.send(f"{path}/approve", {"token": token, "reason": REASON})]
    check("a view is bound to the manifest on which it was opened", statuses == [500, 500, 500] and sql(RECORDED) == before, statuses)
    bob.visit("/exports")


def both_forms(bob, export):
    view, before = bob.open(export), sql(RECORDED)
    forms = {path: fields for path, fields in bob.forms().items() if path.startswith(f"/views/{view}")}
    check("a view has two decisions, and only a rejection has a word", forms == {f"/views/{view}/approve": ["token", "reason"], f"/views/{view}/reject": ["token", "word", "reason"]}, len(forms))
    for verdict in ("approve", "reject"):
        status = bob.decide(reason=" \n" * 6, verdict=verdict)
        check(f"a reason of spaces decides nothing, and the page says so: {verdict}", status == 400 and "Nothing was decided." in bob.text() and sql(RECORDED) == before, status)


def asked(cookie, method, path, **fields):
    """(status, headers without the date, body) as the page itself sends them."""
    connection = http.client.HTTPConnection("page", 8080, timeout=LIMIT)
    with contextlib.closing(connection):
        connection.request(method, path, urlencode(fields) or None, {"Origin": PAGE, "Cookie": f"{COOKIE}={cookie}", "Content-Type": "application/x-www-form-urlencoded"})
        answer = connection.getresponse()
        return answer.status, sorted((name, value) for name, value in answer.getheaders() if name != "Date"), answer.read()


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

    ends = "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = 'airlock_web' AND wait_event_type = 'Lock'"
    for verdict, state in (("reject", "rejected"), ("approve", "approved")):
        # The decision is still at work when the connection is gone.
        export = exports[f"{verdict} at work"]
        view = bob.open(export)
        world("lock", export)

        def goes_on():
            world("cut")
            wait_for("the page waits for the same lock", waits(2))
            check("the decision is not on record yet", sql(DECISIONS, export) == [])  # noqa: B023
            world("unlock")

        status = bob.decide(meanwhile=blocked(goes_on), verdict=verdict)
        check(f"a lost reply, while the decision is still at work: the page waits for it: {verdict}", status == 200 and bob.path()[1] == f"/views/{view}"
              and state in bob.text() and [row[1] for row in sql(DECISIONS, export)] == [verdict], status)  # fmt: skip

        # It is on record, and only the answer is lost.
        export = exports[f"{verdict} on record"]
        view = bob.open(export)
        world("lock", export)

        def loses_the_answer():
            world("hold")
            world("unlock")
            wait_for("the decision is on record", lambda: sql(DECISIONS, export))  # noqa: B023
            world("cut")

        status = bob.decide(meanwhile=blocked(loses_the_answer), verdict=verdict)
        check(f"a lost reply to a decision that is on record: the page finds it: {verdict}", status == 200 and bob.path()[1] == f"/views/{view}"
              and state in bob.text() and [row[1] for row in sql(DECISIONS, export)] == [verdict], status)  # fmt: skip

        # It was never taken.
        export = exports[f"{verdict} not taken"]
        view = bob.open(export)
        world("lock", export)
        status = bob.decide(meanwhile=blocked(lambda: (sql(ends), wait_for("the page waits for the same lock", waits()), world("unlock"))), verdict=verdict)
        check(f"a decision that the database did not take: the page says so: {verdict}", status == 409 and "did not take this decision" in bob.text()
              and "in review" in bob.text() and sql(DECISIONS, export) == [], status)  # fmt: skip
        status = bob.decide(verdict=verdict)
        check(f"and the form that it shows works: {verdict}", status == 200 and [row[1] for row in sql(DECISIONS, export)] == [verdict], status)

    # Meanwhile the same view was rejected in another tab. That is a decision with this view, and not the one that was asked for.
    export = exports["other verdict"]
    view = bob.open(export)
    world("lock", export)

    def was_rejected():
        sql(ends)
        wait_for("the page waits for the same lock", waits())
        world("behind_the_lock", "SELECT airlock.reject(id, 'bob', page_sha256, 'dates', %s) FROM airlock.bundle_view WHERE id = %s", REASON, view)
        world("unlock")

    status = bob.approve(meanwhile=blocked(was_rejected))
    check("a lost reply to an approval, and the same view was rejected meanwhile: it is not taken for the approval", status == 409
          and "did not take this decision" in bob.text() and sql(DECISIONS, export) == [["bob", "reject", "dates", REASON]], status)  # fmt: skip
    bob.visit("/exports")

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
    # Nobody waits for this decision any more, and the records may still be at work on it.
    wait_for("the decision is on record", lambda: sql(DECISIONS, export))
    bob.click("main a")
    check("and the way back to the view shows what became of it", bob.path()[1] == f"/views/{view}" and len(sql(DECISIONS, export)) == 1
          and "rejected" in bob.text())  # fmt: skip


def decided_by_another(bob, carol, export):
    bob.open(export)
    carol.open(export)
    carol.decide("identifiers")
    view, token = bob.path()[1], bob.token()
    for status in (bob.approve(), bob.send(f"{view}/reject", {"token": token, "word": "dates", "reason": REASON})):
        check("a decision that comes second is refused, and the page shows the first", status == 409 and "The records refused this decision." in bob.text()
              and "reject, carol" in bob.text() and sql(DECISIONS, export) == [["carol", "reject", "identifiers", REASON]], status)  # fmt: skip


# --- approval and download


def has_a_backup(ago):
    """The only backup on record is one that began so long ago, or none."""
    by_hand("DELETE FROM airlock.backup")
    if ago:
        sql(f"SELECT airlock.note_backup(sha256(gen_random_uuid()::text::bytea), (SELECT max(id) FROM airlock.generation), now() - interval '{ago}')")


def was_received(export, moment):
    by_hand(f"UPDATE airlock.export SET at = {moment} WHERE id = '{export}'; UPDATE airlock.bundle SET manifest = airlock.manifest(export_id) WHERE export_id = '{export}'")


@contextlib.contextmanager
def in_its_hour(export):
    """It was received at the start of this hour, which goes on until the end of the block."""
    [[left]] = sql("SELECT extract(epoch FROM date_trunc('hour', clock_timestamp(), 'UTC') + interval '1 hour' - clock_timestamp())::int")
    if left < 120:
        time.sleep(left + 1)
    was_received(export, "date_trunc('hour', clock_timestamp(), 'UTC')")
    yield
    check("it was received at the start of this hour, and not later than now", sql(
        "SELECT received_at = date_trunc('hour', clock_timestamp(), 'UTC') AND received_at <= clock_timestamp() FROM airlock.export_state WHERE id = %s", export) == [[True]])


def deliveries(export):
    return [number for [number] in sql("SELECT number FROM airlock.delivery WHERE export_id = %s ORDER BY at", export)]


def approval(alice, bob, carol, export, own):
    """`own` is an export of bob, who is a reviewer."""
    view = bob.open(export)
    status = bob.approve(f"  {REASON}\n")
    check("an approval leads back to the view, and is on record as it was written", status == 200 and bob.path() == (PAGE, f"/views/{view}")
          and sql(DECISIONS, export) == [["bob", "approve", None, REASON]], status)  # fmt: skip
    check("the view shows it, and has no form for another decision", "This view carries a decision." in bob.text() and not any(path.startswith("/views/") for path in bob.forms()))
    before, token = sql(RECORDED), bob.token()
    status = bob.send(f"/views/{view}/reject", {"token": token, "word": "dates", "reason": REASON})
    check("nor does it take one from a form that is still open in another tab", status == 409 and "The records refused this decision." in bob.text() and sql(RECORDED) == before, status)

    of_carol = carol.open(own)
    before = sql(RECORDED)
    bob.visit("/exports")
    for what, path in (("open a view of", f"/reviews/{own}"), ("approve, in the view of somebody else,", f"/views/{of_carol}/approve"), ("reject, in the view of somebody else,", f"/views/{of_carol}/reject")):
        fields = {"token": token} | ({"reason": REASON} if "approve" in path else {"word": "dates", "reason": REASON} if "reject" in path else {})
        status = bob.send(path, fields)
        check(f"nobody can {what} their own export", status == 404 and sql(RECORDED) == before, status)
    status = carol.approve()
    check("somebody else can", status == 200 and sql(DECISIONS, own) == [["carol", "approve", None, REASON]], status)


def download(alice, bob, carol, exports, given):
    export, own, outputs = exports["approved"], exports["of bob"], given["open"]["outputs"]
    has_a_backup(None)
    status, text = alice.visit(f"/exports/{export}")
    rows = [row.inner_text().split()[:3] for row in alice.page.locator("tbody tr").all()]
    check("the requester of an approved export sees its files, and when downloads end", status == 200 and "approved" in text and rows == [
        [str(number), name, str(len(content.encode()))] for number, (name, content) in enumerate(outputs, 1)], status)  # fmt: skip
    [[ends]] = sql("SELECT to_char(at + interval '336 hours', 'YYYY-MM-DD HH24:MI:SS') FROM airlock.decision WHERE export_id = %s", export)
    check("fourteen days after the approval", f"Downloads end {ends}" in text)
    check("and neither who approved it nor why", "bob" not in text and "too small" not in alice.page.content())
    check("a reviewer who can approve it has no page of it, and no file", bob.visit(f"/exports/{export}")[0] == 404)

    # An export that is approved before its hour is over.
    sql("SELECT airlock.approve(airlock.open_view(%s, 'carol', sha256('page')), 'carol', sha256('page'), 'The counts are large')", exports["new"])
    check("another export is approved", sql("SELECT state, window_open FROM airlock.export_state WHERE id = %s", exports["new"]) == [["approved", True]])
    bob.visit("/exports")
    tokens = {bob: bob.token(), alice: alice.token()}
    before = sql(RECORDED)

    def nothing_there(when):
        """One answer for all that is not there for this person, whatever else is the case."""
        for person, path, what in (
            (alice, f"/exports/{NOWHERE}/files/1", "of an export that does not exist"), (alice, f"/exports/{own}/files/1", "of somebody else"), (bob, f"/exports/{export}/files/1", "that they approved"),
            (alice, f"/exports/{exports['new']}/files/1", "of an export of this hour, also when it is approved"), (alice, f"/exports/{exports['open']}/files/1", "of an export in review"),
            (alice, f"/exports/{export}/files/{len(outputs) + 1}", "that the export does not have"), (alice, f"/exports/{export}/files/11", "with a number that none can have"),
        ):  # fmt: skip
            cookie = person.cookies()[COOKIE]["value"]
            control, answer = (asked(cookie, "POST", each, token=tokens[person]) for each in (f"/exports/{export}/other/1", path))
            check(f"404 for a file {what}, as for a path that nobody has, {when}", answer == control and control[0] == 404, answer[0])
        check(f"404 for the page of an export of this hour, {when}", alice.visit(f"/exports/{exports['new']}")[0] == 404 and exports["new"] not in alice.visit("/exports")[1])
        check(f"nothing of it is on record, {when}", sql(RECORDED) == before)

    with in_its_hour(exports["new"]):
        nothing_there("without a backup")
    for ago in (None, "6 hours 1 second"):
        has_a_backup(ago)
        alice.visit(f"/exports/{export}")
        status = alice.press("form[action$='/files/1'] button")
        check(f"a file of their own has to wait: the last backup is {ago or 'none'}", status == 503 and "has to wait for a new backup" in alice.text() and sql(RECORDED) == before, status)
    has_a_backup("5 hours 50 minutes")
    with in_its_hour(exports["new"]):
        nothing_there("with a backup")
    answer = asked(alice.cookies()[COOKIE]["value"], "GET", f"/exports/{export}/files/1")
    check("a GET delivers nothing", answer[0] == 404 and sql(RECORDED) == before, answer[0])

    alice.visit(f"/exports/{export}")
    for number, (name, content) in enumerate(outputs, 1):
        saved = alice.download(number)
        check(f"the browser saves file {number} with its name and all its bytes", saved == (name, content.encode()), (saved[0] == name, len(saved[1])))
    check("each download is on record", deliveries(export) == list(range(1, len(outputs) + 1)))
    status, headers, body = asked(alice.cookies()[COOKIE]["value"], "POST", f"/exports/{export}/files/2", token=tokens[alice])
    wanted = {"Content-Type": "application/octet-stream", "Content-Disposition": f'attachment; filename="{outputs[1][0]}"', "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}
    check("a file is an attachment of no type that a browser would show", status == 200 and wanted.items() <= dict(headers).items() and "default-src 'none'" in dict(headers)["Content-Security-Policy"], status)
    check("a second download of it has the same bytes, and a record of its own", body == outputs[1][1].encode() and deliveries(export) == [1, 2, 3, 2], len(body))
    text = alice.visit(f"/exports/{export}")[1]
    check("the page says that it is released, and still has the files", "released" in text and len(alice.forms()) == len(outputs))
    check("it says that a download was authorised, and not that a file arrived", "A download of a file was authorised. Whether it arrived is not on record." in text)

    # With the login of bob, who is the requester, and the right token.
    world("page", "attack", f'<title>attack</title><form method="post" action="{PAGE}/exports/{own}/files/1"><input name="token" value="{tokens[bob]}"><button>go</button></form>')
    bob.visit(f"{SIBLING}/attack")
    with bob.page.expect_request(lambda request: request.method == "POST") as sent:
        status = bob.click("button")
    check("a page on another host of the domain cannot cause a delivery", status == 403 and COOKIE in sent.value.all_headers().get("cookie", "") and deliveries(own) == [], status)
    bob.visit(f"/exports/{own}")
    check("the requester can, who is a reviewer as well", bob.download() == ("a.csv", given["short output"].encode()) and deliveries(own) == [1])

    by_hand(f"UPDATE airlock.output SET content = content || '\\x20' WHERE export_id = '{own}'")
    status = bob.press("form[action$='/files/1'] button")
    by_hand(f"UPDATE airlock.output SET content = substr(content, 1, length(content) - 1) WHERE export_id = '{own}'")
    check("bytes that are not those of the bundle do not go out", status == 409 and "An operator has to look at them." in bob.text() and deliveries(own) == [1], status)


def both_ends(alice, export, content):
    """One approved export on both sides of the full hour after its receipt, and of the end of its window. There is a backup all the time."""
    has_a_backup("1 hour")
    path = f"/exports/{export}"
    check("it is that of the test before, which nobody has downloaded", sql("SELECT state FROM airlock.export_state WHERE id = %s", export) == [["approved"]] and deliveries(export) == [])
    was_received(export, "date_trunc('hour', clock_timestamp(), 'UTC') - interval '1 microsecond'")
    status, text = alice.visit(path)
    check("received one microsecond before this hour, it is there, with its file", status == 200 and "a.csv" in text and export in alice.visit("/exports")[1], status)

    def approved(ago):
        by_hand(f"UPDATE airlock.decision SET at = clock_timestamp() - interval '{ago}' WHERE export_id = '{export}'")

    for state, before in (("expired", []), ("released", [1])):
        approved("335 hours 50 minutes")
        status, text = alice.visit(path)
        check(f"ten minutes before the end of its window its files are there: {state} after it", status == 200 and "Downloads end" in text and len(alice.forms()) == 1, status)
        token = alice.token()
        approved("336 hours")
        # From the page that still shows the file.
        status = alice.press("form[action$='/files/1'] button")
        check(f"after the end the form that is still open is 404: {state}", status == 404 and deliveries(export) == before, status)
        status = asked(alice.cookies()[COOKIE]["value"], "POST", f"{path}/files/1", token=token)[0]
        check(f"and so is the request by itself: {state}", status == 404 and deliveries(export) == before, status)
        status, text = alice.visit(path)
        check(f"the page of the export has the state, and no name, size or time: {state}", status == 200 and state in text and not alice.forms()
              and not any(part in text for part in ("a.csv", "Downloads end")), status)  # fmt: skip
        approved("335 hours 50 minutes")
        alice.visit(path)
        check(f"a download before the end has the file: {state}", alice.download() == ("a.csv", content.encode()) and deliveries(export) == [*before, 1])


def lost_downloads(alice, carol, export, content):
    """After an uncertain delivery no byte is sent, and another request makes another delivery."""
    has_a_backup("1 hour")
    of_carol, button = carol.open(export), "form[action$='/files/1'] button"
    sql("SELECT airlock.approve(airlock.open_view(%s, 'bob', sha256('page')), 'bob', sha256('page'), 'The counts are large')", export)

    def lost(what, then, on_record):
        alice.visit(f"/exports/{export}")
        saved, listen = [], lambda found: saved.append(found)  # noqa: PLW0108 -- Playwright takes no method of a list.
        alice.page.on("download", listen)
        world("lock", export)
        status = alice.press(button, lambda: (wait_for("the delivery waits for the lock", waits()), then()))
        alice.page.remove_listener("download", listen)
        wait_for("the records are done with it", waits(0))
        check(f"a lost reply to a download, {what}: nothing is sent, and the page says so", status == 503 and "so no file was sent" in alice.text() and not saved
              and content.split()[1] not in alice.page.content(), status)  # fmt: skip
        with contextlib.suppress(safe.Failed):
            wait_for("the record of it", lambda: deliveries(export) == on_record)
        check(f"and it was asked for once, {what}", deliveries(export) == on_record, len(deliveries(export)))

    def loses_the_answer():
        world("hold")
        world("unlock")
        wait_for("the delivery is on record", lambda: deliveries(export))
        world("cut")

    lost("which the database did not take", lambda: (sql("SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = 'airlock_web' AND wait_event_type = 'Lock'"), world("unlock")), [])
    lost("which is on record", loses_the_answer, [1])
    # The server notices only behind the lock that nobody waits for its answer.
    lost("which is still at work", lambda: (world("cut"), world("unlock")), [1, 1])
    alice.click("main a")
    check("the way back leads to the export, and the file can be had there", alice.path()[1] == f"/exports/{export}" and alice.download()[1] == content.encode() and deliveries(export) == [1, 1, 1])

    # Meanwhile it is withdrawn. The browser still shows the files.
    world("lock", export)
    withdraw = "SELECT airlock.reject(id, 'carol', page_sha256, 'identifiers', %s) FROM airlock.bundle_view WHERE id = %s"
    status = alice.press(button, lambda: (wait_for("the delivery waits for the lock", waits()), world("behind_the_lock", withdraw, REASON, of_carol), world("unlock")))
    check("a download that waits while the export is withdrawn is 404", status == 404 and deliveries(export) == [1, 1, 1], status)


def withdrawal(alice, bob, export, names):
    """By the reviewer who approved, which needs a new view. It does not wait for a backup."""
    alice.visit(f"/exports/{export}")
    token = alice.token()
    view = next(iter(sql("SELECT view_id FROM airlock.decision WHERE export_id = %s", export)))[0]
    bob.visit(f"/views/{view}")
    bob.click("section:last-of-type form button")
    new = bob.path()[1].removeprefix("/views/")
    check("a view that carries a decision has a button that opens a new one, which can only reject", new != view and [
        path for path in bob.forms() if path.startswith("/views/")] == [f"/views/{new}/reject"])  # fmt: skip
    before = deliveries(export)
    status = bob.send(f"/views/{new}/approve", {"token": bob.token(), "reason": REASON})
    check("an approved export is not approved again", status == 409 and [row[1] for row in sql(DECISIONS, export)] == ["approve"], status)
    has_a_backup(None)
    status = bob.decide("identifiers")
    check("an approved export can be rejected in it, without a backup", status == 200 and "withdrawn" in bob.text() and [row[1] for row in sql(DECISIONS, export)] == ["approve", "reject"], status)
    for backup in (None, "1 hour"):
        has_a_backup(backup)
        # First from the page that still shows the files.
        status = alice.send(f"/exports/{export}/files/1", {"token": token}) if backup else alice.press("form[action$='/files/1'] button")
        check(f"after that a download is 404, {'with' if backup else 'without'} a backup", status == 404 and deliveries(export) == before, status)
    status, text = alice.visit(f"/exports/{export}")
    check("and its requester sees that and the word, and no name, size or time", status == 200 and "withdrawn" in text and "identifiers" in text and not alice.forms()
          and not any(name in text for name in (*names, "Downloads end")), status)  # fmt: skip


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
        ("reject", form(f"/views/{view}/reject", token=token, word="dates", reason="A reason in words")),
        ("approve", form(f"/views/{view}/approve", token=token, reason="A reason in words")),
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
    has_a_backup(None)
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
            both_forms(bob, exports[name]["open"])
            sibling(kind, bob, exports[name]["open"])
            rejection(alice, bob, exports[name]["rejected"])
            approval(alice, bob, carol, exports[name]["approved"], exports[name]["of bob"])
            download(alice, bob, carol, exports[name], given)
            both_ends(alice, exports[name]["new"], given["short output"])
            lost_downloads(alice, carol, exports[name]["lost"], given["short output"])
            withdrawal(alice, bob, exports[name]["approved"], [output for output, _ in given["open"]["outputs"]])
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
