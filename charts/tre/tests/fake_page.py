"""The page of the airlock for tests of the live tests, with the records that belong to it. In memory.

It answers as the contract says, and what it shows is made by the chart's own airlock_html.py. The login, the
order of the refusals and the rule of the full hour are written once more here: verify_airlock_page.py and
test_tre_airlock_web.py have the real ones. `Records` is a part of the airlock in test_tre_live_airlock.py.
"""
import datetime
import re
import subprocess
import time
import uuid
from types import SimpleNamespace
from urllib.parse import parse_qsl

import live_airlock
from fake_cluster import HOST, USER
from live_airlock import CLOCK, Window
from live_page import Answer
from test_tre_airlock_submission import check, evidence, load

flags = load("airlock_flags", airlock_check=check, airlock_evidence=evidence)
html = load("airlock_html")

DOMAIN = "tre-airlock.example.org"
REVIEWER, SECOND_REVIEWER = "bob", "carol"
# The value of the cookie of each, by the name of its file.
COOKIES = {role: f'"PLAINTEXT-cookie|of-{role}|0123456789012345678901234567890"' for role in ("requester", "reviewer", "reviewer2")}
IMAGE = "example.org/hub@sha256:" + "b" * 64
EPOCH = datetime.datetime(2030, 1, 1, tzinfo=datetime.timezone.utc)
HOUR = 3600
WINDOW, FRESH = 336 * HOUR, 6 * HOUR


def moment(clock):
    return (EPOCH + datetime.timedelta(seconds=clock)).isoformat()


class Page:
    def __init__(self, airlock):
        self.airlock, self.logins = airlock, {cookie.strip(chr(34)): name for cookie, name in zip(COOKIES.values(), (USER, REVIEWER, SECOND_REVIEWER))}
        self.views, self.decisions, self.deliveries = [], [], []  # Of (id, export, reviewer), of the records of decisions, and of (export, number).
        # What a test takes away: the names of the checks that it leaves out, and what it does with an answer.
        self.leaves_out, self.change = set(), lambda answer, who, method, path: answer
        self.shown = lambda name, value: value  # For a part of a bundle.

    def runs(self):
        """Those on record."""
        return {run["id"]: run for run in self.airlock.exports.values() if run["state"] != "sent"}

    def log_out(self, name):
        self.logins = {cookie: who for cookie, who in self.logins.items() if who != name}

    def request(self, cookie, method, path, headers, body):
        """What stands for a request of a browser."""
        self.airlock.cluster.requests.append((DOMAIN, method, path, None))
        who = self.logins.get(cookie)
        answer = self.answer(who, method, path, headers, body)
        found = self.change(Answer(*answer), who, method, path)
        self.airlock.cluster.requests[-1] = (DOMAIN, method, path, found.status)
        return found

    def refuses(self, what, so):
        return so and what not in self.leaves_out

    def answer(self, who, method, path, headers, body):
        routes = {"GET": "/exports|/exports/ID|/views/ID", "POST": "/reviews/ID|/views/ID/(reject|approve)|/exports/ID/files/([1-9]|10)"}
        if not re.fullmatch(routes[method].replace("ID", "[0-9a-f-]{36}"), path):
            return 404, None, ""
        _, kind, name, *more = [*path.split("/"), "", ""]
        fields = dict(parse_qsl(body or ""))
        if method == "POST":
            if self.refuses("origin", headers.get("Origin") != f"https://{DOMAIN}"):
                return 403, None, ""
        if who is None:
            return (302, f"https://{HOST}/hub/api/oauth2/authorize?client_id=x", "") if method == "GET" else (403, None, "")
        is_reviewer = who in self.airlock.settings["reviewers"]
        if self.refuses("reviewer", kind != "exports" and not is_reviewer):
            return 404, None, ""
        if self.refuses("token", method == "POST" and fields.get("token") != self.token(who)):
            return 403, None, ""
        if self.refuses("fields", method == "POST" and fields.keys() != {"token"} | ({"reject": {"word", "reason"}, "approve": {"reason"}}[more[0]] if kind == "views" else set())):
            return 400, None, ""
        if more[0] == "files":
            return self.on_files(who, name, int(more[1]))
        if more[0] == "approve":
            fields["verdict"] = "approve"
        return getattr(self, f"on_{kind}")(who, name, fields if method == "POST" else None)

    @staticmethod
    def token(who):
        return f"PLAINTEXT-token-of-{who}"

    def page(self, who, title, body):
        return 200, None, html.page(title, who, body)

    # The exports of the person.

    def own(self, person):
        """The rule of the contract, by the hours since the beginning."""
        hour, found = int(self.airlock.cluster.clock // HOUR), []
        for run in self.runs().values():
            if run["person"] == person and run["received"] // HOUR < hour:
                state, word = self.airlock.state_and_word(run)
                if state in ("submitted", "running") or state in ("failed", "in review") and run["over"] // HOUR >= hour:
                    state, word = "in progress", None
                window = self.airlock.window_until(run)
                files = [SimpleNamespace(number=number, name=name, size=len(content)) for number, (name, content) in enumerate(run["files"].items(), 1)] if window else ()
                found.append(SimpleNamespace(id=run["id"], received=moment(run["received"])[:10], state=state, word=word, window_until=window and moment(window), files=files))
        return sorted(found, key=lambda each: each.id)

    def on_exports(self, who, name, _):
        if name:
            found = [each for each in self.own(who) if each.id == name]
            return self.page(who, "Export", html.own_export(found[0], self.token(who))) if found else (404, None, "")
        body = f"<section><h2>Your exports</h2>{html.own_exports(self.own(who))}</section>"
        if who in self.airlock.settings["reviewers"]:
            body += f"<section><h2>For review</h2>{html.last_backup(None)}{html.review_list(self.standings(but=who), self.token(who))}</section>"
        return self.page(who, "Exports", body)

    def on_files(self, who, name, number):
        """In the order of the contract: whether there is such a file for this person, and only then whether it has to wait."""
        files = [each for own in self.own(who) if own.id == name for each in own.files]
        if self.refuses("no file", number not in [each.number for each in files]):
            return 404, None, ""
        if self.refuses("backup", not self.airlock.backups_since()):
            return 503, None, ""
        self.deliveries.append((name, number))
        file, content = [*self.runs()[name]["files"].items()][number - 1]
        headers = {"Content-Type": "application/octet-stream", "Content-Disposition": f'attachment; filename="{file}"', "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
                   "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"}  # fmt: skip
        return 200, None, content.decode(), "\n".join(f"{key}: {value}" for key, value in headers.items()), content

    def standings(self, but=None, name=None):
        return [SimpleNamespace(
            export=run["id"], requester=run["person"], received=moment(run["received"])[:10], state=self.airlock.state_and_word(run)[0], may_withdraw=bool(self.airlock.window_until(run)),
            window_until=self.airlock.window_until(run) and moment(self.airlock.window_until(run)), review_until=moment(run["over"] + 30 * 24 * HOUR), decisions=[done for done in self.decisions if done.export == run["id"]],
        ) for run in self.runs().values() if run["bundle"] and run["person"] != but and name in (None, run["id"])]  # fmt: skip

    # Of a reviewer.

    def on_reviews(self, who, name, _):
        run = self.runs().get(name)
        if not run or not run["bundle"] or self.refuses("own export", run["person"] == who):
            return 404, None, ""
        self.views.append((str(uuid.uuid4()), name, who))
        return 303, f"/views/{self.views[-1][0]}", ""

    def bundle(self, run):
        part, code = self.shown, run["code"]
        files, statements = part("files", run["files"]), [evidence.Statement(text, 1) for text in part("statements", self.airlock.statements_of(run["execution"]))]
        return html.Bundle(run["id"], run["person"], "python3", {"Received": moment(run["received"])}, "A live test of the airlock", {"dataset": "a"}, part("image", IMAGE), part("code", code).encode(),
                           part("flags", flags.flags(run["files"], "python3", code, statements)), statements, [(number, *each) for number, each in enumerate(files.items(), 1)])  # fmt: skip

    def views_page(self, who, view, run):
        [standing] = self.standings(name=run["id"])
        return self.page(who, "Review", html.standing_of(standing, [], self.token(who)) + "".join(html.reviewed(self.bundle(run))) + html.decision_form(view, standing, self.token(who)))

    def on_views(self, who, name, fields):
        found = [(export, whose) for view, export, whose in self.views if view == name]
        if not found or self.refuses("view of another", found[0][1] != who):
            return 404, None, ""
        run = self.runs()[found[0][0]]
        if fields is None:
            return self.views_page(who, name, run)
        verdict = fields.get("verdict", "reject")
        if self.refuses("second decision", self.airlock.state_and_word(run)[0] != "in review" and not (verdict == "reject" and self.airlock.window_until(run))):
            # Below the notice is the whole view, as on the page itself.
            return 409, None, self.views_page(who, name, run)[2]
        self.decisions.append(SimpleNamespace(export=run["id"], view=name, reviewer=who, verdict=verdict, word=fields.get("word"), reason=fields.get("reason"), at=moment(self.airlock.cluster.clock)))
        return 303, f"/views/{name}", ""


class Records:
    """What live_airlock.Airlock asks about the page, and about what it wrote."""

    def begin(self):
        """Beside __init__ of the airlock."""
        self.settings = {"domain": DOMAIN, "reviewers": [REVIEWER, SECOND_REVIEWER], "allowedUsers": [USER, REVIEWER, SECOND_REVIEWER]}
        self.hub_domain, self.page = DOMAIN, Page(self)
        # {the id of an export: when it was approved}, those that a recovery made void, (when it began, its generation) of each backup, and what a restore changes.
        self.approved_at, self.void, self.backups, self.is_suspended = {}, set(), [(-600, 1)], False
        self.backup_version = 1  # Of the CronJob.
        self.records_generation, self.is_restored, self.restores = 1, False, []
        self.backup_active, self.cluster_id = False, "cluster-1"
        self.backup_job_seq, self.backup_job_ids = 0, set()
        self.differs, self.changing, self.facts_asked, self.is_changing = False, 0, 0, False
        # Optional simulated latency (seconds, or callable(what, pod) -> (seconds, partial_bytes)) for log/pod reads.
        self.read_takes = None

    def state_and_word(self, run):
        approved, rejected = ([each for each in self.page.decisions if (each.export, each.verdict) == (run["id"], verdict)] for verdict in ("approve", "reject"))
        if rejected:
            return "withdrawn" if approved else "rejected", rejected[0].word
        if run["id"] in {export for export, _ in self.page.deliveries}:
            return "released", None
        return ("void" if run["id"] in self.void else "approved", None) if approved else (run["state"], run["reason"])

    def window_until(self, run):
        """When the downloads of this export end, or None when it has none."""
        verdicts = {each.verdict for each in self.page.decisions if each.export == run["id"]}
        if verdicts != {"approve"} or run["id"] in self.void:
            return None
        return self.approved_at.setdefault(run["id"], self.cluster.clock) + WINDOW

    def run_of(self, name):
        return self.page.runs()[name]

    def window_of(self, name):
        until, begins = self.window_until(self.run_of(name)), (self.run_of(name)["received"] // HOUR + 1) * HOUR
        return Window(moment(until).replace("T", " ").replace("+00:00", " UTC"), begins - self.cluster.clock) if until else None

    def standing(self, name):
        run = self.run_of(name)
        return bool(self.window_until(run)), self.state_and_word(run)[0]

    def deliveries_of(self, name):
        return [number for export, number in self.page.deliveries if export == name]

    def would_deliver(self, name):
        if self.is_restored:
            return "airlock: these are restored records, call airlock.recover first"
        if not self.window_until(self.run_of(name)):
            return f"airlock: this export is {self.state_and_word(self.run_of(name))[0]}"
        return "delivered" if self.backups_since() else "airlock: no recent backup"

    def would_deliver_anew(self, name, reviewer):
        assert reviewer in self.settings["reviewers"] and reviewer != self.run_of(name)["person"]
        return self.would_deliver(name) if self.is_restored else "delivered" if self.backups_since() else "airlock: no recent backup"

    def backup_notes(self):
        return {f"{begun} {generation}" for begun, generation in self.backups}

    def backup_jobs(self):
        return set(self.backup_job_ids)

    def backup_stopped(self):
        return set(self.backup_job_ids) if self.suspends_backup() and not self.backup_active else None

    def records_cluster(self):
        return self.cluster_id

    def backups_since(self, moment=0):
        """The clock of the records began 0 long before the tests."""
        after = max(self.cluster.clock - FRESH, moment or -FRESH)
        return sum(begun > after and generation == self.records_generation for begun, generation in self.backups)

    def records_now(self):
        return float(self.cluster.clock)

    def make_backup(self):
        """It takes a moment."""
        self.cluster.clock += 1
        self.backups.append((self.cluster.clock, self.records_generation))
        self.backup_job_seq += 1
        self.backup_job_ids.add(f"job-{self.backup_job_seq}")

    def suspends_backup(self):
        return self.is_suspended

    def suspend_backup(self, marker):
        self.calls.append("suspend")
        self.is_suspended, self.backup_version = True, self.backup_version + 1

    def resume_backup(self, marker):
        self.calls.append("resume")
        self.is_suspended, self.backup_version = False, self.backup_version + 1

    def manifests(self):
        return {name: f"manifest of {name}" for name, run in self.page.runs().items() if run["bundle"]}

    def generation(self):
        return self.records_generation, not self.is_restored

    def page_settings(self):
        return self.settings

    def hosts(self):
        return {self.hub_domain, self.settings["domain"]}

    def page_pods(self):
        """There while the airlock is on. After it was off, or restored, only from a new backup on."""
        if self.restores and self.restores[-1] != "resumed":
            return []
        return ["airlock-web-1"] if self.since_sync(1) < 6 or self.since_sync(4) >= 6 else []

    def _timed_read(self, what, pod, work, timeout=60):
        def run(limit):
            spec = self.read_takes(what, pod) if callable(self.read_takes) else self.read_takes
            if isinstance(spec, tuple):
                took, partial, *rest = spec
                err = rest[0] if rest else b""
            else:
                took, partial, err = spec or 0, b"", b""
            if took and took >= limit:
                self.cluster.clock += limit
                raise subprocess.TimeoutExpired(["kubectl", what], limit, output=partial, stderr=err)
            if took:
                self.cluster.clock += took
            return work()

        return live_airlock.within_deadline(timeout, run)

    def page_log(self, pod):
        begin = "2030-01-01 10:00:00,000 INFO "
        return self._timed_read("logs", pod, lambda: "".join(f"{line}\n" for line in (
            f"{begin}the page listens", *(f"{begin}request answered: {method} {path.partition('?')[0]} status={status}" for host, method, path, status in self.cluster.requests if host == DOMAIN))))  # fmt: skip

    def ingress_pods(self):
        return self._timed_read("get", None, lambda: [("traefik", "traefik-1"), ("traefik", "traefik-2")])

    def ingress_log(self, pod, seconds):
        """Each of the two has every other request. Of those from before that time it has none."""
        def read():
            begin = time.monotonic() - seconds
            pods = [("traefik", "traefik-1"), ("traefik", "traefik-2")]
            mine = [line for line, at in zip(self.cluster.requests, self.cluster.requests.moments, strict=True) if at >= begin][pods.index(pod)::2]
            return "".join(f'10.0.0.1 - - "{method} {path} HTTP/2.0" {status}\n' for _, method, path, status in mine) or "a line\n"

        return self._timed_read("logs", pod, read)

    def changes_once(self):
        """The next look at the facts finds other times than the one after it."""
        self.differs = True

    def changes_in_each_look(self, tries=1):
        """While the first tries of it are made. Four questions about the facts of one person are two tries."""
        self.changing = tries

    def facts(self, person):
        nth, self.facts_asked = self.facts_asked % (2 * self.changing + 2) if self.changing else 1, self.facts_asked + 1
        self.is_changing = self.differs or not nth % 2 and nth < 2 * self.changing
        begin = EPOCH.timestamp() + (0.5 if self.is_changing else 0)
        self.differs = False
        return [{"id": run["id"], "state": state, "word": word, "received": begin + run["received"], "failed": begin + run["over"] if state == "failed" else None,
                 "reviewed": begin + run["over"] if run["bundle"] else None, "review_until": begin + run["over"] + 720 * HOUR if run["bundle"] else None,
                 "hour": begin + self.cluster.clock // HOUR * HOUR}
                for run in self.page.runs().values() if run["person"] == person for state, word in [self.state_and_word(run)]]  # fmt: skip

    def into_the_hour(self):
        return float(self.cluster.clock % HOUR)

    def this_hour(self):
        return float(self.cluster.clock // HOUR * HOUR)

    def files_of(self, names):
        """Also of those that failed after the check had judged them."""
        return {run["id"]: dict(run["files"]) for run in self.page.runs().values() if run["id"] in names and run["files"]}

    def ids(self, exports):
        return {run["id"] for export in exports if (run := self.exports.get(export.marker)) and run["state"] != "sent"}

    def ran(self, export):
        return self.exports[export.marker]["code"], IMAGE

    def views_of(self, name):
        return [(view, who) for view, export, who in self.page.views if export == name]

    def decisions_of(self, name):
        return [(done.view, done.reviewer, done.verdict, done.word, done.reason) for done in self.page.decisions if done.export == name]

    def statements_of(self, execution):
        run = self.of(execution)
        return [f"SELECT '{run['marker']} {what}\n  x'" for what in run["said"]]
