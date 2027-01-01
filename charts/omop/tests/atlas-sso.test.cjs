const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const test = require("node:test");

const script = fs.readFileSync(require.resolve("../files/atlas-sso.js"), "utf8");
const openid = { url: "user/login/openid" };
const origin = "https://omop.example.org";
const login = "/WebAPI/user/login/openid";
const me = "/WebAPI/user/me";

function browser(hash = "#/", providers = [openid], storage = new Map()) {
  const redirects = [];
  const location = { origin, hash, replace: url => redirects.push(url) };
  const sessionStorage = {
    getItem: key => storage.get(key) ?? null,
    setItem: (key, value) => storage.set(key, value),
  };
  const window = {
    addEventListener(type, listener) { this[type] = listener; },
    async fetch(path, status = 200) {
      const url = new URL(path, origin).href;
      if (path === "/WebAPI/auth/providers") {
        return { url, ok: true, json: async () => providers };
      }
      return { url, status, ok: status === 200 };
    },
  };
  vm.runInNewContext(script, { window, sessionStorage, location, URL });
  async function respond(path, status) {
    const response = await window.fetch(path, status);
    assert.equal(response.status, status);
    await new Promise(setImmediate); // allow asynchronous provider discovery to settle
  }
  return { window, location, storage, redirects, respond };
}

test("concurrent 401s start one login, preserve the hash route and guard across reloads", async () => {
  const tab = browser("#/cohorts?tab=mine");
  await Promise.all([tab.respond(me, 401), tab.respond("/WebAPI/source/sources", 401)]);
  assert.deepEqual(tab.redirects, [login]);
  assert.equal(tab.storage.get("oauth_redirect_destination"), "/cohorts?tab=mine");
  const reload = browser("#/", [openid], tab.storage);
  await reload.respond(me, 401);
  assert.deepEqual(reload.redirects, []);
});

test("leave a failed callback alone even after the router moves home", async () => {
  const tab = browser("#/oauth/callback?code=example");
  await tab.respond("/WebAPI/user/login/otc?code=example", 401);
  tab.location.hash = "#/";
  await tab.respond(me, 401);
  assert.deepEqual(tab.redirects, []);
  assert.equal(tab.storage.size, 0);
});

test("a successful callback allows later session expiry to start SSO", async () => {
  const tab = browser("#/oauth/callback?code=example");
  await tab.respond(me, 200);
  tab.location.hash = "#/cohorts";
  await tab.respond("/WebAPI/user/refresh", 401);
  assert.deepEqual(tab.redirects, [login]);
});

test("other providers and unavailable storage leave sign-in manual", async () => {
  for (const providers of [[], [openid, {url: "user/login/db"}], [{url: "user/login/db"}], null]) {
    const tab = browser("#/", providers);
    await tab.respond(me, 401);
    assert.deepEqual(tab.redirects, []);
  }
  const blocked = browser("#/", [openid], null);
  await blocked.respond(me, 401);
  assert.deepEqual(blocked.redirects, []);
});

test("ignore unrelated failures and respect explicit logout across tabs", async () => {
  const tab = browser();
  await tab.respond(me, 200);
  await tab.respond(me, 403);
  await tab.respond(me, 500);
  await tab.respond("https://other.example.org/WebAPI/user/me", 401);
  await tab.respond("/ares/data", 401);
  await tab.respond("/WebAPI/user/logout", 200);
  await tab.respond(me, 401);
  assert.deepEqual(tab.redirects, []);
  const sibling = browser();
  sibling.window.storage({ key: "bearerToken", newValue: null });
  await sibling.respond(me, 401);
  assert.deepEqual(sibling.redirects, []);
});

test("sanitize scheme-relative and backslash hash routes to root before redirect", async () => {
  for (const hash of ["#//evil.example", "#/\\evil.example", "#https://evil.example/cohorts"]) {
    const tab = browser(hash);
    await tab.respond(me, 401);
    assert.deepEqual(tab.redirects, [login]);
    assert.equal(tab.storage.get("oauth_redirect_destination"), "/");
  }
});

test("resolve only the ATLAS demo fallback, preserving the query and authorization", async () => {
  const endpoint = "/WebAPI/vocabulary/SYNPUF1K/search";
  const registered = "/WebAPI/vocabulary/TEST_CDM/search";
  const source = { sourceKey: "TEST_CDM", daimons: [{ daimonType: "Vocabulary" }] };
  const cdmSource = { sourceKey: "TEST_CDM", daimons: [{ daimonType: "CDM" }] };
  const cases = [
    { sources: [source], expected: registered },
    { sources: [cdmSource], expected: registered },
    { sources: [], expected: endpoint },
    { sources: [source, source], expected: endpoint },
    { sources: [{ ...source, sourceKey: "../other" }], expected: endpoint },
    { sources: [{ sourceKey: "TEST_CDM", daimons: [{ daimonType: "Results" }] }], expected: endpoint },
    { sources: [{ sourceKey: "TEST_CDM", daimons: [] }], expected: endpoint },
  ];
  for (const { sources, expected } of cases) {
    const calls = [];
    const window = {
      addEventListener() {},
      async fetch(path, options) {
        calls.push({ path, options });
        return { url: origin + path, ok: true, status: 200, json: async () => sources };
      },
    };
    vm.runInNewContext(script, { window, location: { origin, hash: "" }, URL });
    for (const term of ["aspirin", "diabetes"]) {
      const options = { method: "POST", headers: { Authorization: "test" }, body: JSON.stringify({QUERY: term}) };
      await window.fetch(endpoint, options);
      assert.equal(calls[0].path, "/WebAPI/source/sources");
      assert.equal(calls[0].options.headers, options.headers);
      assert.equal(calls[1].path, expected);
      assert.equal(calls[1].options, options);
      calls.length = 0;
      await window.fetch(registered, options);
      assert.deepEqual(calls, [{ path: registered, options }]);
      calls.length = 0;
    }
  }
});
