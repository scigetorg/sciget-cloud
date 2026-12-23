const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const test = require("node:test");

const script = fs.readFileSync(require.resolve("../files/atlas-source-loader.js"), "utf8");

test("registers an inert plugin that satisfies ATLAS's plugin loader", async () => {
  const registered = [];
  // Only System is defined: touching the DOM, storage or network would throw.
  vm.runInNewContext(script, { System: { register: (...args) => registered.push(args) } });
  assert.equal(registered.length, 1);
  const [dependencies, declare] = registered[0];
  assert.equal(dependencies.length, 0);

  const plugin = {};
  declare(values => Object.assign(plugin, values)).execute();
  // ATLAS rejects a plugin that lacks any of these lifecycle methods.
  assert.deepEqual(Object.keys(plugin).sort(), ["bootstrap", "mount", "unmount"]);
  for (const lifecycle of Object.values(plugin)) assert.equal(await lifecycle({}), undefined);
});
