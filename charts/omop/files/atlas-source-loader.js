// ATLAS 3.0.2 loads its CDM source list at startup only from its plugin
// loader, which it skips when plugins.json lists no plugins. Without sources,
// ATLAS uses its built-in SYNPUF1K demo key: saving a concept set stores it but
// then fails with HTTP 500, and record counts stay blank. This inert plugin adds
// no UI. It only keeps ATLAS's own source loading running.
System.register([], exports => ({
  execute() {
    const noop = async () => {};
    exports({ bootstrap: noop, mount: noop, unmount: noop });
  },
}));
