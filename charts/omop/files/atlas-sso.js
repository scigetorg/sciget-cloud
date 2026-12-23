// ATLAS 3.0.2 checks /user/me on startup and periodically, even on the
// public home route. Let ATLAS own its tokens, refresh and OTC redemption.
(() => {
  const request = window.fetch.bind(window);
  const attemptKey = "sciget.atlas.ssoAttempt";
  const destinationKey = "oauth_redirect_destination"; // consumed by ATLAS's router
  const onCallback = () => /^#\/(oauth|openid|saml)\/callback(?:[/?#]|$)/i.test(location.hash);
  let awaitingCallback = onCallback();
  let signedOut = false;
  let pending = false;

  // Respect logout in another tab while ATLAS continues polling /user/me.
  window.addEventListener("storage", event => {
    if (event.key === "bearerToken") signedOut = event.newValue === null;
  });

  async function signIn() {
    if (pending || signedOut || awaitingCallback || onCallback()) return;
    pending = true;
    try {
      // Persist the guard across navigation, including failed redirects and Back.
      if (Date.now() - Number(sessionStorage.getItem(attemptKey)) < 60000) return;

      // WebAPI's live providers take precedence over config-local.json in ATLAS.
      const response = await request("/WebAPI/auth/providers");
      if (!response.ok) return;
      const providers = await response.json();
      if (!Array.isArray(providers) || providers.length !== 1) return;
      if (providers[0]?.url !== "user/login/openid" || signedOut || onCallback()) return;

      // Keep the route in this tab only. Never pass it to the identity provider.
      const route = location.hash.slice(1);
      sessionStorage.setItem(attemptKey, String(Date.now()));
      sessionStorage.setItem(destinationKey, /^\/(?![\/\\])/.test(route) ? route : "/");
      location.replace("/WebAPI/user/login/openid");
    } catch {
      // No provider discovery or session storage: leave manual sign-in available.
    } finally {
      pending = false;
    }
  }

  // ATLAS 3 falls back to the demo SYNPUF1K when its source store has not
  // loaded. Resolve that placeholder only on a single-source deployment.
  // Use the caller's auth for the public source list, never the admin API.
  async function vocabularySearch(path, options) {
    try {
      const response = await request("/WebAPI/source/sources", {
        headers: options.headers,
        signal: options.signal,
        redirect: "error",
      });
      if (!response.ok) return path;
      const sources = await response.json();
      if (!Array.isArray(sources) || sources.length !== 1) return path;
      const { sourceKey, daimons } = sources[0];
      if (!sourceKey || !/^[a-zA-Z0-9_-]+$/.test(sourceKey) ||
          !daimons?.some(d => ["Vocabulary", "CDM"].includes(d.daimonType))) return path;
      return "/WebAPI/vocabulary/" + sourceKey + "/search";
    } catch {
      return path;
    }
  }

  window.fetch = async (...args) => {
    if (args[0] === "/WebAPI/vocabulary/SYNPUF1K/search" && args[1]?.method === "POST") {
      args[0] = await vocabularySearch(...args);
    }
    const response = await request(...args);
    if (!response.url.startsWith(location.origin + "/WebAPI/")) return response;
    const path = new URL(response.url).pathname;
    if (path === "/WebAPI/user/logout") {
      signedOut = true;
    } else if (path === "/WebAPI/user/me" && response.ok) {
      awaitingCallback = false;
    } else if (response.status === 401 && !path.startsWith("/WebAPI/user/login") &&
               !path.startsWith("/WebAPI/auth/") && !path.startsWith("/WebAPI/user/oauth/")) {
      void signIn();
    }
    return response;
  };
})();
