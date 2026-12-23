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

  window.fetch = async (...args) => {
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
