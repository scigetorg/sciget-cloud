// Add keyboard access and links to the pinned researcher's portal shell.
(() => {
  const ares = document.currentScript.dataset.ares;
  const reports = {
    "tab-1": ["quality", "Open the data quality report in ARES"],
    "tab-2": ["characterization", "Open the person report in ARES"],
  };
  function update() {
    // The card div owns React's click handler, including the access checks.
    // Make only the title focusable so the chart and summary remain readable.
    for (const title of document.querySelectorAll(".dataset-card .dataset-card__title")) {
      if (title.closest("a,button,[role=button],[role=link],[tabindex]") ||
          title.querySelector("a,button,[tabindex]")) continue;
      title.setAttribute("role", "link");
      title.tabIndex = 0;
      title.addEventListener("keydown", event => {
        if (event.key !== "Enter" || event.target !== title || event.defaultPrevented ||
            event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
        event.preventDefault();
        if (!event.repeat) title.click();
      });
    }
    if (!ares) return;
    // The selected tab can render two empty job labels. Leave React's own
    // text nodes intact and add only one notice, even after a tab switch.
    const card = document.querySelector(".information__container");
    const panel = card?.querySelector(".tab__content__container");
    if (!panel) return;
    const report = reports[card.querySelector('[role="tab"][aria-selected="true"]')?.id];
    const empty = Array.from(panel.childNodes).some(node =>
      node.nodeType === Node.TEXT_NODE && node.textContent.trim() === "No job found");
    const existing = panel.querySelector(":scope > .sciget-reports");
    if (existing && (!empty || existing.dataset.view !== report?.[0])) existing.remove();
    if (!empty || !report || existing?.isConnected) return;

    const notice = document.createElement("aside");
    notice.className = "sciget-reports";
    notice.dataset.view = report[0];
    notice.setAttribute("aria-label", "Published reports");
    const link = document.createElement("a");
    link.href = ares + "reports.html?view=" + report[0];
    link.rel = "noreferrer";
    link.textContent = report[1];
    notice.append("This portal does not run reporting jobs. ARES reports cover the full data source, so counts can differ. ", link);
    panel.prepend(notice);
  }
  document.addEventListener("DOMContentLoaded", () => {
    const root = document.getElementById("root");
    if (!root) return;
    update();
    new MutationObserver(update).observe(root, {
      subtree: true, childList: true, characterData: true, attributeFilter: ["aria-selected"],
    });
  }, { once: true });
})();
