(() => {
  const title = document.title || "";
  const bodyText = (document.body?.innerText || "").slice(0, 6000);
  if (title || bodyText) {
    chrome.runtime.sendMessage({
      type: "RISKGUARD_DOM_INSPECT",
      title,
      excerpt: bodyText
    });
  }
})();
