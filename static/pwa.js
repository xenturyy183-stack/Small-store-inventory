let installPrompt;

const isStandaloneApp =
  window.matchMedia("(display-mode: standalone)").matches ||
  window.navigator.standalone === true;
document.documentElement.classList.toggle("pwa-standalone", isStandaloneApp);

window.addEventListener("beforeinstallprompt", (event) => {
  event.preventDefault();
  installPrompt = event;
});

window.addEventListener("appinstalled", () => {
  installPrompt = null;
  setInstallStatus("Small Store Inventory is installed.");
});

document.querySelectorAll("[data-pwa-install]").forEach((link) => {
  link.addEventListener("click", async (event) => {
    event.preventDefault();
    if (!installPrompt) {
      setInstallStatus(
        "To install, use your browser menu and choose Install Small Store Inventory.",
      );
      return;
    }

    installPrompt.prompt();
    const choice = await installPrompt.userChoice;
    installPrompt = null;
    if (choice.outcome === "dismissed") {
      setInstallStatus("Installation was cancelled. You can try again anytime.");
    }
  });
});

function setInstallStatus(message) {
  document.querySelectorAll("[data-pwa-status]").forEach((status) => {
    status.hidden = false;
    status.textContent = message;
  });
}

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("/service-worker.js").catch((error) => {
      console.error("Could not register the app service worker.", error);
    });
  });
}
