function formatBytes(bytes) {
    if (!bytes) return "0 Bytes";
    const units = ["Bytes", "KB", "MB", "GB"];
    const index = Math.floor(Math.log(bytes) / Math.log(1024));
    return (bytes / Math.pow(1024, index)).toFixed(2) + " " + units[index];
}

/** GET к API без кэша браузера (актуальные данные). */
window.apiFetch = function (url, options = {}) {
    const u = new URL(url, window.location.origin);
    if (u.origin === window.location.origin && !u.searchParams.has("_ts")) {
        u.searchParams.set("_ts", String(Date.now()));
    }
    return fetch(u.toString(), {
        cache: "no-store",
        credentials: "same-origin",
        ...options,
    });
};

/**
 * Периодическое обновление + при возврате на вкладку + после live_update.
 * pauseWhenModal: не обновлять, пока открыто модальное окно Bootstrap.
 */
window.startAutoRefresh = function (fn, intervalMs, opts = {}) {
    const pauseWhenHidden = opts.pauseWhenHidden !== false;
    const pauseWhenModal = !!opts.pauseWhenModal;
    const pauseWhenBusy = !!opts.pauseWhenBusy;
    const triggerOnLive = opts.triggerOnLive !== false;
    let timer = null;

    const blocked = () => {
        if (pauseWhenHidden && document.hidden) return true;
        if (pauseWhenModal && document.querySelector(".modal.show")) return true;
        if (pauseWhenBusy && window.__usersTableBusy) return true;
        return false;
    };

    const tick = async () => {
        if (blocked()) return;
        try {
            await fn();
        } catch (_) {
            /* ignore */
        }
    };

    const start = () => {
        if (timer) clearInterval(timer);
        tick();
        timer = setInterval(tick, intervalMs);
    };

    start();
    document.addEventListener("visibilitychange", () => {
        if (!document.hidden) tick();
    });
    if (triggerOnLive) {
        window.addEventListener("vpn-live-update", () => tick());
    }

    return {
        restart: start,
        stop: () => {
            if (timer) clearInterval(timer);
            timer = null;
        },
    };
};

(function markActiveNav() {
    const path = window.location.pathname;
    document.querySelectorAll("aside .nav-link").forEach((a) => {
        if (a.getAttribute("href") === path) a.classList.add("active");
    });
})();

// Inject CSRF header for all state-changing same-origin requests.
(function patchFetchWithCsrf() {
    const originalFetch = window.fetch.bind(window);
    const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
    window.fetch = (input, init = {}) => {
        const req = { ...init };
        const method = String(req.method || "GET").toUpperCase();
        if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
            const headers = new Headers(req.headers || {});
            if (csrf && !headers.has("X-CSRF-Token")) {
                headers.set("X-CSRF-Token", csrf);
            }
            req.headers = headers;
            if (!req.credentials) {
                req.credentials = "same-origin";
            }
        }
        return originalFetch(input, req);
    };
})();
