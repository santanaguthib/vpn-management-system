function formatBytes(bytes) {
    if (!bytes) return "0 Bytes";
    const units = ["Bytes", "KB", "MB", "GB"];
    const index = Math.floor(Math.log(bytes) / Math.log(1024));
    return (bytes / Math.pow(1024, index)).toFixed(2) + " " + units[index];
}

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
