// Auto-connect GitHub Pages static UI to the hosted Render FastAPI backend without manual URL entry.
// Localhost (127.0.0.1), same-origin Render hosting, and Vercel rewrites stay on same-origin ("").
if (typeof window !== "undefined" && window.location.hostname.endsWith(".github.io")) {
  window.RAKSHA_API_BASE = window.RAKSHA_API_BASE || "https://raksha-privacy-firewall-api.onrender.com";
} else {
  window.RAKSHA_API_BASE = window.RAKSHA_API_BASE || "";
}
