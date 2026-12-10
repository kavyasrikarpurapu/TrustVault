import axios from "axios";

// Keep CSRF token strictly in memory (never localStorage)
let csrfTokenMemory = null;
let pendingCsrfPromise = null;

export function setCsrfToken(token) {
  csrfTokenMemory = token || null;
}

export function getCsrfToken() {
  return csrfTokenMemory;
}

const baseURL = import.meta.env.VITE_API_BASE_URL || "";

const api = axios.create({
  baseURL,
  withCredentials: true,
  headers: {
    "Content-Type": "application/json",
  },
});

export async function refreshCsrfToken() {
  if (!pendingCsrfPromise) {
    pendingCsrfPromise = api
      .get("/api/auth/csrf-token")
      .then((res) => {
        const token = res.data?.csrf_token;
        if (!token) {
          throw new Error(
            "Backend API did not return a CSRF token. Check VITE_API_BASE_URL and backend health."
          );
        }
        csrfTokenMemory = token;
        return csrfTokenMemory;
      })
      .finally(() => {
        pendingCsrfPromise = null;
      });
  }
  return pendingCsrfPromise;
}

export async function ensureCsrfToken() {
  if (csrfTokenMemory) {
    return csrfTokenMemory;
  }
  return refreshCsrfToken();
}

api.interceptors.request.use(async (config) => {
  const method = (config.method || "get").toUpperCase();
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    if (!csrfTokenMemory && !config.url?.includes("/api/auth/csrf-token")) {
      await ensureCsrfToken();
    }
    if (csrfTokenMemory) {
      config.headers["X-CSRFToken"] = csrfTokenMemory;
    }
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalRequest = error.config;
    const isCsrfError =
      error.response?.status === 400 &&
      typeof error.response?.data?.error === "string" &&
      error.response.data.error.includes("CSRF");

    if (isCsrfError && originalRequest && !originalRequest._csrfRetried) {
      originalRequest._csrfRetried = true;
      csrfTokenMemory = null;
      try {
        const freshToken = await refreshCsrfToken();
        if (freshToken) {
          originalRequest.headers = originalRequest.headers || {};
          originalRequest.headers["X-CSRFToken"] = freshToken;
          return api(originalRequest);
        }
      } catch {
        // Fall through to reject with original error
      }
    }

    if (isCsrfError) {
      csrfTokenMemory = null;
    }
    return Promise.reject(error);
  }
);

export default api;
