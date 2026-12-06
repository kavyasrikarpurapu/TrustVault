import axios from "axios";

// Keep CSRF token strictly in memory (never localStorage)
let csrfTokenMemory = null;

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

export async function ensureCsrfToken() {
  if (csrfTokenMemory) {
    return csrfTokenMemory;
  }
  const res = await api.get("/api/auth/csrf-token");
  csrfTokenMemory = res.data?.csrf_token || null;
  return csrfTokenMemory;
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
  (error) => {
    if (error.response?.status === 400 && error.response?.data?.error?.includes("CSRF")) {
      csrfTokenMemory = null;
    }
    return Promise.reject(error);
  }
);

export default api;
