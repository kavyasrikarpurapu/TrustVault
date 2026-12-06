import { createContext, useCallback, useEffect, useState } from "react";
import api, { ensureCsrfToken, setCsrfToken } from "../services/api";

export const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  const refreshSession = useCallback(async () => {
    try {
      const res = await api.get("/api/auth/me");
      setUser(res.data.user);
      if (res.data.csrf_token) {
        setCsrfToken(res.data.csrf_token);
      }
    } catch {
      setUser(null);
      try {
        await ensureCsrfToken();
      } catch {
        // Backend may be offline during static preview
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshSession();
  }, [refreshSession]);

  const login = async (email, password) => {
    await ensureCsrfToken();
    const res = await api.post("/api/auth/login", { email, password });
    setUser(res.data.user);
    if (res.data.csrf_token) {
      setCsrfToken(res.data.csrf_token);
    }
    return res.data;
  };

  const register = async (username, email, password, confirmPassword) => {
    await ensureCsrfToken();
    const res = await api.post("/api/auth/register", {
      username,
      email,
      password,
      confirm_password: confirmPassword,
    });
    return res.data;
  };

  const logout = async () => {
    try {
      await api.post("/api/auth/logout");
    } finally {
      setUser(null);
      setCsrfToken(null);
      await ensureCsrfToken().catch(() => {});
    }
  };

  return (
    <AuthContext.Provider value={{ user, loading, login, register, logout, refreshSession }}>
      {children}
    </AuthContext.Provider>
  );
}
