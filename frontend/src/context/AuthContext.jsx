import { createContext, useCallback, useEffect, useRef, useState } from "react";
import api, { ensureCsrfToken, refreshCsrfToken, setCsrfToken } from "../services/api";

export const AuthContext = createContext(null);

const AUTH_CHANNEL_NAME = "trustvault_auth_channel";

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const channelRef = useRef(null);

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

  const broadcastAuthChange = useCallback(() => {
    try {
      channelRef.current?.postMessage({ type: "AUTH_CHANGED", ts: Date.now() });
    } catch {
      // BroadcastChannel may be unavailable in restricted contexts
    }
  }, []);

  useEffect(() => {
    refreshSession();

    if (typeof BroadcastChannel !== "undefined") {
      const channel = new BroadcastChannel(AUTH_CHANNEL_NAME);
      channelRef.current = channel;
      channel.onmessage = () => {
        setCsrfToken(null);
        refreshSession();
      };
    }

    const handleFocus = () => {
      refreshSession();
    };
    window.addEventListener("focus", handleFocus);

    return () => {
      window.removeEventListener("focus", handleFocus);
      channelRef.current?.close();
      channelRef.current = null;
    };
  }, [refreshSession]);

  const login = async (email, password) => {
    await refreshCsrfToken();
    const res = await api.post("/api/auth/login", { email, password });
    setUser(res.data.user);
    if (res.data.csrf_token) {
      setCsrfToken(res.data.csrf_token);
    }
    broadcastAuthChange();
    return res.data;
  };

  const register = async (username, email, password, confirmPassword) => {
    await refreshCsrfToken();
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
      broadcastAuthChange();
      await ensureCsrfToken().catch(() => {});
    }
  };

  return (
    <AuthContext.Provider value={{ user, loading, login, register, logout, refreshSession }}>
      {children}
    </AuthContext.Provider>
  );
}
