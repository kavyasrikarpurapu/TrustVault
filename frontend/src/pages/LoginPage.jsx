import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { AlertCircle, Lock, LogIn } from "lucide-react";
import { useAuth } from "../hooks/useAuth";

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      await login(email, password);
      navigate("/dashboard");
    } catch (err) {
      if (err.response?.data?.error) {
        setError(err.response.data.error);
      } else if (!err.response) {
        setError(
          "Cannot reach the authentication server. Verify VITE_API_BASE_URL, CORS FRONTEND_URL, and that the backend is awake."
        );
      } else {
        setError(err.message || `Login failed (HTTP ${err.response.status}).`);
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-page">
      <Link to="/" style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 20 }}>
        <span className="brand-icon">
          <Lock size={18} />
        </span>
        <span className="brand-title" style={{ fontSize: "1.2rem" }}>CipherNest</span>
      </Link>

      <div className="card auth-card">
        <h1 style={{ fontSize: "1.4rem", marginBottom: 6 }}>Sign in to CipherNest</h1>
        <p style={{ color: "var(--text-secondary)", fontSize: "0.88rem", marginBottom: 20 }}>
          Your Documents. Your Access. Your Control. Authenticated via HTTP-only server-side sessions.
        </p>

        {error && (
          <div className="alert alert-error">
            <AlertCircle size={17} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label className="form-label" htmlFor="login-email">Email address</label>
            <input
              id="login-email"
              type="email"
              className="form-input"
              placeholder="alice@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
          </div>

          <div className="form-group">
            <label className="form-label" htmlFor="login-password">Password</label>
            <input
              id="login-password"
              type="password"
              className="form-input"
              placeholder="Enter your password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>

          <button type="submit" className="btn btn-primary" style={{ width: "100%" }} disabled={submitting}>
            <LogIn size={16} />
            {submitting ? "Signing In..." : "Sign In"}
          </button>
        </form>

        <p style={{ textAlign: "center", marginTop: 18, fontSize: "0.86rem", color: "var(--text-secondary)" }}>
          Need an account?{" "}
          <Link to="/register" style={{ color: "var(--accent-purple)", fontWeight: 600 }}>
            Create one
          </Link>
        </p>
      </div>
    </div>
  );
}
