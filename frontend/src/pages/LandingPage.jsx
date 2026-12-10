import { Link } from "react-router-dom";
import { ArrowRight, CheckCircle2, Eye, FileLock2, Lock, RefreshCw, ShieldCheck } from "lucide-react";
import { useAuth } from "../hooks/useAuth";

export default function LandingPage() {
  const { user } = useAuth();

  return (
    <div>
      <header className="landing-nav">
        <div className="landing-container landing-nav-inner">
          <Link to="/" style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span className="brand-icon">
              <Lock size={18} />
            </span>
            <span className="brand-title">CipherNest</span>
          </Link>

          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            {user ? (
              <Link to="/dashboard" className="btn btn-primary">
                Open Dashboard <ArrowRight size={16} />
              </Link>
            ) : (
              <>
                <Link to="/login" className="btn btn-secondary">
                  Log In
                </Link>
                <Link to="/register" className="btn btn-primary">
                  Create Account
                </Link>
              </>
            )}
          </div>
        </div>
      </header>

      <main className="landing-container">
        <section className="hero-section">
          <span className="badge badge-purple">
            <ShieldCheck size={14} /> Server-Side Authorization &bull; Tamper-Evident Audit Trail
          </span>
          <h1 className="hero-title">
            Zero-Trust Document Sharing With Immediate Revocation
          </h1>
          <p className="hero-subtitle">
            <strong>Your Documents. Your Access. Your Control.</strong> CipherNest keeps every uploaded
            file private by default, verifies every view and download against PostgreSQL in real time,
            and records an immutable SHA-256 hash-chained audit log.
          </p>
          <div style={{ display: "flex", justifyContent: "center", gap: 12, flexWrap: "wrap" }}>
            <Link to={user ? "/dashboard" : "/register"} className="btn btn-primary">
              {user ? "Go to Dashboard" : "Get Started Securely"} <ArrowRight size={16} />
            </Link>
            <Link to="/login" className="btn btn-secondary">
              Sign In to Workspace
            </Link>
          </div>
        </section>

        <section style={{ paddingBottom: 56 }}>
          <h2 style={{ fontSize: "1.35rem", marginBottom: 8 }}>Core Security Guarantees</h2>
          <p style={{ color: "var(--text-secondary)", marginBottom: 16 }}>
            Enforced strictly on the Flask backend with PostgreSQL row-level locking and private storage.
          </p>
          <div className="feature-grid">
            <div className="card">
              <div className="stat-icon purple" style={{ marginBottom: 14 }}>
                <FileLock2 size={20} />
              </div>
              <h3 style={{ fontSize: "1.02rem", marginBottom: 6 }}>Private Object Storage</h3>
              <p style={{ fontSize: "0.88rem", color: "var(--text-secondary)" }}>
                Public storage URLs are never exposed. All files undergo magic-byte validation and are
                streamed solely through authorized backend endpoints.
              </p>
            </div>

            <div className="card">
              <div className="stat-icon teal" style={{ marginBottom: 14 }}>
                <RefreshCw size={20} />
              </div>
              <h3 style={{ fontSize: "1.02rem", marginBottom: 6 }}>Immediate Revocation</h3>
              <p style={{ fontSize: "0.88rem", color: "var(--text-secondary)" }}>
                Revoking a recipient commits atomically in PostgreSQL and disables every subsequent view
                or download request with zero permission caching.
              </p>
            </div>

            <div className="card">
              <div className="stat-icon purple" style={{ marginBottom: 14 }}>
                <Eye size={20} />
              </div>
              <h3 style={{ fontSize: "1.02rem", marginBottom: 6 }}>Granular VIEW vs DOWNLOAD</h3>
              <p style={{ fontSize: "0.88rem", color: "var(--text-secondary)" }}>
                Share documents for inline viewing without permitting original file downloads, enforced
                independently on every API endpoint.
              </p>
            </div>

            <div className="card">
              <div className="stat-icon teal" style={{ marginBottom: 14 }}>
                <ShieldCheck size={20} />
              </div>
              <h3 style={{ fontSize: "1.02rem", marginBottom: 6 }}>SHA-256 Hash-Chained Audits</h3>
              <p style={{ fontSize: "0.88rem", color: "var(--text-secondary)" }}>
                Every login, upload, share, access, revocation, and denied request is linked into an
                append-only chain with external HMAC anchoring.
              </p>
            </div>
          </div>
        </section>

        <section className="card" style={{ marginBottom: 40, padding: 28 }}>
          <h2 style={{ fontSize: "1.25rem", marginBottom: 16 }}>How CipherNest Works</h2>
          <div className="feature-grid" style={{ marginTop: 0 }}>
            {[
              ["1. Upload Privately", "Files are sanitized, verified by content signature, and stored with opaque keys."],
              ["2. Grant Exact Access", "Search verified recipients by email and choose strictly VIEW or DOWNLOAD."],
              ["3. Revoke Anytime", "One click locks the PostgreSQL row, commits revocation, and cuts off access instantly."],
              ["4. Verify Integrity", "Inspect document audit trails and run live hash-chain verification at any time."],
            ].map(([title, desc]) => (
              <div key={title} style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
                <CheckCircle2 size={18} color="var(--accent-teal)" style={{ marginTop: 3, flexShrink: 0 }} />
                <div>
                  <div style={{ fontWeight: 600, fontSize: "0.95rem" }}>{title}</div>
                  <div style={{ fontSize: "0.85rem", color: "var(--text-secondary)" }}>{desc}</div>
                </div>
              </div>
            ))}
          </div>
        </section>

        <footer
          style={{
            borderTop: "1px solid var(--border-color)",
            padding: "20px 0 36px",
            textAlign: "center",
            fontSize: "0.84rem",
            color: "var(--text-muted)",
          }}
        >
          &copy; {new Date().getFullYear()} CipherNest &ndash; Secure Document Management &amp; Sharing Platform. Your Documents. Your Access. Your Control.
        </footer>
      </main>
    </div>
  );
}
