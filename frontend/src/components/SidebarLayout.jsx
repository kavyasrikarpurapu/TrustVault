import { NavLink, useNavigate } from "react-router-dom";
import {
  FileText,
  LayoutDashboard,
  Lock,
  LogOut,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Upload,
  Users,
} from "lucide-react";
import { useAuth } from "../hooks/useAuth";

export default function SidebarLayout({ children }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = async () => {
    await logout();
    navigate("/login");
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <NavLink to="/dashboard" className="sidebar-brand">
          <span className="brand-icon">
            <Lock size={18} />
          </span>
          <div>
            <span className="brand-title">CipherNest</span>
            <span className="brand-subtitle">Your Documents. Your Access. Your Control.</span>
          </div>
        </NavLink>

        <nav className="nav-list">
          <NavLink to="/dashboard" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <LayoutDashboard size={17} />
            Dashboard
          </NavLink>
          <NavLink to="/documents" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <FileText size={17} />
            My Documents
          </NavLink>
          <NavLink to="/shared" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <Users size={17} />
            Shared With Me
          </NavLink>
          <NavLink to="/upload" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <Upload size={17} />
            Upload Document
          </NavLink>
          <NavLink to="/share" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <Share2 size={17} />
            Share &amp; Revoke
          </NavLink>
          <NavLink to="/audit" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <ShieldCheck size={17} />
            Audit Logs
          </NavLink>
          {user?.role === "ADMIN" && (
            <NavLink to="/admin" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
              <ShieldAlert size={17} />
              Admin Console
            </NavLink>
          )}
        </nav>

        <div className="sidebar-footer">
          <div className="user-pill">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
              <span className="user-pill-name">{user?.username}</span>
              <span className={`badge ${user?.role === "ADMIN" ? "badge-purple" : "badge-teal"}`}>
                {user?.role}
              </span>
            </div>
            <div className="user-pill-email">{user?.email}</div>
          </div>

          <button type="button" className="btn btn-secondary" onClick={handleLogout}>
            <LogOut size={16} />
            Sign Out
          </button>
        </div>
      </aside>

      <main className="main-content">{children}</main>
    </div>
  );
}
