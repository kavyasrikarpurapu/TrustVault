import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { FileText, FolderLock, ShieldCheck, Upload, Users } from "lucide-react";
import SidebarLayout from "../components/SidebarLayout";
import api from "../services/api";

export default function DashboardPage() {
  const [owned, setOwned] = useState([]);
  const [shared, setShared] = useState([]);
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function loadSummary() {
      try {
        const [ownedRes, sharedRes, auditRes] = await Promise.all([
          api.get("/api/documents/owned"),
          api.get("/api/documents/shared"),
          api.get("/api/audit/my"),
        ]);
        setOwned(ownedRes.data.documents || []);
        setShared(sharedRes.data.documents || []);
        setLogs((auditRes.data.audit_logs || []).slice(0, 8));
      } finally {
        setLoading(false);
      }
    }
    loadSummary();
  }, []);

  const totalDocs = owned.length + shared.length;

  return (
    <SidebarLayout>
      <div className="page-header">
        <div>
          <h1 className="page-title">CipherNest Security Dashboard</h1>
          <p className="page-subtitle">
            Your Documents. Your Access. Your Control. Overview of your private vault, shared files, and recent audit activity.
          </p>
        </div>
        <Link to="/upload" className="btn btn-primary">
          <Upload size={16} /> Quick Upload
        </Link>
      </div>

      <div className="stats-grid">
        <div className="card stat-card">
          <div>
            <div className="stat-label">Total Accessible Documents</div>
            <div className="stat-value">{loading ? "—" : totalDocs}</div>
          </div>
          <span className="stat-icon purple">
            <FileText size={20} />
          </span>
        </div>

        <div className="card stat-card">
          <div>
            <div className="stat-label">Documents I Own</div>
            <div className="stat-value">{loading ? "—" : owned.length}</div>
          </div>
          <span className="stat-icon teal">
            <FolderLock size={20} />
          </span>
        </div>

        <div className="card stat-card">
          <div>
            <div className="stat-label">Shared With Me</div>
            <div className="stat-value">{loading ? "—" : shared.length}</div>
          </div>
          <span className="stat-icon slate">
            <Users size={20} />
          </span>
        </div>
      </div>

      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <ShieldCheck size={18} color="var(--accent-teal)" />
            <h2 style={{ fontSize: "1.05rem" }}>Recent Security Activities</h2>
          </div>
          <Link to="/audit" className="btn btn-secondary btn-sm">
            View Full Audit Trail
          </Link>
        </div>

        {loading ? (
          <p style={{ color: "var(--text-secondary)" }}>Loading activity...</p>
        ) : logs.length === 0 ? (
          <p style={{ color: "var(--text-secondary)" }}>No audit events recorded yet.</p>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Status</th>
                  <th>Document</th>
                  <th>Timestamp (UTC)</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((entry) => (
                  <tr key={entry.id}>
                    <td className="mono" style={{ fontSize: "0.82rem" }}>{entry.action}</td>
                    <td>
                      <span className={`badge ${entry.status === "SUCCESS" ? "badge-success" : "badge-danger"}`}>
                        {entry.status}
                      </span>
                    </td>
                    <td>{entry.document_filename || "Account / Session"}</td>
                    <td style={{ color: "var(--text-secondary)", fontSize: "0.82rem" }}>
                      {new Date(entry.timestamp).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </SidebarLayout>
  );
}
