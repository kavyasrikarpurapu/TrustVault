import { useEffect, useState } from "react";
import { FileText, ShieldAlert, ShieldCheck, Users } from "lucide-react";
import SidebarLayout from "../components/SidebarLayout";
import api from "../services/api";

export default function AdminDashboardPage() {
  const [users, setUsers] = useState([]);
  const [documents, setDocuments] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [verification, setVerification] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function loadAdminData() {
      try {
        const [usersRes, docsRes, auditRes] = await Promise.all([
          api.get("/api/admin/users"),
          api.get("/api/admin/documents"),
          api.get("/api/admin/audit"),
        ]);
        setUsers(usersRes.data.users || []);
        setDocuments(docsRes.data.documents || []);
        setAuditLogs(auditRes.data.audit_logs || []);
        setVerification(auditRes.data.verification || null);
      } catch (err) {
        setError(err.response?.data?.error || "Administrator privileges required.");
      } finally {
        setLoading(false);
      }
    }
    loadAdminData();
  }, []);

  return (
    <SidebarLayout>
      <div className="page-header">
        <div>
          <h1 className="page-title">Admin Security Console</h1>
          <p className="page-subtitle">
            System-wide user directory, document metadata overview, security events, and chain verification.
          </p>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      {verification && (
        <div className={`alert ${verification.valid ? "alert-success" : "alert-error"}`}>
          {verification.valid ? <ShieldCheck size={19} /> : <ShieldAlert size={19} />}
          <div>
            <strong>
              System Audit Chain: {verification.valid ? "INTACT" : "TAMPERED"}
            </strong>
            <div style={{ fontSize: "0.82rem" }}>
              {verification.total_records} events verified &bull; External anchor status: {verification.anchor_status}
              {!verification.valid && verification.errors?.length > 0 && (
                <span> &bull; First error: {verification.errors[0].reason}</span>
              )}
            </div>
          </div>
        </div>
      )}

      <div className="stats-grid">
        <div className="card stat-card">
          <div>
            <div className="stat-label">Registered Users</div>
            <div className="stat-value">{loading ? "—" : users.length}</div>
          </div>
          <span className="stat-icon purple"><Users size={20} /></span>
        </div>
        <div className="card stat-card">
          <div>
            <div className="stat-label">Total Documents (Metadata)</div>
            <div className="stat-value">{loading ? "—" : documents.length}</div>
          </div>
          <span className="stat-icon teal"><FileText size={20} /></span>
        </div>
        <div className="card stat-card">
          <div>
            <div className="stat-label">Security Failures</div>
            <div className="stat-value">
              {loading ? "—" : auditLogs.filter((l) => l.status === "FAILURE").length}
            </div>
          </div>
          <span className="stat-icon slate"><ShieldAlert size={20} /></span>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 20 }}>
        <h2 style={{ fontSize: "1.05rem", marginBottom: 12 }}>Users Overview</h2>
        <div className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Username</th>
                <th>Email</th>
                <th>Role</th>
                <th>Owned Docs</th>
                <th>Joined</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id}>
                  <td style={{ fontWeight: 600 }}>{u.username}</td>
                  <td>{u.email}</td>
                  <td>
                    <span className={`badge ${u.role === "ADMIN" ? "badge-purple" : "badge-teal"}`}>{u.role}</span>
                  </td>
                  <td>{u.owned_document_count}</td>
                  <td style={{ fontSize: "0.82rem", color: "var(--text-secondary)" }}>
                    {new Date(u.created_at).toLocaleDateString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 20 }}>
        <h2 style={{ fontSize: "1.05rem", marginBottom: 12 }}>Documents Overview (Metadata Only)</h2>
        <div className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Filename</th>
                <th>Owner</th>
                <th>Type</th>
                <th>Active Shares</th>
                <th>State</th>
              </tr>
            </thead>
            <tbody>
              {documents.map((d) => (
                <tr key={d.id}>
                  <td style={{ fontWeight: 600 }}>{d.filename}</td>
                  <td>{d.owner?.email}</td>
                  <td><span className="badge badge-neutral">{d.file_type}</span></td>
                  <td>{d.active_share_count}</td>
                  <td>
                    <span className={`badge ${d.is_deleted ? "badge-danger" : "badge-success"}`}>
                      {d.is_deleted ? "DELETED" : "ACTIVE"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <h2 style={{ fontSize: "1.05rem", marginBottom: 12 }}>System Audit Events</h2>
        <div className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Status</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              {auditLogs.slice(0, 50).map((entry) => (
                <tr key={entry.id}>
                  <td className="mono">{entry.id}</td>
                  <td>{entry.actor_email || "Anonymous"}</td>
                  <td className="mono" style={{ fontSize: "0.82rem" }}>{entry.action}</td>
                  <td>
                    <span className={`badge ${entry.status === "SUCCESS" ? "badge-success" : "badge-danger"}`}>
                      {entry.status}
                    </span>
                  </td>
                  <td style={{ fontSize: "0.82rem", color: "var(--text-secondary)" }}>
                    {new Date(entry.timestamp).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </SidebarLayout>
  );
}
