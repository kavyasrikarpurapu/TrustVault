import { useCallback, useEffect, useState } from "react";
import { RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import SidebarLayout from "../components/SidebarLayout";
import api from "../services/api";

const ACTION_OPTIONS = [
  "",
  "USER_REGISTERED",
  "LOGIN",
  "LOGOUT",
  "LOGIN_FAILED",
  "DOCUMENT_UPLOADED",
  "DOCUMENT_VIEWED",
  "DOCUMENT_DOWNLOADED",
  "DOCUMENT_SHARED",
  "DOCUMENT_REVOKED",
  "DOCUMENT_DELETED",
  "ACCESS_DENIED",
  "PERMISSION_DENIED",
];

export default function AuditLogsPage() {
  const [logs, setLogs] = useState([]);
  const [verification, setVerification] = useState(null);
  const [actionFilter, setActionFilter] = useState("");
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");
  const [loading, setLoading] = useState(true);

  const loadAuditData = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (actionFilter) params.set("action", actionFilter);
      if (startDate) params.set("start_date", new Date(startDate).toISOString());
      if (endDate) params.set("end_date", new Date(`${endDate}T23:59:59Z`).toISOString());

      const [logsRes, verifyRes] = await Promise.all([
        api.get(`/api/audit/my?${params.toString()}`),
        api.get("/api/audit/verify"),
      ]);
      setLogs(logsRes.data.audit_logs || []);
      setVerification(verifyRes.data);
    } finally {
      setLoading(false);
    }
  }, [actionFilter, startDate, endDate]);

  useEffect(() => {
    loadAuditData();
  }, [loadAuditData]);

  return (
    <SidebarLayout>
      <div className="page-header">
        <div>
          <h1 className="page-title">Tamper-Evident Audit Logs</h1>
          <p className="page-subtitle">
            Append-only SHA-256 hash-chained records for your documents and account security events.
          </p>
        </div>
        <button type="button" className="btn btn-secondary" onClick={loadAuditData}>
          <RefreshCw size={15} /> Re-verify Chain
        </button>
      </div>

      {verification && (
        <div className={`alert ${verification.valid ? "alert-success" : "alert-error"}`}>
          {verification.valid ? <ShieldCheck size={19} /> : <ShieldAlert size={19} />}
          <div>
            <strong>
              {verification.valid ? "Hash Chain Verified Intact" : "AUDIT CHAIN TAMPERING DETECTED"}
            </strong>
            <div style={{ fontSize: "0.82rem", marginTop: 2 }}>
              Total records: {verification.total_records} &bull; Anchor status: {verification.anchor_status} &bull; Latest hash:{" "}
              <span className="mono">{verification.latest_hash?.slice(0, 16)}...</span>
            </div>
          </div>
        </div>
      )}

      <div className="card" style={{ marginBottom: 18 }}>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: 14 }}>
          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label" htmlFor="filter-action">Filter by Action</label>
            <select
              id="filter-action"
              className="form-select"
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
            >
              {ACTION_OPTIONS.map((act) => (
                <option key={act || "ALL"} value={act}>
                  {act || "All Actions"}
                </option>
              ))}
            </select>
          </div>

          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label" htmlFor="filter-start">From Date</label>
            <input
              id="filter-start"
              type="date"
              className="form-input"
              value={startDate}
              onChange={(e) => setStartDate(e.target.value)}
            />
          </div>

          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label" htmlFor="filter-end">To Date</label>
            <input
              id="filter-end"
              type="date"
              className="form-input"
              value={endDate}
              onChange={(e) => setEndDate(e.target.value)}
            />
          </div>
        </div>
      </div>

      <div className="card">
        {loading ? (
          <p style={{ color: "var(--text-secondary)" }}>Loading audit trail...</p>
        ) : logs.length === 0 ? (
          <p style={{ color: "var(--text-secondary)" }}>No audit events match the selected filters.</p>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Status</th>
                  <th>Document</th>
                  <th>Timestamp</th>
                  <th>Record Hash</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((entry) => (
                  <tr key={entry.id}>
                    <td className="mono">{entry.id}</td>
                    <td>{entry.actor_email || "Anonymous / System"}</td>
                    <td className="mono" style={{ fontSize: "0.82rem" }}>{entry.action}</td>
                    <td>
                      <span className={`badge ${entry.status === "SUCCESS" ? "badge-success" : "badge-danger"}`}>
                        {entry.status}
                      </span>
                    </td>
                    <td>{entry.document_filename || "—"}</td>
                    <td style={{ fontSize: "0.82rem", color: "var(--text-secondary)" }}>
                      {new Date(entry.timestamp).toLocaleString()}
                    </td>
                    <td className="mono" style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>
                      {entry.current_hash.slice(0, 14)}...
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
