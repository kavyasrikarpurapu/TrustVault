import { useCallback, useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { AlertCircle, CheckCircle2, Search, Share2, ShieldOff } from "lucide-react";
import SidebarLayout from "../components/SidebarLayout";
import api from "../services/api";

export default function ShareDocumentPage() {
  const { docId } = useParams();
  const [documents, setDocuments] = useState([]);
  const [selectedDocId, setSelectedDocId] = useState(docId || "");
  const [emailQuery, setEmailQuery] = useState("");
  const [searchResults, setSearchResults] = useState([]);
  const [selectedRecipient, setSelectedRecipient] = useState(null);
  const [permission, setPermission] = useState("VIEW");
  const [permissions, setPermissions] = useState([]);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    api.get("/api/documents/owned").then((res) => {
      const docs = res.data.documents || [];
      setDocuments(docs);
      if (!selectedDocId && docs.length > 0) {
        setSelectedDocId(docs[0].id);
      }
    });
  }, [selectedDocId]);

  const loadPermissions = useCallback(async (targetId) => {
    if (!targetId) {
      setPermissions([]);
      return;
    }
    try {
      const res = await api.get(`/api/documents/${targetId}/permissions`);
      setPermissions(res.data.permissions || []);
    } catch (err) {
      setError(err.response?.data?.error || "Unable to load permissions.");
    }
  }, []);

  useEffect(() => {
    loadPermissions(selectedDocId);
  }, [selectedDocId, loadPermissions]);

  useEffect(() => {
    const trimmed = emailQuery.trim();
    if (trimmed.length < 3) {
      setSearchResults([]);
      return;
    }
    const timer = setTimeout(async () => {
      try {
        const res = await api.get(`/api/auth/users/search?email=${encodeURIComponent(trimmed)}`);
        setSearchResults(res.data.users || []);
      } catch {
        setSearchResults([]);
      }
    }, 250);
    return () => clearTimeout(timer);
  }, [emailQuery]);

  const handleShare = async (e) => {
    e.preventDefault();
    setError("");
    setMessage("");
    if (!selectedDocId) {
      setError("Please select a document first.");
      return;
    }

    const payload = selectedRecipient
      ? { recipient_id: selectedRecipient.id, permission }
      : { recipient_email: emailQuery.trim(), permission };

    setSubmitting(true);
    try {
      const res = await api.post(`/api/documents/${selectedDocId}/share`, payload);
      setMessage(res.data.message || "Permission granted.");
      setEmailQuery("");
      setSelectedRecipient(null);
      setSearchResults([]);
      await loadPermissions(selectedDocId);
    } catch (err) {
      setError(err.response?.data?.error || "Failed to share document.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleRevoke = async (permId) => {
    setError("");
    setMessage("");
    try {
      const res = await api.delete(`/api/documents/${selectedDocId}/share/${permId}`);
      setMessage(res.data.message || "Permission revoked immediately.");
      await loadPermissions(selectedDocId);
    } catch (err) {
      setError(err.response?.data?.error || "Failed to revoke permission.");
    }
  };

  return (
    <SidebarLayout>
      <div className="page-header">
        <div>
          <h1 className="page-title">Share &amp; Revoke Access</h1>
          <p className="page-subtitle">
            Grant granular VIEW or DOWNLOAD permissions and immediately revoke access at any time.
          </p>
        </div>
      </div>

      {error && (
        <div className="alert alert-error">
          <AlertCircle size={17} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{error}</span>
        </div>
      )}

      {message && (
        <div className="alert alert-success">
          <CheckCircle2 size={17} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{message}</span>
        </div>
      )}

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(340px, 1fr))", gap: 20 }}>
        <div className="card">
          <h2 style={{ fontSize: "1.05rem", marginBottom: 14 }}>Grant New Permission</h2>
          <form onSubmit={handleShare}>
            <div className="form-group">
              <label className="form-label" htmlFor="share-doc-select">Document</label>
              <select
                id="share-doc-select"
                className="form-select"
                value={selectedDocId}
                onChange={(e) => setSelectedDocId(e.target.value)}
                required
              >
                <option value="">-- Select owned document --</option>
                {documents.map((doc) => (
                  <option key={doc.id} value={doc.id}>
                    {doc.filename} ({doc.file_type})
                  </option>
                ))}
              </select>
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="share-email">Search Recipient by Email</label>
              <div style={{ position: "relative" }}>
                <input
                  id="share-email"
                  type="text"
                  className="form-input"
                  placeholder="Type at least 3 characters (e.g. bob@company.com)"
                  value={selectedRecipient ? selectedRecipient.email : emailQuery}
                  onChange={(e) => {
                    setSelectedRecipient(null);
                    setEmailQuery(e.target.value);
                  }}
                  required
                />
                <Search size={16} style={{ position: "absolute", right: 12, top: 12, color: "var(--text-muted)" }} />
              </div>

              {searchResults.length > 0 && !selectedRecipient && (
                <div
                  style={{
                    border: "1px solid var(--border-strong)",
                    borderRadius: 8,
                    marginTop: 4,
                    background: "#ffffff",
                    overflow: "hidden",
                  }}
                >
                  {searchResults.map((u) => (
                    <button
                      key={u.id}
                      type="button"
                      style={{
                        width: "100%",
                        textAlign: "left",
                        padding: "9px 12px",
                        border: "none",
                        borderBottom: "1px solid var(--border-color)",
                        background: "transparent",
                      }}
                      onClick={() => {
                        setSelectedRecipient(u);
                        setEmailQuery(u.email);
                        setSearchResults([]);
                      }}
                    >
                      <div style={{ fontWeight: 600, fontSize: "0.86rem" }}>{u.email}</div>
                      <div style={{ fontSize: "0.76rem", color: "var(--text-muted)" }}>{u.username}</div>
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="share-perm">Permission Level</label>
              <select
                id="share-perm"
                className="form-select"
                value={permission}
                onChange={(e) => setPermission(e.target.value)}
              >
                <option value="VIEW">VIEW (Preview only, downloads blocked)</option>
                <option value="DOWNLOAD">DOWNLOAD (Preview &amp; download original)</option>
              </select>
            </div>

            <button type="submit" className="btn btn-primary" disabled={submitting || !selectedDocId}>
              <Share2 size={16} />
              {submitting ? "Granting Access..." : "Share Document"}
            </button>
          </form>
        </div>

        <div className="card">
          <h2 style={{ fontSize: "1.05rem", marginBottom: 14 }}>Existing Permissions</h2>
          {permissions.length === 0 ? (
            <p style={{ color: "var(--text-secondary)", fontSize: "0.9rem" }}>
              No sharing grants exist for the selected document.
            </p>
          ) : (
            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>Recipient</th>
                    <th>Access</th>
                    <th>Status</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {permissions.map((p) => (
                    <tr key={p.id}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{p.shared_with?.email}</div>
                        <div style={{ fontSize: "0.76rem", color: "var(--text-muted)" }}>
                          {p.shared_with?.username}
                        </div>
                      </td>
                      <td>
                        <span className={`badge ${p.permission === "DOWNLOAD" ? "badge-teal" : "badge-purple"}`}>
                          {p.permission}
                        </span>
                      </td>
                      <td>
                        {p.is_active ? (
                          <span className="badge badge-success">ACTIVE</span>
                        ) : (
                          <span className="badge badge-danger">REVOKED</span>
                        )}
                      </td>
                      <td>
                        {p.is_active ? (
                          <button type="button" className="btn btn-danger btn-sm" onClick={() => handleRevoke(p.id)}>
                            <ShieldOff size={14} /> Revoke
                          </button>
                        ) : (
                          <span style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>
                            {p.revoked_at ? new Date(p.revoked_at).toLocaleString() : "Revoked"}
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </SidebarLayout>
  );
}
