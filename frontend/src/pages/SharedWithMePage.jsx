import { useCallback, useEffect, useState } from "react";
import { Download, Eye, Shield } from "lucide-react";
import DocumentViewerModal from "../components/DocumentViewerModal";
import SidebarLayout from "../components/SidebarLayout";
import api, { extractErrorMessage } from "../services/api";

export default function SharedWithMePage() {
  const [documents, setDocuments] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [viewingDoc, setViewingDoc] = useState(null);

  const loadShared = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.get("/api/documents/shared");
      setDocuments(res.data.documents || []);
      setError("");
    } catch (err) {
      setError(err.response?.data?.error || "Failed to load shared documents.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadShared();
  }, [loadShared]);

  const handleDownload = async (doc) => {
    setError("");
    try {
      const res = await api.get(`/api/documents/${doc.id}/download`, { responseType: "blob" });
      const url = URL.createObjectURL(new Blob([res.data], { type: doc.file_type }));
      const a = document.createElement("a");
      a.href = url;
      a.download = doc.filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      const msg = await extractErrorMessage(err, "Download rejected by server authorization.");
      setError(msg);
      if (err.response?.status === 403 || err.response?.status === 404) {
        await loadShared();
      }
    }
  };

  return (
    <SidebarLayout>
      <div className="page-header">
        <div>
          <h1 className="page-title">Shared With Me</h1>
          <p className="page-subtitle">Documents shared with your account. Permissions are checked live on every request.</p>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="card">
        {loading ? (
          <p style={{ color: "var(--text-secondary)" }}>Loading shared documents...</p>
        ) : documents.length === 0 ? (
          <p style={{ color: "var(--text-secondary)", padding: 16, textAlign: "center" }}>
            No documents are currently shared with you.
          </p>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Filename</th>
                  <th>Owner</th>
                  <th>Permission Level</th>
                  <th>Shared Date</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {documents.map((doc) => (
                  <tr key={doc.id}>
                    <td style={{ fontWeight: 600 }}>{doc.filename}</td>
                    <td>{doc.owner?.username} ({doc.owner?.email})</td>
                    <td>
                      <span className={`badge ${doc.permission === "DOWNLOAD" ? "badge-teal" : "badge-warning"}`}>
                        <Shield size={12} /> {doc.permission}
                      </span>
                    </td>
                    <td style={{ fontSize: "0.82rem", color: "var(--text-secondary)" }}>
                      {new Date(doc.shared_at).toLocaleString()}
                    </td>
                    <td>
                      <div style={{ display: "flex", gap: 8 }}>
                        <button type="button" className="btn btn-secondary btn-sm" onClick={() => setViewingDoc(doc)}>
                          <Eye size={14} /> View
                        </button>
                        {doc.permission === "DOWNLOAD" && (
                          <button type="button" className="btn btn-teal btn-sm" onClick={() => handleDownload(doc)}>
                            <Download size={14} /> Download
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {viewingDoc && (
        <DocumentViewerModal
          document={viewingDoc}
          canDownload={viewingDoc.permission === "DOWNLOAD"}
          onClose={() => {
            setViewingDoc(null);
            loadShared();
          }}
        />
      )}
    </SidebarLayout>
  );
}
