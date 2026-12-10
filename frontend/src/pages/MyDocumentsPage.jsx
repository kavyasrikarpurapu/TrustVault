import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Download, Eye, Share2, Trash2, Upload } from "lucide-react";
import DocumentViewerModal from "../components/DocumentViewerModal";
import SidebarLayout from "../components/SidebarLayout";
import api, { extractErrorMessage } from "../services/api";

export default function MyDocumentsPage() {
  const [documents, setDocuments] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [viewingDoc, setViewingDoc] = useState(null);

  const loadDocuments = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.get("/api/documents/owned");
      setDocuments(res.data.documents || []);
      setError("");
    } catch (err) {
      setError(err.response?.data?.error || "Failed to load owned documents.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDocuments();
  }, [loadDocuments]);

  const handleDownload = async (doc) => {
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
      setError(await extractErrorMessage(err, "Download failed."));
    }
  };

  const handleDelete = async (doc) => {
    if (!window.confirm(`Permanently delete "${doc.filename}" and revoke all active shares?`)) {
      return;
    }
    try {
      await api.delete(`/api/documents/${doc.id}`);
      await loadDocuments();
    } catch (err) {
      setError(err.response?.data?.error || "Delete failed.");
    }
  };

  return (
    <SidebarLayout>
      <div className="page-header">
        <div>
          <h1 className="page-title">My Documents</h1>
          <p className="page-subtitle">Private documents you own. Only explicitly shared users can access them.</p>
        </div>
        <Link to="/upload" className="btn btn-primary">
          <Upload size={16} /> Upload Document
        </Link>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="card">
        {loading ? (
          <p style={{ color: "var(--text-secondary)" }}>Loading documents...</p>
        ) : documents.length === 0 ? (
          <div style={{ textAlign: "center", padding: "32px 16px" }}>
            <p style={{ color: "var(--text-secondary)", marginBottom: 14 }}>
              You have not uploaded any private documents yet.
            </p>
            <Link to="/upload" className="btn btn-teal">
              Upload First Document
            </Link>
          </div>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Filename</th>
                  <th>Type</th>
                  <th>Size</th>
                  <th>Owner</th>
                  <th>Active Shares</th>
                  <th>Uploaded</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {documents.map((doc) => (
                  <tr key={doc.id}>
                    <td style={{ fontWeight: 600 }}>{doc.filename}</td>
                    <td><span className="badge badge-neutral">{doc.file_type}</span></td>
                    <td>{(doc.file_size / 1024).toFixed(1)} KB</td>
                    <td>{doc.owner?.email || "You"}</td>
                    <td>
                      <span className={`badge ${doc.active_share_count > 0 ? "badge-purple" : "badge-neutral"}`}>
                        {doc.active_share_count} {doc.active_share_count === 1 ? "recipient" : "recipients"}
                      </span>
                    </td>
                    <td style={{ fontSize: "0.82rem", color: "var(--text-secondary)" }}>
                      {new Date(doc.created_at).toLocaleString()}
                    </td>
                    <td>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <button type="button" className="btn btn-secondary btn-sm" onClick={() => setViewingDoc(doc)}>
                          <Eye size={14} /> View
                        </button>
                        <button type="button" className="btn btn-secondary btn-sm" onClick={() => handleDownload(doc)}>
                          <Download size={14} /> Download
                        </button>
                        <Link to={`/share/${doc.id}`} className="btn btn-secondary btn-sm">
                          <Share2 size={14} /> Share
                        </Link>
                        <button type="button" className="btn btn-danger btn-sm" onClick={() => handleDelete(doc)}>
                          <Trash2 size={14} /> Delete
                        </button>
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
          canDownload={true}
          onClose={() => setViewingDoc(null)}
        />
      )}
    </SidebarLayout>
  );
}
