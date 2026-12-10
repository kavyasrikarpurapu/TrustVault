import { useEffect, useState } from "react";
import { Download, Eye, Shield, X } from "lucide-react";
import api, { extractErrorMessage } from "../services/api";

export default function DocumentViewerModal({ document, canDownload = false, onClose }) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [objectUrl, setObjectUrl] = useState(null);
  const [textContent, setTextContent] = useState(null);

  useEffect(() => {
    let active = true;
    let localUrl = null;

    async function loadContent() {
      setLoading(true);
      setError("");
      setTextContent(null);
      try {
        const res = await api.get(`/api/documents/${document.id}/view`, {
          responseType: "blob",
        });
        if (!active) return;

        const blob = new Blob([res.data], { type: document.file_type });
        if (document.file_type.startsWith("text/")) {
          const text = await blob.text();
          if (active) setTextContent(text);
        } else {
          localUrl = URL.createObjectURL(blob);
          setObjectUrl(localUrl);
        }
      } catch (err) {
        if (active) {
          const msg = await extractErrorMessage(err, "Access denied or unable to load document.");
          if (active) setError(msg);
        }
      } finally {
        if (active) setLoading(false);
      }
    }

    loadContent();

    return () => {
      active = false;
      if (localUrl) {
        URL.revokeObjectURL(localUrl);
      }
    };
  }, [document]);

  const handleDownload = async () => {
    try {
      const res = await api.get(`/api/documents/${document.id}/download`, {
        responseType: "blob",
      });
      const url = URL.createObjectURL(new Blob([res.data], { type: document.file_type }));
      const a = window.document.createElement("a");
      a.href = url;
      a.download = document.filename;
      window.document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(await extractErrorMessage(err, "Download rejected by server authorization."));
    }
  };

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true">
      <div className="modal-panel">
        <div className="modal-header">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <Eye size={18} color="var(--accent-purple)" />
            <div>
              <div style={{ fontWeight: 600 }}>{document.filename}</div>
              <div style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>
                {document.file_type} &bull; {(document.file_size / 1024).toFixed(1)} KB
              </div>
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            {!canDownload && (
              <span className="badge badge-warning">
                <Shield size={12} /> View-Only Mode
              </span>
            )}
            {canDownload && (
              <button type="button" className="btn btn-teal btn-sm" onClick={handleDownload}>
                <Download size={14} /> Download
              </button>
            )}
            <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>
              <X size={15} /> Close
            </button>
          </div>
        </div>

        <div className="modal-body">
          {loading && <p style={{ color: "var(--text-secondary)" }}>Authorizing and streaming private content...</p>}
          {error && <div className="alert alert-error">{error}</div>}

          {!loading && !error && textContent !== null && (
            <pre
              className="mono"
              style={{
                background: "#ffffff",
                padding: 18,
                borderRadius: 8,
                border: "1px solid var(--border-color)",
                whiteSpace: "pre-wrap",
                fontSize: "0.85rem",
              }}
            >
              {textContent}
            </pre>
          )}

          {!loading && !error && objectUrl && document.file_type.startsWith("image/") && (
            <div style={{ textAlign: "center" }}>
              <img
                src={objectUrl}
                alt={document.filename}
                style={{ maxWidth: "100%", maxHeight: "70vh", borderRadius: 8 }}
              />
            </div>
          )}

          {!loading && !error && objectUrl && document.file_type === "application/pdf" && (
            <iframe
              src={`${objectUrl}#toolbar=${canDownload ? 1 : 0}`}
              title={document.filename}
              style={{ width: "100%", height: "68vh", border: "none", borderRadius: 8 }}
            />
          )}

          {!loading && !error && objectUrl && document.file_type.includes("wordprocessingml") && (
            <div className="card" style={{ textAlign: "center", padding: 36 }}>
              <p style={{ marginBottom: 12, color: "var(--text-secondary)" }}>
                DOCX document verified and authorized. Inline binary preview is not rendered in-browser.
              </p>
              {canDownload && (
                <button type="button" className="btn btn-teal" onClick={handleDownload}>
                  <Download size={16} /> Download Original DOCX
                </button>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
