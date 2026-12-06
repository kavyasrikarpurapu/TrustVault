import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { AlertCircle, CheckCircle2, FileUp, ShieldCheck } from "lucide-react";
import SidebarLayout from "../components/SidebarLayout";
import api from "../services/api";

const ALLOWED_EXTENSIONS = [".pdf", ".png", ".jpg", ".jpeg", ".txt", ".csv", ".docx"];
const MAX_BYTES = 10 * 1024 * 1024;

export default function UploadDocumentPage() {
  const inputRef = useRef(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const [progress, setProgress] = useState(0);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState("");
  const [uploadedDoc, setUploadedDoc] = useState(null);

  const validateClientSide = (file) => {
    if (!file) return "Please select a file.";
    const dotIdx = file.name.lastIndexOf(".");
    const ext = dotIdx >= 0 ? file.name.slice(dotIdx).toLowerCase() : "";
    if (!ALLOWED_EXTENSIONS.includes(ext)) {
      return `Unsupported extension '${ext || "none"}'. Allowed: ${ALLOWED_EXTENSIONS.join(", ")}`;
    }
    if (file.size <= 0) {
      return "File cannot be empty.";
    }
    if (file.size > MAX_BYTES) {
      return "File exceeds the 10 MB size limit.";
    }
    return "";
  };

  const handlePickFile = (file) => {
    setError("");
    setUploadedDoc(null);
    setProgress(0);
    const validationErr = validateClientSide(file);
    if (validationErr) {
      setSelectedFile(null);
      setError(validationErr);
      return;
    }
    setSelectedFile(file);
  };

  const handleUpload = async () => {
    if (!selectedFile) return;
    setUploading(true);
    setError("");
    setProgress(0);

    const formData = new FormData();
    formData.append("file", selectedFile);

    try {
      const res = await api.post("/api/documents/upload", formData, {
        headers: { "Content-Type": "multipart/form-data" },
        onUploadProgress: (evt) => {
          if (evt.total) {
            setProgress(Math.round((evt.loaded * 100) / evt.total));
          }
        },
      });
      setUploadedDoc(res.data.document);
      setSelectedFile(null);
      setProgress(100);
    } catch (err) {
      setError(err.response?.data?.error || "Upload failed backend security validation.");
      setProgress(0);
    } finally {
      setUploading(false);
    }
  };

  return (
    <SidebarLayout>
      <div className="page-header">
        <div>
          <h1 className="page-title">Upload Document</h1>
          <p className="page-subtitle">
            Uploaded files are stored privately by default after server-side magic-byte and signature verification.
          </p>
        </div>
      </div>

      <div className="card" style={{ maxWidth: 720 }}>
        {error && (
          <div className="alert alert-error">
            <AlertCircle size={17} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{error}</span>
          </div>
        )}

        {uploadedDoc && (
          <div className="alert alert-success" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
              <CheckCircle2 size={18} />
              <span>
                <strong>{uploadedDoc.filename}</strong> uploaded and audited privately.
              </span>
            </div>
            <Link to={`/share/${uploadedDoc.id}`} className="btn btn-teal btn-sm">
              Share Document
            </Link>
          </div>
        )}

        <div
          className={`dropzone ${dragActive ? "active" : ""}`}
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            const file = e.dataTransfer.files?.[0];
            if (file) handlePickFile(file);
          }}
          onClick={() => inputRef.current?.click()}
        >
          <FileUp size={34} color="var(--accent-purple)" style={{ marginBottom: 10 }} />
          <div style={{ fontWeight: 600, fontSize: "1rem", marginBottom: 4 }}>
            Drag &amp; drop a file here, or click to browse
          </div>
          <div style={{ fontSize: "0.84rem", color: "var(--text-muted)" }}>
            Allowed: PDF, PNG, JPG/JPEG, TXT, CSV, DOCX &bull; Max size: 10 MB
          </div>

          <input
            ref={inputRef}
            type="file"
            style={{ display: "none" }}
            accept={ALLOWED_EXTENSIONS.join(",")}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) handlePickFile(file);
            }}
          />
        </div>

        {selectedFile && (
          <div style={{ marginTop: 18, padding: 14, background: "var(--bg-subtle)", borderRadius: 8 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
              <div>
                <div style={{ fontWeight: 600 }}>{selectedFile.name}</div>
                <div style={{ fontSize: "0.8rem", color: "var(--text-secondary)" }}>
                  {(selectedFile.size / 1024).toFixed(1)} KB
                </div>
              </div>
              <button type="button" className="btn btn-primary" disabled={uploading} onClick={handleUpload}>
                {uploading ? "Verifying & Uploading..." : "Upload Privately"}
              </button>
            </div>

            {(uploading || progress > 0) && (
              <div className="progress-track">
                <div className="progress-fill" style={{ width: `${progress}%` }} />
              </div>
            )}
          </div>
        )}

        <div style={{ marginTop: 20, display: "flex", alignItems: "center", gap: 8, fontSize: "0.82rem", color: "var(--text-muted)" }}>
          <ShieldCheck size={16} color="var(--accent-teal)" />
          <span>Backend independently checks file signature, UTF-8/ZIP/PDF structure, and SHA-256 checksum.</span>
        </div>
      </div>
    </SidebarLayout>
  );
}
