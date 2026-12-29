import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./styles.css";

const root = document.getElementById("root")!;
const configuredMode = root.dataset.webadminMode;
const mode = configuredMode === "local-admin" || configuredMode === "static-preview" || configuredMode === "windows-read-only"
  ? configuredMode
  : "read-only";

createRoot(root).render(
  <StrictMode>
    <App mode={mode} />
  </StrictMode>,
);
