import { useState } from "react";
import { createRoot } from "react-dom/client";
import { useHub } from "../src/lib/useHub";

function Polling() {
  const hub = useHub(true, true);
  return <output>{hub.connection}</output>;
}

function LifecycleFixture() {
  const [mounted, setMounted] = useState(true);
  return <>
    <button onClick={() => setMounted(!mounted)}>{mounted ? "Unmount" : "Mount"}</button>
    {mounted && <Polling />}
  </>;
}

createRoot(document.getElementById("fixture")!).render(<LifecycleFixture />);
