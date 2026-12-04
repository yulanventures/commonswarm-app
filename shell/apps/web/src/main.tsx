import "./dark.ts";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/index.css";
import { App } from "./App.tsx";
import { bootstrapWebShell } from "./bootstrap.ts";

async function start() {
  const bootstrap = await bootstrapWebShell();
  const rootEl = document.getElementById("root");
  if (!rootEl) return;
  createRoot(rootEl).render(
    <StrictMode>
      <App bootstrap={bootstrap} />
    </StrictMode>,
  );
}

void start();
