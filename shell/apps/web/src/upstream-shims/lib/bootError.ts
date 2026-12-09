export function showBootError(_error: unknown): void {
  const root = document.getElementById("root");
  if (root) root.textContent = "CommonSwarm could not start.";
}
