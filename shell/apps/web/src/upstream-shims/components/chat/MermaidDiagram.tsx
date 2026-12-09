export function MermaidDiagram({ source }: { source: string; onExpand: (imageUrl: string) => void }) {
  return <pre className="overflow-auto whitespace-pre-wrap"><code>{source}</code></pre>;
}
