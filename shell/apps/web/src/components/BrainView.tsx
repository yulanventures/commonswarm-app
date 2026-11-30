import { useState } from "react";
import type { BrainPageDetail, BrainTopicSummary } from "../../../../packages/contracts/src/index.ts";
import { BrainLinkText } from "./BrainLinkText.tsx";

export interface BrainViewProps {
  readonly topics: readonly BrainTopicSummary[];
  readonly activePage: BrainPageDetail | null;
  readonly onOpenTopic: (topic: string) => Promise<void>;
  readonly onSaveTopic: (input: { topic: string; title: string; body: string }) => Promise<void>;
}

export function BrainView({ topics, activePage, onOpenTopic, onSaveTopic }: BrainViewProps) {
  const [filter, setFilter] = useState("");
  const [editing, setEditing] = useState(false);
  const [topicInput, setTopicInput] = useState("");
  const [titleInput, setTitleInput] = useState("");
  const [bodyInput, setBodyInput] = useState("");

  const topicNames = topics.map((t) => t.topic);
  const filtered = filter.trim()
    ? topics.filter(
        (t) =>
          t.topic.toLowerCase().includes(filter.trim().toLowerCase()) ||
          t.title.toLowerCase().includes(filter.trim().toLowerCase()),
      )
    : topics;

  function startNewPage() {
    setTopicInput("");
    setTitleInput("");
    setBodyInput("");
    setEditing(true);
  }

  function startEditCurrent() {
    if (!activePage) return;
    setTopicInput(activePage.topic);
    setTitleInput(activePage.title);
    setBodyInput(activePage.body);
    setEditing(true);
  }

  return (
    <div className="cs-split">
      <div className="cs-stage">
        <header className="cs-topbar">
          <span className="cs-topbar-title">Brain</span>
          <div className="cs-topbar-actions">
            {activePage && !editing ? (
              <button type="button" className="cs-btn" onClick={startEditCurrent}>
                Edit
              </button>
            ) : null}
            <button type="button" className="cs-btn-primary" onClick={startNewPage}>
              New page
            </button>
          </div>
        </header>

        <div className="cs-pane">
          {editing ? (
            <form
              className="cs-card"
              onSubmit={(e) => {
                e.preventDefault();
                if (!topicInput.trim()) return;
                void onSaveTopic({ topic: topicInput, title: titleInput, body: bodyInput }).then(() =>
                  setEditing(false),
                );
              }}
            >
              <input
                className="cs-input cs-mono"
                placeholder="topic-slug"
                value={topicInput}
                onChange={(e) => setTopicInput(e.target.value)}
                required
              />
              <input
                className="cs-input"
                placeholder="Page title"
                value={titleInput}
                onChange={(e) => setTitleInput(e.target.value)}
              />
              <textarea
                className="cs-textarea"
                rows={12}
                placeholder="Page content"
                value={bodyInput}
                onChange={(e) => setBodyInput(e.target.value)}
              />
              <div className="cs-row">
                <button type="submit" className="cs-btn-primary">
                  Save
                </button>
                <button type="button" className="cs-btn" onClick={() => setEditing(false)}>
                  Cancel
                </button>
              </div>
            </form>
          ) : activePage ? (
            <article className="cs-card">
              <div className="cs-row">
                <strong>{activePage.title}</strong>
                <span className="cs-mono cs-meta">{activePage.topic}</span>
              </div>
              {activePage.updatedAt ? (
                <div className="cs-meta">
                  {activePage.updatedBy ? `${activePage.updatedBy} · ` : ""}
                  {activePage.updatedAt}
                </div>
              ) : null}
              <pre className="cs-pre">
                <BrainLinkText text={activePage.body} topics={topicNames} onOpenTopic={(t) => void onOpenTopic(t)} />
              </pre>
              {activePage.backlinks.length > 0 ? (
                <div className="cs-row">
                  <span className="cs-meta">Backlinks:</span>
                  <div className="cs-topbar-actions">
                    {activePage.backlinks.map((bl) => (
                      <button
                        key={bl}
                        type="button"
                        className="cs-brain-link"
                        onClick={() => void onOpenTopic(bl)}
                      >
                        {bl}
                      </button>
                    ))}
                  </div>
                </div>
              ) : null}
            </article>
          ) : (
            <div className="cs-meta">Select a page</div>
          )}
        </div>
      </div>

      <aside className="cs-inspector" aria-label="Brain topics">
        <input
          type="search"
          className="cs-input"
          placeholder="Filter topics"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
        <div className="cs-rail-group">
          {filtered.map((item) => (
            <button
              key={item.topic}
              type="button"
              className="cs-rail-item"
              data-active={activePage?.topic === item.topic}
              onClick={() => {
                setEditing(false);
                void onOpenTopic(item.topic);
              }}
            >
              <span>{item.title}</span>
              <span className="cs-mono cs-meta">{item.topic}</span>
            </button>
          ))}
        </div>
      </aside>
    </div>
  );
}
