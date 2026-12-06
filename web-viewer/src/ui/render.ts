import { DEFAULT_LAUNCHER_BASE } from "../invite.js";
import type {
  CheckAttestationView,
  GitBlobView,
  IssueView,
  LoadedRepository,
  ParsedInvite,
  PatchView,
  SavedSession,
} from "../types.js";
import { clearAndRender, el, formatTimestamp, shortHex } from "./dom.js";

export type RepoTab = "code" | "issues" | "pulls" | "checks" | "governance";

export interface AppState {
  readonly view: "home" | "preview" | "connecting" | "repo";
  readonly savedSessions: readonly SavedSession[];
  readonly invite?: ParsedInvite;
  readonly matchingSavedSession?: SavedSession;
  readonly connectStage?: string;
  readonly error?: string;
  readonly copyStatus?: string;
  readonly repo?: LoadedRepository;
  readonly activeTab: RepoTab;
  readonly selectedRef?: string;
  readonly treePath: readonly string[];
  readonly selectedFilePath?: readonly string[];
  readonly showCommits: boolean;
  readonly issueFilter: "Open" | "Closed" | "All";
  readonly selectedIssueId?: string;
  readonly selectedPatchId?: string;
}

export interface UiActions {
  readonly onSubmitLinkInput: (raw: string) => void;
  readonly onInspectInvite: () => void;
  readonly onOpenSavedSession: (saved: SavedSession) => void;
  readonly onForgetSavedSession: (repoIdHex: string) => void;
  readonly onCopyCliCommand: (command: string) => void;
  readonly onBackHome: () => void;
  readonly onRefreshRepo: () => void;
  readonly onSelectTab: (tab: RepoTab) => void;
  readonly onSelectRef: (refName: string) => void;
  readonly onNavigateTree: (path: readonly string[]) => void;
  readonly onOpenFile: (path: readonly string[]) => void;
  readonly onToggleCommits: () => void;
  readonly onSetIssueFilter: (filter: "Open" | "Closed" | "All") => void;
  readonly onSelectIssue: (id: string | undefined) => void;
  readonly onSelectPatch: (id: string | undefined) => void;
}

function renderMetaRow(label: string, value: string, title?: string): HTMLElement {
  const dd = el("dd", { class: "mono", ...(title !== undefined ? { title } : {}) }, value);
  return el("div", { class: "meta-row" }, el("dt", undefined, label), dd);
}

function renderHomeView(state: AppState, actions: UiActions): HTMLElement {
  const input = el("input", {
    id: "invite-input",
    type: "text",
    class: "text-input mono",
    placeholder: `${DEFAULT_LAUNCHER_BASE}#... or gitiverse://invite#...`,
    autocomplete: "off",
    spellcheck: "false",
  });
  const submitBtn = el("button", { type: "submit", class: "btn primary" }, "Open link");
  const form = el(
    "form",
    { class: "stack" },
    el("label", { for: "invite-input" }, "Paste a Gitiverse magic invite link or fragment"),
    el("div", { class: "input-row" }, input, submitBtn),
  );
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    actions.onSubmitLinkInput(input.value);
  });

  const savedCard = renderSavedSessionsCard(state.savedSessions, actions);
  const introCard = el(
    "section",
    { class: "card" },
    el("h1", undefined, "Inspect a Gitiverse repository"),
    el(
      "p",
      { class: "muted" },
      "Open a magic invite link directly in your browser. Invite fragments stay client-side in the URL hash until you choose to connect.",
    ),
    state.error !== undefined ? el("p", { class: "error-banner", role: "alert" }, state.error) : null,
    form,
    renderCliInstallDetails(),
  );

  return el("div", { class: "stack" }, introCard, savedCard);
}

function renderSavedSessionsCard(sessions: readonly SavedSession[], actions: UiActions): HTMLElement {
  if (sessions.length === 0) {
    return el(
      "section",
      { class: "card" },
      el("h2", undefined, "Saved repositories"),
      el("p", { class: "muted" }, "Repositories you open in this browser are cached here so single-use invites do not need re-redemption."),
    );
  }

  const list = el("ul", { class: "item-list" });
  for (const session of sessions) {
    const openBtn = el("button", { type: "button", class: "btn sm primary" }, "Open");
    openBtn.addEventListener("click", () => {
      actions.onOpenSavedSession(session);
    });
    const forgetBtn = el("button", { type: "button", class: "btn sm secondary" }, "Forget");
    forgetBtn.addEventListener("click", () => {
      actions.onForgetSavedSession(session.repoIdHex);
    });

    list.appendChild(
      el(
        "li",
        { class: "row-static" },
        el(
          "div",
          undefined,
          el("strong", undefined, session.repoName ?? shortHex(session.repoIdString, 18, 6)),
          el(
            "div",
            { class: "muted mono" },
            `${shortHex(session.repoIdString, 18, 6)} · ${session.capability}`,
          ),
        ),
        el("div", { class: "badge-row" }, openBtn, forgetBtn),
      ),
    );
  }

  return el("section", { class: "card" }, el("h2", undefined, "Saved repositories"), list);
}

function renderCliInstallDetails(): HTMLElement {
  return el(
    "details",
    { class: "details-block" },
    el("summary", undefined, "Install Gitiverse CLI & desktop handler"),
    el(
      "pre",
      { class: "code-box", tabindex: "0" },
      "brew tap exadev/gitiverse https://github.com/ExaDev/gitiverse\nbrew install exadev/gitiverse/gitiverse\ngitiverse install-handler",
    ),
  );
}

function renderPreviewOrConnectingView(state: AppState, actions: UiActions): HTMLElement {
  const invite = state.invite;
  if (invite === undefined) {
    return renderHomeView(state, actions);
  }

  const isConnecting = state.view === "connecting";
  const hasSaved = state.matchingSavedSession !== undefined;
  const inspectLabel = isConnecting
    ? "Connecting..."
    : hasSaved
      ? "Resume saved session"
      : "Inspect in browser";

  const inspectBtn = el(
    "button",
    {
      type: "button",
      class: "btn primary",
      disabled: isConnecting,
    },
    inspectLabel,
  );
  inspectBtn.addEventListener("click", () => {
    actions.onInspectInvite();
  });

  const openAppLink = el(
    "a",
    { class: "btn secondary", href: invite.nativeUri },
    "Open in Gitiverse app",
  );

  const copyBtn = el("button", { type: "button", class: "btn secondary" }, "Copy CLI command");
  copyBtn.addEventListener("click", () => {
    actions.onCopyCliCommand(invite.cliJoinCommand);
  });

  const backBtn = el("button", { type: "button", class: "btn sm secondary" }, "Paste another link");
  backBtn.addEventListener("click", () => {
    actions.onBackHome();
  });

  return el(
    "section",
    { class: "card" },
    el("div", { class: "toolbar" }, el("span", { class: "badge" }, "Passive invite preview"), backBtn),
    el("h1", undefined, invite.repoName ?? "Shared Gitiverse repository"),
    el(
      "p",
      { class: "muted" },
      hasSaved
        ? "A redeemed capability session for this repository is already cached in IndexedDB. Click below to fetch verified state without redeeming again."
        : "Nothing has been sent over the network yet. Click below to connect via wire-mesh and verify cryptographic signatures in your browser.",
    ),
    state.error !== undefined ? el("p", { class: "error-banner", role: "alert" }, state.error) : null,
    isConnecting && state.connectStage !== undefined
      ? el("div", { class: "status-banner", role: "status", "aria-live": "polite" }, state.connectStage)
      : null,
    el(
      "dl",
      { class: "meta-list" },
      invite.repoName !== undefined ? renderMetaRow("Repository", invite.repoName) : null,
      renderMetaRow("Repo ID", invite.repoIdString),
      invite.capability !== undefined ? renderMetaRow("Capability", invite.capability) : null,
      renderMetaRow("Peer actor", shortHex(invite.peerActorHex, 12, 8), invite.peerActorHex),
      renderMetaRow("Hub relay", invite.hubUrl),
      invite.directAddr !== undefined ? renderMetaRow("Direct peer", invite.directAddr) : null,
      renderMetaRow("Invite ID", invite.inviteIdHex),
    ),
    el("div", { class: "actions" }, inspectBtn, openAppLink),
    el(
      "div",
      { class: "subcard" },
      el("strong", undefined, "Or join from your terminal"),
      el(
        "div",
        { class: "cmd-row" },
        el("pre", { class: "code-box", tabindex: "0" }, invite.cliJoinCommand),
        copyBtn,
      ),
      state.copyStatus !== undefined
        ? el("p", { class: "muted", role: "status", "aria-live": "polite" }, state.copyStatus)
        : null,
    ),
    renderCliInstallDetails(),
  );
}

function defaultRefName(repo: LoadedRepository, current?: string): string | undefined {
  if (current !== undefined && current in repo.refs) {
    return current;
  }
  if ("refs/heads/main" in repo.refs) return "refs/heads/main";
  if ("refs/heads/master" in repo.refs) return "refs/heads/master";
  return Object.keys(repo.refs).sort()[0];
}

function renderCodeTab(state: AppState, repo: LoadedRepository, actions: UiActions): HTMLElement {
  const refNames = Object.keys(repo.refs).sort();
  if (refNames.length === 0) {
    return el("p", { class: "muted" }, "This repository has no Git refs yet.");
  }

  const activeRef = defaultRefName(repo, state.selectedRef);
  if (activeRef === undefined) {
    return el("p", { class: "muted" }, "No readable Git refs.");
  }
  const headOid = repo.refs[activeRef];
  if (headOid === undefined || !repo.pack.hasObject(headOid)) {
    return el("p", { class: "muted" }, `Commit ${headOid ?? "unknown"} is not present in packfile.`);
  }

  const commit = repo.pack.readCommit(headOid);
  const select = el("select", { class: "select-input mono", "aria-label": "Git ref selector" });
  for (const refName of refNames) {
    const option = el("option", { value: refName }, refName.replace(/^refs\/heads\//, ""));
    if (refName === activeRef) {
      option.selected = true;
    }
    select.appendChild(option);
  }
  select.addEventListener("change", () => {
    actions.onSelectRef(select.value);
  });

  const commitsBtn = el(
    "button",
    { type: "button", class: "btn sm secondary" },
    state.showCommits ? "Hide commits" : "Commit history",
  );
  commitsBtn.addEventListener("click", () => {
    actions.onToggleCommits();
  });

  const breadcrumbs = el("nav", { class: "breadcrumbs", "aria-label": "Repository path" });
  const rootBtn = el("button", { type: "button", class: "crumb-btn" }, repo.repo.name);
  rootBtn.addEventListener("click", () => {
    actions.onNavigateTree([]);
  });
  breadcrumbs.appendChild(rootBtn);
  state.treePath.forEach((segment, idx) => {
    breadcrumbs.appendChild(el("span", { class: "muted" }, "/"));
    const segBtn = el("button", { type: "button", class: "crumb-btn" }, segment);
    const targetPath = state.treePath.slice(0, idx + 1);
    segBtn.addEventListener("click", () => {
      actions.onNavigateTree(targetPath);
    });
    breadcrumbs.appendChild(segBtn);
  });

  if (state.showCommits) {
    const commits = repo.pack.listCommits(headOid, 40);
    const commitList = el("ul", { class: "item-list" });
    for (const item of commits) {
      const subject = item.message.split("\n")[0] ?? "(no message)";
      commitList.appendChild(
        el(
          "li",
          { class: "row-static" },
          el(
            "div",
            undefined,
            el("strong", undefined, subject),
            el(
              "div",
              { class: "muted" },
              `${item.author} · ${item.timestampSeconds !== undefined ? formatTimestamp(item.timestampSeconds, true) : ""}`,
            ),
          ),
          el("span", { class: "badge mono" }, item.oid.slice(0, 10)),
        ),
      );
    }
    return el(
      "div",
      { class: "stack" },
      el("div", { class: "toolbar" }, select, commitsBtn),
      commitList,
    );
  }

  let treeSection: HTMLElement;
  try {
    const entries = repo.pack.resolveTreeAtPath(commit.treeOid, state.treePath);
    const list = el("ul", { class: "item-list" });
    if (state.treePath.length > 0) {
      const upBtn = el("button", { type: "button", class: "row-btn mono" }, "..");
      upBtn.addEventListener("click", () => {
        actions.onNavigateTree(state.treePath.slice(0, -1));
      });
      list.appendChild(el("li", undefined, upBtn));
    }
    for (const entry of entries) {
      const btn = el(
        "button",
        { type: "button", class: "row-btn" },
        el(
          "span",
          { class: "badge-row" },
          el("span", { class: "badge" }, entry.isDir ? "dir" : "file"),
          el("span", { class: "mono" }, entry.name),
        ),
        el("span", { class: "muted mono" }, entry.oid.slice(0, 8)),
      );
      btn.addEventListener("click", () => {
        if (entry.isDir) {
          actions.onNavigateTree([...state.treePath, entry.name]);
        } else {
          actions.onOpenFile([...state.treePath, entry.name]);
        }
      });
      list.appendChild(el("li", undefined, btn));
    }
    treeSection = list;
  } catch (err) {
    treeSection = el(
      "p",
      { class: "error-banner" },
      err instanceof Error ? err.message : String(err),
    );
  }

  let fileSection: HTMLElement | null = null;
  if (state.selectedFilePath !== undefined && state.selectedFilePath.length > 0) {
    try {
      const blob = repo.pack.readFileAtPath(commit.treeOid, state.selectedFilePath);
      fileSection = renderBlobViewer(state.selectedFilePath.join("/"), blob);
    } catch (err) {
      fileSection = el(
        "p",
        { class: "error-banner" },
        err instanceof Error ? err.message : String(err),
      );
    }
  }

  return el(
    "div",
    { class: "stack" },
    el("div", { class: "toolbar" }, select, commitsBtn),
    el("div", { class: "subcard" }, el("strong", undefined, commit.message.split("\n")[0] ?? ""), el("span", { class: "muted mono" }, ` (${headOid.slice(0, 10)})`)),
    breadcrumbs,
    treeSection,
    fileSection,
  );
}

function renderBlobViewer(path: string, blob: GitBlobView): HTMLElement {
  const head = el(
    "div",
    { class: "file-view-head" },
    el("span", { class: "mono" }, path),
    el("span", { class: "muted mono" }, `${String(blob.size)} bytes · ${blob.oid.slice(0, 8)}`),
  );

  if (blob.isBinary) {
    return el(
      "div",
      { class: "file-view" },
      head,
      el("div", { class: "row-static muted" }, "Binary file preview omitted for safety."),
    );
  }

  const lines = (blob.text ?? "").split("\n");
  const numbered = lines.map((line, i) => `${String(i + 1).padStart(4, " ")} | ${line}`).join("\n");
  return el(
    "div",
    { class: "file-view" },
    head,
    blob.truncated ? el("div", { class: "row-static muted" }, "Large file truncated to 512 KiB.") : null,
    el("pre", { class: "file-lines", tabindex: "0" }, numbered),
  );
}

function renderIssuesTab(state: AppState, repo: LoadedRepository, actions: UiActions): HTMLElement {
  const openCount = repo.issues.filter((i) => i.status === "Open").length;
  const closedCount = repo.issues.filter((i) => i.status === "Closed").length;

  const selected =
    state.selectedIssueId !== undefined
      ? repo.issues.find((i) => i.id === state.selectedIssueId)
      : undefined;

  if (selected !== undefined) {
    return renderIssueDetail(selected, actions);
  }

  const makeFilterBtn = (label: string, mode: "Open" | "Closed" | "All"): HTMLElement => {
    const btn = el(
      "button",
      {
        type: "button",
        class: state.issueFilter === mode ? "btn sm primary" : "btn sm secondary",
      },
      label,
    );
    btn.addEventListener("click", () => {
      actions.onSetIssueFilter(mode);
    });
    return btn;
  };

  const filtered = repo.issues.filter((issue) =>
    state.issueFilter === "All" ? true : issue.status === state.issueFilter,
  );

  const list = el("ul", { class: "item-list" });
  for (const issue of filtered) {
    const btn = el(
      "button",
      { type: "button", class: "row-btn" },
      el(
        "div",
        undefined,
        el(
          "div",
          { class: "badge-row" },
          el(
            "span",
            { class: issue.status === "Open" ? "badge ok" : "badge" },
            issue.status,
          ),
          el("strong", undefined, issue.title),
          ...issue.labels.map((lbl) => el("span", { class: "badge" }, lbl)),
        ),
        el(
          "div",
          { class: "muted" },
          `Opened by ${shortHex(issue.author)} · ${String(issue.comments.length)} comment(s)`,
        ),
      ),
      el("span", { class: "muted mono" }, issue.id.slice(0, 8)),
    );
    btn.addEventListener("click", () => {
      actions.onSelectIssue(issue.id);
    });
    list.appendChild(el("li", undefined, btn));
  }

  return el(
    "div",
    { class: "stack" },
    el(
      "div",
      { class: "badge-row" },
      makeFilterBtn(`Open (${String(openCount)})`, "Open"),
      makeFilterBtn(`Closed (${String(closedCount)})`, "Closed"),
      makeFilterBtn(`All (${String(repo.issues.length)})`, "All"),
    ),
    filtered.length === 0 ? el("p", { class: "muted" }, "No matching issues.") : list,
  );
}

function renderIssueDetail(issue: IssueView, actions: UiActions): HTMLElement {
  const backBtn = el("button", { type: "button", class: "btn sm secondary" }, "Back to issues");
  backBtn.addEventListener("click", () => {
    actions.onSelectIssue(undefined);
  });

  const commentCards = issue.comments.map((c) =>
    el(
      "article",
      { class: "subcard stack" },
      el(
        "div",
        { class: "toolbar" },
        el("span", { class: "mono" }, shortHex(c.author)),
        el(
          "span",
          { class: "muted" },
          c.updatedAt > c.createdAt
            ? `${formatTimestamp(c.updatedAt)} (edited)`
            : formatTimestamp(c.createdAt),
        ),
      ),
      el("p", undefined, c.body),
    ),
  );

  return el(
    "div",
    { class: "stack" },
    el("div", { class: "toolbar" }, backBtn, el("span", { class: "badge mono" }, issue.id.slice(0, 12))),
    el(
      "div",
      { class: "badge-row" },
      el("span", { class: issue.status === "Open" ? "badge ok" : "badge" }, issue.status),
      ...issue.labels.map((lbl) => el("span", { class: "badge" }, lbl)),
    ),
    el("h2", undefined, issue.title),
    el("p", { class: "muted" }, `By ${shortHex(issue.author)} · ${formatTimestamp(issue.createdAt)}`),
    el("div", { class: "subcard" }, el("p", undefined, issue.body)),
    commentCards.length > 0 ? el("h3", undefined, `Comments (${String(commentCards.length)})`) : null,
    ...commentCards,
  );
}

function renderDiffText(patch: string): HTMLElement {
  const container = el("pre", { class: "diff-lines", tabindex: "0" });
  for (const line of patch.split("\n")) {
    let cls = "diff-line";
    if (line.startsWith("+") && !line.startsWith("+++")) cls += " add";
    else if (line.startsWith("-") && !line.startsWith("---")) cls += " del";
    else if (line.startsWith("@@")) cls += " hunk";
    container.appendChild(el("span", { class: cls }, `${line}\n`));
  }
  return container;
}

function renderPatchDetail(patch: PatchView, repo: LoadedRepository, actions: UiActions): HTMLElement {
  const backBtn = el("button", { type: "button", class: "btn sm secondary" }, "Back to pull requests");
  backBtn.addEventListener("click", () => {
    actions.onSelectPatch(undefined);
  });

  const quorumBadge = patch.hasBlockingChanges
    ? el("span", { class: "badge danger" }, "Changes requested")
    : patch.meetsQuorum
      ? el(
          "span",
          { class: "badge ok" },
          `Quorum met (${String(patch.maintainerApprovals.length)}/${String(repo.repo.mergePolicy.quorum)})`,
        )
      : el(
          "span",
          { class: "badge warn" },
          `Approvals ${String(patch.maintainerApprovals.length)}/${String(repo.repo.mergePolicy.quorum)}`,
        );

  const statusText = patch.status.kind === "Merged" ? "Merged" : patch.status.kind;

  const verdictsSection =
    patch.allVerdicts.length === 0
      ? null
      : el(
          "div",
          { class: "stack" },
          el("h3", undefined, "Reviews"),
          ...patch.allVerdicts.map((v) =>
            el(
              "div",
              { class: "subcard" },
              el(
                "div",
                { class: "badge-row" },
                el("span", { class: v.verdict === "Approve" ? "badge ok" : v.verdict === "RequestChanges" ? "badge danger" : "badge" }, v.verdict),
                el("span", { class: "mono" }, shortHex(v.author)),
                el("span", { class: "muted mono" }, v.commit.slice(0, 8)),
              ),
              v.body.length > 0 ? el("p", undefined, v.body) : null,
            ),
          ),
        );

  const commentsSection =
    patch.reviewComments.length === 0
      ? null
      : el(
          "div",
          { class: "stack" },
          el("h3", undefined, "Review comments"),
          ...patch.reviewComments.map((c) =>
            el(
              "div",
              { class: "subcard" },
              el("div", { class: "muted mono" }, `${c.path}:${String(c.line)} · ${shortHex(c.author)}`),
              el("p", undefined, c.body),
            ),
          ),
        );

  let diffSection: HTMLElement;
  try {
    const diffs = repo.pack.diffCommits(patch.baseCommit, patch.headCommit);
    diffSection =
      diffs.length === 0
        ? el("p", { class: "muted" }, "No file changes between base and head commits.")
        : el(
            "div",
            { class: "stack" },
            el("h3", undefined, `Changed files (${String(diffs.length)})`),
            ...diffs.map((file) =>
              el(
                "div",
                { class: "diff-block" },
                el(
                  "div",
                  { class: "diff-header" },
                  el("span", { class: "mono" }, file.path),
                  el("span", { class: "badge" }, file.status),
                ),
                file.isBinary
                  ? el("div", { class: "row-static muted" }, "Binary file diff omitted.")
                  : file.patch !== undefined
                    ? renderDiffText(file.patch)
                    : null,
              ),
            ),
          );
  } catch (err) {
    diffSection = el(
      "p",
      { class: "error-banner" },
      err instanceof Error ? err.message : String(err),
    );
  }

  return el(
    "div",
    { class: "stack" },
    el("div", { class: "toolbar" }, backBtn, el("span", { class: "badge mono" }, patch.id.slice(0, 12))),
    el("div", { class: "badge-row" }, el("span", { class: "badge ok" }, statusText), quorumBadge),
    el("h2", undefined, patch.title),
    el(
      "p",
      { class: "muted mono" },
      `${patch.baseRef} (${patch.baseCommit.slice(0, 8)}) <- ${patch.headCommit.slice(0, 8)}`,
    ),
    el("div", { class: "subcard" }, el("p", undefined, patch.description)),
    verdictsSection,
    commentsSection,
    diffSection,
  );
}

function renderPullsTab(state: AppState, repo: LoadedRepository, actions: UiActions): HTMLElement {
  const selected =
    state.selectedPatchId !== undefined
      ? repo.patches.find((p) => p.id === state.selectedPatchId)
      : undefined;
  if (selected !== undefined) {
    return renderPatchDetail(selected, repo, actions);
  }

  if (repo.patches.length === 0) {
    return el("p", { class: "muted" }, "No pull requests recorded.");
  }

  const list = el("ul", { class: "item-list" });
  for (const patch of repo.patches) {
    const btn = el(
      "button",
      { type: "button", class: "row-btn" },
      el(
        "div",
        undefined,
        el(
          "div",
          { class: "badge-row" },
          el("span", { class: patch.status.kind === "Open" ? "badge ok" : "badge" }, patch.status.kind),
          patch.meetsQuorum ? el("span", { class: "badge ok" }, "Quorum met") : null,
          el("strong", undefined, patch.title),
        ),
        el(
          "div",
          { class: "muted mono" },
          `${patch.baseRef} <- ${patch.headCommit.slice(0, 8)} · by ${shortHex(patch.author)}`,
        ),
      ),
      el("span", { class: "muted mono" }, patch.id.slice(0, 8)),
    );
    btn.addEventListener("click", () => {
      actions.onSelectPatch(patch.id);
    });
    list.appendChild(el("li", undefined, btn));
  }
  return list;
}

function renderChecksTab(repo: LoadedRepository): HTMLElement {
  const commits = Object.entries(repo.checksByCommit);
  if (commits.length === 0) {
    return el("p", { class: "muted" }, "No signed CI attestations recorded for this repository.");
  }

  const statusBadge = (status: CheckAttestationView["status"]): HTMLElement => {
    const cls = status === "pass" ? "badge ok" : status === "fail" ? "badge danger" : "badge warn";
    return el("span", { class: cls }, status.toUpperCase());
  };

  return el(
    "div",
    { class: "stack" },
    ...commits.map(([commitOid, items]) =>
      el(
        "section",
        { class: "subcard stack" },
        el("h3", { class: "mono" }, `Commit ${commitOid.slice(0, 12)}`),
        el(
          "ul",
          { class: "item-list" },
          ...items.map((att) =>
            el(
              "li",
              { class: "row-static" },
              el(
                "div",
                { class: "badge-row" },
                statusBadge(att.status),
                el("strong", undefined, att.jobName),
              ),
              el(
                "div",
                { class: "muted mono" },
                `runner ${shortHex(att.runnerIdHex)} · ${formatTimestamp(att.finishedAt)}`,
              ),
            ),
          ),
        ),
      ),
    ),
  );
}

function renderGovernanceTab(repo: LoadedRepository): HTMLElement {
  const policy = repo.repo.mergePolicy;
  return el(
    "div",
    { class: "stack" },
    el(
      "dl",
      { class: "meta-list" },
      renderMetaRow("Repo ID", repo.repo.repoIdString),
      renderMetaRow("Visibility", repo.repo.visibility),
      renderMetaRow("Founder", repo.repo.founderHex),
      renderMetaRow("Approval quorum", String(policy.quorum)),
      renderMetaRow("Require signed refs", policy.requireSignedRefs ? "yes" : "no"),
      renderMetaRow(
        "Required checks",
        policy.requiredChecks.length > 0 ? policy.requiredChecks.join(", ") : "none",
      ),
    ),
    el("h3", undefined, `Maintainers (${String(repo.repo.maintainers.length)})`),
    el(
      "ul",
      { class: "item-list" },
      ...repo.repo.maintainers.map((actor) =>
        el("li", { class: "row-static mono" }, actor),
      ),
    ),
  );
}

function renderRepoView(state: AppState, actions: UiActions): HTMLElement {
  const repo = state.repo;
  if (repo === undefined) {
    return renderHomeView(state, actions);
  }

  const backBtn = el("button", { type: "button", class: "btn sm secondary" }, "Close");
  backBtn.addEventListener("click", () => {
    actions.onBackHome();
  });

  const refreshBtn = el("button", { type: "button", class: "btn sm secondary" }, "Refresh");
  refreshBtn.addEventListener("click", () => {
    actions.onRefreshRepo();
  });

  const tabs: Array<{ readonly id: RepoTab; readonly label: string }> = [
    { id: "code", label: "Code" },
    { id: "issues", label: `Issues (${String(repo.issues.length)})` },
    { id: "pulls", label: `Pull Requests (${String(repo.patches.length)})` },
    {
      id: "checks",
      label: `Checks (${String(Object.values(repo.checksByCommit).reduce((n, l) => n + l.length, 0))})`,
    },
    { id: "governance", label: "Governance" },
  ];

  const tabList = el("div", { class: "tablist", role: "tablist", "aria-label": "Repository views" });
  const tabButtons: HTMLButtonElement[] = [];
  tabs.forEach((tab, idx) => {
    const selected = state.activeTab === tab.id;
    const btn = el(
      "button",
      {
        id: `tab-${tab.id}`,
        type: "button",
        role: "tab",
        class: "tab-btn",
        "aria-selected": selected ? "true" : "false",
        "aria-controls": `panel-${tab.id}`,
        tabindex: selected ? "0" : "-1",
      },
      tab.label,
    );
    btn.addEventListener("click", () => {
      actions.onSelectTab(tab.id);
    });
    btn.addEventListener("keydown", (event) => {
      let nextIdx: number | undefined;
      if (event.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
      else if (event.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
      if (nextIdx !== undefined) {
        event.preventDefault();
        const nextTab = tabs[nextIdx];
        if (nextTab !== undefined) {
          actions.onSelectTab(nextTab.id);
          tabButtons[nextIdx]?.focus();
        }
      }
    });
    tabButtons.push(btn);
    tabList.appendChild(btn);
  });

  let panelContent: HTMLElement;
  switch (state.activeTab) {
    case "code":
      panelContent = renderCodeTab(state, repo, actions);
      break;
    case "issues":
      panelContent = renderIssuesTab(state, repo, actions);
      break;
    case "pulls":
      panelContent = renderPullsTab(state, repo, actions);
      break;
    case "checks":
      panelContent = renderChecksTab(repo);
      break;
    case "governance":
      panelContent = renderGovernanceTab(repo);
      break;
  }

  const verificationBadges = [
    repo.verification.signedRefsVerified
      ? el(
          "span",
          { class: "badge ok" },
          `Signed refs verified (seq ${String(repo.verification.signedRefsSeq ?? 0)})`,
        )
      : null,
    repo.verification.manifestVerified ? el("span", { class: "badge ok" }, "Manifest verified") : null,
    repo.verification.packChecksumVerified
      ? el("span", { class: "badge ok" }, "Pack checksum verified")
      : null,
    el(
      "span",
      { class: repo.source === "live-peer" ? "badge ok" : "badge warn" },
      repo.source === "live-peer" ? "Live peer" : "Offline mailbox snapshot",
    ),
    el("span", { class: "badge" }, repo.repo.visibility),
    el("span", { class: "badge" }, repo.capability),
  ];

  const tabPanel = el(
    "div",
    {
      id: `panel-${state.activeTab}`,
      role: "tabpanel",
      "aria-labelledby": `tab-${state.activeTab}`,
    },
    panelContent,
  );

  return el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "toolbar" },
      el("div", { class: "badge-row" }, ...verificationBadges),
      el("div", { class: "badge-row" }, refreshBtn, backBtn),
    ),
    el(
      "div",
      undefined,
      el("h1", undefined, repo.repo.name),
      el("p", { class: "muted" }, repo.repo.description),
    ),
    tabList,
    tabPanel,
  );
}

export function renderApp(
  root: HTMLElement,
  headerActions: HTMLElement,
  state: AppState,
  actions: UiActions,
): void {
  clearAndRender(
    headerActions,
    el("span", { class: "badge" }, state.savedSessions.length > 0 ? `${String(state.savedSessions.length)} saved` : "Client-side only"),
  );

  let viewNode: HTMLElement;
  if (state.view === "repo") {
    viewNode = renderRepoView(state, actions);
  } else if (state.view === "preview" || state.view === "connecting") {
    viewNode = renderPreviewOrConnectingView(state, actions);
  } else {
    viewNode = renderHomeView(state, actions);
  }

  clearAndRender(root, viewNode);
}
