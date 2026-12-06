import "./zod-csp.js";
import { parseInviteInput } from "./invite.js";
import type { SavedSession } from "./types.js";
import { renderApp, type AppState, type RepoTab, type UiActions } from "./ui/render.js";
import {
  forgetSavedSession,
  inspectInviteRepository,
  listSavedSessions,
  openSavedSession,
} from "./wire-client.js";

function getRequiredElement(id: string): HTMLElement {
  const elem = document.getElementById(id);
  if (elem === null) {
    throw new Error(`missing required DOM element #${id}`);
  }
  return elem;
}

async function bootstrap(): Promise<void> {
  const appRoot = getRequiredElement("app");
  const headerActions = getRequiredElement("header-actions");

  let state: AppState = {
    view: "home",
    savedSessions: [],
    activeTab: "code",
    treePath: [],
    showCommits: false,
    issueFilter: "Open",
  };

  let activeSavedSession: SavedSession | undefined;

  const update = (next: Partial<AppState>): void => {
    state = { ...state, ...next };
    renderApp(appRoot, headerActions, state, actions);
  };

  const refreshSaved = async (): Promise<SavedSession[]> => {
    const saved = await listSavedSessions();
    state = { ...state, savedSessions: saved };
    return saved;
  };

  const applyHash = async (): Promise<void> => {
    const saved = await refreshSaved();
    const rawHash = window.location.hash;
    if (rawHash.length === 0 || rawHash === "#") {
      activeSavedSession = undefined;
      state = {
        view: "home",
        savedSessions: saved,
        activeTab: "code",
        treePath: [],
        showCommits: false,
        issueFilter: "Open",
      };
      renderApp(appRoot, headerActions, state, actions);
      return;
    }

    try {
      const invite = await parseInviteInput(rawHash, `${window.location.origin}${window.location.pathname}`);
      const matching = saved.find((s) => s.repoIdHex === invite.repoIdHex);
      activeSavedSession = matching;
      state = {
        view: "preview",
        savedSessions: saved,
        invite,
        ...(matching !== undefined ? { matchingSavedSession: matching } : {}),
        activeTab: "code",
        treePath: [],
        showCommits: false,
        issueFilter: "Open",
      };
    } catch (err) {
      state = {
        view: "home",
        savedSessions: saved,
        error: err instanceof Error ? err.message : String(err),
        activeTab: "code",
        treePath: [],
        showCommits: false,
        issueFilter: "Open",
      };
    }
    renderApp(appRoot, headerActions, state, actions);
  };

  const runConnectInvite = async (): Promise<void> => {
    const invite = state.invite;
    if (invite === undefined) {
      return;
    }
    state = {
      ...state,
      view: "connecting",
      connectStage: "Preparing browser wire-mesh identity...",
      ...(state.error !== undefined ? {} : {}),
    };
    const { error: _ignoredErr, ...withoutError } = state;
    state = withoutError;
    renderApp(appRoot, headerActions, state, actions);

    try {
      const repo = await inspectInviteRepository(invite, {}, ({ stage }) => {
        update({ view: "connecting", connectStage: stage });
      });
      await refreshSaved();
      state = {
        ...state,
        view: "repo",
        repo,
        activeTab: "code",
        treePath: [],
        showCommits: false,
        issueFilter: "Open",
      };
      renderApp(appRoot, headerActions, state, actions);
    } catch (err) {
      update({
        view: "preview",
        error: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const runOpenSaved = async (saved: SavedSession): Promise<void> => {
    activeSavedSession = saved;
    const { error: _ignoredErr, ...clean } = state;
    state = {
      ...clean,
      view: "connecting",
      connectStage: `Connecting to ${saved.hubUrl}...`,
    };
    renderApp(appRoot, headerActions, state, actions);

    try {
      const repo = await openSavedSession(saved, {}, ({ stage }) => {
        update({ view: "connecting", connectStage: stage });
      });
      state = {
        ...state,
        view: "repo",
        repo,
        activeTab: "code",
        treePath: [],
        showCommits: false,
        issueFilter: "Open",
      };
      renderApp(appRoot, headerActions, state, actions);
    } catch (err) {
      update({
        view: state.invite !== undefined ? "preview" : "home",
        error: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const actions: UiActions = {
    onSubmitLinkInput(raw) {
      void (async () => {
        try {
          const parsed = await parseInviteInput(raw, `${window.location.origin}${window.location.pathname}`);
          window.location.hash = parsed.fragment;
        } catch (err) {
          update({
            view: "home",
            error: err instanceof Error ? err.message : String(err),
          });
        }
      })();
    },
    onInspectInvite() {
      void runConnectInvite();
    },
    onOpenSavedSession(saved) {
      void runOpenSaved(saved);
    },
    onForgetSavedSession(repoIdHex) {
      void (async () => {
        await forgetSavedSession(repoIdHex);
        await refreshSaved();
        renderApp(appRoot, headerActions, state, actions);
      })();
    },
    onCopyCliCommand(command) {
      void (async () => {
        try {
          await navigator.clipboard.writeText(command);
          update({ copyStatus: "Copied CLI command." });
        } catch {
          update({ copyStatus: "Copy unavailable in this browser context; select the command text directly." });
        }
      })();
    },
    onBackHome() {
      if (window.location.hash.length > 0 && state.view === "preview") {
        window.history.replaceState(null, "", window.location.pathname + window.location.search);
        void applyHash();
        return;
      }
      if (state.invite !== undefined) {
        update({ view: "preview" });
      } else {
        update({ view: "home" });
      }
    },
    onRefreshRepo() {
      if (state.invite !== undefined) {
        void runConnectInvite();
      } else if (activeSavedSession !== undefined) {
        void runOpenSaved(activeSavedSession);
      }
    },
    onSelectTab(tab: RepoTab) {
      update({ activeTab: tab });
    },
    onSelectRef(refName: string) {
      const { selectedFilePath: _dropFile, ...rest } = state;
      state = {
        ...rest,
        selectedRef: refName,
        treePath: [],
      };
      renderApp(appRoot, headerActions, state, actions);
    },
    onNavigateTree(path: readonly string[]) {
      const { selectedFilePath: _dropFile, ...rest } = state;
      state = {
        ...rest,
        treePath: path,
        showCommits: false,
      };
      renderApp(appRoot, headerActions, state, actions);
    },
    onOpenFile(path: readonly string[]) {
      update({ selectedFilePath: path });
    },
    onToggleCommits() {
      update({ showCommits: !state.showCommits });
    },
    onSetIssueFilter(filter) {
      update({ issueFilter: filter });
    },
    onSelectIssue(id) {
      if (id === undefined) {
        const { selectedIssueId: _drop, ...rest } = state;
        state = rest;
        renderApp(appRoot, headerActions, state, actions);
      } else {
        update({ selectedIssueId: id });
      }
    },
    onSelectPatch(id) {
      if (id === undefined) {
        const { selectedPatchId: _drop, ...rest } = state;
        state = rest;
        renderApp(appRoot, headerActions, state, actions);
      } else {
        update({ selectedPatchId: id });
      }
    },
  };

  window.addEventListener("hashchange", () => {
    void applyHash();
  });

  await applyHash();
}

void bootstrap();
