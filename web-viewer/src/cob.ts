import { verifyAndHashDagOp, type RawDagOpJson } from "./crypto.js";
import type {
  GovernanceView,
  IssueCommentView,
  IssueStatus,
  IssueView,
  MergePolicyView,
  PatchReviewCommentView,
  PatchReviewVerdictView,
  PatchRevisionView,
  PatchStatusView,
  PatchView,
  RepoVisibility,
  VerdictKind,
} from "./types.js";

interface VerifiedOp<T> {
  readonly opId: string;
  readonly op: RawDagOpJson & { readonly payload: T };
}

interface Lww<T> {
  lamport: number;
  opId: string;
  value: T;
}

function lwwUpdate<T>(reg: Lww<T>, lamport: number, opId: string, value: T): void {
  if (lamport > reg.lamport || (lamport === reg.lamport && opId > reg.opId)) {
    reg.lamport = lamport;
    reg.opId = opId;
    reg.value = value;
  }
}

function partitionAndOrder<T>(
  verifiedOps: readonly VerifiedOp<T>[],
): Array<{ readonly rootId: string; readonly ordered: Array<{ opId: string; op: VerifiedOp<T>["op"]; ancestors: Set<string> }> }> {
  const byId = new Map<string, VerifiedOp<T>>();
  for (const item of verifiedOps) {
    byId.set(item.opId, item);
  }

  const rootOfCache = new Map<string, string>();
  const resolveRoot = (id: string, stack = new Set<string>()): string => {
    const cached = rootOfCache.get(id);
    if (cached !== undefined) return cached;
    if (stack.has(id)) {
      throw new Error(`cycle detected in COB DAG at ${id}`);
    }
    const item = byId.get(id);
    if (item === undefined) {
      throw new Error(`missing parent operation ${id}`);
    }
    if (item.op.parents.length === 0) {
      rootOfCache.set(id, id);
      return id;
    }
    stack.add(id);
    const firstParent = item.op.parents[0];
    if (firstParent === undefined) {
      throw new Error(`missing first parent for ${id}`);
    }
    const root = resolveRoot(firstParent, stack);
    stack.delete(id);
    rootOfCache.set(id, root);
    return root;
  };

  const groups = new Map<string, Map<string, VerifiedOp<T>>>();
  for (const item of verifiedOps) {
    const rootId = resolveRoot(item.opId);
    let bucket = groups.get(rootId);
    if (bucket === undefined) {
      bucket = new Map();
      groups.set(rootId, bucket);
    }
    bucket.set(item.opId, item);
  }

  const result: Array<{
    readonly rootId: string;
    readonly ordered: Array<{ opId: string; op: VerifiedOp<T>["op"]; ancestors: Set<string> }>;
  }> = [];

  for (const [rootId, dagOps] of Array.from(groups.entries()).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const inDegree = new Map<string, number>();
    const children = new Map<string, string[]>();
    for (const [id, item] of dagOps.entries()) {
      for (const parentId of item.op.parents) {
        const parent = dagOps.get(parentId);
        if (parent === undefined) {
          throw new Error(`COB op ${id} missing causal parent ${parentId}`);
        }
        if (item.op.lamport <= parent.op.lamport) {
          throw new Error(`COB op ${id} lamport clock did not advance past parent`);
        }
        const kids = children.get(parentId) ?? [];
        kids.push(id);
        children.set(parentId, kids);
      }
      inDegree.set(id, item.op.parents.length);
    }

    const ready: string[] = [];
    for (const [id, deg] of inDegree.entries()) {
      if (deg === 0) ready.push(id);
    }
    const sortReady = (): void => {
      ready.sort((a, b) => {
        const oa = dagOps.get(a)?.op;
        const ob = dagOps.get(b)?.op;
        if (oa === undefined || ob === undefined) return 0;
        if (oa.lamport !== ob.lamport) return oa.lamport - ob.lamport;
        return a < b ? -1 : a > b ? 1 : 0;
      });
    };
    sortReady();

    const ancestorsById = new Map<string, Set<string>>();
    const ordered: Array<{ opId: string; op: VerifiedOp<T>["op"]; ancestors: Set<string> }> = [];
    while (ready.length > 0) {
      const nextId = ready.shift();
      if (nextId === undefined) break;
      const item = dagOps.get(nextId);
      if (item === undefined) continue;
      const anc = new Set<string>();
      for (const p of item.op.parents) {
        anc.add(p);
        const parentAnc = ancestorsById.get(p);
        if (parentAnc !== undefined) {
          for (const pa of parentAnc) anc.add(pa);
        }
      }
      ancestorsById.set(nextId, anc);
      ordered.push({ opId: nextId, op: item.op, ancestors: anc });
      for (const kid of children.get(nextId) ?? []) {
        const deg = (inDegree.get(kid) ?? 0) - 1;
        inDegree.set(kid, deg);
        if (deg === 0) {
          ready.push(kid);
          sortReady();
        }
      }
    }

    if (ordered.length !== dagOps.size) {
      throw new Error(`COB cycle detected in object ${rootId}`);
    }
    result.push({ rootId, ordered });
  }

  return result;
}

type IssueActionJson =
  | { readonly Open: { readonly title: string; readonly body: string; readonly labels: readonly string[] } }
  | { readonly Edit: { readonly title?: string | null; readonly body?: string | null } }
  | { readonly SetState: IssueStatus }
  | { readonly AddLabel: string }
  | { readonly RemoveLabel: string }
  | { readonly Comment: { readonly body: string } }
  | { readonly EditComment: { readonly comment_id: string; readonly body: string } };

export async function verifyAndFoldIssues(
  opsBytes: readonly Uint8Array[],
  expectedRepoIdString: string,
): Promise<IssueView[]> {
  const verified: VerifiedOp<IssueActionJson>[] = [];
  const decoder = new TextDecoder();
  for (const raw of opsBytes) {
    const op = JSON.parse(decoder.decode(raw)) as RawDagOpJson & { payload: IssueActionJson };
    const opId = await verifyAndHashDagOp(op, expectedRepoIdString, "issue");
    verified.push({ opId, op });
  }

  const issues: IssueView[] = [];
  for (const { ordered } of partitionAndOrder(verified)) {
    let state: {
      id: string;
      repoId: string;
      author: string;
      title: Lww<string>;
      body: Lww<string>;
      status: Lww<IssueStatus>;
      labelAdds: Map<string, Set<string>>;
      labelTombstones: Map<string, Set<string>>;
      comments: Map<
        string,
        { id: string; author: string; body: Lww<string>; createdAt: number; updatedAt: Lww<number>; lamport: number }
      >;
      createdAt: number;
      updatedAt: number;
    } | null = null;

    for (const { opId, op, ancestors } of ordered) {
      const p = op.payload;
      if ("Open" in p) {
        if (state !== null) throw new Error("duplicate issue Open operation");
        const labelAdds = new Map<string, Set<string>>();
        for (const label of p.Open.labels) {
          const set = labelAdds.get(label) ?? new Set<string>();
          set.add(opId);
          labelAdds.set(label, set);
        }
        state = {
          id: opId,
          repoId: op.repo_id,
          author: op.author,
          title: { lamport: op.lamport, opId, value: p.Open.title },
          body: { lamport: op.lamport, opId, value: p.Open.body },
          status: { lamport: op.lamport, opId, value: "Open" },
          labelAdds,
          labelTombstones: new Map(),
          comments: new Map(),
          createdAt: op.timestamp,
          updatedAt: op.timestamp,
        };
      } else {
        if (state === null) throw new Error(`issue op ${opId} arrived before Open`);
        state.updatedAt = Math.max(state.updatedAt, op.timestamp);
        if ("Edit" in p) {
          if (p.Edit.title !== undefined && p.Edit.title !== null) {
            lwwUpdate(state.title, op.lamport, opId, p.Edit.title);
          }
          if (p.Edit.body !== undefined && p.Edit.body !== null) {
            lwwUpdate(state.body, op.lamport, opId, p.Edit.body);
          }
        } else if ("SetState" in p) {
          lwwUpdate(state.status, op.lamport, opId, p.SetState);
        } else if ("AddLabel" in p) {
          const set = state.labelAdds.get(p.AddLabel) ?? new Set<string>();
          set.add(opId);
          state.labelAdds.set(p.AddLabel, set);
        } else if ("RemoveLabel" in p) {
          const addIds = state.labelAdds.get(p.RemoveLabel);
          if (addIds !== undefined) {
            const tombstones = state.labelTombstones.get(p.RemoveLabel) ?? new Set<string>();
            for (const addId of addIds) {
              if (ancestors.has(addId)) tombstones.add(addId);
            }
            if (tombstones.size > 0) state.labelTombstones.set(p.RemoveLabel, tombstones);
          }
        } else if ("Comment" in p) {
          state.comments.set(opId, {
            id: opId,
            author: op.author,
            body: { lamport: op.lamport, opId, value: p.Comment.body },
            createdAt: op.timestamp,
            updatedAt: { lamport: op.lamport, opId, value: op.timestamp },
            lamport: op.lamport,
          });
        } else if ("EditComment" in p) {
          const target = state.comments.get(p.EditComment.comment_id);
          if (target === undefined) {
            throw new Error(`EditComment references unknown comment ${p.EditComment.comment_id}`);
          }
          if (target.author !== op.author) {
            throw new Error("only the comment author may edit their comment");
          }
          lwwUpdate(target.body, op.lamport, opId, p.EditComment.body);
          lwwUpdate(target.updatedAt, op.lamport, opId, op.timestamp);
        }
      }
    }

    if (state !== null) {
      const labels: string[] = [];
      for (const [label, addIds] of Array.from(state.labelAdds.entries()).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
        const tomb = state.labelTombstones.get(label);
        const live = Array.from(addIds).some((id) => tomb === undefined || !tomb.has(id));
        if (live) labels.push(label);
      }
      const comments: IssueCommentView[] = Array.from(state.comments.values())
        .map((c) => ({
          id: c.id,
          author: c.author,
          body: c.body.value,
          createdAt: c.createdAt,
          updatedAt: c.updatedAt.value,
          lamport: c.lamport,
        }))
        .sort((a, b) => (a.lamport !== b.lamport ? a.lamport - b.lamport : a.id < b.id ? -1 : 1));

      issues.push({
        id: state.id,
        repoId: state.repoId,
        author: state.author,
        title: state.title.value,
        body: state.body.value,
        status: state.status.value,
        labels,
        comments,
        createdAt: state.createdAt,
        updatedAt: state.updatedAt,
      });
    }
  }

  return issues.sort((a, b) => b.updatedAt - a.updatedAt);
}

type PatchActionJson =
  | {
      readonly Propose: {
        readonly title: string;
        readonly description: string;
        readonly base_ref: string;
        readonly base_commit: string;
        readonly head_commit: string;
      };
    }
  | { readonly UpdateRevision: { readonly revision_commit: string; readonly base_commit?: string | null; readonly summary: string } }
  | { readonly ReviewComment: { readonly path: string; readonly line: number; readonly commit: string; readonly body: string } }
  | { readonly ReviewVerdict: { readonly verdict: VerdictKind; readonly commit: string; readonly body?: string | null } }
  | { readonly Merge: { readonly merge_commit: string; readonly merged_by: string } }
  | "Close";

export async function verifyAndFoldPatches(
  opsBytes: readonly Uint8Array[],
  expectedRepoIdString: string,
  maintainers: readonly string[],
  quorum: number,
): Promise<PatchView[]> {
  const verified: VerifiedOp<PatchActionJson>[] = [];
  const decoder = new TextDecoder();
  for (const raw of opsBytes) {
    const op = JSON.parse(decoder.decode(raw)) as RawDagOpJson & { payload: PatchActionJson };
    const opId = await verifyAndHashDagOp(op, expectedRepoIdString, "patch");
    verified.push({ opId, op });
  }

  const maintainerSet = new Set(maintainers);
  const patches: PatchView[] = [];
  for (const { ordered } of partitionAndOrder(verified)) {
    let state: {
      id: string;
      repoId: string;
      author: string;
      title: string;
      description: string;
      baseRef: string;
      baseCommit: Lww<string>;
      headCommit: Lww<string>;
      revisions: PatchRevisionView[];
      status: Lww<PatchStatusView>;
      reviewComments: PatchReviewCommentView[];
      verdictsByReviewer: Map<string, Lww<PatchReviewVerdictView>>;
      allVerdicts: PatchReviewVerdictView[];
      createdAt: number;
      updatedAt: number;
    } | null = null;

    for (const { opId, op } of ordered) {
      const p = op.payload;
      if (p === "Close") {
        if (state === null) throw new Error(`patch Close ${opId} arrived before Propose`);
        lwwUpdate(state.status, op.lamport, opId, { kind: "Closed" });
        state.updatedAt = Math.max(state.updatedAt, op.timestamp);
      } else if ("Propose" in p) {
        if (state !== null) throw new Error("duplicate patch Propose operation");
        state = {
          id: opId,
          repoId: op.repo_id,
          author: op.author,
          title: p.Propose.title,
          description: p.Propose.description,
          baseRef: p.Propose.base_ref,
          baseCommit: { lamport: op.lamport, opId, value: p.Propose.base_commit },
          headCommit: { lamport: op.lamport, opId, value: p.Propose.head_commit },
          revisions: [
            {
              id: opId,
              author: op.author,
              commit: p.Propose.head_commit,
              summary: "Initial proposal",
              lamport: op.lamport,
              timestamp: op.timestamp,
            },
          ],
          status: { lamport: op.lamport, opId, value: { kind: "Open" } },
          reviewComments: [],
          verdictsByReviewer: new Map(),
          allVerdicts: [],
          createdAt: op.timestamp,
          updatedAt: op.timestamp,
        };
      } else {
        if (state === null) throw new Error(`patch op ${opId} arrived before Propose`);
        state.updatedAt = Math.max(state.updatedAt, op.timestamp);
        if ("UpdateRevision" in p) {
          lwwUpdate(state.headCommit, op.lamport, opId, p.UpdateRevision.revision_commit);
          if (p.UpdateRevision.base_commit !== undefined && p.UpdateRevision.base_commit !== null) {
            lwwUpdate(state.baseCommit, op.lamport, opId, p.UpdateRevision.base_commit);
          }
          state.revisions.push({
            id: opId,
            author: op.author,
            commit: p.UpdateRevision.revision_commit,
            summary: p.UpdateRevision.summary,
            lamport: op.lamport,
            timestamp: op.timestamp,
          });
        } else if ("ReviewComment" in p) {
          state.reviewComments.push({
            id: opId,
            author: op.author,
            path: p.ReviewComment.path,
            line: p.ReviewComment.line,
            commit: p.ReviewComment.commit,
            body: p.ReviewComment.body,
            lamport: op.lamport,
            timestamp: op.timestamp,
          });
        } else if ("ReviewVerdict" in p) {
          const entry: PatchReviewVerdictView = {
            id: opId,
            author: op.author,
            verdict: p.ReviewVerdict.verdict,
            commit: p.ReviewVerdict.commit,
            body: p.ReviewVerdict.body ?? "",
            lamport: op.lamport,
            timestamp: op.timestamp,
          };
          state.allVerdicts.push(entry);
          const existing = state.verdictsByReviewer.get(op.author);
          if (existing !== undefined) {
            lwwUpdate(existing, op.lamport, opId, entry);
          } else {
            state.verdictsByReviewer.set(op.author, { lamport: op.lamport, opId, value: entry });
          }
        } else if ("Merge" in p) {
          lwwUpdate(state.status, op.lamport, opId, {
            kind: "Merged",
            mergeCommit: p.Merge.merge_commit,
            mergedBy: p.Merge.merged_by,
          });
        }
      }
    }

    if (state !== null) {
      const head = state.headCommit.value;
      const verdictsRecord: Record<string, PatchReviewVerdictView> = {};
      const maintainerApprovals: string[] = [];
      let hasBlockingChanges = false;
      for (const [reviewer, reg] of state.verdictsByReviewer.entries()) {
        verdictsRecord[reviewer] = reg.value;
        if (maintainerSet.has(reviewer) && reg.value.commit === head) {
          if (reg.value.verdict === "Approve") maintainerApprovals.push(reviewer);
          if (reg.value.verdict === "RequestChanges") hasBlockingChanges = true;
        }
      }

      patches.push({
        id: state.id,
        repoId: state.repoId,
        author: state.author,
        title: state.title,
        description: state.description,
        baseRef: state.baseRef,
        baseCommit: state.baseCommit.value,
        headCommit: head,
        revisions: state.revisions,
        status: state.status.value,
        reviewComments: state.reviewComments,
        verdictsByReviewer: verdictsRecord,
        allVerdicts: state.allVerdicts,
        maintainerApprovals: maintainerApprovals.sort(),
        hasBlockingChanges,
        meetsQuorum: !hasBlockingChanges && maintainerApprovals.length >= quorum,
        createdAt: state.createdAt,
        updatedAt: state.updatedAt,
      });
    }
  }

  return patches.sort((a, b) => b.updatedAt - a.updatedAt);
}

type GovernanceActionJson =
  | {
      readonly Init: {
        readonly founder: string;
        readonly visibility: RepoVisibility;
        readonly merge_policy: {
          readonly quorum: number;
          readonly required_checks: readonly string[];
          readonly require_signed_refs: boolean;
        };
      };
    }
  | { readonly AddMaintainer: string }
  | { readonly RemoveMaintainer: string }
  | { readonly SetVisibility: RepoVisibility }
  | {
      readonly SetMergePolicy: {
        readonly quorum: number;
        readonly required_checks: readonly string[];
        readonly require_signed_refs: boolean;
      };
    };

function mapMergePolicyJson(raw: {
  readonly quorum: number;
  readonly required_checks: readonly string[];
  readonly require_signed_refs: boolean;
}): MergePolicyView {
  return {
    quorum: raw.quorum,
    requiredChecks: [...raw.required_checks],
    requireSignedRefs: raw.require_signed_refs,
  };
}

export async function verifyAndFoldGovernance(
  opsBytes: readonly Uint8Array[],
  expectedRepoIdString: string,
): Promise<GovernanceView | undefined> {
  if (opsBytes.length === 0) {
    return undefined;
  }
  const verified: VerifiedOp<GovernanceActionJson>[] = [];
  const decoder = new TextDecoder();
  for (const raw of opsBytes) {
    const op = JSON.parse(decoder.decode(raw)) as RawDagOpJson & { payload: GovernanceActionJson };
    const opId = await verifyAndHashDagOp(op, expectedRepoIdString, "governance");
    verified.push({ opId, op });
  }

  const groups = partitionAndOrder(verified);
  const firstGroup = groups[0];
  if (firstGroup === undefined) {
    return undefined;
  }

  let state: {
    repoId: string;
    founder: string;
    visibility: RepoVisibility;
    mergePolicy: MergePolicyView;
    maintainers: Set<string>;
  } | null = null;

  for (const { opId, op } of firstGroup.ordered) {
    const p = op.payload;
    if ("Init" in p) {
      if (state !== null) throw new Error("duplicate governance Init operation");
      state = {
        repoId: op.repo_id,
        founder: p.Init.founder,
        visibility: p.Init.visibility,
        mergePolicy: mapMergePolicyJson(p.Init.merge_policy),
        maintainers: new Set([p.Init.founder]),
      };
    } else {
      if (state === null) throw new Error(`governance op ${opId} arrived before Init`);
      if (!state.maintainers.has(op.author)) {
        throw new Error(`unauthorised governance op ${opId} by ${op.author}`);
      }
      if ("AddMaintainer" in p) {
        state.maintainers.add(p.AddMaintainer);
      } else if ("RemoveMaintainer" in p) {
        if (p.RemoveMaintainer === state.founder && op.author !== state.founder) {
          throw new Error("only founder can remove founder maintainership");
        }
        if (state.maintainers.has(p.RemoveMaintainer) && state.maintainers.size <= 1) {
          throw new Error("cannot remove last remaining maintainer");
        }
        state.maintainers.delete(p.RemoveMaintainer);
      } else if ("SetVisibility" in p) {
        state.visibility = p.SetVisibility;
      } else if ("SetMergePolicy" in p) {
        state.mergePolicy = mapMergePolicyJson(p.SetMergePolicy);
      }
    }
  }

  if (state === null) {
    throw new Error("governance DAG contains no Init operation");
  }

  return {
    repoId: state.repoId,
    founder: state.founder,
    visibility: state.visibility,
    mergePolicy: state.mergePolicy,
    maintainers: Array.from(state.maintainers).sort(),
  };
}
