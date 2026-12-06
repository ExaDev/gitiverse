export type RepoVisibility = "public" | "private";
export type CheckStatus = "pass" | "running" | "fail";
export type IssueStatus = "Open" | "Closed";
export type VerdictKind = "Approve" | "RequestChanges" | "Comment";

export interface IdentityKey {
  readonly alg: number;
  readonly "public-key": Uint8Array;
}

export interface MergePolicyView {
  readonly quorum: number;
  readonly requiredChecks: readonly string[];
  readonly requireSignedRefs: boolean;
}

export interface ParsedInvite {
  readonly version: number;
  readonly fragment: string;
  readonly repoId: Uint8Array<ArrayBuffer>;
  readonly repoIdHex: string;
  readonly repoIdString: string;
  readonly peerActor: Uint8Array<ArrayBuffer>;
  readonly peerActorHex: string;
  readonly inviteCode: Uint8Array<ArrayBuffer>;
  readonly inviteIdHex: string;
  readonly directAddr?: string;
  readonly hubUrl: string;
  readonly repoName?: string;
  readonly capability?: string;
  readonly nativeUri: string;
  readonly cliJoinCommand: string;
}

export interface RepoManifestView {
  readonly name: string;
  readonly description: string;
  readonly visibility: RepoVisibility;
  readonly founderHex: string;
  readonly founderKey: IdentityKey;
  readonly createdAt: number;
  readonly mergePolicy: MergePolicyView;
  readonly maintainers: readonly string[];
  readonly signature: Uint8Array;
}

export interface RepoInfoView {
  readonly repoIdString: string;
  readonly name: string;
  readonly description: string;
  readonly visibility: RepoVisibility;
  readonly founderHex: string;
  readonly mergePolicy: MergePolicyView;
  readonly maintainers: readonly string[];
}

export interface SignedRefMapView {
  readonly repoIdHex: string;
  readonly refs: Readonly<Record<string, string>>;
  readonly seq: number;
  readonly timestamp: number;
  readonly signerHex: string;
  readonly signerKey: IdentityKey;
  readonly signature: Uint8Array;
  readonly hasWriterToken: boolean;
}

export interface GitCommitView {
  readonly oid: string;
  readonly treeOid: string;
  readonly parents: readonly string[];
  readonly author: string;
  readonly committer: string;
  readonly message: string;
  readonly timestampSeconds?: number;
}

export interface GitTreeEntry {
  readonly mode: string;
  readonly name: string;
  readonly oid: string;
  readonly isDir: boolean;
}

export interface GitBlobView {
  readonly oid: string;
  readonly size: number;
  readonly isBinary: boolean;
  readonly truncated: boolean;
  readonly text?: string;
}

export interface GitDiffFileView {
  readonly path: string;
  readonly status: "added" | "modified" | "deleted";
  readonly oldOid?: string;
  readonly newOid?: string;
  readonly patch?: string;
  readonly isBinary: boolean;
}

export interface IssueCommentView {
  readonly id: string;
  readonly author: string;
  readonly body: string;
  readonly createdAt: number;
  readonly updatedAt: number;
  readonly lamport: number;
}

export interface IssueView {
  readonly id: string;
  readonly repoId: string;
  readonly author: string;
  readonly title: string;
  readonly body: string;
  readonly status: IssueStatus;
  readonly labels: readonly string[];
  readonly comments: readonly IssueCommentView[];
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface PatchRevisionView {
  readonly id: string;
  readonly author: string;
  readonly commit: string;
  readonly summary: string;
  readonly lamport: number;
  readonly timestamp: number;
}

export interface PatchReviewCommentView {
  readonly id: string;
  readonly author: string;
  readonly path: string;
  readonly line: number;
  readonly commit: string;
  readonly body: string;
  readonly lamport: number;
  readonly timestamp: number;
}

export interface PatchReviewVerdictView {
  readonly id: string;
  readonly author: string;
  readonly verdict: VerdictKind;
  readonly commit: string;
  readonly body: string;
  readonly lamport: number;
  readonly timestamp: number;
}

export type PatchStatusView =
  | { readonly kind: "Open" }
  | { readonly kind: "Closed" }
  | { readonly kind: "Merged"; readonly mergeCommit: string; readonly mergedBy: string };

export interface PatchView {
  readonly id: string;
  readonly repoId: string;
  readonly author: string;
  readonly title: string;
  readonly description: string;
  readonly baseRef: string;
  readonly baseCommit: string;
  readonly headCommit: string;
  readonly revisions: readonly PatchRevisionView[];
  readonly status: PatchStatusView;
  readonly reviewComments: readonly PatchReviewCommentView[];
  readonly verdictsByReviewer: Readonly<Record<string, PatchReviewVerdictView>>;
  readonly allVerdicts: readonly PatchReviewVerdictView[];
  readonly maintainerApprovals: readonly string[];
  readonly hasBlockingChanges: boolean;
  readonly meetsQuorum: boolean;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface GovernanceView {
  readonly repoId: string;
  readonly founder: string;
  readonly visibility: RepoVisibility;
  readonly mergePolicy: MergePolicyView;
  readonly maintainers: readonly string[];
}

export interface CheckAttestationView {
  readonly repoIdHex: string;
  readonly commitOid: string;
  readonly jobName: string;
  readonly specDigestHex: string;
  readonly status: CheckStatus;
  readonly logDigestHex: string;
  readonly finishedAt: number;
  readonly runnerIdHex: string;
}

export interface SavedSession {
  readonly repoIdHex: string;
  readonly repoIdString: string;
  readonly repoName?: string;
  readonly peerActorHex: string;
  readonly hubUrl: string;
  readonly capability: string;
  readonly tokenCborHex: string;
  readonly expiresAtMs?: number;
  readonly savedAtMs: number;
}

export interface VerificationSummary {
  readonly manifestVerified: boolean;
  readonly signedRefsVerified: boolean;
  readonly signedRefsSeq?: number;
  readonly cobOpsVerified: number;
  readonly attestationsVerified: number;
  readonly packChecksumVerified: boolean;
}

export interface GitRepositoryArchive {
  readonly hasObject: (oid: string) => boolean;
  readonly readCommit: (oid: string) => GitCommitView;
  readonly readTree: (treeOid: string) => readonly GitTreeEntry[];
  readonly resolveTreeAtPath: (treeOid: string, pathSegments: readonly string[]) => readonly GitTreeEntry[];
  readonly readFileAtPath: (treeOid: string, pathSegments: readonly string[]) => GitBlobView;
  readonly listCommits: (headOid: string, limit?: number) => readonly GitCommitView[];
  readonly diffCommits: (baseOid: string, headOid: string) => readonly GitDiffFileView[];
}

export interface LoadedRepository {
  readonly source: "live-peer" | "offline-mailbox";
  readonly repo: RepoInfoView;
  readonly refs: Readonly<Record<string, string>>;
  readonly signedRefs?: SignedRefMapView;
  readonly pack: GitRepositoryArchive;
  readonly issues: readonly IssueView[];
  readonly patches: readonly PatchView[];
  readonly governance?: GovernanceView;
  readonly checksByCommit: Readonly<Record<string, readonly CheckAttestationView[]>>;
  readonly verification: VerificationSummary;
  readonly capability: string;
  readonly reusedSession: boolean;
}
