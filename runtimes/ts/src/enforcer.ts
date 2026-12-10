/**
 * Native default-deny gate (RFC 0005 §4.2).
 *
 * Pipeline: integrity → declaration → approval → guardrails → allowed.
 * Draft mode changes exactly one decision: an irreversible action carries an
 * implicit human-approval gate even when the draft declares no approvals.
 * Every other check is unchanged, matching the Python reference.
 */

import { existsSync, realpathSync } from "node:fs";
import { basename } from "node:path";

import {
  ApprovalPendingError,
  ContractTamperError,
  ContractViolationError,
  GuardrailViolationError,
} from "./errors.js";
import {
  loadContractFile,
  sha256File,
  type ContractIdentity,
  type LoadMode,
  type LoadedContractFile,
} from "./contract.js";
import {
  BUDGETS_FIELD_REFERENCE,
  FAIL_CLOSED_FIELD_REFERENCE,
  RATE_LIMIT_FIELD_REFERENCE,
  RATE_LIMIT_WINDOW_SECONDS,
  type Guardrails,
} from "./guardrails.js";

export type ActionType = "permission" | "side_effect" | "read";
export type EffectiveActionType = "permission" | "side_effect";
export type Decision = "ALLOWED" | "DENIED" | "PENDING";

export interface AuditEntry {
  readonly timestamp: string;
  readonly actionName: string;
  readonly actionType: string;
  readonly decision: Decision;
  readonly reason: string;
  readonly contractFieldReference: string;
  readonly provisional: boolean;
}

export interface GateOutcome {
  readonly decision: Decision;
  readonly error?: unknown;
}

export interface ContractEnforcerOptions {
  readonly mode?: LoadMode;
  readonly clock?: () => Date;
}

export interface ApprovalConfig {
  readonly [key: string]: unknown;
}

const IRREVERSIBLE_PHRASES: readonly string[] = [
  "delete",
  "destroy",
  "drop",
  "truncate",
  "purge",
  "erase",
  "wipe",
  "force push",
  "remote execution",
  "publish",
  "deploy",
  "merge",
  "close",
  "transfer",
  "payment",
  "overwrite",
  "revoke",
];

const IRREVERSIBLE_PHRASE_TOKENS: readonly (readonly string[])[] =
  IRREVERSIBLE_PHRASES.map((phrase) => phrase.split(" "));

function irreversibleTokens(text: string): readonly string[] {
  const lowered = text.toLowerCase().replaceAll("_", " ").replaceAll("-", " ");
  return lowered
    .replace(/[^a-z0-9]+/g, " ")
    .split(" ")
    .filter((token) => token.length > 0);
}

function containsIrreversiblePhrase(text: string): boolean {
  const tokens = irreversibleTokens(text);
  if (tokens.length === 0) return false;
  for (const phrase of IRREVERSIBLE_PHRASE_TOKENS) {
    const width = phrase.length;
    if (width > tokens.length) continue;
    for (let index = 0; index <= tokens.length - width; index += 1) {
      if (phrase.every((token, offset) => tokens[index + offset] === token)) {
        return true;
      }
    }
  }
  return false;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.getPrototypeOf(value) !== null
  );
}

/** Exact action-identifier equality, ignoring whitespace only. */
function sameAction(left: string, right: string): boolean {
  return (
    left.trim().replaceAll(" ", "") === right.trim().replaceAll(" ", "")
  );
}

/** Canonical comparison key for an action or approval identifier. */
function identifierKey(text: string): string {
  return text.trim().toLowerCase().replaceAll(" ", "");
}

function isQualifiedIdentifier(text: string): boolean {
  return text.includes(":") || text.includes(".");
}

/** The two exact qualified spellings of a resource+action pair. */
function qualifiedIdentifiers(resource: string, action: string): string[] {
  return [`${resource}:${action}`, `${resource}.${action}`];
}

interface ActionMatch {
  readonly canonical: string;
  readonly aliases: readonly string[];
}

function freezeEntry(entry: AuditEntry): AuditEntry {
  return Object.freeze(entry);
}

export class ContractEnforcer {
  private readonly loaded: LoadedContractFile;
  private readonly clock: () => Date;
  private readonly auditLog: AuditEntry[] = [];
  private readonly grantedApprovals = new Set<string>();
  private guardrailAttempts: Date[] = [];
  private guardrailAdmissions: Date[] = [];

  private constructor(loaded: LoadedContractFile, clock: () => Date) {
    this.loaded = loaded;
    this.clock = clock;
  }

  static load(
    path: string,
    options: ContractEnforcerOptions = {},
  ): ContractEnforcer {
    const loaded = loadContractFile(path, { mode: options.mode });
    return new ContractEnforcer(
      loaded,
      options.clock ?? (() => new Date()),
    );
  }

  get mode(): LoadMode {
    return this.loaded.mode;
  }

  get contract(): Readonly<Record<string, unknown>> {
    return this.loaded.contract;
  }

  get contractPath(): string {
    return this.loaded.contractPath;
  }

  get integrityHash(): string {
    return this.loaded.integrityHash;
  }

  get identity(): ContractIdentity {
    return this.loaded.identity;
  }

  get guardrails(): Guardrails | undefined {
    return this.loaded.guardrails;
  }

  get isProvisional(): boolean {
    return this.loaded.contract["provisional"] === true;
  }

  /**
   * Re-read the pinned canonical path and compare its SHA-256 to load time.
   * Throws ContractTamperError on removal, content change, or a path swap.
   */
  verifyIntegrity(): true {
    const { requestedPath, canonicalPath } = this.loaded.identity;
    try {
      // A post-load symlink swap is a T14 failure even if its bytes match.
      // Node exposes no portable lstat-free resolve, so use realpathSync.
      const current = sha256File(canonicalPath);
      if (current !== this.loaded.integrityHash) {
        throw new ContractTamperError(
          `Contract file '${canonicalPath}' has been tampered with on disk! ` +
            `Load-time hash: ${this.loaded.integrityHash}, Current hash: ` +
            `${current}. Reload the contract or restart the agent to recover.`,
        );
      }
    } catch (error) {
      if (error instanceof ContractTamperError) throw error;
      if (!existsSync(canonicalPath)) {
        throw new ContractTamperError(
          `Contract file '${canonicalPath}' was removed from disk after load! ` +
            `Reload the contract or restart the agent to recover.`,
        );
      }
      const detail = error instanceof Error ? error.message : String(error);
      throw new ContractTamperError(
        `Contract file '${canonicalPath}' could not be verified after load: ` +
          `${detail}. Reload the contract or restart the agent to recover.`,
      );
    }

    // The requested path is re-resolved only to detect a swap; reads always use
    // the canonical path pinned at load time.
    try {
      const currentTarget = realpathSync(requestedPath);
      if (currentTarget !== canonicalPath) {
        throw new ContractTamperError(
          `Contract path '${requestedPath}' now resolves to ` +
            `'${currentTarget}', but it was pinned to '${canonicalPath}' at ` +
            `load time. A symlink or path swap was detected after load (T14).`,
        );
      }
    } catch (error) {
      if (error instanceof ContractTamperError) throw error;
      throw new ContractTamperError(
        `Contract path '${requestedPath}' could not be resolved after load ` +
          `(T14 path swap). Reload the contract or restart the agent.`,
      );
    }

    return true;
  }

  /** Gate one action. Throws the native typed error on denial/pending. */
  enforce(actionName: string, actionType: ActionType): void {
    if (
      actionType !== "permission" &&
      actionType !== "side_effect" &&
      actionType !== "read"
    ) {
      throw new TypeError(
        `Invalid action_type '${String(actionType)}'. Must be 'side_effect', ` +
          `'permission', or 'read'.`,
      );
    }
    const effectiveType: EffectiveActionType =
      actionType === "read" ? "permission" : actionType;
    const now = new Date().toISOString();
    const guardrailMoment = this.recordGuardrailAttempt(
      actionName,
      effectiveType,
      now,
    );

    try {
      this.verifyIntegrity();
    } catch (error) {
      this.appendAudit({
        timestamp: new Date().toISOString(),
        actionName,
        actionType: effectiveType,
        decision: "DENIED",
        reason: "Contract was tampered with; gate denied.",
        contractFieldReference: "integrity_hash",
        provisional: this.mode === "draft",
      });
      throw error;
    }

    const declared = this.isActionDeclared(actionName, effectiveType);
    if (!declared.declared) {
      const suggestion =
        effectiveType === "side_effect" ? "side_effects" : "permissions";
      this.appendAudit({
        timestamp: now,
        actionName,
        actionType: effectiveType,
        decision: "DENIED",
        reason:
          `Action '${actionName}' is not declared in '${effectiveType}s'.`,
        contractFieldReference: declared.fieldReference,
        provisional: this.mode === "draft",
      });
      throw new ContractViolationError(
        actionName,
        basename(this.contractPath),
        suggestion,
      );
    }

    const requiredApprovals = this.requiredApprovalIds(
      actionName,
      effectiveType,
    );
    let missingApproval: string | undefined;
    for (const canonical of requiredApprovals.keys()) {
      if (!this.grantedApprovals.has(canonical)) {
        missingApproval = canonical;
        break;
      }
    }
    if (missingApproval !== undefined) {
      const approvalConfig = requiredApprovals.get(missingApproval) ?? {};
      const impliedIrreversible =
        approvalConfig["source"] === "implicit-irreversible";
      const pendingReason = impliedIrreversible
        ? "Action requires human confirmation prior to execution " +
          "(irreversible in draft mode)."
        : "Action requires human confirmation prior to execution.";
      this.appendAudit({
        timestamp: now,
        actionName,
        actionType: effectiveType,
        decision: "PENDING",
        reason: pendingReason,
        contractFieldReference: "approval_points / approvals",
        provisional: this.mode === "draft",
      });
      throw new ApprovalPendingError(actionName, { ...approvalConfig });
    }

    if (guardrailMoment !== undefined) {
      this.enforceGuardrails(
        actionName,
        effectiveType,
        guardrailMoment,
        now,
      );
    }

    this.appendAudit({
      timestamp: now,
      actionName,
      actionType: effectiveType,
      decision: "ALLOWED",
      reason: `Action '${actionName}' matched declared contract specification.`,
      contractFieldReference: declared.fieldReference,
      provisional: this.mode === "draft",
    });
  }

  /** Gate one action and return the decision instead of throwing. */
  decide(actionName: string, actionType: ActionType): GateOutcome {
    try {
      this.enforce(actionName, actionType);
      return { decision: "ALLOWED" };
    } catch (error) {
      if (error instanceof ApprovalPendingError) {
        return { decision: "PENDING", error };
      }
      if (
        error instanceof ContractTamperError ||
        error instanceof ContractViolationError
      ) {
        return { decision: "DENIED", error };
      }
      throw error;
    }
  }

  approve(actionName: string, token = ""): void {
    const clean = actionName.trim();
    // Canonicalize the approved spelling to every declaration it names, so
    // approving "notify", "mailbox:notify", or "mailbox.notify" grants the
    // same requirement (GHSA-525c-rqqr-5hc9).
    const targets = new Set<string>();
    for (const match of this.sideEffectActions(clean)) {
      targets.add(match.canonical);
    }
    for (const match of this.permissionActions(clean)) {
      targets.add(match.canonical);
    }
    if (targets.size === 0) {
      targets.add(clean);
    }
    for (const target of targets) {
      this.grantedApprovals.add(target);
    }
    this.appendAudit({
      timestamp: new Date().toISOString(),
      actionName: clean,
      actionType: "approval",
      decision: "ALLOWED",
      reason: `Human approval granted manually with token='${token}'.`,
      contractFieldReference: "approval_points / approvals",
      provisional: this.mode === "draft",
    });
  }

  getAuditLog(): AuditEntry[] {
    return this.auditLog.map((entry) => ({ ...entry }));
  }

  private appendAudit(entry: AuditEntry): void {
    this.auditLog.push(freezeEntry(entry));
  }

  private fieldArray(name: string): readonly unknown[] {
    const value = this.loaded.contract[name];
    return Array.isArray(value) ? value : [];
  }

  private isActionDeclared(
    actionName: string,
    actionType: EffectiveActionType,
  ): { declared: boolean; fieldReference: string } {
    if (actionType === "permission") {
      return {
        declared: this.permissionActions(actionName).length > 0,
        fieldReference: "permissions",
      };
    }

    return {
      declared: this.sideEffectActions(actionName).length > 0,
      fieldReference: "side_effects",
    };
  }

  /**
   * Return ``(canonicalId, aliases)`` for matching permissions.
   *
   * Aliases are the exact accepted gate spellings. They never include a bare
   * ``actions[]`` token or a bare v1 service key.
   */
  private permissionActions(actionName: string): ActionMatch[] {
    const cleanAction = actionName.trim();
    const matches: ActionMatch[] = [];

    for (const permission of this.fieldArray("permissions")) {
      if (typeof permission === "string") {
        if (sameAction(cleanAction, permission)) {
          const identifier = permission.trim();
          matches.push({ canonical: identifier, aliases: [identifier] });
        }
        continue;
      }

      if (!isPlainObject(permission)) continue;

      // v1 format: {"github": "issues:write"} -> github:issues:write or
      // github.issues:write. A key that is already qualified
      // ({"github.read": "read"}) authorizes exactly that key.
      for (const [key, value] of Object.entries(permission)) {
        if (key === "resource" || key === "actions") continue;
        if (typeof value !== "string") continue;
        const resource = key.trim();
        const action = value.trim();
        const aliases = new Set(qualifiedIdentifiers(resource, action));
        if (isQualifiedIdentifier(key)) {
          aliases.add(resource);
        }
        if ([...aliases].some((alias) => sameAction(cleanAction, alias))) {
          matches.push({
            canonical: isQualifiedIdentifier(key)
              ? resource
              : `${resource}:${action}`,
            aliases: [...aliases],
          });
        }
      }

      // v1.1 format: {"resource": "github_issues", "actions": ["read"]}.
      // Only the qualified resource+action identifier matches.
      const resource = permission["resource"];
      const actions = permission["actions"];
      if (typeof resource === "string") {
        for (const action of Array.isArray(actions) ? actions : []) {
          if (typeof action !== "string") continue;
          const canonical =
            `${resource.trim()}:${action.trim()}`;
          const aliases = qualifiedIdentifiers(
            resource.trim(),
            action.trim(),
          );
          if (aliases.some((alias) => sameAction(cleanAction, alias))) {
            matches.push({ canonical, aliases });
          }
        }
      }
    }

    return matches;
  }

  /**
   * Return ``(canonicalId, aliases)`` for one side-effect declaration.
   *
   * A structured declaration accepts its ``type``, ``resource``, and both
   * qualified spellings. A legacy v1 string accepts only the whole string.
   */
  private sideEffectIdentifiers(sideEffect: unknown): ActionMatch | undefined {
    if (typeof sideEffect === "string") {
      const canonical = sideEffect.trim().toLowerCase();
      if (canonical.length === 0) return undefined;
      return { canonical, aliases: [canonical] };
    }

    if (!isPlainObject(sideEffect)) return undefined;

    const type = typeof sideEffect["type"] === "string"
      ? sideEffect["type"].trim().toLowerCase()
      : "";
    const resource = typeof sideEffect["resource"] === "string"
      ? sideEffect["resource"].trim().toLowerCase()
      : "";

    const aliases = new Set<string>();
    if (type.length > 0) aliases.add(type);
    if (resource.length > 0) aliases.add(resource);
    if (type.length > 0 && resource.length > 0) {
      for (const alias of qualifiedIdentifiers(resource, type)) {
        aliases.add(alias);
      }
    }
    if (aliases.size === 0) return undefined;

    const canonical = type.length > 0 && resource.length > 0
      ? `${resource}:${type}`
      : (type || resource);
    return { canonical, aliases: [...aliases] };
  }

  /** Return ``(canonicalId, aliases)`` for matching side effects. */
  private sideEffectActions(actionName: string): ActionMatch[] {
    const key = identifierKey(actionName);
    const matches: ActionMatch[] = [];

    for (const sideEffect of this.fieldArray("side_effects")) {
      const match = this.sideEffectIdentifiers(sideEffect);
      if (match === undefined) continue;
      if (match.aliases.some((alias) => identifierKey(alias) === key)) {
        matches.push(match);
      }
    }

    return matches;
  }

  /**
   * RFC 0005 §4.3 requires the irreversible check to use exactly the gate's
   * side-effect matching algorithm, so this is the single implementation.
   */
  private matchingSideEffectDeclarations(actionName: string): unknown[] {
    const key = identifierKey(actionName);
    const matches: unknown[] = [];

    for (const sideEffect of this.fieldArray("side_effects")) {
      const match = this.sideEffectIdentifiers(sideEffect);
      if (match === undefined) continue;
      if (match.aliases.some((alias) => identifierKey(alias) === key)) {
        matches.push(sideEffect);
      }
    }
    return matches;
  }

  private isActionIrreversible(actionName: string): boolean {
    const matches = this.matchingSideEffectDeclarations(actionName);
    for (const declaration of matches) {
      if (
        isPlainObject(declaration) &&
        declaration["irreversible"] === true
      ) {
        return true;
      }
    }
    if (containsIrreversiblePhrase(actionName)) return true;

    for (const declaration of matches) {
      if (!isPlainObject(declaration)) continue;
      for (const field of ["type", "resource", "description"] as const) {
        const value = declaration[field];
        if (
          typeof value === "string" &&
          containsIrreversiblePhrase(value)
        ) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * Map one approval spelling to the canonical ids it applies to.
   *
   * An approval matches a declaration when its normalized identifier equals
   * any accepted alias of that declaration. This is what makes ``notify``,
   * ``mailbox:notify``, and ``mailbox.notify`` name the same approval
   * requirement without substring matching.
   */
  private approvalTargets(
    candidate: string,
    matched: readonly ActionMatch[],
  ): Set<string> {
    const key = identifierKey(candidate);
    const targets = new Set<string>();
    for (const { canonical, aliases } of matched) {
      if (aliases.some((alias) => identifierKey(alias) === key)) {
        targets.add(canonical);
      }
    }
    return targets;
  }

  /**
   * Return ``canonicalId -> approval config`` for an action.
   *
   * Every matched declaration is canonicalized before approval matching, so a
   * gate may use any accepted spelling while approvals and granted approvals
   * stay on one identifier per declaration.
   */
  private requiredApprovalIds(
    actionName: string,
    actionType: EffectiveActionType,
  ): Map<string, Record<string, unknown>> {
    const matched: ActionMatch[] = [];
    if (actionType === "side_effect") {
      matched.push(...this.sideEffectActions(actionName));
    } else {
      matched.push(...this.permissionActions(actionName));
    }

    const required = new Map<string, Record<string, unknown>>();
    const add = (candidate: string, config: Record<string, unknown>): void => {
      for (const canonical of this.approvalTargets(candidate, matched)) {
        if (!required.has(canonical)) {
          required.set(canonical, config);
        }
      }
    };

    for (const point of this.fieldArray("approval_points")) {
      if (typeof point === "string") {
        add(point, {
          channel: "manual",
          timeout: "unspecified",
          approver: "human",
        });
      }
    }

    for (const approval of this.fieldArray("approvals")) {
      if (typeof approval === "string") {
        add(approval, {
          action: approval,
          required: true,
          approver: "human",
        });
      } else if (isPlainObject(approval)) {
        const action = approval["action"];
        if (
          Boolean(approval["required"] ?? true) &&
          typeof action === "string"
        ) {
          add(action, { ...approval });
        }
      }
    }

    // RFC 0005 §4.2: in draft mode an irreversible action defaults to a human
    // approval gate even when the draft declares no approval points or
    // approvals at all. An explicit matching approval above wins.
    if (
      required.size === 0 &&
      this.mode === "draft" &&
      this.isActionIrreversible(actionName)
    ) {
      const ids = this.sideEffectActions(actionName).map(
        (match) => match.canonical,
      );
      if (ids.length === 0) {
        ids.push(identifierKey(actionName));
      }
      for (const canonical of ids) {
        required.set(canonical, {
          action: actionName,
          required: true,
          approver: "human",
          source: "implicit-irreversible",
        });
      }
    }

    return required;
  }

  private guardrailContractPath(): string {
    return basename(this.contractPath);
  }

  private auditGuardrailDenial(
    actionName: string,
    actionType: EffectiveActionType,
    timestamp: string,
    fieldReference: string,
    reason: string,
  ): void {
    this.appendAudit({
      timestamp,
      actionName,
      actionType,
      decision: "DENIED",
      reason,
      contractFieldReference: fieldReference,
      provisional: this.mode === "draft",
    });
  }

  private recordGuardrailAttempt(
    actionName: string,
    actionType: EffectiveActionType,
    auditTimestamp: string,
  ): Date | undefined {
    const guardrails = this.guardrails;
    if (guardrails === undefined) return undefined;

    try {
      const moment = this.clock();
      if (!(moment instanceof Date) || Number.isNaN(moment.getTime())) {
        throw new TypeError("guardrail clock must return a valid Date");
      }
      const cutoff =
        moment.getTime() - RATE_LIMIT_WINDOW_SECONDS * 1000;
      this.guardrailAttempts = this.guardrailAttempts.filter(
        (attempt) => attempt.getTime() >= cutoff,
      );
      this.guardrailAttempts.push(moment);
      return moment;
    } catch (error) {
      if (guardrails.failClosed) {
        const reason =
          `Guardrail evaluation failed for action '${actionName}' and ` +
          `fail_closed is true: ${errorText(error)}. Denying by policy.`;
        this.auditGuardrailDenial(
          actionName,
          actionType,
          auditTimestamp,
          FAIL_CLOSED_FIELD_REFERENCE,
          reason,
        );
        throw new GuardrailViolationError("fail_closed", actionName, {
          reason,
          contractPath: this.guardrailContractPath(),
        });
      }
      return undefined;
    }
  }

  private enforceGuardrails(
    actionName: string,
    actionType: EffectiveActionType,
    moment: Date,
    auditTimestamp: string,
  ): void {
    const guardrails = this.guardrails;
    if (guardrails === undefined) return;

    try {
      const rateLimit = guardrails.rateLimit;
      if (rateLimit !== undefined) {
        const cutoff =
          moment.getTime() - RATE_LIMIT_WINDOW_SECONDS * 1000;
        const recent = this.guardrailAttempts.filter(
          (attempt) => attempt.getTime() >= cutoff,
        );
        this.guardrailAttempts = recent;
        if (recent.length > rateLimit.maxCallsPerMinute) {
          const reason =
            `Guardrail 'rate_limit' denied action '${actionName}': ` +
            `max_calls_per_minute=${rateLimit.maxCallsPerMinute} exceeded ` +
            `(${recent.length} gated attempts in the trailing ` +
            `${RATE_LIMIT_WINDOW_SECONDS}s window).`;
          this.auditGuardrailDenial(
            actionName,
            actionType,
            auditTimestamp,
            RATE_LIMIT_FIELD_REFERENCE,
            reason,
          );
          throw new GuardrailViolationError("rate_limit", actionName, {
            reason,
            limit: rateLimit.maxCallsPerMinute,
            window: `${RATE_LIMIT_WINDOW_SECONDS}s`,
            contractPath: this.guardrailContractPath(),
          });
        }
      }

      const budgets = guardrails.budgets;
      if (budgets !== undefined && actionType === "side_effect") {
        const cutoff =
          moment.getTime() - budgets.windowSeconds * 1000;
        const admitted = this.guardrailAdmissions.filter(
          (admission) => admission.getTime() >= cutoff,
        );
        this.guardrailAdmissions = admitted;
        if (admitted.length >= budgets.sideEffectsPerWindow) {
          const reason =
            `Guardrail 'budgets' denied action '${actionName}': ` +
            `side_effects_per_window=${budgets.sideEffectsPerWindow} reached ` +
            `within window '${budgets.window}'.`;
          this.auditGuardrailDenial(
            actionName,
            actionType,
            auditTimestamp,
            BUDGETS_FIELD_REFERENCE,
            reason,
          );
          throw new GuardrailViolationError("budgets", actionName, {
            reason,
            limit: budgets.sideEffectsPerWindow,
            window: budgets.window,
            contractPath: this.guardrailContractPath(),
          });
        }
        this.guardrailAdmissions.push(moment);
      }
    } catch (error) {
      if (error instanceof GuardrailViolationError) throw error;
      if (guardrails.failClosed) {
        const reason =
          `Guardrail evaluation failed for action '${actionName}' and ` +
          `fail_closed is true: ${errorText(error)}. Denying by policy.`;
        this.auditGuardrailDenial(
          actionName,
          actionType,
          auditTimestamp,
          FAIL_CLOSED_FIELD_REFERENCE,
          reason,
        );
        throw new GuardrailViolationError("fail_closed", actionName, {
          reason,
          contractPath: this.guardrailContractPath(),
        });
      }
    }
  }
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
