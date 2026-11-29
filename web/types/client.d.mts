// The part of the worker client (bindings/wasm/js/client.mjs of the published
// WASM package) that the web vault's sources use. The build copies this file
// next to the unpacked client as js/client.d.mts, so the type check reads these
// declarations instead of checking the published file.
export type Method = (...args: any[]) => Promise<any>;

export interface WorkerLike {
  postMessage(message: unknown, transfer?: Transferable[]): void;
  terminate(): void;
  onmessage: ((event: MessageEvent) => void) | null;
  onerror: ((event: ErrorEvent) => void) | null;
}

export interface Client {
  /** Every method of the vault worker. */
  vault: Record<string, Method>;
  /** One call per short-lived job worker. */
  job: Record<string, Method>;
  lock(): Promise<void>;
}

export function createClient(options?: {
  createVaultWorker?: () => WorkerLike;
  createJobWorker?: () => WorkerLike;
}): Client;

export class FerretError extends Error {
  code: string;
}

/** A wrap as the core gives it (bytes, not the wire's base64url). */
export interface CoreWrap {
  method_id: Uint8Array;
  kek_generation: number;
  method: { type: "password" | "recovery" | "prf"; [field: string]: unknown };
  wrap: Uint8Array;
}

/**
 * What `vault.renew_recovery` gives: the new recovery wrap, `pk_r` of the new key, the manifest row
 * with the new generation, and the pinned record to store once the server has accepted them. The new
 * key itself stays in the worker (`reveal_recovery_code`, `verify_recovery_setup`,
 * `clear_setup_secrets`).
 */
export interface RenewedRecovery {
  wrap: CoreWrap;
  pk_r: Uint8Array;
  manifest: { rev: number; envelope: Uint8Array; tag: Uint8Array };
  pinned: Record<string, any>;
}

// ------------------------------------------------------------- sharing
// What the sharing methods of `client.vault` resolve (bytes are Uint8Arrays,
// ids 16 bytes). Nothing in them is a key: public keys, signatures, sealed
// blobs and commitments only.

/** The public part of an account's user keys, as the server shows it. */
export interface SharingPublicKeys {
  account_id: Uint8Array;
  key_generation: number;
  sign_public: Uint8Array;
  seal_public: Uint8Array;
  self_sig: Uint8Array;
}

/**
 * The own keys as `GET /api/sharing/keys/self` gives them, and the upload that
 * `vault.user_keys_new(shown)` and `vault.user_keys_rotate()` resolve.
 */
export interface SharingOwnKeys {
  key_generation: number;
  sign_public: Uint8Array;
  seal_public: Uint8Array;
  self_sig: Uint8Array;
  keys_wrap: Uint8Array;
  vk_epoch: number;
}

/** `vault.sharing_record_open(stored | null, restoreEpoch)`. */
export interface SharingRecordInfo {
  items: { item_id: Uint8Array; rev: number }[];
}

/** `vault.user_keys_action(shown | null)`. */
export interface SharingKeysAction {
  action: "create" | "open" | "rotate_forward";
  key_generation: number | null;
}

/** `vault.user_keys_open(shown)` and `vault.user_keys_commit()`: the own 30-digit code. */
export interface SharingCode {
  code: string;
}

/** `vault.contacts_open(rev, blob | null)`. */
export interface SharingBookInfo {
  rev: number;
  count: number;
}

/**
 * The next revision of the contact book, kept aside in the worker until
 * `vault.contacts_commit(rev)` or `vault.contacts_rollback()`:
 * `contact_confirm`, `contact_remove`, `contacts_seal`, and `contacts_floor`
 * (or `null` when the book already holds the floor).
 */
export interface SharingBookUpload {
  rev: number;
  blob: Uint8Array;
}

/** One entry of `vault.contacts_list()`. */
export interface SharingContact {
  account_id: Uint8Array;
  email: string;
  key_generation: number;
  verified_at: number;
  code: string;
  /** Whether exactly these keys were confirmed on this device. */
  here: boolean;
  /**
   * Whether the device's pin for this contact refuses the book's keys (a lower generation, or other keys at the
   * pinned one): the contact is refused until a new comparison of all 30 digits. Warn.
   */
  refused: boolean;
}

/** `vault.contact_candidate(public, email)`. */
export interface SharingCandidate {
  code: string;
  state: "verified" | "changed" | "unknown";
  pending: number;
}

/** `vault.share_seal(handle, recipient, shareId)`: the body of `POST /api/sharing/shares`. */
export interface SharingShareBody {
  share_id: Uint8Array;
  item_id: Uint8Array;
  recipient_id: Uint8Array;
  key_generation: number;
  ik_seal: Uint8Array;
  grant_sig: Uint8Array;
  rev: number;
  ik_commit: Uint8Array;
  row_sig: Uint8Array;
}

/** `vault.row_sign(handle, ikCommit | null)`. */
export interface SharingRowSig {
  rev: number;
  ik_commit: Uint8Array;
  row_sig: Uint8Array;
}

/** A new grant of a re-key. */
export interface SharingGrant {
  share_id: Uint8Array;
  recipient_id: Uint8Array;
  key_generation: number;
  ik_seal: Uint8Array;
  grant_sig: Uint8Array;
}

/** `vault.rekey_item(handle, remaining, afterRestore)`. */
export interface SharingRekey {
  item: { rev: number; envelope: Uint8Array; tag: Uint8Array };
  ik_commit: Uint8Array;
  row_sig: Uint8Array;
  reseal: SharingGrant[];
  ended: Uint8Array[];
}

/** The grant `vault.share_open(grant, sharer)` takes, from the inbox. */
export interface SharingInboxGrant {
  share_id: Uint8Array;
  sharer_id: Uint8Array;
  sharer_vault_id: Uint8Array;
  item_id: Uint8Array;
  key_generation: number;
  ik_seal: Uint8Array;
  grant_sig: Uint8Array;
}

/** The row `vault.open_shared_item(share, row, deviceFloor | null)` takes. */
export interface SharingRow {
  rev: number;
  envelope: Uint8Array;
  tag: Uint8Array;
  ik_commit: Uint8Array;
  row_sig: Uint8Array | null;
}
