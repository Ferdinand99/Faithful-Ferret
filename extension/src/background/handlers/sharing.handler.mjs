// The Sharing page of the settings (over the UI port), read only: the own sharing code and the contacts' codes, as the
// core of this extension computes them from the user keys and the contact book (spec Fase 1 § 2.4, § 4.5). The answer
// holds codes, e-mails and states, never a key. It needs the open vault: a locked one is refused (`vault_locked`) before
// this handler runs, and the page says to unlock.

/** @param {unknown} _body @param {import("../router.mjs").HandlerContext} ctx */
async function handle(_body, ctx) {
  const call = /** @type {NonNullable<typeof ctx.call>} */ (ctx.call);
  try {
    return await call("sharing_codes", {});
  } catch (error) {
    const code = /** @type {any} */ (error)?.code;
    // The sync has not started yet (the vault was just opened): the page tries again in a moment.
    if (code === "sync_not_running") return { ok: false, reason: "sync_not_running" };
    throw error;
  }
}

export default {
  types: ["sharing_codes"],
  channel: /** @type {"ui"} */ ("ui"),
  handle,
};
