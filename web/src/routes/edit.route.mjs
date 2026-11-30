import { hex16 } from "../b64.mjs";
import { el } from "../dom.mjs";
import { editView } from "../views/edit.mjs";
import { enterVault, messageCard, trackerOf } from "../views/shell.mjs";

/**
 * Changing an item. An item another account shares with the user cannot be changed here: its address goes back to its
 * view. `?gen=1` starts the form with a new password from the generator in it ("Change password now" after a stop).
 * @type {import("../app.mjs").Route}
 */
export default {
  path: "/items/:id/edit",
  title: "vault.edit.title",
  load: async (ctx) => {
    const vault = await enterVault(ctx);
    if (vault.locked) return vault.locked;
    const { id } = ctx.params;
    if (!hex16.is(id)) return vault.page(messageCard(ctx.i18n.t, "vault.item.not_found"));
    const own = vault.engine.list().some((/** @type {any} */ item) => item.id === id);
    if (!own && (vault.shared?.list() ?? []).some((item) => item.id === id)) {
      ctx.replace(`/items/${id}`);
      return el("div", { "data-role": "redirect" });
    }
    const tracker = trackerOf(vault.sync);
    // The vault was moved to another tab while this form had edits that were not saved, and is taken back: the same form goes on.
    const kept = tracker?.takeFrozen(`edit:${id}`) ?? null;
    if (kept) {
      kept.thaw({ engine: vault.engine, touch: vault.touch, scope: vault.scope, go: ctx.go, tracker });
      return vault.page(kept.root);
    }
    return vault.page(await editView({
      engine: vault.engine, client: vault.session.client ?? ctx.client, id, t: ctx.i18n.t,
      go: ctx.go, touch: vault.touch, scope: vault.scope, tracker, locale: ctx.i18n.lang,
      generateNow: /(?:^|&)gen=1(?:&|$)/.test(String(ctx.query ?? "")),
    }));
  },
};
