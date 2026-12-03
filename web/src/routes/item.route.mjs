import { hex16 } from "../b64.mjs";
import { el } from "../dom.mjs";
import { moveHook } from "../views/folderActions.mjs";
import { folderHref } from "../views/folderLinks.mjs";
import { itemView } from "../views/item.mjs";
import { itemSharing } from "../views/sharedSource.mjs";
import { enterVault, messageCard } from "../views/shell.mjs";

/** One item: one of the user's own, or one another account shares with the user (`id` is then the share id). @type {import("../app.mjs").Route} */
export default {
  path: "/items/:id",
  title: "vault.item.title",
  load: async (ctx) => {
    const vault = await enterVault(ctx);
    if (vault.locked) return vault.locked;
    const { id } = ctx.params;
    if (!hex16.is(id)) return vault.page(messageCard(ctx.i18n.t, "vault.item.not_found"));
    const move = moveHook({ t: ctx.i18n.t, engine: vault.engine, locale: ctx.i18n.lang, touch: vault.touch, scope: vault.scope });
    // The page reads the own items and the shared ones together; a write goes to the engine, which only has the own ones.
    const reader = vault.reader ?? vault.engine;
    const sharing = vault.shared ? itemSharing({ sync: vault.sync, engine: vault.engine, source: vault.shared }) : null;
    return vault.page(await itemView({
      engine: reader, sync: vault.sync, sharing, client: vault.session.client ?? ctx.client, id, t: ctx.i18n.t,
      go: ctx.go, touch: vault.touch, scope: vault.scope, locale: ctx.i18n.lang,
      moveToFolder: (itemId, where) => move([itemId], where),
      // A folder chip leads to the folder's page (its address holds a token, never the name).
      folderChip: (label) => el("a", { href: folderHref(label), class: "folder-chip-link", "data-role": "folder-chip-link" }, label),
    }));
  },
};
