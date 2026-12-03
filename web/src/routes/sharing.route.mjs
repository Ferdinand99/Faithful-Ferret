import { el } from "../dom.mjs";
import { sharingData } from "../views/sharedSource.mjs";
import { sharingView } from "../views/sharing.mjs";
import { enterVault } from "../views/shell.mjs";

/**
 * `#/sharing`: the own sharing code, the contacts, adding one after comparing codes, the shares that wait, the shares the
 * user makes, and replacing the sharing keys. @type {import("../app.mjs").Route}
 */
export default {
  path: "/sharing",
  title: "sharing.title",
  menu: "account",
  menuOrder: 25,
  load: async (ctx) => {
    const vault = await enterVault(ctx);
    if (vault.locked) return vault.locked;
    const t = ctx.i18n.t;
    const data = sharingData({ sync: vault.sync, engine: vault.engine, ...(vault.shared ? { source: vault.shared } : {}) });
    if (data === null) {
      return vault.page(el("section", { class: "card sharing-page", "data-role": "sharing-page" },
        el("h1", null, t("sharing.heading")),
        el("p", { role: "note", "data-role": "sharing-unavailable" }, t("sharing.unavailable"))));
    }
    return vault.page(sharingView({ t, data, go: ctx.go, touch: vault.touch, scope: vault.scope, locale: ctx.i18n.lang }));
  },
};
