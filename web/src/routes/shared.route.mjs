import { el } from "../dom.mjs";

/**
 * "Shared with me" is a filter of the item list, as the favourites are: the side menu entry opens the list with that
 * filter on. The redirect replaces this address in the history, so Back does not come here again.
 * @type {import("../app.mjs").Route}
 */
export default {
  path: "/shared",
  title: "sharing.nav.shared",
  sidebar: { section: "main", order: 25, icon: "shared", role: "nav-shared", count: "shared" },
  load: (ctx) => {
    ctx.replace("/items?sh=1");
    return el("div", { "data-role": "redirect" });
  },
};
