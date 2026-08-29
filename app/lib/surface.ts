/** The visual identity of the party that runs a page. A route picks one via
 * `export const handle = { surface: "official" } satisfies RouteHandle`;
 * `app/root.tsx` puts it on the app wrapper as `data-surface`, which re-skins
 * the shell and shadcn components via `[data-surface]` blocks in `app/app.css`.
 * Non-`neutral` surfaces also get a scaffold in `app/components/surfaces/`. */
export type Surface = "neutral" | "official" | "verifier" | "buyer";

export const DEFAULT_SURFACE: Surface = "neutral";

export type RouteHandle = { surface: Surface };
