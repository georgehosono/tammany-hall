/** The visual identity of the party that runs a page. Each value has a
 * `[data-surface="..."]` block in `app/app.css` and (except `neutral`) a
 * scaffold component in `app/components/surfaces/`.
 *
 * A route selects one by exporting a `handle`:
 *
 *     export const handle = { surface: "official" } satisfies RouteHandle;
 *
 * `app/root.tsx` reads the deepest matched `handle.surface` and puts it on
 * the app wrapper as `data-surface`, which re-skins the shell and every
 * shadcn component beneath it. To add an identity, add a `[data-surface]`
 * block in `app.css`, extend this union, and (optionally) add a scaffold. */
export type Surface = "neutral" | "official" | "verifier" | "buyer";

export const DEFAULT_SURFACE: Surface = "neutral";

export type RouteHandle = { surface: Surface };
