# THESEUS Design Lab

Run these commands from the repository root. The browser opens at `http://127.0.0.1:5174/design.html`.

```powershell
cd web
npm ci
npm run design
```

The lab uses the app’s stylesheet and a standalone sample preview. Open **Thread**, **Knowledge**, or **Components** to compare local theme changes. For the actual ECDV data and pack-driven labels in THESEUS, use the running app and the [frontend guide](frontend.md).

- Toggle **Draft** and **Current UI** to compare your draft against the lab’s built-in theme defaults. Both modes use the same sample preview.
- Light and dark palettes are edited independently. Font, spacing, radius, button, and card choices apply in both modes.
- The draft saves in local storage for the current browser and Vite address. Use **Reset draft** to restore the starting values.
- **Download CSS** exports the active mode and component choices as an override stylesheet. Load it after the app stylesheet to apply that fixed theme.

The lab runs in Vite without the Go server. The production build embeds the app entry point only.

Open **Investigation prototype** in the lab header, or go to `http://127.0.0.1:5174/design.html?prototype=investigation`. Try the matched and unverified claims, the failed request, and the composer in the sample thread. On desktop, drag the inspector divider or focus it and use the arrow keys. Double-click the divider to reset its width. On narrow screens, close the inspector to return to the same transcript position.

Production styles and interaction guidance are in [DESIGN.md](../DESIGN.md).
