# SYRUS-NET Desktop

Native Electron desktop shell for the SYRUS-NET Network Command HUD.

Features:
- Automatically initializes (`syrus init`) and starts `syrus serve` in the background if not already running.
- System tray icon + global shortcut (`Ctrl+Shift+S`) to summon or hide SYRUS-NET anytime.
- Trusts only `https://127.0.0.1:*` / `https://localhost:*` for the local private CA.

## Run

```powershell
cd desktop
npm install
npm start
```

Or from the repo root (after `npm install` in `desktop/`):

```powershell
syrus desktop
```

## Package Windows installer (`.exe`)

```powershell
cd desktop
npm install --save-dev electron-builder
npm run build
```

