# TinFoil Brand Identity & Visual Asset Pack Brief

## 1. Character Identity

- **Handle:** `TinFoil` (`id: "tinfoil"`)
- **Alter-Egos:**
  - **`Paranoid Pete`** (`Peter`)
  - **`Paranoid Petra`**
- **Tagline:** *"Trust nothing. Scope everything. Ship the SARIF."*
- **Tone:** Clinical, methodical, deadpan-paranoid with receipts. Unlike `NeckBeard` (grumpy systems minimalist deleting bloat) or `EdgeLord` (chaotic red-team breaker), `TinFoil` is the obsessive AppSec investigator who refuses to send a single remote packet without a signed attestation and refuses to call a finding "critical" until a scanner rule or live DAST trace proves it.

---

## 2. Visual Language (Paired with Crew Universe & NeckBeard)

TinFoil's art direction mirrors NeckBeard's high-contrast **monochrome hand-inked comic / woodcut illustration style** with ink splatters and dark-terminal editorial cards:

- **Portrait Style:** Bold black ink linework, stippled/crosshatched shading, expressive skeptical gaze, ink-splatter accents on pure white (`logo.png`) and inverted crisp white/cyan ink on deep obsidian `#0b0e0c` (`logo-dark.png`).
- **Signature Visual Motifs:**
  - A stylized, angular, creased **metallic foil-lined cap / watch cap** (sharp comic-book silhouette—clever and iconic, never goofy clip-art)
  - Heavy round or hexagonal **forensic / tactical glasses** reflecting a tiny HTTP status/hex glint, one eyebrow sharply arched
  - Subtle **jeweler's loupe / magnifying inspection ring** or embossed **Attestation Seal** motif for badges/seals
- **Color Palette (Dark-Only UI & Terminal Cards):**
  - Background: `#0b0e0c` / `#111714` (matches NeckBeard & Crew dark-only posture)
  - Primary Accent: **Electric Cyan (`#06b6d4` / `#22d3ee`)** — verified telemetry & SARIF signal
  - Alert Accent: **Verified Crimson (`#ef4444`)** — DAST-confirmed critical findings
  - Attestation Accent: **Emerald (`#22c55e`)** — attested scope & verified-fixed closure
  - Warning Accent: **Amber (`#f59e0b`)** — unverified static-only / expiring attestation

---

## 3. On-Disk Asset Pack (`assets/`)

TinFoil ships **37 on-disk visual assets** (**13 SVGs** and **24 PNGs**), including the unified Crew Universe **512×512 Serrated Tax-Stamp Verification Seals** (dark-identity default polarity + explicit light/dark twins for both Paranoid Pete and Paranoid Petra), rebuilt deterministically via `scripts/build-assets.py`:

| Asset | Format & Measured Dimensions | Purpose |
|---|---|---|
| `assets/badge.svg` | SVG `456×28` (`viewBox="0 0 456 28"`) | README verification shield (visible text: `TinFoil Verified \| Scoped & Attested \| SARIF 2.1.0 + DAST`) |
| `assets/logo.svg` | SVG `256×256` (`viewBox="0 0 256 256"`) | Scalable vector emblem for UI & package distribution |
| `assets/seal.{png,svg}` · `assets/seal-dark.{png,svg}` · `assets/seal-pete.{png,svg}` · `assets/seal-pete-dark.{png,svg}` | PNG & SVG `512×512` (`viewBox="0 0 512 512"`, transparent outer canvas, exact PNG/SVG parity) | Canonical **Dark-default** 36-tooth serrated tax-stamp verification seal for Paranoid Pete (`TINFOIL · PARANOID PETE` / `✓ 3-GATE VERIFIED ✦`, embedded inline in `security-report.html` for `--persona pete`) |
| `assets/seal-light.{png,svg}` · `assets/seal-pete-light.{png,svg}` | PNG & SVG `512×512` (`viewBox="0 0 512 512"`, exact PNG/SVG parity) | Matching Forensic Lab Daylight serrated verification seal for Paranoid Pete (adaptive light README/UI) |
| `assets/seal-petra.{png,svg}` · `assets/seal-petra-dark.{png,svg}` | PNG & SVG `512×512` (`viewBox="0 0 512 512"`, exact PNG/SVG parity) | Canonical **Dark-default** 36-tooth serrated tax-stamp verification seal for Paranoid Petra (`TINFOIL · PARANOID PETRA` / `✓ 3-GATE VERIFIED ✦`, embedded inline in `security-report.html` for `--persona petra`) |
| `assets/seal-petra-light.{png,svg}` | PNG & SVG `512×512` (`viewBox="0 0 512 512"`, exact PNG/SVG parity) | Matching Forensic Lab Daylight serrated verification seal for Paranoid Petra (adaptive light README/UI) |
| `assets/pete-sticker.png` · `assets/petra-sticker.png` | PNG `1024×1024` (transparent RGBA) | Monochrome comic-ink die-cut vinyl sticker portraits composited inside the `r=150` centerpiece medallions |
| `assets/icons/pete.svg` | SVG `128×128` (`viewBox="0 0 128 128"`) | Vector icon for Paranoid Pete |
| `assets/icons/petra.svg` | SVG `128×128` (`viewBox="0 0 128 128"`) | Vector icon for Paranoid Petra |
| `assets/logo.png` | PNG `1024×1024` (RGBA) | Primary monochrome black-ink portrait of Paranoid Pete (light-mode README) |
| `assets/logo-dark.png` | PNG `1024×1024` (RGBA) | Inverted high-contrast ink portrait for dark-mode README |
| `assets/logo-petra.png` | PNG `1024×1024` (RGBA) | Matching monochrome ink portrait of Paranoid Petra (alter-ego switcher) |
| `assets/pete.png` | PNG `1024×1024` (RGBA) | High-resolution Paranoid Pete character portrait (light theme) |
| `assets/pete-dark.png` | PNG `1024×1024` (RGBA) | High-resolution Paranoid Pete character portrait (dark theme) |
| `assets/petra.png` | PNG `1024×1024` (RGBA) | High-resolution Paranoid Petra character portrait (light theme) |
| `assets/petra-dark.png` | PNG `1024×1024` (RGBA) | High-resolution Paranoid Petra character portrait (dark theme) |
| `assets/hero-dual.png` | PNG `1600×760` (RGBA) | Dual-persona hero illustration (Paranoid Pete & Paranoid Petra, light theme) |
| `assets/hero-dual-dark.png` | PNG `1600×760` (RGBA) | Dual-persona hero illustration (Paranoid Pete & Paranoid Petra, dark theme) |
| `assets/hero.png` | PNG `1376×768` (RGBA) | Dark-terminal hero card showcasing TinFoil, the 3 Gates, and harness posture |
| `assets/gates.png` | PNG `1376×768` (RGB) | 3-pillar dark-terminal diagram of the 3 Gates + Remote DAST Attestation Lock |
| `assets/pipeline.png` | PNG `1376×768` (RGB) | Visual diagram of `NeckBeard (.neckbeard.json)` ↔ `TinFoil (SAST/DAST/SARIF)` ↔ `/neckbeard-rerun` closed loop |
| `assets/social-card.png` | PNG `1376×768` (RGBA) | GitHub OpenGraph social preview card |

### Packaging & Sync Distribution

- `package.json` (`"files"`) ships only `assets/*.svg` and `assets/icons/*.svg`.
- The PNG assets stay in the repository for README and GitHub presentation and are intentionally excluded by `scripts/install-all.js` when syncing plugin files into local AI coding harnesses.
- Rebuild all verification seals and die-cut stickers deterministically via `npm run build:assets` (`uv run --with pillow python3 scripts/build-assets.py`).

---

## 4. Art Generation Prompt Template (For `logo.png` & `logo-petra.png`)

> Bold black-and-white hand-inked comic book illustration portrait on pure white background with dynamic black ink splatter accents, matching rugged editorial woodcut linework. Subject: a sharp-eyed, deeply skeptical security auditor ("Paranoid Pete" / "Paranoid Petra") wearing thick round dark-rimmed glasses with one eyebrow arched, a subtly stylized creased geometric metallic-foil watch cap, and a dark collared trench jacket; crisp crosshatching, dramatic shadows, zero color, zero text, centered head-and-shoulders composition.
