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

## 3. Required Asset Pack (`assets/`)

| Asset | Dimensions / Format | Purpose |
|---|---|---|
| `assets/logo.png` | `1024x1280` PNG (transparent / white bg) | Primary monochrome black-ink portrait of Paranoid Pete (light-mode README) |
| `assets/logo-dark.png` | `1024x1280` PNG (transparent / dark bg) | Inverted high-contrast ink portrait for dark-mode README |
| `assets/logo-petra.png` | `1024x1280` PNG | Matching monochrome ink portrait of Paranoid Petra (alter-ego switcher) |
| `assets/hero.png` | `1600x840` PNG | Dark-terminal hero card: left side shows correlated SARIF + DAST verification snippet over ghosted cyan-tinted TinFoil portrait; right side shows `TinFoil` title + 3 Gates (`Scoped & Attested`, `Verified, Not Noisy`, `Auditable Artifacts`) + 9-harness strip |
| `assets/gates.png` | `1600x640` PNG | 3-pillar dark-terminal diagram of the 3 Gates + Remote DAST Attestation Lock |
| `assets/pipeline.png` | `1600x640` PNG | Visual diagram of `NeckBeard (.neckbeard.json)` ↔ `TinFoil (SAST/DAST/SARIF)` ↔ `/neckbeard-rerun` closed loop |
| `assets/badge.svg` & `assets/badge.png` | `456x28` SVG/PNG | README verification shield (`TinFoil Verified · Scoped & Attested · SARIF + DAST`) |
| `assets/seal.svg` & `assets/seal.png` | `256x256` SVG/PNG | Circular embossed security attestation seal stamped onto HTML/PDF reports |
| `assets/social-card.png` | `1280x640` PNG | GitHub OpenGraph social preview card |

---

## 4. Art Generation Prompt Template (For `logo.png` & `logo-petra.png`)

> Bold black-and-white hand-inked comic book illustration portrait on pure white background with dynamic black ink splatter accents, matching rugged editorial woodcut linework. Subject: a sharp-eyed, deeply skeptical security auditor ("Paranoid Pete" / "Paranoid Petra") wearing thick round dark-rimmed glasses with one eyebrow arched, a subtly stylized creased geometric metallic-foil watch cap, and a dark collared trench jacket; crisp crosshatching, dramatic shadows, zero color, zero text, centered head-and-shoulders composition.
