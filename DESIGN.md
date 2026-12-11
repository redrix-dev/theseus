# THESEUS

## Overview

THESEUS is the reverse-engineering proof of concept for ECDV. The working interface uses a dark project workspace with an inset sidebar, low-contrast panel boundaries, and restrained lavender accents. Use the [frontend guide](docs/frontend.md) for current labels and behavior.

## Colors

Production tokens live in [styles.css](web/src/styles.css). The canvas is `--bg` (#0c0c0d), panels are `--panel` (#181819), and quiet boundaries use `--border-soft` (#2b2d31). Use `--accent` (#b8a8fa) for interaction and selection. Pair status colors with text. Give quoted output a tinted highlight and keep long output readable in place.

### Brand palette

The [labyrinth banner](docs/assets/theseus-banner.jpg) is the color reference for THESEUS brand artwork, launch imagery, and the welcome labyrinth. Its sRGB colors:

| Role | Color |
|---|---|
| Field | `#07060B` |
| Stone | `#1B162E` |
| Lit stone | `#49346E` |
| Halo | `#3F248A` |
| Mark | `#AD93FA` |
| Trace | `#BF9EFB` |
| Wordmark | `#ECEDF4` |

| Role | sRGB | Use |
|---|---|---|
| Field | `#07060B` | Near-black ground and distant shadows |
| Stone | `#1B162E` | Violet-black labyrinth surfaces |
| Lit stone | `#49346E` | Stone and atmosphere catching the trace light |
| Halo | `#3F248A` | Deep violet in the light's falloff |
| Mark | `#AD93FA` | Brand mark and primary violet |
| Trace | `#BF9EFB` | Luminous thread and highlights |
| Wordmark | `#ECEDF4` | Type and near-white pulse cores |

Keep shadows near neutral violet and concentrate saturation around the active traces. The welcome loop uses softer glow to leave the foreground controls legible. The announcement reserves its brightest bloom for convergence. The workspace theme defines interaction and status colors. The swatches describe display colors, so convert them from sRGB to scene-linear values before using them in Blender.

## Typography

Use compact system sans-serif for navigation, headings, and records. Give the page one clear title. Use monospace for literal tool output and code so readers can distinguish a recorded quote from the agent’s interpretation.

## Layout

Keep project destinations in a persistent sidebar, grouped separately from configuration. Use the top bar to identify the project and current location. Let the central pane fit the task: roomy conversation text in Threads, aligned records in Requests, and an observation alongside its source in Knowledge. On narrow screens preserve access to navigation and the selected record as the panes stack.

## Components

The production interface uses the shadcn Base UI component registry, Tailwind 4, Geist, and Lucide. The semantic theme in [theme.css](web/src/theme.css) maps registry components to the workspace palette. Use lavender for interaction, amber for claims or proofs that warrant attention, and neutral text for routine metadata. The Overview uses rows and dividers for review work and an inset surface for quoted evidence.

The defining interaction is following a claim to its source. In Overview and Knowledge, **Inspect source** highlights the matching passage in recorded tool output. When a tool-call ID confirms the link, open the recorded model request in place. Keep the claim and its provenance visible and distinguish quote matching from proof, assessment, and submission status.

The Overview shows threads, Questions, Claims, coverage, recent model usage, and the latest evidence. For Settings, show whether changes affect the active project or shared provider connections and model profiles. Use the pack payload for domain labels wherever the UI consumes pack vocabulary.

## Do's and Don'ts

- Center the THESEUS lockup in desktop sidebars. The open hexagon with a route dot is a candidate shown in onboarding and the investigation prototype. Review it at both sizes before adopting it across the product.
- Reserve luminous labyrinths, glass layers, and wireframe terrain for covers, diagrams, or promotional artwork. Working views use steady contrast, solid surfaces, and tabular data.
- Illustrate the path from claim to supporting output, review, and potential disclosure with real state labels. Glossy mockups, badges, and generated headlines carry no product claims on their own.

## Onboarding

The entrance uses the supplied [THESEUS – Idle B loop](web/src/assets/idle-b.mp4) at 2560 × 1440, bundled with the app. A frame from the clip serves as the poster when playback is unavailable or reduced motion is enabled. Pause motion holds the current frame. Each app load opens the entrance. Click the background, use the primary button, or press Space. Begin setup opens the initial setup form. Resume opens the workspace. Focus moves to the destination heading.

For each subsequent redesign, review the page, its sidebar or secondary panes, and its active inspector together. Validate keyboard focus and scrolling at desktop and narrow widths with realistic data and empty, loading, and error states.
