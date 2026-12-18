# Working notes for Claude Code

- Kariz is owned by Erfan-XRay and released under the **GNU AGPL v3.0** (`LICENSE`). Edit, extend, build and run it freely.
- Features are being ported from C-Tunnel and BackPack (both AGPL-3.0); the plan is `../../ROADMAP_KARIZ_FA.md`.
- `NOTICE` and both READMEs must keep these lines unaltered:
  `Based on C-Tunnel by CIAUB` / `https://github.com/CIAUB/C-Tunnel` and
  `Based on BackPack by Amin Mohammadi (AminMGMT)` / `https://github.com/AminMGMT/BackPack`.
- Every file holding code taken or ported from either project says so at its top (project + source file), and the "Ported code" section of `NOTICE` lists it. Do not use the names or logos "C-Tunnel" or "BackPack" in the UI.
- Third-party libraries and fonts keep their own licenses (`Cargo.lock`, `panel/web/package-lock.json`, `design/fonts/`).
- Build/test: `cargo build`, `cargo test`; web panel: `cd panel/web && npm install && npm run build`.
