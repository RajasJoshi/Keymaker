# Brand assets

| File | Size | Use |
|---|---|---|
| `keymaker-header-light.svg` | 1200 × 300 | README header on light backgrounds |
| `keymaker-header-dark.svg` | 1200 × 300 | README header on dark backgrounds (transparent; the README switches with `prefers-color-scheme`) |
| `keymaker-mark-on-light.svg` | 240 × 240 | the mark alone, on light backgrounds |
| `keymaker-mark-on-dark.svg` | 240 × 240 | the mark alone, on dark backgrounds |
| `keymaker-icon.svg` | 512 × 512 | app icon / avatar (rounded square, dark) |
| `keymaker-social-preview.svg` | 1280 × 640 | source of the repository's social preview |
| `keymaker-social-preview.png` | 1280 × 640 | the same, rendered: GitHub accepts only PNG, JPG or GIF here |

**Social preview:** GitHub → the repository → Settings → General → Social
preview → Edit → Upload an image → `keymaker-social-preview.png`. It is set in
the repository settings, not read from a file in the repository.

Text in the SVGs is outlined to paths, so they render the same everywhere
without fonts. After changing `keymaker-social-preview.svg`, regenerate the PNG:

```bash
rsvg-convert docs/assets/keymaker-social-preview.svg -o docs/assets/keymaker-social-preview.png
```
