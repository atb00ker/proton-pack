# Proton Pack Brand Kit

The brand for **Proton Pack**, which brings a Proton VPN connection to places the official client cannot go: a Linux Docker container and a small OpenWrt router. Proton Pack is an independent project and is not made by Proton.

The logo is **Aurora**: a shield that runs from violet to mint, with a small router on its corner. It stands on its own, with no tile behind it. The colours signal that it works with Proton VPN; the mark is our own and is not Proton's logo.

## What's Inside

- `logo/svg` and `logo/png`: every form of the logo.
  - `proton-pack-icon`: the mark for light backgrounds, the default. The router is deep violet.
  - `proton-pack-icon-on-dark`: the mark for dark backgrounds. The router is white.
  - `proton-pack-lockup`: icon plus wordmark. Use this wherever there is room. `-white` is for dark backgrounds.
  - `proton-pack-wordmark`: "Proton Pack" alone, in Inter Display Bold converted to outlines (no font needed). `-white` is for dark backgrounds.
  - `proton-pack-monochrome`: one colour on transparent, for themed icons, pinned tabs and print. `-white` is for dark backgrounds.
- `icons`: PNGs from 16 to 1024 px (`icon-*` for light backgrounds, `icon-on-dark-*` for dark), `favicon.ico` (16, 32, 48), `favicon.svg` (follows the browser theme) and `favicon-dark.svg`, `apple-touch-icon-180.png`, `android-chrome-192.png` and `-512.png`, `maskable-192.png` and `-512.png`, `monochrome-432.png`, and a `site.webmanifest`. Apple touch, maskable and the GitHub avatar sit on plain white because those platforms need a background.
- `social`: `github-avatar-500` and `banner-1280x640` (repo social preview, README header), plus a dark banner.
- `colors`: `palette.css` (CSS variables as light-dark() pairs), `tokens.json`, `palette.svg` and `palette.png`.

## Quick Use

Repo social preview: Settings, General, Social preview, upload `social/banner-1280x640.png`.

Website `<head>`:

```html
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon-180.png">
<link rel="manifest" href="/site.webmanifest">
```

## Colours

Contrast is WCAG 2.x, against the canvas for text tokens and against accent-strong for on-accent. The logo itself uses violet #6D4AFF and mint #4FF0C8.

| Token | Light | Dark | Use | Contrast |
| --- | --- | --- | --- | --- |
| canvas | #F6F4FB | #100D1C | Page background | |
| surface | #FFFFFF | #1A1530 | Cards, panels | |
| line | #E0DBEF | #2F2850 | Dividers | |
| fg | #1E1640 | #F1EEFA | Body text, titles | 15.5 / 16.7 |
| muted | #5A5378 | #AFA8CA | Secondary text | 6.5 / 8.5 |
| accent | #8060FF | #9B7BFF | Shield, connected state (shapes only) | |
| accent-strong | #5B38E0 | #A992FF | Primary button fill | |
| on-accent | #FFFFFF | #100D1C | Text on accent-strong | 6.8 / 7.5 |
| accent-text | #5B38E0 | #C2B2FF | Links, active tab | 6.2 / 10.1 |
| ok | #3F7350 | #8CC0A3 | Tunnel up | 5.1 / 9.3 |
| danger | #A8322A | #F0918A | Tunnel down, errors | 6.1 / 8.3 |

## Fonts

Space Grotesk for headings and Inter for body text. The wordmark is Inter Display Bold, already outlined. All are under the SIL Open Font License; ship them as local `woff2` files in the app rather than loading them from a font service.

## Rules

- Clear space around the icon is at least a quarter of its width.
- Smallest sizes: icon 16 px (use the favicon files at 32 px and below), lockup 120 px wide.
- Don't place the mark next to Proton's own logo as if it were one product, and don't reshape the shield to look like Proton's. Say "works with Proton VPN" in words where the link matters.
- The shield runs violet to mint and the router is pale. Keep the router on the shield's lower right corner.
- In text, write "Proton Pack" with both words capitalised.
- Use the files as they are: no stretching, rotating, outlines, shadows or extra gradients. The gradient in the shield is part of the mark.
- Don't put the mark back on a tile. On dark backgrounds use the on-dark icon and the `-white` lockup and wordmark.

## Branding Permissions

See [BRANDING.md](../../BRANDING.md) for logo and icon reuse, including in forks.
