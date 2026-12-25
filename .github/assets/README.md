# README assets

| File | What | How to regenerate |
|---|---|---|
| `banner-dark.svg`, `banner-light.svg` | Animated README banner (CSS keyframes, honors `prefers-reduced-motion`) | Hand-written SVG; edit directly |
| `features-dark.svg`, `features-light.svg` | Animated feature cards | Hand-written SVG; edit directly |
| `how-it-works-dark.svg`, `how-it-works-light.svg` | Animated request flow | Hand-written SVG; edit directly |
| `demo.webp` | README demo, animated WebP, 1280 wide | See below |
| `demo.gif` | Fallback for viewers without animated WebP, 960 wide at 1 fps | See below |
| `../social-preview.png` | 1280×640 link preview; upload under Settings → General → Social preview | Screenshot of `banner-dark.svg` on `#050806` |

Keep every file under 1 MB, animate only `opacity`, `transform` and `stroke-dashoffset`, and keep the `prefers-reduced-motion` rule.

## Demo recording

Start the app (`docker compose up -d`), then record (1920×1080 by default; set `WIDTH`/`HEIGHT` to change) and convert:

```bash
# Host networking reaches the loopback-only Compose port (Linux); the host UID keeps output files yours.
# Docker Desktop: use --add-host=host.docker.internal:host-gateway and BASE=http://host.docker.internal:14400.
docker run --rm --network host -u "$(id -u):$(id -g)" -e HOME=/tmp -e BASE=http://127.0.0.1:14400 -e WIDTH -e HEIGHT \
  -v "$PWD/scripts:/rec" -w /rec mcr.microsoft.com/playwright:v1.66.0-noble \
  sh -c 'npm i -s --no-save playwright@1.66.0 && node record-demo.mjs'

cd scripts/video && mv *.webm demo.webm
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/w" -w /w --entrypoint sh linuxserver/ffmpeg -c '
  ffmpeg -y -i demo.webm -vf "fps=8,scale=1280:-1:flags=lanczos" -c:v libwebp_anim -q:v 55 -loop 0 demo.webp &&
  ffmpeg -y -i demo.webm -vf "fps=1,scale=960:-1:flags=lanczos,mpdecimate,split[a][b];[a]palettegen=max_colors=16:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" -fps_mode vfr demo.gif'
mv demo.webp demo.gif ../../.github/assets/ && cd .. && rm -rf video node_modules package*.json
```
