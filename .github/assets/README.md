# README assets

| File | What | How to regenerate |
|---|---|---|
| `banner-dark.svg`, `banner-light.svg` | Animated README banner (CSS keyframes, honors `prefers-reduced-motion`) | Hand-written SVG; edit directly |
| `demo.webp` | README demo (animated WebP, under 1 MB) | See below |
| `demo.gif` | GIF fallback of the same recording | See below |
| `../social-preview.png` | 1280×640 link preview; upload under Settings → General → Social preview | Screenshot of `banner-dark.svg` on `#050806` |

## Demo recording

Start the app (`docker compose up -d`), then record and convert:

```bash
# Host networking reaches the loopback-only Compose port (Linux); the host UID keeps output files yours.
# Docker Desktop: use --add-host=host.docker.internal:host-gateway and BASE=http://host.docker.internal:14400.
docker run --rm --network host -u "$(id -u):$(id -g)" -e HOME=/tmp -e BASE=http://127.0.0.1:14400 \
  -v "$PWD/scripts:/rec" -w /rec mcr.microsoft.com/playwright:v1.66.0-noble \
  sh -c 'npm i -s --no-save playwright@1.66.0 && node record-demo.mjs'

cd scripts/video && mv *.webm demo.webm
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/w" -w /w --entrypoint sh linuxserver/ffmpeg -c '
  ffmpeg -y -i demo.webm -vf "fps=8,scale=1000:-1:flags=lanczos" -c:v libwebp_anim -q:v 55 -loop 0 demo.webp &&
  ffmpeg -y -i demo.webm -vf "fps=5,scale=800:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=48:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" demo.gif'
mv demo.webp demo.gif ../../.github/assets/ && cd .. && rm -rf video node_modules package*.json
```
