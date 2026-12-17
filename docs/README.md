# SignalMoat GitHub Pages site

Served at <https://xsiddhsaraf.github.io/signalmoat/> from this `docs/` folder
(Settings → Pages → Deploy from a branch → `main`, `/docs`).

| Path | What it is |
|---|---|
| `architecture/index.html` | Interactive architecture tour: a hand-drawn diagram (rough.js, Excalidraw's Virgil font) with GSAP-animated requests for nine scenarios, front-door and monitor/enforce switches |
| `architecture/signalmoat-architecture.excalidraw` | The same diagram as an editable Excalidraw scene (open it at excalidraw.com) |
| `whitepaper/index.html` | Whitepaper landing page: abstract, PDF download, links to the full text and the test logs |
| `whitepaper/README.md`, `whitepaper/*.png`, `whitepaper/signalmoat-whitepaper.pdf` | The whitepaper as Markdown (read on GitHub; `.nojekyll` means Pages serves it as a plain file), its two figures and the PDF |
| `index.html` | Redirects to the tour |

The page is self-contained apart from three pinned libraries it loads from
jsDelivr (rough.js 4.6.6, GSAP 3.12.5, the Virgil font from
@excalidraw/excalidraw 0.17.6). When the engine pipeline in
`src/signalmoat/engine.py` changes, update the `STAGES`, `EDGES` and `SCEN`
arrays at the top of the page's script so the tour stays accurate.
