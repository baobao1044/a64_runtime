# Local Android browser acceptance probe

This directory is an **owned test page**, not a Chrome build or WebView provider. No external assets, accounts, API keys, dependencies, or network beyond IPv4 loopback. The server provides exactly three routes (HTML, JS, CSS); no directory serving. It binds a fresh port on `127.0.0.1`; only the literal loopback Host header and assigned port are accepted. Stop with Ctrl+C.

## Reproduce the Windows HTTP self-test

    python -B check_http.py
    python -B serve.py

The first command starts its own ephemeral listener, makes local requests, checks content and controls, then stops the server. `--record` rewrites `http-proof.json` in this directory. The second command instead prints the URL for a manual client and serves until stopped. The short request log deliberately records only recognized paths, never raw headers or query strings.

## Manual guest oracle (pending)

Use only a legitimate isolated Android test environment with normal browser security settings and an explicitly approved loopback bridge to the fixture. Guest 127.0.0.1 is **not automatically the Windows host**. Use the same port end-to-end in the bridge, or the Host guard will reject it. No bridge, port-forwarder or emulator is installed by this fixture. If no approved bridge is provisioned, record this gate as blocked; don't make the listener public.

1. On the guest, explicitly navigate to the printed URL (using the bridge described above). Keep the guest client version, build, runtime and URL/port with the evidence. Confirm the local server saw GETs for all three assets. HTTP success alone establishes transport, not rendering.
2. The page initially says “Waiting for guest JavaScript” and disables the button. After JavaScript paints, confirm the title, enabled button, status and painted canvas. Take a guest screenshot and compare the center of the displayed canvas and the upper-left marker using the oracle below. The backing canvas is exactly 64×64; the CSS size is 128×128 CSS pixels. Compare interior samples, not antialiased border pixels. The marker covers the 8×8 upper-left backing pixels and stays white for every state.
3. Click the button twice on the guest. At each step compare both the status (JS backing-store readback) and the actual displayed frame independently:

| Interaction | Exact DOM status | Expected center color | Marker |
|---|---|---|---|
| Initial navigation | `frame=0 center=22,51,77,255` | #16334d | white |
| First click | `frame=1 center=228,157,49,255` | #e49d31 | white |
| Second click | `frame=2 center=66,183,161,255` | #42b7a1 | white |
| Fresh reload | `frame=0 center=22,51,77,255` | #16334d | white |

4. Scroll until `END OF LOCAL PROBE` is visible. Record the client-visible result and check a refresh resets the counter. Optional: keep the first tab open and open the same URL in a new tab; the new document starts at zero. The state is document-local; this does not establish profile/storage isolation. Keep content-shell, WebView and Chrome results separate.

The proof JSON generated here **does not show JS execution, pixels, sandboxing, Android startup or Chrome compatibility**. No Android or desktop browser was run by the HTTP self-test. Compare the same page on a supported unmodified Android reference when available, before attributing guest discrepancies to this runtime.