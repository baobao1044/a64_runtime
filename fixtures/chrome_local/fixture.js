"use strict";

const probeColors = ["#16334d", "#e49d31", "#42b7a1"];

function paintProbe(doc) {
  const canvas = doc.getElementById("frame");
  const button = doc.getElementById("advance");
  const status = doc.getElementById("status");
  const ctx = canvas.getContext("2d", { alpha: false });
  if (!ctx) {
    status.textContent = "FAIL: no 2D context";
    return;
  }
  let count = 0;
  function render() {
    const color = probeColors[count % probeColors.length];
    ctx.fillStyle = color;
    ctx.fillRect(0, 0, 64, 64);
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, 8, 8);
    // This samples the backing store, not a screenshot of a displayed guest frame.
    const rgba = Array.from(ctx.getImageData(32, 32, 1, 1).data).join(",");
    status.textContent = "frame=" + count + " center=" + rgba;
  }
  render();
  button.addEventListener("click", () => { count += 1; render(); });
  button.disabled = false;
}

paintProbe(document);