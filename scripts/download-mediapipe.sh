#!/usr/bin/env bash
set -euo pipefail

DEST="$(dirname "$0")/../public/mediapipe/hands"
mkdir -p "$DEST"

BASE="https://cdn.jsdelivr.net/npm/@mediapipe/hands"
FILES=(
  "hands.js"
  "hands_solution_packed_assets_loader.js"
  "hands_solution_packed_assets.data"
  "hands_solution_simd_wasm_bin.js"
  "hands_solution_simd_wasm_bin.wasm"
  "hands_solution_wasm_bin.js"
  "hands_solution_wasm_bin.wasm"
  "hand_landmark_lite.tflite"
  "hands.binarypb"
)

echo "Downloading MediaPipe Hands assets to $DEST ..."
for f in "${FILES[@]}"; do
  echo "  -> $f"
  curl -fsSL "$BASE/$f" -o "$DEST/$f"
done
echo "Done! Self-hosted MediaPipe Hands is now active at /mediapipe/hands/"
