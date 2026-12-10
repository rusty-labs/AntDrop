# AntDrop - P2P Encrypted File Transfer

Lightweight native C++20 Windows application for maximum-speed **direct peer-to-peer** large file transfers and encrypted chat between two clients behind home NATs — **with zero relay servers**.

## Features
- **Direct P2P Only (No Relays):** Uses RFC 5389 STUN endpoint discovery, optional UPnP IGD port mapping, LAN candidate discovery, and simultaneous UDP hole punching.
- **End-to-End Encrypted:** Ephemeral **ECDH P-256** key exchange + **HKDF-SHA256** key derivation + hardware-accelerated **AES-256-GCM** packet encryption with anti-replay protection and a 6-digit **Safety Verification Code**.
- **Maximum-Speed Reliable UDP:** Custom pipelined sliding-window protocol with Selective Acknowledgments (SACK), RTT estimation, pacing, and asynchronous disk read/write threads for multi-GB streaming.
- **Transfer Queue & Table:** Columns for **File**, **Size**, **Progress** (with live progress bar), **Speed**, **ETA**, and **Status**, plus **Pause**, **Resume**, **Cancel**, **Move Up/Down**, and Drag & Drop file queuing.
- **SHA-256 Verification & Resume:** Verifies file integrity automatically upon completion and supports pausing/resuming in-session or across reconnects via `.dftpart` prefix verification.
- **Encrypted Chat & Live Logging:** Built-in P2P chat and timestamped NAT/crypto/transfer logs (`AntDrop.log`).

## How to Connect Two Clients
Each window has just **two code fields**: **Your Code** and **Remote Code**.
1. When each client opens, it automatically generates a `DFT1-...` code. Use **Copy** to share it; **Generate Code** creates a replacement.
2. Paste the other person's code into **Remote Code** and click **Connect**.
   - Both sides simultaneously UDP hole-punch directly peer-to-peer through home NATs (or in 1 step on LAN / UPnP / Full-Cone NAT when one side pastes the host's code and clicks **Connect**).
   - Codes retain local, virtual-network, loopback, and discovered public candidates because any of them may be needed. STUN mapping results do not determine whether inbound packets are allowed; direct connections are not guaranteed on every network.

On disconnect the transfer list remains until the app closes, and received `.dftpart` files remain on disk. After reconnecting, send the file again: the receiver checks for a partial file with the same name, and the sender compares its SHA-256 prefix before resuming. A mismatched prefix restarts the download.

## Build (Windows / CMake + Visual Studio 2022)
```powershell
cmake -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```
Run `.\build\Release\AntDrop.exe`.
