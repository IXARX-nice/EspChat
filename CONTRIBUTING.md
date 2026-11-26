# Contributing to EspChat

Thanks for your interest! EspChat is an open-source **base**: the goal is for anyone to
fork it, modify it and run their own server. Contributions, bug reports and forks are welcome.

## Ways to contribute

- **Make your own server** — click *Use this template* / fork, then customize. No permission needed.
- **Report a bug** — open an issue with: ESP32 board, Arduino core version, what you did, what happened, and the serial log.
- **Suggest a feature** — open an issue describing the use case.
- **Send code** — fork, work on a branch, open a Pull Request.

## Pull request workflow

1. Fork the repo (or create a branch if you are a collaborator).
2. Create a descriptive branch:
   ```bash
   git checkout -b feature/my-feature
   ```
3. Keep changes focused; one feature/fix per PR.
4. Update `README.md` if you change behavior, pins, commands or the project structure.
5. Test on real hardware before opening the PR — mention the board and the result.
6. Open the PR against `main` with a clear description (what, why, how tested).

Never commit:

- WiFi credentials, DuckDNS/SuperDMZ tokens, `data/config.json`;
- personal data (`data/comptes/users.json`, `data/data/history.json` should stay empty);
- large build images (`firmware/*.merged.bin`, `firmware/littlefs.bin` — already git-ignored).

## Code style

- Arduino/ESP32 C++ in a single `EspChat.ino`; keep the existing structure and naming.
- `config.h` holds **pins and timing only** — no secrets, no credentials.
- User-facing strings and the web UI are in **English**.
- Keep the green theme (`#1a9e52`) and `espchat_*` storage keys unless your fork changes branding.
- Prefer small, readable functions and comment non-obvious logic.

## Hardware

Target: **ESP32 WROOM-32** (4 MB flash, no PSRAM).
Optional: OLED SSD1306 128×64 (I²C) and a 4×4 keypad. See *Hardware* in the README for wiring.

## License

By contributing you agree that your work is released under the [MIT License](LICENSE),
and you keep the attribution to EspChat and the original WhyNotChat project.
