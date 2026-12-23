# Grimsel Platform Plugins

English | [简体中文](README_zh.md)

This directory contains Grimsel integrations for external AI agent platforms:

- [`openhands/`](openhands/README.md): Native OpenHands Canvas Extension adding the `/grimsel` full console and conversation-scoped Grimsel runtime panel. Installed automatically via `grimsel openhands` or `grimsel openhands attach`.
- [`paseo/`](paseo/README.md): Optional Paseo plugin adding three managed, sandbox-enforced providers (`grimsel-claude`, `grimsel-codex`, `grimsel-opencode`) while leaving ordinary providers untouched. Installed automatically via `grimsel paseo` (in-app summary in [`paseo/OVERVIEW.md`](paseo/OVERVIEW.md)).
- [`inferrsi/`](inferrsi/README.md): Zero-dependency Python adapter (`grimsel-inferrsi`), Dogwood 1.2.0 policy pack (five roles across four responsibilities), and Grimsel Box confinement backend for InferRSI recursive self-improvement pipelines (`grimsel-inferrsi-hook`, `grimsel-inferrsi-run`, and `inferrsi.confinement_backends` entry point).

Additional platform adapters follow the same `plugins/<platform>/` layout.
