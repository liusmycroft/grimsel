# Grimsel 平台插件

[English](README.md) | 简体中文

本目录存放面向外部 AI Agent 宿主平台的 Grimsel 集成插件：

- [`openhands/`](openhands/README_zh.md)：OpenHands 原生 Canvas 扩展，提供 `/grimsel` 完整控制台与按会话隔离的 Grimsel 运行时面板，可通过 `grimsel openhands` 或 `grimsel openhands attach` 自动安装启用。
- [`paseo/`](paseo/README_zh.md)：Paseo 可选插件，注册 `grimsel-claude`、`grimsel-codex`、`grimsel-opencode` 三个受管沙箱 Provider，普通 Provider 保持原样不拦截，可通过 `grimsel paseo` 自动配对安装（应用内概览见 [`paseo/OVERVIEW.md`](paseo/OVERVIEW.md)）。

后续新增平台适配器沿用 `plugins/<platform>/` 目录结构。
