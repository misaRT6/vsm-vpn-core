# Документация и гайды VSM v5

Подробные пошаговые руководства по установке и настройке каждой функции **VSM (Video Segment Masking) v5**.

| # | Гайд | Что внутри |
|---|---|---|
| 1 | [Установка, TLS и деплой](01-install-and-deploy.md) | Быстрый старт на Linux/Windows, `deploy.sh`, Docker Compose, Nginx + SSL/Let's Encrypt, Hot-Reload (`SIGHUP` / `/api/reload`) |
| 2 | [CDN, Multi-CDN и Anti-DPI](02-cdn-and-antidpi.md) | `packet-up` vs `stream-one` vs `wss`, Яндекс CDN / cdnnow! / CDNvideo / TurboFlair / Cloudflare, Multi-CDN failover, браузерные профили, ECH, Domain Fronting, PQ (ML-KEM-768), Shaper, TLS-фрагментация, EcoCache, HTTP/3 Decoy, Chaff |
| 3 | [Маскировка и JSON-пресеты](03-camouflage-and-presets.md) | Сайт-приманка (`Camouflage Studio`), режимы `streaming` / `auto` / `custom`, автосканер приманки, Марковские JSON-пресеты визитов |
| 4 | [Клиенты, маршрутизация и безопасность](04-clients-routing-security.md) | Создание клиентов, `vsm://`, `/sub/<token>`, анти-слив (HWID + лимит `/24`), Edge AdBlock, SSRF/ACL, Outbound SOCKS5/WARP, 2FA (TOTP), Audit Log |
| 5 | [Кластер, мониторинг, бэкапы и Telegram-бот](05-cluster-monitoring-tgbot.md) | Кластер `master → edge` (HMAC), Webhook-алерты, Prometheus `/metrics` + Grafana, зашифрованные AES-256-GCM бэкапы, `vsm-tgbot`, `vsm-client probe` |

> **Нужна помощь любой нейросети (ChatGPT, Claude, Gemini, DeepSeek)?**
> Просто прикрепите в чат один файл [`LLM_CONTEXT.md`](../LLM_CONTEXT.md) из корня репозитория — в нём собрана вся архитектура, схемы конфигов, эндпоинты и решения частых проблем VSM v5.
