---
title: Alerts
description: Hear of a dead application, an expiring certificate or a full disk by mail or in your chat.
---

The panel watches your installation and tells you when something is wrong, so you do not have to look at a screen. You need panel mode. At the end the right people get a message when a site stops working.

## Switch it on

It is on already. What it needs is a way to reach you:

1. Open **Settings → Email** and enter your mail server. From then on every owner gets the alerts.
2. Open **Settings → Alerts** and click **Send test alert**.

To tell other people, write their addresses under **Email to**. To tell a chat, choose a webhook: Slack or Mattermost, Discord, Telegram, or JSON for a program of your own. Email and a webhook work side by side.

## What it watches

| About | You hear of it when | Severity |
|---|---|---|
| Gateway | it does not answer the panel | critical |
| Applications | some servers of an upstream fail | warning |
| | no server of an upstream answers | critical |
| Certificates | one has 14 days left (a short-lived one: a quarter of its life) | warning |
| | one has 3 days left, has expired, cannot be read or cannot be issued | critical |
| Other nodes | one runs another configuration | warning |
| | one does not answer or takes no requests | critical |
| Backups | the automatic backups have not succeeded for two intervals | warning |
| Disk | less than 10 % and less than 20 GiB are free where the panel keeps its data | warning |
| | less than 3 % and less than 5 GiB, or less than 512 MiB | critical |

The panel looks every 30 seconds. A problem has to last for three looks (about a minute and a half) before you hear of it, so a restart does not wake you. You get one message when it starts, one when it gets worse, one when it is solved, and a reminder once a day while it lasts. What happens within five minutes comes in one message.

An application counts as failing when its health check fails, or when requests to it fail one after another. Without a health check a dead application that nobody visits is not noticed: set one ([Upstreams](/configure/upstreams/)).

## Good to know

- Only an owner changes who is told. The webhook's address is a secret: it is stored encrypted and never shown again.
- A webhook needs `https://`, or `http://` to a service on the same machine.
- The panel cannot report its own death or a server that is off. Watch one of your sites from outside as well.
- `ployrix-gateway alert list` shows the alerts in a terminal and ends with exit status 7 while a critical one is open.

## If it does not work

| Symptom | Likely cause |
|---|---|
| "Nobody is told yet" | Neither email nor a webhook is set up. |
| The test says `answered 404` | The webhook was deleted in the chat, or its address is incomplete. |
| The test says `answered 400` with Telegram | The chat is wrong, or the bot is not a member of it. |
