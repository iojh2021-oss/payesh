# Privacy

Payesh runs on your phone. Out of the box it sends nothing about you to any server.

| What | Where it goes |
| --- | --- |
| Traffic monitor, app list, scan results, event log | Stay on the phone (app-private storage). The event log is exported only when you press the button. |
| Threat database and app updates | Downloaded from this GitHub repository (`raw.githubusercontent.com` / Releases). GitHub sees a normal download. |
| VirusTotal check (off by default) | Only the SHA-256 of an app/file is sent, with your own API key. Files are never uploaded. VirusTotal's terms apply. |
| Encrypted DNS (off by default) | Your DNS queries go to the provider you choose (Quad9, Cloudflare, …) instead of your network's resolver. |
| Dashboard (off by default) | If you enter a server address and key, a summary is sent to that server. |
| Firewall rules, quarantine vault | Stay on the phone. Quarantined files are encrypted in app-private storage; a `.pqv` export is written to Downloads only when you press it. |
| DNS sinkhole | Compares domain names with the downloaded list on the phone; nothing is sent. |

The VPN permission is used only to see which app talks to which address. Packets are forwarded to the internet unchanged
(HTTPS is not decrypted). Secrets (keys, tokens) are sealed with the Android Keystore.
Delete everything with *Settings → Apps → Payesh → Storage → Clear data*, or by uninstalling.
