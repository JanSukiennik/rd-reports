# rd-reports

Password-protected static HTML reports hosted on GitHub Pages.

The reports are encrypted client-side with AES-256-GCM; only the encrypted
blob is committed. Anyone without the password sees only the login gate —
the source HTML is unrecoverable from what is published.

## Regenerate a report

```powershell
# Place the plain-text source as report.src.html (gitignored), then:
python encrypt.py report.src.html index.html admin stepinska
git add index.html
git commit -m "Update report"
git push
```

Credentials are baked into the encrypted blob — to rotate them, re-encrypt
with new values.
