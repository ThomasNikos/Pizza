# Pizza — business plan calculator

Interactive cost and profit model for a pizza shop (delivery and take-away). Partners: Θωμάς, Κυριάκος, Αντώνης.
It is a copy of the Barber app, reduced to one business and using the food-shop model (orders per day × average order from the menu, minus staff, ingredients, delivery-platform commission, card fees and fixed costs).
It's a single static page for GitHub Pages, and it's protected by a password.

## Layout

- `src/app.html` is the whole app (HTML/CSS/JS, no dependencies). Open it directly during development.
- `build.mjs` encrypts `src/app.html` with AES-256-GCM, using a key derived from the password with PBKDF2-SHA256 at 600k iterations. It writes the result to `docs/index.html`.
- `docs/` is the folder GitHub Pages serves. Set Pages to "Deploy from branch → main → /docs".

## Build and users

Each partner has their own password. Users, passwords and the shared data key live in `.secrets.json`, which is gitignored. Never commit that file.

```bash
node build.mjs                 # rebuild docs/index.html
node build.mjs add "Κυριάκος"  # add a user with a random password
node build.mjs reset "Θωμάς"   # give a user a new password
```

After `add` or `reset`, run the SQL that the script prints in the Supabase SQL editor. It registers the user's write token, so that user can save and their changes show up in the history.

## Preview locally

```bash
python3 -m http.server 8898 --bind 127.0.0.1
# app without password:  http://127.0.0.1:8898/src/app.html
# published version:     http://127.0.0.1:8898/docs/
```

## Notes

- The published `docs/index.html` contains only ciphertext. The app is unreadable without the password.
- If the repository is public, `src/app.html` (code plus default estimates) is visible on GitHub. To hide it, either keep `src/` out of the public repo or use a private repo, which needs GitHub Pro for Pages.
- Edits are shared between all partners through Supabase. It uses the same Supabase project as Barber (`barber`), but its own tables and functions with the `pizza_` prefix (schema in `supabase/schema.sql`). Barber users cannot write here and pizza users cannot write there. The data key is also different.
- If the free Supabase project is paused after a week without activity, both apps go offline until it is restored. The browser encrypts the state with a key derived from the password before upload, so the database stores only ciphertext. Each user has a personal write token, so the server records who made each change without being able to read the data.
- The **Ιστορικό** tab lists every change (who, when, what) and every login. You can restore any of the last 300 versions.
- The **Κλείδωμα** (lock) button makes the numbers read-only for everyone until someone unlocks them.
- All default figures are rough placeholders as of December 2026. Replace them with real numbers, and check taxes with the accountant (employer contribution 21.79%, VAT 13% for food).

## License

Proprietary. All rights reserved. See `LICENSE`.
